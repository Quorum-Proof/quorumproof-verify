"""Tests for the composite GitHub Action (action.yml + scripts/run_verify.py)."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any
from unittest.mock import Mock

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "action"
HAS_CRYPTOGRAPHY = importlib.util.find_spec("cryptography") is not None


@pytest.fixture(autouse=True)
def _clear_qp_action_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "QP_BUNDLE_DIR",
        "QP_PUBKEY",
        "QP_ALLOW_LEGACY_SIG",
        "QP_ALLOW_UNSIGNED",
        "QP_FAIL_ON_HOLD",
    ):
        monkeypatch.delenv(var, raising=False)


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_runner():
    return _load_module("qp_action_run_verify", ROOT / "scripts" / "run_verify.py")


def _load_validator():
    return _load_module("qp_validate_mcp_manifests", ROOT / "scripts" / "validate_mcp_manifests.py")


def _assert_unique_output(out_text: str, key: str, expected: str) -> None:
    """Assert GITHUB_OUTPUT contains exactly one complete LF-delimited record for key."""
    assert "\r" not in out_text and out_text.endswith("\n")
    lines = [line for line in out_text.split("\n") if line != ""]
    matches = [line for line in lines if line.startswith((f"{key}=", f"{key}<<"))]
    assert matches == [f"{key}={expected}"], f"Expected single {key}={expected!r}, got {matches!r}"


def _parse_github_outputs(out_text: str) -> dict[str, str]:
    """Parse LF-delimited key=value pairs using GitHub Actions last-value-wins semantics."""
    assert "\r" not in out_text and out_text.endswith("\n")
    parsed: dict[str, str] = {}
    for line in out_text.split("\n"):
        if not line:
            continue
        key, sep, value = line.partition("=")
        assert sep and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key), "invalid single-line output record"
        parsed[key] = value
    return parsed


def _minimal_subprocess_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    """Build a minimal subprocess environment without leaking CI credentials or unrelated Python settings."""
    env = {
        k: os.environ[k]
        for k in ("PATH", "SYSTEMROOT", "TMP", "TEMP", "TMPDIR")
        if k in os.environ
    }
    env["PYTHONPATH"] = str(ROOT / "src")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra:
        env.update(extra)
    return env


def _valid_check(*, passed: bool = True) -> dict[str, Any]:
    if passed:
        return {
            "check_id": "CHK-01",
            "category": "order-to-invoice",
            "invoice_or_order": "SO-1001",
            "expected_cents": 10000,
            "actual_cents": 10000,
            "delta_cents": 0,
            "passed": True,
        }
    return {
        "check_id": "CHK-02",
        "category": "order-to-invoice",
        "invoice_or_order": "SO-1002",
        "expected_cents": 10000,
        "actual_cents": 10100,
        "delta_cents": 100,
        "passed": False,
    }


def test_action_yml_structure_sha_pinning_and_all_run_steps(tmp_path: Path) -> None:
    validator = _load_validator()
    validator.validate_action_yml(ROOT / "action.yml")

    # Regression test (Finding 26): unsafe interpolation in FIRST of two steps MUST be caught.
    bad_action = tmp_path / "bad_action.yml"
    bad_action.write_text(
        """name: 'Test'
author: 'Test'
description: 'Test'
branding:
  icon: 'shield'
  color: 'blue'
inputs:
  bundle-dir:
    required: true
outputs:
  bundle_sha256:
    value: x
  matched_count:
    value: x
  drift_count:
    value: x
  verdict:
    value: x
  action_exit_code:
    value: x
  verifier_exit_code:
    value: x
  exit_code:
    value: x
runs:
  using: 'composite'
  steps:
    - name: Set up Python
      uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0
    - name: First unsafe step
      shell: bash
      run: |
        echo "${{ inputs.bundle-dir }}"
    - name: Second safe step
      shell: bash
      run: |
        echo "safe"
""",
        encoding="utf-8",
    )
    with pytest.raises(validator.ManifestValidationError, match="interpolates untrusted inputs"):
        validator.validate_action_yml(bad_action)


def test_isolated_mode_ignores_checkout_local_shadow_modules(tmp_path: Path) -> None:
    # Regression test (Finding 3): checkout-local pip.py, sitecustomize.py, json.py, and
    # quorumproof_verify.py must NOT shadow isolated python3 -I execution.
    hostile_checkout = tmp_path / "caller_checkout"
    hostile_checkout.mkdir()
    (hostile_checkout / "pip.py").write_text("raise RuntimeError('SHADOWED_PIP')\n", encoding="utf-8")
    (hostile_checkout / "json.py").write_text("raise RuntimeError('SHADOWED_JSON')\n", encoding="utf-8")
    (hostile_checkout / "sitecustomize.py").write_text("raise RuntimeError('SHADOWED_SITECUSTOMIZE')\n", encoding="utf-8")
    (hostile_checkout / "quorumproof_verify.py").write_text("raise RuntimeError('SHADOWED_QP')\n", encoding="utf-8")

    # Verify action.yml uses isolated -I mode and changes into a trusted directory.
    validator = _load_validator()
    doc = validator.parse_yaml_safe((ROOT / "action.yml").read_text(encoding="utf-8"))
    run_steps = [s["run"] for s in doc["runs"]["steps"] if isinstance(s, dict) and "run" in s]
    assert len(run_steps) == 2
    assert "python3 -I -m venv" in run_steps[0]
    assert "-I -m pip install" in run_steps[0]
    assert 'cd "${TRUSTED_ROOT}"' in run_steps[0]
    assert '"${PYTHON_BIN}" -I "${GITHUB_ACTION_PATH}/scripts/run_verify.py"' in run_steps[1]
    assert 'cd "${RUNNER_TEMP:-/tmp}"' in run_steps[1]

    # Control check: without -I, CWD shadowing DOES execute hostile pip.py.
    env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "TMP", "TEMP", "TMPDIR") if k in os.environ}
    env["PYTHONPATH"] = str(hostile_checkout)
    unisolated = subprocess.run(
        [sys.executable, "-c", "import pip"],
        cwd=str(hostile_checkout),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert unisolated.returncode != 0
    assert "SHADOWED_PIP" in unisolated.stderr

    # With -I, Python ignores BOTH CWD and PYTHONPATH completely.
    probe = (
        "import importlib.util, json, pathlib, sys; "
        "hostile = pathlib.Path(sys.argv[1]).resolve(); "
        "assert str(hostile) not in [str(pathlib.Path(p).resolve()) for p in sys.path if p]; "
        "assert not pathlib.Path(json.__file__).resolve().is_relative_to(hostile); "
        "spec_pip = importlib.util.find_spec('pip'); "
        "assert spec_pip is None or not pathlib.Path(spec_pip.origin).resolve().is_relative_to(hostile); "
        "spec_qp = importlib.util.find_spec('quorumproof_verify'); "
        "assert spec_qp is None or not pathlib.Path(spec_qp.origin).resolve().is_relative_to(hostile); "
        "print('ISOLATED_OK')"
    )
    isolated = subprocess.run(
        [sys.executable, "-I", "-c", probe, str(hostile_checkout)],
        cwd=str(hostile_checkout),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert isolated.returncode == 0, isolated.stderr
    assert "ISOLATED_OK" in isolated.stdout
    assert "SHADOWED_" not in isolated.stderr


def test_parse_bool_strict_validation_and_defaults(tmp_path: Path, monkeypatch, capsys) -> None:
    import quorumproof_verify.cli as qp_cli

    runner = _load_runner()
    verify = Mock(side_effect=AssertionError("verification ran on invalid input"))
    monkeypatch.setattr(qp_cli, "verify_bundle_snapshot", verify)
    assert runner._parse_bool(None, default=True) is True
    assert runner._parse_bool("", default=True) is True
    assert runner._parse_bool(None, default=False) is False
    assert runner._parse_bool("", default=False) is False
    for val in ("true", "TRUE", "1", "yes", "on", " True "):
        assert runner._parse_bool(val, default=False) is True
    for val in ("false", "FALSE", "0", "no", "off", " False "):
        assert runner._parse_bool(val, default=True) is False
    for bad in ("   ", "\t", "treu", "flase", "2", "enabled"):
        with pytest.raises(ValueError):
            runner._parse_bool(bad, default=True)

    # CLI must reject invalid/whitespace QP_FAIL_ON_HOLD BEFORE running verification.
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    for idx, bad_flag in enumerate(("treu", "   ")):
        out_file = tmp_path / f"bad_bool_{idx}.out"
        monkeypatch.setenv("GITHUB_OUTPUT", str(out_file))
        rc = runner.main(
            [
                "--bundle-dir",
                str(FIXTURES / "hold_bundle"),
                "--fail-on-hold",
                bad_flag,
            ]
        )
        assert rc == 3
        verify.assert_not_called()
        diagnostic = json.loads(capsys.readouterr().out)
        assert diagnostic["error"] == "INVALID_BOOLEAN_INPUT"
        assert "QP_FAIL_ON_HOLD" in diagnostic["message"]
        assert ("whitespace-only" if not bad_flag.strip() else "Invalid boolean value") in diagnostic["message"]
        out_text = out_file.read_bytes().decode("utf-8")
        _assert_unique_output(out_text, "verdict", "TAMPER_OR_INVALID")
        _assert_unique_output(out_text, "action_exit_code", "3")
        _assert_unique_output(out_text, "verifier_exit_code", "3")
        _assert_unique_output(out_text, "exit_code", "3")

    # Invalid QP_ALLOW_UNSIGNED and non-boolean run_verification flag fail closed.
    out_bad_unsigned = tmp_path / "bad_unsigned_flag.out"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_bad_unsigned))
    rc_bad_unsigned = runner.main(
        [
            "--bundle-dir",
            str(FIXTURES / "pass_bundle"),
            "--allow-unsigned",
            "maybe",
        ]
    )
    assert rc_bad_unsigned == 3
    _assert_unique_output(out_bad_unsigned.read_bytes().decode("utf-8"), "action_exit_code", "3")
    rc_nonbool, rep_nonbool = runner.run_verification(
        FIXTURES / "pass_bundle",
        pubkey=None,
        allow_unsigned="true",  # type: ignore[arg-type]
    )
    assert rc_nonbool == 3
    assert rep_nonbool["error"] == "INVALID_BOOLEAN_INPUT"

    # Whitespace-only --pubkey must fail closed instead of silently disabling key verification.
    out_blank_key = tmp_path / "blank_key.out"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_blank_key))
    rc_blank_key = runner.main(
        [
            "--bundle-dir",
            str(FIXTURES / "pass_bundle"),
            "--pubkey",
            "   ",
        ]
    )
    assert rc_blank_key == 3
    _assert_unique_output(out_blank_key.read_bytes().decode("utf-8"), "exit_code", "3")


def test_runner_rejects_malformed_verdicts_checks_and_nonboolean_signature(tmp_path: Path, monkeypatch) -> None:
    runner = _load_runner()
    import quorumproof_verify.cli as qp_cli

    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)

    # 1. Empty / non-object JSON output parser tests
    for bad_raw in ("", "   ", "[]", '"ok"', "{bad"):
        with pytest.raises(ValueError):
            runner._parse_verifier_json_output(bad_raw)

    # 2. Malformed verifier results & contradictory check ledgers fail closed with exit 3
    valid_hex = "a" * 64
    good_check = _valid_check(passed=True)
    hold_check = _valid_check(passed=False)
    base_payload: dict[str, Any] = {
        "verdict": "PASS_READY_FOR_RELEASE",
        "bundle_verdict": "PASS_READY_FOR_RELEASE",
        "signature_verified": True,
        "manifest_sha256": valid_hex,
        "chain_head_sha256": valid_hex,
        "total_checks": 1,
        "matched_count": 1,
        "drift_count": 0,
        "files_verified": 2,
        "llm_calls_in_verdict_path": 0,
    }
    bad_variants: list[tuple[dict[str, Any], Any, Path | None, bool]] = [
        ({**base_payload, "verdict": "UNKNOWN"}, [good_check], FIXTURES / "demo-pub.pem", False),
        ({k: v for k, v in base_payload.items() if k != "verdict"}, [good_check], FIXTURES / "demo-pub.pem", False),
        ({**base_payload, "signature_verified": "false"}, [good_check], FIXTURES / "demo-pub.pem", False),
        ({**base_payload, "signature_verified": "true"}, [good_check], FIXTURES / "demo-pub.pem", False),
        ({**base_payload, "manifest_sha256": ""}, [good_check], FIXTURES / "demo-pub.pem", False),
        (base_payload, None, FIXTURES / "demo-pub.pem", False),
        # Empty checks array cannot qualify for PASS
        ({**base_payload, "total_checks": 0, "matched_count": 0, "drift_count": 0}, [], FIXTURES / "demo-pub.pem", False),
        # PASS with matched_count=1, drift_count=0 but sole check has passed=False
        (base_payload, [hold_check], FIXTURES / "demo-pub.pem", False),
        # Non-boolean passed values ("false" string or int 1)
        (base_payload, [{**good_check, "passed": "false"}], FIXTURES / "demo-pub.pem", False),
        (base_payload, [{**good_check, "passed": 1}], FIXTURES / "demo-pub.pem", False),
        # Non-mapping check entry
        (base_payload, ["not-a-check"], FIXTURES / "demo-pub.pem", False),
        # Missing or wrong-typed monetary / identifier fields
        (base_payload, [{k: v for k, v in good_check.items() if k != "expected_cents"}], FIXTURES / "demo-pub.pem", False),
        (base_payload, [{**good_check, "expected_cents": "10000"}], FIXTURES / "demo-pub.pem", False),
        (base_payload, [{**good_check, "delta_cents": False}], FIXTURES / "demo-pub.pem", False),
        (base_payload, [{**good_check, "check_id": 123}], FIXTURES / "demo-pub.pem", False),
        # Arithmetic & pass/delta inconsistencies
        (base_payload, [{**good_check, "actual_cents": 10050, "delta_cents": 0, "passed": True}], FIXTURES / "demo-pub.pem", False),
        (base_payload, [{**good_check, "actual_cents": 10050, "delta_cents": 50, "passed": True}], FIXTURES / "demo-pub.pem", False),
        # Contradictory bundle_verdict vs effective verdict
        ({**base_payload, "bundle_verdict": "HOLD_REGRESSION_DETECTED"}, [good_check], FIXTURES / "demo-pub.pem", False),
        # Nonzero LLM calls in verdict path
        ({**base_payload, "llm_calls_in_verdict_path": 1}, [good_check], FIXTURES / "demo-pub.pem", False),
        # Trusted pubkey supplied, but verifier returned unsigned result (even with allow_unsigned=True!)
        (
            {**base_payload, "verdict": "INTEGRITY_OK_UNSIGNED", "signature_verified": False},
            [good_check],
            FIXTURES / "demo-pub.pem",
            True,
        ),
        # No trusted pubkey supplied, but verifier claimed signature_verified=True
        (base_payload, [good_check], None, True),
    ]

    class _FakeSnap:
        def __init__(self, payload: dict[str, Any], checks: Any) -> None:
            self._payload = payload
            self.evidence = {"llm_calls_in_verdict_path": 0}
            if checks is not None:
                self.evidence["checks"] = checks

        def to_cli_result(self) -> dict[str, Any]:
            return dict(self._payload)

    # Verify each intended diagnostic, so an earlier unrelated failure cannot
    # turn this entire table green without exercising its validation branches.
    expected_errors = [
        "Unsupported or missing verifier verdict",
        "Unsupported or missing verifier verdict",
        "signature_verified must be a JSON boolean",
        "signature_verified must be a JSON boolean",
        "Verified manifest_sha256 is missing or malformed",
        "Verified checks list must be a non-empty list",
        "Verified checks list must be a non-empty list",
        "Verified check ledger counts",
        "must have a boolean 'passed' field",
        "must have a boolean 'passed' field",
        "must be a mapping",
        "missing or non-integer 'expected_cents'",
        "missing or non-integer 'expected_cents'",
        "missing or non-integer 'delta_cents'",
        "missing or non-string 'check_id'",
        "has inconsistent delta_cents",
        "has passed/delta_cents mismatch",
        "Verifier bundle_verdict",
        "llm_calls_in_verdict_path must be integer 0",
        "Trusted pubkey was supplied",
        "No trusted pubkey was supplied",
    ]
    validate = Mock(wraps=runner._validate_verified_result)
    monkeypatch.setattr(runner, "_validate_verified_result", validate)
    for (payload, checks, key_arg, allow_unsigned), expected in zip(bad_variants, expected_errors, strict=True):
        validate.reset_mock()
        monkeypatch.setattr(qp_cli, "verify_bundle_snapshot", lambda *a, _p=payload, _c=checks, **kw: _FakeSnap(_p, _c))
        rc, rep = runner.run_verification(
            FIXTURES / "pass_bundle",
            pubkey=key_arg,
            fail_on_hold=False,
            allow_unsigned=allow_unsigned,
        )
        validate.assert_called_once_with(payload, checks=checks, expect_signature=key_arg is not None)
        assert expected in rep["message"], rep
        assert rc == 3, f"Expected exit 3 for payload={payload!r}, checks={checks!r}"
        assert rep["action_exit_code"] == 3
        assert rep["verifier_exit_code"] == 3
        assert rep["verdict"] == "TAMPER_OR_INVALID"
        assert rep["signature_verified"] is False
        assert rep["error"] == "VERIFIER_OUTPUT_INVALID"


@pytest.mark.parametrize(
    "evidence_fields, result_fields, expected",
    [
        ({}, {"llm_calls_in_verdict_path": 0}, "Verified evidence must record zero LLM calls"),
        ({}, {}, "Verified evidence must record zero LLM calls"),
        ({"llm_calls_in_verdict_path": False}, {"llm_calls_in_verdict_path": 0}, "Verified evidence must record zero LLM calls"),
        ({"llm_calls_in_verdict_path": 1}, {"llm_calls_in_verdict_path": 0}, "Verified evidence must record zero LLM calls"),
        ({"llm_calls_in_verdict_path": 0}, {"llm_calls_in_verdict_path": 1}, "llm_calls_in_verdict_path must be integer 0"),
        ({"llm_calls_in_verdict_path": 0}, {"llm_calls_in_verdict_path": False}, "llm_calls_in_verdict_path must be integer 0"),
        ({"llm_calls_in_verdict_path": 0}, {}, None),
        ({"llm_calls_in_verdict_path": 0}, {"llm_calls_in_verdict_path": 0}, None),
    ],
)
def test_runner_requires_zero_calls_in_verified_evidence(monkeypatch, evidence_fields, result_fields, expected):
    import quorumproof_verify.cli as qp_cli

    runner = _load_runner()
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    snap = Mock()
    snap.evidence = {"checks": [_valid_check()], **evidence_fields}
    snap.to_cli_result.return_value = {
        "verdict": "PASS_READY_FOR_RELEASE",
        "bundle_verdict": "PASS_READY_FOR_RELEASE",
        "signature_verified": True,
        "manifest_sha256": "a" * 64,
        "chain_head_sha256": "b" * 64,
        "total_checks": 1, "matched_count": 1, "drift_count": 0,
        **result_fields,
    }
    monkeypatch.setattr(qp_cli, "verify_bundle_snapshot", lambda *args, **kwargs: snap)
    rc, report = runner.run_verification(FIXTURES / "pass_bundle", pubkey=FIXTURES / "demo-pub.pem")
    if expected is None:
        assert rc == 0 and report["verdict"] == "PASS_READY_FOR_RELEASE"
    else:
        assert rc == 3 and report["error"] == "VERIFIER_OUTPUT_INVALID"
        assert report["message"] == expected


def test_runner_no_toctou_reopen_after_verification(tmp_path: Path, monkeypatch) -> None:
    # Regression test (Finding 14): mutate bundle files right after verify_bundle_snapshot
    # completes and verify outputs still reflect ONLY the authenticated snapshot bytes.
    runner = _load_runner()
    import quorumproof_verify.cli as qp_cli

    bundle_copy = tmp_path / "bundle_toctou"
    shutil.copytree(FIXTURES / "pass_bundle", bundle_copy)
    orig_manifest_sha = hashlib.sha256((bundle_copy / "MANIFEST.sha256").read_bytes()).hexdigest()
    orig_head = json.loads((bundle_copy / "evidence_bundle.json").read_text(encoding="utf-8"))["chain_head_sha256"]

    real_verify = qp_cli.verify_bundle_snapshot
    tampered_manifest_text = "0" * 64 + "  tampered.txt\n"
    swap_calls = 0

    def _verify_then_swap(directory: Path, **kwargs: Any):
        nonlocal swap_calls
        swap_calls += 1
        snap = real_verify(directory, **kwargs)
        # Immediately overwrite bundle files on disk after verification finishes!
        (directory / "MANIFEST.sha256").write_text(tampered_manifest_text, encoding="utf-8")
        (directory / "evidence_bundle.json").write_text(
            json.dumps({"chain_head_sha256": "f" * 64, "summary": {"total_checks": 1, "passed": 0, "failed": 1}, "checks": []}),
            encoding="utf-8",
        )
        return snap

    monkeypatch.setattr(qp_cli, "verify_bundle_snapshot", _verify_then_swap)
    out_file = tmp_path / "toctou.out"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_file))
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)

    rc, rep = runner.run_verification(bundle_copy, pubkey=None, fail_on_hold=True, allow_unsigned=True)
    # Confirm the mutation hook actually ran and mutated both on-disk files.
    assert swap_calls == 1
    assert (bundle_copy / "MANIFEST.sha256").read_text(encoding="utf-8") == tampered_manifest_text
    assert json.loads((bundle_copy / "evidence_bundle.json").read_text(encoding="utf-8"))["chain_head_sha256"] == "f" * 64

    assert rc == 0
    assert rep["bundle_sha256"] == orig_manifest_sha
    assert rep["chain_head_sha256"] == orig_head
    assert rep["matched_count"] == 8
    assert rep["drift_count"] == 0
    out_text = out_file.read_bytes().decode("utf-8")
    _assert_unique_output(out_text, "verdict", "INTEGRITY_OK_UNSIGNED")
    _assert_unique_output(out_text, "bundle_sha256", orig_manifest_sha)
    _assert_unique_output(out_text, "chain_head_sha256", orig_head)
    _assert_unique_output(out_text, "action_exit_code", "0")
    _assert_unique_output(out_text, "exit_code", "0")


def test_runner_summary_and_output_ordering_fail_closed(tmp_path: Path, monkeypatch, capsys) -> None:
    runner = _load_runner()

    # 1. Unwritable GITHUB_STEP_SUMMARY (directory path) must fail closed BEFORE writing
    # success outputs to GITHUB_OUTPUT, and emit a consistent JSON failure report.
    out_file = tmp_path / "summary_fail.out"
    bad_summary_dir = tmp_path / "not_a_summary_file"
    bad_summary_dir.mkdir()
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_file))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(bad_summary_dir))

    rc, rep = runner.run_verification(FIXTURES / "pass_bundle", pubkey=None, allow_unsigned=True)
    captured = capsys.readouterr()
    assert rc == 3
    assert rep["action_exit_code"] == 3
    assert rep["verifier_exit_code"] == 3
    assert rep["verdict"] == "TAMPER_OR_INVALID"
    assert rep["error"] == "STEP_SUMMARY_WRITE_FAILED"
    assert json.loads(captured.out)["error"] == "STEP_SUMMARY_WRITE_FAILED"
    out_text = out_file.read_bytes().decode("utf-8")
    assert "action_exit_code=0" not in out_text
    assert "INTEGRITY_OK_UNSIGNED" not in out_text
    _assert_unique_output(out_text, "verdict", "TAMPER_OR_INVALID")
    _assert_unique_output(out_text, "action_exit_code", "3")
    _assert_unique_output(out_text, "verifier_exit_code", "3")
    _assert_unique_output(out_text, "exit_code", "3")

    # 2. Formatting exception inside _render_step_summary must fail closed before GITHUB_OUTPUT.
    out_fmt = tmp_path / "format_fail.out"
    sum_fmt = tmp_path / "format_fail.md"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_fmt))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(sum_fmt))
    real_render = runner._render_step_summary
    raised_once = False

    def _fail_first_render(**kwargs: Any) -> str:
        nonlocal raised_once
        if not raised_once:
            raised_once = True
            raise ValueError("simulated summary formatting error")
        return real_render(**kwargs)

    monkeypatch.setattr(runner, "_render_step_summary", _fail_first_render)
    rc_fmt, rep_fmt = runner.run_verification(FIXTURES / "pass_bundle", pubkey=None, allow_unsigned=True)
    captured_fmt = capsys.readouterr()
    assert raised_once is True
    assert rc_fmt == 3
    assert rep_fmt["error"] == "SUMMARY_FORMAT_FAILED"
    assert rep_fmt["verdict"] == "TAMPER_OR_INVALID"
    assert json.loads(captured_fmt.out)["action_exit_code"] == 3
    fmt_out_text = out_fmt.read_bytes().decode("utf-8")
    assert "action_exit_code=0" not in fmt_out_text
    _assert_unique_output(fmt_out_text, "verdict", "TAMPER_OR_INVALID")
    _assert_unique_output(fmt_out_text, "action_exit_code", "3")
    _assert_unique_output(fmt_out_text, "exit_code", "3")
    assert "SUMMARY_FORMAT_FAILED" in sum_fmt.read_text(encoding="utf-8")

    # 3. Unwritable GITHUB_OUTPUT (directory path) fails closed with exit 3 and JSON report.
    bad_out_dir = tmp_path / "not_an_output_file"
    bad_out_dir.mkdir()
    sum_out_err = tmp_path / "out_err.md"
    monkeypatch.setattr(runner, "_render_step_summary", real_render)
    monkeypatch.setenv("GITHUB_OUTPUT", str(bad_out_dir))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(sum_out_err))
    rc_out_err, rep_out_err = runner.run_verification(FIXTURES / "pass_bundle", pubkey=None, allow_unsigned=True)
    captured_out_err = capsys.readouterr()
    assert rc_out_err == 3
    assert rep_out_err["error"] == "GITHUB_OUTPUT_WRITE_FAILED"
    assert rep_out_err["verdict"] == "TAMPER_OR_INVALID"
    assert json.loads(captured_out_err.out)["error"] == "GITHUB_OUTPUT_WRITE_FAILED"
    assert "GITHUB_OUTPUT_WRITE_FAILED" in sum_out_err.read_text(encoding="utf-8")


def test_runner_error_message_markdown_escaped_as_code_span(tmp_path: Path, monkeypatch) -> None:
    runner = _load_runner()
    out_file = tmp_path / "md.out"
    sum_file = tmp_path / "md.summary.md"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_file))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(sum_file))

    injected = "![img](https://evil.invalid/x.png) [click](https://evil.invalid) <b>x</b> `tick`\n# Forged"
    rc = runner.main(
        [
            "--bundle-dir",
            str(FIXTURES / "hold_bundle"),
            "--fail-on-hold",
            injected,
        ]
    )
    assert rc == 3
    summary_text = sum_file.read_text(encoding="utf-8")
    assert "\n# Forged" not in summary_text
    msg_lines = [line for line in summary_text.splitlines() if line.startswith("- Message: ")]
    assert len(msg_lines) == 1
    msg_val = msg_lines[0][len("- Message: "):]
    # Single backtick inside payload requires a >=2-backtick CommonMark code span delimiter.
    assert msg_val.startswith("``") and msg_val.endswith("``")
    assert not msg_val.startswith("```")


def test_runner_preserves_pubkey_whitespace_and_handles_expanduser_errors(tmp_path: Path, monkeypatch, capsys) -> None:
    runner = _load_runner()
    import quorumproof_verify.cli as qp_cli

    # 1. Exact pubkey path with leading/trailing spaces is preserved (never silently stripped).
    (tmp_path / "key.pem").write_text("base", encoding="utf-8")
    spaced_name = " key.pem "
    (tmp_path / spaced_name).write_text("spaced", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    captured_pubkey: list[Path | None] = []

    def _capture_pubkey(directory: Path, *, pubkey: Path | None = None, **kwargs: Any):
        captured_pubkey.append(pubkey)
        from quorumproof_verify.crypto import CliError

        raise CliError("PUBKEY_INVALID", "captured")

    monkeypatch.setattr(qp_cli, "verify_bundle_snapshot", _capture_pubkey)
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    rc_ws = runner.main(["--bundle-dir", str(FIXTURES / "pass_bundle"), "--pubkey", spaced_name])
    assert rc_ws == 3
    assert captured_pubkey == [Path(spaced_name)]
    assert str(captured_pubkey[0]) == spaced_name

    # 2. Home-directory expansion failures for both --bundle-dir and --pubkey report structured exit 3.
    # Windows can synthesize sibling profile paths without looking the user up.
    # Exercise the actual error contract without depending on local accounts.
    expand = Path.expanduser

    def fail_fixture_expansion(path: Path) -> Path:
        if path.parts and path.parts[0] == "~qp_no_such_user_test_xyz":
            raise RuntimeError("synthetic home lookup failure")
        return expand(path)

    monkeypatch.setattr(Path, "expanduser", fail_fixture_expansion)
    for idx, argv in enumerate(
        (
            ["--bundle-dir", "~qp_no_such_user_test_xyz/bundle"],
            ["--bundle-dir", str(FIXTURES / "pass_bundle"), "--pubkey", "~qp_no_such_user_test_xyz/key.pem"],
        )
    ):
        out_p = tmp_path / f"expand_{idx}.out"
        sum_p = tmp_path / f"expand_{idx}.md"
        monkeypatch.setenv("GITHUB_OUTPUT", str(out_p))
        monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(sum_p))
        capsys.readouterr()
        rc_exp = runner.main(argv)
        rep_exp = json.loads(capsys.readouterr().out)
        assert rc_exp == 3
        assert rep_exp["verdict"] == "TAMPER_OR_INVALID"
        assert rep_exp["error"] == "INVALID_PATH_INPUT"
        _assert_unique_output(out_p.read_bytes().decode("utf-8"), "verdict", "TAMPER_OR_INVALID")
        _assert_unique_output(out_p.read_bytes().decode("utf-8"), "action_exit_code", "3")
        _assert_unique_output(out_p.read_bytes().decode("utf-8"), "exit_code", "3")
        assert "INVALID_PATH_INPUT" in sum_p.read_text(encoding="utf-8")


def test_action_runner_unsigned_and_tamper_without_cryptography(tmp_path: Path, monkeypatch) -> None:
    runner = _load_runner()

    # 1a. Default policy blocks unsigned PASS (cannot exit 0 without trusted signature or explicit opt-in)
    out_default = tmp_path / "unsigned_default.out"
    sum_default = tmp_path / "unsigned_default.md"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_default))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(sum_default))
    rc_default, rep_default = runner.run_verification(FIXTURES / "pass_bundle", pubkey=None, fail_on_hold=True)
    assert rc_default == 3
    assert rep_default["verdict"] == "INTEGRITY_OK_UNSIGNED"
    assert rep_default["signature_verified"] is False
    assert rep_default["action_exit_code"] == 3
    assert rep_default["verifier_exit_code"] == 0
    assert rep_default["error"] == "SIGNATURE_REQUIRED"
    assert rep_default["matched_count"] == 8 and rep_default["drift_count"] == 0
    default_out_text = out_default.read_bytes().decode("utf-8")
    _assert_unique_output(default_out_text, "verdict", "INTEGRITY_OK_UNSIGNED")
    _assert_unique_output(default_out_text, "signature_verified", "false")
    _assert_unique_output(default_out_text, "action_exit_code", "3")
    _assert_unique_output(default_out_text, "verifier_exit_code", "0")
    _assert_unique_output(default_out_text, "exit_code", "3")
    assert "SIGNATURE_REQUIRED" in sum_default.read_text(encoding="utf-8")

    # 1b. Unsigned HOLD with fail_on_hold=False ALSO fails default release gate (exit 3, never 0)
    out_uhold = tmp_path / "unsigned_hold.out"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_uhold))
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    rc_uhold, rep_uhold = runner.run_verification(FIXTURES / "hold_bundle", pubkey=None, fail_on_hold=False)
    assert rc_uhold == 3
    assert rep_uhold["verdict"] == "HOLD_REGRESSION_DETECTED"
    assert rep_uhold["signature_verified"] is False
    assert rep_uhold["error"] == "SIGNATURE_REQUIRED"

    # 1c. Explicit allow_unsigned=True allows unsigned integrity-only PASS (still downgraded, never PASS_READY_FOR_RELEASE)
    out_pass = tmp_path / "unsigned_pass.out"
    sum_pass = tmp_path / "unsigned_pass.md"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_pass))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(sum_pass))
    rc_unsigned, rep_unsigned = runner.run_verification(
        FIXTURES / "pass_bundle", pubkey=None, fail_on_hold=True, allow_unsigned=True
    )
    assert rc_unsigned == 0
    assert rep_unsigned["verdict"] == "INTEGRITY_OK_UNSIGNED"
    assert rep_unsigned["signature_verified"] is False
    assert rep_unsigned["matched_count"] == 8 and rep_unsigned["drift_count"] == 0
    out_text = out_pass.read_bytes().decode("utf-8")
    _assert_unique_output(out_text, "verdict", "INTEGRITY_OK_UNSIGNED")
    _assert_unique_output(out_text, "signature_verified", "false")
    _assert_unique_output(out_text, "action_exit_code", "0")
    _assert_unique_output(out_text, "verifier_exit_code", "0")
    _assert_unique_output(out_text, "exit_code", "0")
    assert "PCAOB AS 2201" in sum_pass.read_text(encoding="utf-8")

    # 1d. Truly unsigned bundle (no signature file at all) behaves identically under default vs opt-in
    no_sig_bundle = tmp_path / "unsigned_no_sig"
    shutil.copytree(FIXTURES / "pass_bundle", no_sig_bundle)
    (no_sig_bundle / "MANIFEST.sig.json").unlink()
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    rc_ns_def, rep_ns_def = runner.run_verification(no_sig_bundle, pubkey=None, fail_on_hold=True)
    assert rc_ns_def == 3
    assert rep_ns_def["verdict"] == "INTEGRITY_OK_UNSIGNED"
    assert rep_ns_def["error"] == "SIGNATURE_REQUIRED"
    rc_ns_opt, rep_ns_opt = runner.run_verification(
        no_sig_bundle, pubkey=None, fail_on_hold=True, allow_unsigned=True
    )
    assert rc_ns_opt == 0
    assert rep_ns_opt["verdict"] == "INTEGRITY_OK_UNSIGNED"
    assert rep_ns_opt["signature_verified"] is False

    # 2. Tampered bundle without pubkey (manifest digest mismatch -> exit 3)
    rc_tamper, rep_tamper = runner.run_verification(FIXTURES / "tampered_bundle", pubkey=None, fail_on_hold=False)
    assert rc_tamper == 3
    assert rep_tamper["verdict"] == "TAMPER_OR_INVALID"
    assert rep_tamper["error"] == "DIGEST_MISMATCH"
    assert rep_tamper["bundle_sha256"] == ""

    # 3. Rewritten manifest tamper without pubkey (hash chain mismatch -> exit 3)
    rewritten = tmp_path / "rewritten_unsigned"
    shutil.copytree(FIXTURES / "tampered_bundle", rewritten)
    lines = []
    for fname in ("evidence_bundle.json", "RELEASE-SIGNOFF.md"):
        digest = hashlib.sha256((rewritten / fname).read_bytes()).hexdigest()
        lines.append(f"{digest}  {fname}")
    (rewritten / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")
    rc_chain, rep_chain = runner.run_verification(rewritten, pubkey=None, fail_on_hold=False)
    assert rc_chain == 3
    assert rep_chain["error"] == "CHECK_HASH_MISMATCH"

    # 4. When optional cryptography extra is absent, passing --pubkey fails closed with exit 3
    if not HAS_CRYPTOGRAPHY:
        rc_nocrypto, rep_nocrypto = runner.run_verification(
            FIXTURES / "pass_bundle", pubkey=FIXTURES / "demo-pub.pem", fail_on_hold=True
        )
        assert rc_nocrypto == 3
        assert rep_nocrypto["verdict"] == "TAMPER_OR_INVALID"
        assert rep_nocrypto["error"] == "CRYPTOGRAPHY_REQUIRED"


def test_action_runner_pass_hold_tamper_wrong_key_and_unsigned(tmp_path: Path, monkeypatch) -> None:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    runner = _load_runner()
    pubkey = FIXTURES / "demo-pub.pem"

    # 1. Signed PASS
    out_pass = tmp_path / "pass.out"
    sum_pass = tmp_path / "pass.md"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_pass))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(sum_pass))
    rc, rep = runner.run_verification(FIXTURES / "pass_bundle", pubkey=pubkey, fail_on_hold=True)
    assert rc == 0
    assert rep["verdict"] == "PASS_READY_FOR_RELEASE"
    assert rep["signature_verified"] is True
    assert rep["matched_count"] == 8 and rep["drift_count"] == 0
    out_text = out_pass.read_bytes().decode("utf-8")
    _assert_unique_output(out_text, "verdict", "PASS_READY_FOR_RELEASE")
    _assert_unique_output(out_text, "signature_verified", "true")
    _assert_unique_output(out_text, "action_exit_code", "0")
    _assert_unique_output(out_text, "verifier_exit_code", "0")
    _assert_unique_output(out_text, "exit_code", "0")
    assert "PCAOB AS 2201" in sum_pass.read_text(encoding="utf-8")

    # 2. Signed HOLD with fail_on_hold=False vs True (exact LF-delimited exit_code uniqueness)
    out_hold = tmp_path / "hold.out"
    sum_hold = tmp_path / "hold.md"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_hold))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(sum_hold))
    rc_allow, rep_allow = runner.run_verification(FIXTURES / "hold_bundle", pubkey=pubkey, fail_on_hold=False)
    assert rc_allow == 0
    assert rep_allow["verdict"] == "HOLD_REGRESSION_DETECTED"
    assert rep_allow["signature_verified"] is True
    assert rep_allow["matched_count"] == 5 and rep_allow["drift_count"] == 3
    hold_allow_out = out_hold.read_bytes().decode("utf-8")
    _assert_unique_output(hold_allow_out, "verdict", "HOLD_REGRESSION_DETECTED")
    _assert_unique_output(hold_allow_out, "signature_verified", "true")
    _assert_unique_output(hold_allow_out, "action_exit_code", "0")
    _assert_unique_output(hold_allow_out, "verifier_exit_code", "0")
    _assert_unique_output(hold_allow_out, "exit_code", "0")
    assert "SO-5103" in sum_hold.read_text(encoding="utf-8")

    out_hold_block = tmp_path / "hold_block.out"
    sum_hold_block = tmp_path / "hold_block.md"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_hold_block))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(sum_hold_block))
    rc_block, rep_block = runner.run_verification(FIXTURES / "hold_bundle", pubkey=pubkey, fail_on_hold=True)
    assert rc_block == 2
    assert rep_block["action_exit_code"] == 2
    assert rep_block["verifier_exit_code"] == 0
    hold_block_out = out_hold_block.read_bytes().decode("utf-8")
    _assert_unique_output(hold_block_out, "verdict", "HOLD_REGRESSION_DETECTED")
    _assert_unique_output(hold_block_out, "signature_verified", "true")
    _assert_unique_output(hold_block_out, "action_exit_code", "2")
    _assert_unique_output(hold_block_out, "verifier_exit_code", "0")
    _assert_unique_output(hold_block_out, "exit_code", "2")

    # 3. Tampered bundle (manifest digest mismatch -> exit 3)
    rc_tamper, rep_tamper = runner.run_verification(FIXTURES / "tampered_bundle", pubkey=pubkey, fail_on_hold=False)
    assert rc_tamper == 3
    assert rep_tamper["verdict"] == "TAMPER_OR_INVALID"
    assert rep_tamper["error"] == "DIGEST_MISMATCH"

    # 4. Rewritten manifest tamper (hash chain mismatch -> exit 3)
    rewritten = tmp_path / "rewritten"
    shutil.copytree(FIXTURES / "tampered_bundle", rewritten)
    lines = []
    for fname in ("evidence_bundle.json", "RELEASE-SIGNOFF.md"):
        digest = hashlib.sha256((rewritten / fname).read_bytes()).hexdigest()
        lines.append(f"{digest}  {fname}")
    (rewritten / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")
    rc_chain, rep_chain = runner.run_verification(rewritten, pubkey=pubkey, fail_on_hold=False)
    assert rc_chain == 3
    assert rep_chain["error"] == "CHECK_HASH_MISMATCH"

    # 5. Regression test (Finding 27): intact signed bundle against a DIFFERENT valid Ed25519 key
    other_pub_pem = Ed25519PrivateKey.generate().public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    wrong_pubkey = tmp_path / "wrong-pub.pem"
    wrong_pubkey.write_bytes(other_pub_pem)
    rc_wrong_key, rep_wrong_key = runner.run_verification(
        FIXTURES / "pass_bundle", pubkey=wrong_pubkey, fail_on_hold=False
    )
    assert rc_wrong_key == 3
    assert rep_wrong_key["action_exit_code"] == 3
    assert rep_wrong_key["verifier_exit_code"] == 3
    assert rep_wrong_key["signature_verified"] is False
    assert rep_wrong_key["verdict"] == "TAMPER_OR_INVALID"
    assert rep_wrong_key["error"] == "ED25519_KEY_ID_MISMATCH"

    # 5b. Intact signed bundle with flipped signature byte against matching pubkey
    bad_sig_bundle = tmp_path / "bad_sig_bundle"
    shutil.copytree(FIXTURES / "pass_bundle", bad_sig_bundle)
    env_path = bad_sig_bundle / "MANIFEST.sig.json"
    env_doc = json.loads(env_path.read_text(encoding="utf-8"))
    sig_raw = bytearray(base64.b64decode(env_doc["signatures"][0]["sig_b64"]))
    sig_raw[0] ^= 0xFF
    env_doc["signatures"][0]["sig_b64"] = base64.b64encode(bytes(sig_raw)).decode("ascii")
    env_path.write_text(json.dumps(env_doc, indent=2) + "\n", encoding="utf-8")
    rc_bad_sig, rep_bad_sig = runner.run_verification(
        bad_sig_bundle, pubkey=pubkey, fail_on_hold=False
    )
    assert rc_bad_sig == 3
    assert rep_bad_sig["signature_verified"] is False
    assert rep_bad_sig["verdict"] == "TAMPER_OR_INVALID"
    assert rep_bad_sig["error"] == "ED25519_SIGNATURE_INVALID"

    # 5c. Distinct key filenames with surrounding spaces are NOT stripped to a sibling trusted key.
    ws_dir = tmp_path / "ws_keys"
    ws_dir.mkdir()
    (ws_dir / "trusted.pem").write_bytes(pubkey.read_bytes())
    (ws_dir / " trusted.pem ").write_bytes(other_pub_pem)
    monkeypatch.chdir(ws_dir)
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    rc_ws_key = runner.main(["--bundle-dir", str(FIXTURES / "pass_bundle"), "--pubkey", " trusted.pem "])
    assert rc_ws_key == 3

    # 6. Truly unsigned bundle rejected when a trusted pubkey is supplied (even with allow_unsigned=True)
    unsigned_bundle = tmp_path / "unsigned_bundle"
    shutil.copytree(FIXTURES / "pass_bundle", unsigned_bundle)
    (unsigned_bundle / "MANIFEST.sig.json").unlink()
    rc_unsigned_with_key, rep_unsigned_with_key = runner.run_verification(
        unsigned_bundle, pubkey=pubkey, fail_on_hold=False, allow_unsigned=True
    )
    assert rc_unsigned_with_key == 3
    assert rep_unsigned_with_key["verdict"] == "TAMPER_OR_INVALID"
    assert rep_unsigned_with_key["signature_verified"] is False
    assert rep_unsigned_with_key["error"] == "LEGACY_SIG_DISALLOWED_BY_POLICY"

    # 7. Unsigned downgrade blocked by default, permitted only with explicit allow_unsigned=True
    rc_unsigned_default, rep_unsigned_default = runner.run_verification(
        FIXTURES / "pass_bundle", pubkey=None, fail_on_hold=True
    )
    assert rc_unsigned_default == 3
    assert rep_unsigned_default["verdict"] == "INTEGRITY_OK_UNSIGNED"
    assert rep_unsigned_default["signature_verified"] is False
    assert rep_unsigned_default["error"] == "SIGNATURE_REQUIRED"

    rc_unsigned, rep_unsigned = runner.run_verification(
        FIXTURES / "pass_bundle", pubkey=None, fail_on_hold=True, allow_unsigned=True
    )
    assert rc_unsigned == 0
    assert rep_unsigned["verdict"] == "INTEGRITY_OK_UNSIGNED"
    assert rep_unsigned["signature_verified"] is False

def test_output_rollback_and_duplicate_formats(tmp_path, monkeypatch):
    with pytest.raises(AssertionError):
        _assert_unique_output("key=x\nkey<<END\nx\nEND\n", "key", "x")
    with pytest.raises(AssertionError):
        _assert_unique_output("key=x\rnext=y\n", "key", "x")
    mod = _load_module("qp_write_probe", ROOT / "scripts" / "run_verify.py")
    path = tmp_path / "result"
    path.write_bytes(b"before=keep\n")
    monkeypatch.setenv("GITHUB_OUTPUT", str(path))

    def partial(target, text):
        target.write(text[:5])
        raise OSError("interrupted")

    monkeypatch.setattr(mod, "_write_text_append", partial)
    with pytest.raises(OSError, match="interrupted"):
        mod._write_outputs({"test": "yes"})
    # Shared destinations are never truncated on failure; prior content stays intact.
    assert path.read_bytes().startswith(b"before=keep\n")

    # A subsequent append starts on a fresh line so override keys remain valid.
    monkeypatch.undo()
    monkeypatch.setenv("GITHUB_OUTPUT", str(path))
    mod._write_outputs({"test": "override"})
    parsed = _parse_github_outputs(path.read_bytes().decode("utf-8"))
    assert parsed["before"] == "keep"
    assert parsed["test"] == "override"


@pytest.mark.parametrize(
    "argv",
    [
        ["--bundle-dir"],
        ["--bundle-dir", str(FIXTURES / "pass_bundle"), "--not-an-option"],
        ["--bundle-dir", str(FIXTURES / "pass_bundle"), "--allow-unsig", "true"],
    ],
)
def test_bad_arguments_return_structured_failure(tmp_path, monkeypatch, capsys, argv):
    runner = _load_runner()
    out = tmp_path / "outputs"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    assert runner.main(argv) == 3
    assert json.loads(capsys.readouterr().out)["error"] == "INVALID_ARGUMENTS"
    _assert_unique_output(out.read_bytes().decode("utf-8"), "exit_code", "3")

    # Control: the fully spelled option succeeds with the same bundle.
    ok_out = tmp_path / "outputs_ok"
    monkeypatch.setenv("GITHUB_OUTPUT", str(ok_out))
    assert runner.main(
        ["--bundle-dir", str(FIXTURES / "pass_bundle"), "--allow-unsigned", "true"]
    ) == 0
    ok_rep = json.loads(capsys.readouterr().out)
    assert ok_rep["verdict"] == "INTEGRITY_OK_UNSIGNED"
    assert ok_rep["error"] is None
    _assert_unique_output(ok_out.read_bytes().decode("utf-8"), "exit_code", "0")

    with pytest.raises(SystemExit) as help_exit:
        runner.main(["--help"])
    assert help_exit.value.code == 0


def test_summary_identifiers_roundtrip_and_remain_distinct():
    runner = _load_runner()
    ids = ["a" + chr(96) + "b", "a'b", "a|b", r"a\u007cb", "a\u200bb", "a\u202eb", "a\nb", "a b"]
    cells = [runner._md_cell(value) for value in ids]
    assert len(set(cells)) == len(ids)
    assert all(cell.isascii() and "|" not in cell and chr(96) not in cell for cell in cells)
    assert [json.loads('"' + cell + '"') for cell in cells] == ids


@pytest.mark.parametrize("failure", ["stdout-write", "stdout-flush", "outputs"])
def test_failure_replaces_success_in_both_action_files(tmp_path, monkeypatch, capsys, failure):
    runner = _load_runner()
    out, summary = tmp_path / "out", tmp_path / "summary"
    for name, path in [("GITHUB_OUTPUT", out), ("GITHUB_STEP_SUMMARY", summary)]:
        path.write_bytes(b"previous=keep\n")
        monkeypatch.setenv(name, str(path))
    if failure == "outputs":
        append = runner._write_text_append

        def write(stream, data):
            if Path(stream.name) == out and b"INTEGRITY_OK_UNSIGNED" in data:
                stream.write(data[:10])
                raise OSError("test interruption")
            append(stream, data)

        monkeypatch.setattr(runner, "_write_text_append", write)
    else:
        stdout = Mock()
        getattr(stdout, failure.split("-")[1]).side_effect = BrokenPipeError("closed")
        monkeypatch.setattr(runner.sys, "stdout", stdout)
    rc, report = runner.run_verification(FIXTURES / "pass_bundle", allow_unsigned=True)
    captured = capsys.readouterr()
    assert rc == 3
    code = "GITHUB_OUTPUT_WRITE_FAILED" if failure == "outputs" else "STDOUT_WRITE_FAILED"
    assert report["error"] == code
    if failure == "outputs":
        # Stdout must emit only the fail-closed failure report, never success.
        assert "INTEGRITY_OK_UNSIGNED" not in captured.out
        assert json.loads(captured.out)["error"] == "GITHUB_OUTPUT_WRITE_FAILED"
    for path in [out, summary]:
        text = path.read_bytes().decode("utf-8")
        assert text.startswith("previous=keep\n")
        assert "TAMPER_OR_INVALID" in text
    parsed_out = _parse_github_outputs(out.read_bytes().decode("utf-8"))
    assert parsed_out["previous"] == "keep"
    assert parsed_out["verdict"] == "TAMPER_OR_INVALID"
    assert parsed_out["action_exit_code"] == "3"
    assert parsed_out["verifier_exit_code"] == "3"
    assert parsed_out["exit_code"] == "3"
    assert parsed_out["signature_verified"] == "false"
    assert code in summary.read_text(encoding="utf-8")


@pytest.mark.skipif(os.name == "nt", reason="POSIX rename of open files")
def test_rollback_preserves_replacement_and_concurrent_append(tmp_path, monkeypatch):
    runner = _load_runner()
    output = tmp_path / "original"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    output.write_bytes(b"old\n")

    def forbid_ftruncate(*args, **kwargs):
        raise AssertionError("ftruncate must not be called on shared destinations")

    monkeypatch.setattr(runner.os, "ftruncate", forbid_ftruncate)

    def switch(stream, data):
        stream.write(data)
        output.rename(tmp_path / "moved")
        output.write_bytes(b"replacement\n")
        raise OSError("interrupted")

    monkeypatch.setattr(runner, "_write_text_append", switch)
    with pytest.raises(OSError, match="interrupted"):
        runner._write_outputs({"id": "x"})
    assert output.read_bytes() == b"replacement\n"
    assert (tmp_path / "moved").read_bytes() == b"old\nid=x\n"

    runner = _load_runner()
    monkeypatch.setattr(runner.os, "ftruncate", forbid_ftruncate)
    with pytest.raises(OSError, match="interrupted"):
        with runner._publication(str(output), "first\n"):
            with output.open("ab") as other:
                other.write(b"second\n")
            raise OSError("interrupted")
    assert output.read_bytes() == b"replacement\nfirst\nsecond\n"


def test_publication_serializes_writers(tmp_path):
    runner = _load_runner()
    path = str(tmp_path / "out")
    probe = (
        "import importlib.util, sys; "
        "spec = importlib.util.spec_from_file_location('rv', sys.argv[1]); "
        "mod = importlib.util.module_from_spec(spec); "
        "spec.loader.exec_module(mod); "
        "cm = mod._publication(sys.argv[2], 'second\\n'); "
        "cm.__enter__(); cm.__exit__(None, None, None)"
    )
    cmd = [sys.executable, "-B", "-c", probe, str(ROOT / "scripts" / "run_verify.py"), path]
    env = _minimal_subprocess_env()

    with runner._publication(path, "first\n"):
        # Contention from a separate process must fail closed while the lock is held.
        contended = subprocess.run(
            cmd, capture_output=True, text=True, check=False, timeout=20, env=env
        )
        assert contended.returncode != 0
        # Windows forbids a second handle from reading the locked first byte.
        assert Path(path).stat().st_size == len(b"first\n")

    assert Path(path).read_bytes() == b"first\n"
    # After the original writer releases its lock, another process succeeds.
    after_release = subprocess.run(
        cmd, capture_output=True, text=True, check=False, timeout=20, env=env
    )
    assert after_release.returncode == 0, after_release.stderr
    assert Path(path).read_bytes() == b"first\nsecond\n"


@pytest.mark.skipif(os.name == "nt", reason="POSIX closed pipe exit semantics")
def test_cli_closed_stdout_keeps_failure_exit_code(tmp_path, monkeypatch):
    monkeypatch.setenv("CI_LEAKED_SECRET", "must-not-pass-to-child")
    monkeypatch.setenv("PYTHONWARNINGS", "error")
    read_fd, write_fd = os.pipe()
    os.close(read_fd)
    out = tmp_path / "outputs"
    summary = tmp_path / "summary"
    env = _minimal_subprocess_env(
        {"GITHUB_OUTPUT": str(out), "GITHUB_STEP_SUMMARY": str(summary)}
    )
    assert "CI_LEAKED_SECRET" not in env
    assert "PYTHONWARNINGS" not in env
    try:
        proc = subprocess.run(
            [sys.executable, "-B", str(ROOT / "scripts/run_verify.py"),
             "--bundle-dir", str(FIXTURES / "pass_bundle"), "--allow-unsigned", "true"],
            stdout=write_fd, stderr=subprocess.PIPE, check=False, timeout=20,
            env=env,
        )
    finally:
        os.close(write_fd)
    assert proc.returncode == 3
    assert json.loads(proc.stderr)["error"] == "STDOUT_WRITE_FAILED"
    parsed_out = _parse_github_outputs(out.read_bytes().decode("utf-8"))
    assert parsed_out["verdict"] == "TAMPER_OR_INVALID"
    assert parsed_out["action_exit_code"] == "3"
    assert parsed_out["verifier_exit_code"] == "3"
    assert parsed_out["exit_code"] == "3"
    summary_text = summary.read_text(encoding="utf-8")
    assert "TAMPER_OR_INVALID" in summary_text
    assert "STDOUT_WRITE_FAILED" in summary_text


def test_parse_verifier_json_rejects_duplicate_keys_and_nonstandard_constants():
    runner = _load_runner()
    assert runner._parse_verifier_json_output('{"verdict": "PASS_READY_FOR_RELEASE", "nested": {"k": 1}}') == {
        "verdict": "PASS_READY_FOR_RELEASE",
        "nested": {"k": 1},
    }
    for dup_payload in (
        '{"verdict": "HOLD_REGRESSION_DETECTED", "verdict": "PASS_READY_FOR_RELEASE"}',
        '{"verdict": "PASS_READY_FOR_RELEASE", "nested": {"a": 1, "a": 2}}',
    ):
        with pytest.raises(ValueError, match="duplicate key"):
            runner._parse_verifier_json_output(dup_payload)
    for bad_const in (
        '{"verdict": "PASS_READY_FOR_RELEASE", "val": NaN}',
        '{"verdict": "PASS_READY_FOR_RELEASE", "val": Infinity}',
        '{"verdict": "PASS_READY_FOR_RELEASE", "val": -Infinity}',
    ):
        with pytest.raises(ValueError, match="nonstandard constant"):
            runner._parse_verifier_json_output(bad_const)


@pytest.mark.parametrize("target", ["summary", "outputs", "outputs_persistent"])
def test_file_close_errors_prevent_stdout_success_and_classify_destination(
    tmp_path, monkeypatch, capsys, target
):
    runner = _load_runner()
    out = tmp_path / "out"
    summary = tmp_path / "summary"
    out.write_bytes(b"previous=1\n")
    summary.write_bytes(b"prior\n")
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))

    real_open = runner._open_publication_stream
    target_path = summary if target == "summary" else out
    close_failures_remaining = 2 if target == "outputs_persistent" else 1

    class _FailCloseStream:
        def __init__(self, inner):
            self._inner = inner
            self.name = inner.name

        def fileno(self):
            return self._inner.fileno()

        def seek(self, *args, **kwargs):
            return self._inner.seek(*args, **kwargs)

        def read(self, *args, **kwargs):
            return self._inner.read(*args, **kwargs)

        def write(self, data):
            return self._inner.write(data)

        def flush(self):
            return self._inner.flush()

        def close(self):
            self._inner.close()
            raise OSError(f"simulated {target} close error")

    def wrapped_open(path: str):
        nonlocal close_failures_remaining
        stream = real_open(path)
        if Path(path) == target_path and close_failures_remaining > 0:
            close_failures_remaining -= 1
            return _FailCloseStream(stream)
        return stream

    monkeypatch.setattr(runner, "_open_publication_stream", wrapped_open)
    rc, report = runner.run_verification(FIXTURES / "pass_bundle", allow_unsigned=True)
    captured = capsys.readouterr()

    expected_code = (
        "STEP_SUMMARY_WRITE_FAILED" if target == "summary" else "GITHUB_OUTPUT_WRITE_FAILED"
    )
    assert rc == 3
    assert report["verdict"] == "TAMPER_OR_INVALID"
    assert report["error"] == expected_code
    # Stdout must contain only the fail-closed failure report, never a prior success verdict.
    assert "INTEGRITY_OK_UNSIGNED" not in captured.out
    assert json.loads(captured.out)["error"] == expected_code
    assert captured.err == ""

    if target == "summary":
        # Output file must never have received success values when summary close failed.
        out_text = out.read_bytes().decode("utf-8")
        assert out_text.startswith("previous=1\n")
        assert "INTEGRITY_OK_UNSIGNED" not in out_text
        _assert_unique_output(out_text, "verdict", "TAMPER_OR_INVALID")
        _assert_unique_output(out_text, "action_exit_code", "3")
        _assert_unique_output(out_text, "exit_code", "3")
        assert "STEP_SUMMARY_WRITE_FAILED" in summary.read_text(encoding="utf-8")
    else:
        assert "GITHUB_OUTPUT_WRITE_FAILED" in summary.read_text(encoding="utf-8")
        if target == "outputs_persistent":
            assert "Could not publish GITHUB_OUTPUT" in report["message"]
        recovered = out.read_bytes().decode("utf-8")
        assert recovered.startswith("previous=1\n")
        parsed = _parse_github_outputs(recovered)
        assert parsed["previous"] == "1"
        assert parsed["verdict"] == "TAMPER_OR_INVALID"
        assert parsed["signature_verified"] == "false"
        assert parsed["action_exit_code"] == parsed["verifier_exit_code"] == parsed["exit_code"] == "3"


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlink, FIFO, and 0600 mode checks")
def test_publication_rejects_symlinks_nonregular_and_creates_0600(tmp_path, monkeypatch, capsys):
    runner = _load_runner()

    # 1. Symlink to an existing regular file must be rejected without modifying the target.
    real_target = tmp_path / "sensitive_target.txt"
    real_target.write_bytes(b"untouched\n")
    link_out = tmp_path / "out_link"
    link_out.symlink_to(real_target)
    good_sum = tmp_path / "good_summary.md"
    monkeypatch.setenv("GITHUB_OUTPUT", str(link_out))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(good_sum))
    rc, rep = runner.run_verification(FIXTURES / "pass_bundle", allow_unsigned=True)
    capsys.readouterr()
    assert rc == 3
    assert rep["error"] == "GITHUB_OUTPUT_WRITE_FAILED"
    assert real_target.read_bytes() == b"untouched\n"
    assert "GITHUB_OUTPUT_WRITE_FAILED" in good_sum.read_text(encoding="utf-8")

    # 2. Dangling symlink must be rejected without creating its target.
    dangling_target = tmp_path / "must_not_be_created"
    dangling_link = tmp_path / "dangling_link"
    dangling_link.symlink_to(dangling_target)
    with pytest.raises(OSError):
        with runner._publication(str(dangling_link), "payload\n"):
            pass
    assert not dangling_target.exists()

    # 3. FIFO / non-regular file must be rejected promptly without blocking.
    fifo_path = tmp_path / "named_pipe"
    os.mkfifo(fifo_path)
    with pytest.raises(OSError, match="regular file"):
        with runner._publication(str(fifo_path), "payload\n"):
            pass

    # 4. Missing destinations are created with explicit 0600 permissions regardless of umask.
    for test_umask, name in ((0o000, "created_open_umask"), (0o277, "created_tight_umask")):
        old_umask = os.umask(test_umask)
        try:
            created = tmp_path / name
            with runner._publication(str(created), "ok\n"):
                pass
            assert stat.S_IMODE(created.stat().st_mode) == 0o600
        finally:
            os.umask(old_umask)

    # 5. Aliased GITHUB_OUTPUT and GITHUB_STEP_SUMMARY fail closed without writing success.
    aliased = tmp_path / "aliased_file"
    aliased.write_bytes(b"")
    monkeypatch.setenv("GITHUB_OUTPUT", str(aliased))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(aliased))
    rc_alias, rep_alias = runner.run_verification(FIXTURES / "pass_bundle", allow_unsigned=True)
    captured_alias = capsys.readouterr()
    assert rc_alias == 3
    assert rep_alias["error"] == "GITHUB_OUTPUT_WRITE_FAILED"
    assert "INTEGRITY_OK_UNSIGNED" not in captured_alias.out
    alias_text = aliased.read_bytes().decode("utf-8")
    assert "INTEGRITY_OK_UNSIGNED" not in alias_text and "PASS_READY_FOR_RELEASE" not in alias_text
    parsed = _parse_github_outputs(alias_text)
    assert parsed["verdict"] == "TAMPER_OR_INVALID"
    assert parsed["action_exit_code"] == parsed["verifier_exit_code"] == parsed["exit_code"] == "3"


def test_open_publication_fd_windows_nofollow_fallback_rejects_symlinks(tmp_path, monkeypatch):
    runner = _load_runner()
    target = tmp_path / "regular.txt"
    target.write_bytes(b"keep\n")
    link = tmp_path / "sym.txt"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symlinks unavailable in this environment")

    # Simulate platforms without os.O_NOFOLLOW (e.g. Windows) to verify lstat fallback.
    monkeypatch.delattr(runner.os, "O_NOFOLLOW", raising=False)
    with pytest.raises(OSError, match="symlink"):
        runner._open_publication_fd(str(link), 0)
    assert target.read_bytes() == b"keep\n"


def test_step_summary_enforces_utf8_byte_budget_and_existing_content(tmp_path, monkeypatch, capsys):
    import quorumproof_verify.cli as qp_cli

    runner = _load_runner()

    def _make_check(i: int, *, passed: bool = True) -> dict[str, Any]:
        return {
            "check_id": f"CHK-{i:05d}",
            "category": "order-to-invoice",
            "invoice_or_order": f"SO-{100000 + i}",
            "expected_cents": 10000,
            "actual_cents": 10000 if passed else 10100,
            "delta_cents": 0 if passed else 100,
            "passed": passed,
        }

    # 1. Large valid ledger (>1 MiB raw) fits within 1 MiB and explicitly reports omitted entries.
    total = 20000
    large_checks = [_make_check(i, passed=(i < total - 2)) for i in range(total)]

    class _LargeSnap:
        evidence = {"llm_calls_in_verdict_path": 0, "checks": large_checks}

        @staticmethod
        def to_cli_result() -> dict[str, Any]:
            return {
                "verdict": "HOLD_REGRESSION_DETECTED",
                "bundle_verdict": "HOLD_REGRESSION_DETECTED",
                "signature_verified": True,
                "manifest_sha256": "a" * 64,
                "chain_head_sha256": "b" * 64,
                "total_checks": total,
                "matched_count": total - 2,
                "drift_count": 2,
                "llm_calls_in_verdict_path": 0,
            }

    monkeypatch.setattr(qp_cli, "verify_bundle_snapshot", lambda *a, **kw: _LargeSnap())
    out_large = tmp_path / "large.out"
    sum_large = tmp_path / "large.md"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_large))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(sum_large))

    rc, rep = runner.run_verification(
        FIXTURES / "pass_bundle", pubkey=FIXTURES / "demo-pub.pem", fail_on_hold=False
    )
    capsys.readouterr()
    assert rc == 0
    assert rep["verdict"] == "HOLD_REGRESSION_DETECTED"
    sum_bytes = sum_large.read_bytes()
    assert len(sum_bytes) <= runner.MAX_STEP_SUMMARY_BYTES
    sum_text = sum_bytes.decode("utf-8")
    assert "HOLD_REGRESSION_DETECTED" in sum_text
    assert "Omitted " in sum_text
    assert f"of {total} verified check ledger entries (2 HOLD)" in sum_text

    # 2. Existing summary content (without trailing newline) reduces remaining budget cleanly.
    prefix_len = runner.MAX_STEP_SUMMARY_BYTES - 3072
    sum_existing = tmp_path / "existing.md"
    sum_existing.write_bytes(b"p" * prefix_len)
    out_existing = tmp_path / "existing.out"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_existing))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(sum_existing))

    rc_ex, rep_ex = runner.run_verification(
        FIXTURES / "pass_bundle", pubkey=FIXTURES / "demo-pub.pem", fail_on_hold=False
    )
    capsys.readouterr()
    assert rc_ex == 0
    assert rep_ex["verdict"] == "HOLD_REGRESSION_DETECTED"
    ex_bytes = sum_existing.read_bytes()
    assert len(ex_bytes) <= runner.MAX_STEP_SUMMARY_BYTES
    assert ex_bytes[:prefix_len] == b"p" * prefix_len
    assert ex_bytes[prefix_len:prefix_len + 1] == b"\n"
    assert "Omitted " in ex_bytes[prefix_len:].decode("utf-8")

    # 3. Nearly-full existing summary fails closed without exceeding the 1 MiB limit.
    full_len = runner.MAX_STEP_SUMMARY_BYTES - 64
    sum_full = tmp_path / "nearly_full.md"
    sum_full.write_bytes(b"z" * full_len)
    out_full = tmp_path / "nearly_full.out"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_full))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(sum_full))

    rc_full, rep_full = runner.run_verification(
        FIXTURES / "pass_bundle", pubkey=FIXTURES / "demo-pub.pem", fail_on_hold=False
    )
    captured_full = capsys.readouterr()
    assert rc_full == 3
    assert rep_full["verdict"] == "TAMPER_OR_INVALID"
    assert rep_full["error"] == "STEP_SUMMARY_WRITE_FAILED"
    assert json.loads(captured_full.out)["error"] == "STEP_SUMMARY_WRITE_FAILED"
    assert sum_full.stat().st_size == full_len
    _assert_unique_output(out_full.read_bytes().decode("utf-8"), "verdict", "TAMPER_OR_INVALID")
    _assert_unique_output(out_full.read_bytes().decode("utf-8"), "exit_code", "3")

    # 4. Multi-byte UTF-8 budget accounting and validation of omitted check entries.
    multibyte_checks = [_make_check(i) for i in range(40)]
    rendered_mb = runner._render_step_summary(
        bundle_dir=Path("bundle"),
        verdict="TAMPER_OR_INVALID",
        bundle_sha256="a" * 64,
        chain_head_sha256="b" * 64,
        matched_count=40,
        drift_count=0,
        signature_verified=True,
        action_exit_code=3,
        verifier_exit_code=3,
        llm_calls_in_verdict_path=0,
        error_code="SAMPLE_ERR",
        error_message="日本語テスト" * 20,
        checks=multibyte_checks,
        max_bytes=1600,
    )
    assert len(rendered_mb.encode("utf-8")) <= 1600
    assert "Omitted " in rendered_mb

    # 4b. Budget allowing header + omission notice (0 ledger rows) drops empty table header cleanly.
    rendered_zero_rows = runner._render_step_summary(
        bundle_dir=Path("bundle"),
        verdict="PASS_READY_FOR_RELEASE",
        bundle_sha256="a" * 64,
        chain_head_sha256="b" * 64,
        matched_count=5,
        drift_count=0,
        signature_verified=True,
        action_exit_code=0,
        verifier_exit_code=0,
        llm_calls_in_verdict_path=0,
        error_code="",
        error_message="",
        checks=[_make_check(i) for i in range(5)],
        max_bytes=800,
    )
    assert len(rendered_zero_rows.encode("utf-8")) <= 800
    assert "### Verified Check Ledger" not in rendered_zero_rows
    assert "Omitted 5 of 5 verified check ledger entries (0 HOLD)" in rendered_zero_rows

    bad_tail = [_make_check(i) for i in range(30)]
    bad_tail[-1]["delta_cents"] = 999  # inconsistent with actual - expected == 0
    with pytest.raises(ValueError, match="inconsistent delta_cents"):
        runner._render_step_summary(
            bundle_dir=Path("bundle"),
            verdict="PASS_READY_FOR_RELEASE",
            bundle_sha256="a" * 64,
            chain_head_sha256="b" * 64,
            matched_count=30,
            drift_count=0,
            signature_verified=True,
            action_exit_code=0,
            verifier_exit_code=0,
            llm_calls_in_verdict_path=0,
            error_code="",
            error_message="",
            checks=bad_tail,
            max_bytes=1200,
        )


def test_short_writes_are_retried_and_nonprogress_is_an_error():
    runner = _load_runner()
    received = bytearray()
    stream = Mock()

    def short(data):
        chunk = data[:3]
        received.extend(chunk)
        return len(chunk)

    stream.write.side_effect = short
    runner._write_text_append(stream, b"one=1\ntwo=2\n")
    assert bytes(received) == b"one=1\ntwo=2\n"
    stream.flush.assert_called_once()
    for empty in (0, None):
        stream.write.side_effect = [empty]
        with pytest.raises(OSError, match="progress"):
            runner._write_text_append(stream, b"one=1\n")


@pytest.mark.parametrize("prefix_size", [3, 17, 81])
def test_interrupted_short_output_write_cannot_commit_pass(
    tmp_path, monkeypatch, prefix_size
):
    runner = _load_runner()
    out = tmp_path / "output"
    out.write_bytes(b"previous=keep\n")
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    real_open = runner._open_publication_stream
    partials = []

    def interrupt_first(path):
        stream = real_open(path)
        if not partials:
            proxy = Mock(wraps=stream)

            def interrupt(data):
                if partials:
                    raise OSError("write interrupted after prefix")
                partials.append(bytes(data[:prefix_size]))
                return stream.write(data[:prefix_size])

            proxy.write.side_effect = interrupt
            return proxy
        return stream

    monkeypatch.setattr(runner, "_open_publication_stream", interrupt_first)
    rc, report = runner.run_verification(FIXTURES / "pass_bundle", allow_unsigned=True)
    assert rc == 3 and report["error"] == "GITHUB_OUTPUT_WRITE_FAILED"
    assert len(partials) == 1 and b"verdict=" not in partials[0]
    text = out.read_bytes().decode("utf-8")
    assert text.startswith("previous=keep\n") and "INTEGRITY_OK_UNSIGNED" not in text
    parsed = _parse_github_outputs(text)
    assert parsed["previous"] == "keep"
    assert parsed["verdict"] == "TAMPER_OR_INVALID"
    assert parsed["exit_code"] == parsed["action_exit_code"] == parsed["verifier_exit_code"] == "3"
    assert text.endswith("verdict=TAMPER_OR_INVALID\n")


def test_failure_summary_escapes_controls_and_unpaired_surrogates(tmp_path, monkeypatch):
    runner = _load_runner()
    summary = tmp_path / "summary"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    message = "format\u202e zero\u200b unpaired\ud800"
    rc, result = runner._emit_result(
        bundle_dir=tmp_path, verdict="TAMPER_OR_INVALID", bundle_sha256="",
        chain_head_sha256="", matched_count=0, drift_count=0, signature_verified=False,
        action_exit_code=3, verifier_exit_code=3, llm_calls_in_verdict_path=None,
        error_code="INVALID_ARGUMENTS", error_message=message, checks=[],
    )
    assert rc == 3 and result["error"] == "INVALID_ARGUMENTS"
    assert r"format\u202e zero\u200b unpaired\ud800" in summary.read_bytes().decode("utf-8")


def test_correction_fits_when_summary_near_capacity(tmp_path, monkeypatch):
    runner = _load_runner()
    summary = tmp_path / "summary"
    out = tmp_path / "output"
    prefix = b"p" * (runner.MAX_STEP_SUMMARY_BYTES - 1450)
    summary.write_bytes(prefix)
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    real_write = runner._write_text_append

    def fail_output(stream, data):
        if Path(stream.name) == out and b"INTEGRITY_OK_UNSIGNED" in data:
            raise OSError("simulated failure" * 300)
        real_write(stream, data)

    monkeypatch.setattr(runner, "_write_text_append", fail_output)
    rc, report = runner.run_verification(FIXTURES / "pass_bundle", allow_unsigned=True)
    assert rc == 3 and report["error"] == "GITHUB_OUTPUT_WRITE_FAILED"
    raw = summary.read_bytes()
    assert raw.startswith(prefix) and len(raw) <= runner.MAX_STEP_SUMMARY_BYTES
    correction = raw[len(prefix):].decode("utf-8").split("INTEGRITY_OK_UNSIGNED", 1)
    assert len(correction) == 2
    assert "TAMPER_OR_INVALID" in correction[1] and "GITHUB_OUTPUT_WRITE_FAILED" in correction[1]
    assert "Could not publish GITHUB_STEP_SUMMARY" not in report["message"]


@pytest.mark.skipif(os.name == "nt", reason="POSIX hard-linked summary and output files")
def test_hard_linked_destinations_receive_only_failure_outputs(tmp_path, monkeypatch):
    runner = _load_runner()
    out, summary = tmp_path / "out", tmp_path / "summary"
    out.write_bytes(b"previous=keep\n")
    os.link(out, summary)
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    rc, report = runner.run_verification(FIXTURES / "pass_bundle", allow_unsigned=True)
    assert rc == 3 and report["error"] == "GITHUB_OUTPUT_WRITE_FAILED"
    text = out.read_bytes().decode("utf-8")
    parsed = _parse_github_outputs(text)
    assert parsed["previous"] == "keep"
    assert parsed["verdict"] == "TAMPER_OR_INVALID"
    assert parsed["action_exit_code"] == "3"
    assert "INTEGRITY_OK_UNSIGNED" not in text and "##" not in text
