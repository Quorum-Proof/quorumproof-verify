"""Tests for the composite GitHub Action (action.yml + scripts/run_verify.py)."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "action"
HAS_CRYPTOGRAPHY = importlib.util.find_spec("cryptography") is not None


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
    env = dict(os.environ)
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


def test_parse_bool_strict_validation_and_defaults(tmp_path: Path, monkeypatch) -> None:
    runner = _load_runner()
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
    out_file = tmp_path / "bad_bool.out"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_file))
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)
    for bad_flag in ("treu", "   "):
        rc = runner.main(
            [
                "--bundle-dir",
                str(FIXTURES / "hold_bundle"),
                "--fail-on-hold",
                bad_flag,
            ]
        )
        assert rc == 3
    assert "action_exit_code=3\n" in out_file.read_text(encoding="utf-8")

    # Whitespace-only --pubkey must fail closed instead of silently disabling key verification.
    rc_blank_key = runner.main(
        [
            "--bundle-dir",
            str(FIXTURES / "pass_bundle"),
            "--pubkey",
            "   ",
        ]
    )
    assert rc_blank_key == 3


def test_runner_rejects_malformed_verdicts_and_nonboolean_signature(tmp_path: Path, monkeypatch) -> None:
    runner = _load_runner()
    import quorumproof_verify.cli as qp_cli

    monkeypatch.delenv("GITHUB_OUTPUT", raising=False)
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)

    # 1. Empty / non-object JSON output parser tests
    for bad_raw in ("", "   ", "[]", '"ok"', "{bad"):
        with pytest.raises(ValueError):
            runner._parse_verifier_json_output(bad_raw)

    # 2. Malformed verifier results fail closed with exit 3
    valid_hex = "a" * 64
    base_payload = {
        "verdict": "PASS_READY_FOR_RELEASE",
        "bundle_verdict": "PASS_READY_FOR_RELEASE",
        "signature_verified": True,
        "manifest_sha256": valid_hex,
        "chain_head_sha256": valid_hex,
        "matched_count": 1,
        "drift_count": 0,
        "files_verified": 2,
    }
    bad_variants: list[tuple[dict[str, Any], Any]] = [
        ({**base_payload, "verdict": "UNKNOWN"}, [{"passed": True}]),
        ({k: v for k, v in base_payload.items() if k != "verdict"}, [{"passed": True}]),
        ({**base_payload, "signature_verified": "false"}, [{"passed": True}]),
        ({**base_payload, "signature_verified": "true"}, [{"passed": True}]),
        ({**base_payload, "manifest_sha256": ""}, [{"passed": True}]),
        (base_payload, None),
    ]

    class _FakeSnap:
        def __init__(self, payload: dict[str, Any], checks: Any) -> None:
            self._payload = payload
            self.evidence = {"checks": checks} if checks is not None else {}

        def to_cli_result(self) -> dict[str, Any]:
            return dict(self._payload)

    for payload, checks in bad_variants:
        monkeypatch.setattr(qp_cli, "verify_bundle_snapshot", lambda *a, _p=payload, _c=checks, **kw: _FakeSnap(_p, _c))
        rc, rep = runner.run_verification(FIXTURES / "pass_bundle", pubkey=None, fail_on_hold=False)
        assert rc == 3
        assert rep["action_exit_code"] == 3
        assert rep["verifier_exit_code"] == 3
        assert rep["verdict"] == "TAMPER_OR_INVALID"
        assert rep["signature_verified"] is False
        assert rep["error"] == "VERIFIER_OUTPUT_INVALID"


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

    def _verify_then_swap(directory: Path, **kwargs: Any):
        snap = real_verify(directory, **kwargs)
        # Immediately overwrite bundle files on disk after verification finishes!
        (directory / "MANIFEST.sha256").write_text("0" * 64 + "  tampered.txt\n", encoding="utf-8")
        (directory / "evidence_bundle.json").write_text(
            json.dumps({"chain_head_sha256": "f" * 64, "summary": {"total_checks": 1, "passed": 0, "failed": 1}, "checks": []}),
            encoding="utf-8",
        )
        return snap

    monkeypatch.setattr(qp_cli, "verify_bundle_snapshot", _verify_then_swap)
    out_file = tmp_path / "toctou.out"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_file))
    monkeypatch.delenv("GITHUB_STEP_SUMMARY", raising=False)

    rc, rep = runner.run_verification(bundle_copy, pubkey=None, fail_on_hold=True)
    assert rc == 0
    assert rep["bundle_sha256"] == orig_manifest_sha
    assert rep["chain_head_sha256"] == orig_head
    assert rep["matched_count"] == 8
    assert rep["drift_count"] == 0


def test_action_runner_unsigned_and_tamper_without_cryptography(tmp_path: Path, monkeypatch) -> None:
    runner = _load_runner()

    # 1. Unsigned PASS (always downgraded to INTEGRITY_OK_UNSIGNED, never PASS_READY_FOR_RELEASE)
    out_pass = tmp_path / "unsigned_pass.out"
    sum_pass = tmp_path / "unsigned_pass.md"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_pass))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(sum_pass))
    rc_unsigned, rep_unsigned = runner.run_verification(FIXTURES / "pass_bundle", pubkey=None, fail_on_hold=True)
    assert rc_unsigned == 0
    assert rep_unsigned["verdict"] == "INTEGRITY_OK_UNSIGNED"
    assert rep_unsigned["signature_verified"] is False
    assert rep_unsigned["matched_count"] == 8 and rep_unsigned["drift_count"] == 0
    out_text = out_pass.read_text(encoding="utf-8")
    assert "verdict=INTEGRITY_OK_UNSIGNED\n" in out_text
    assert "action_exit_code=0\n" in out_text
    assert "verifier_exit_code=0\n" in out_text
    assert "PCAOB AS 2201" in sum_pass.read_text(encoding="utf-8")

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
    out_text = out_pass.read_text(encoding="utf-8")
    assert "verdict=PASS_READY_FOR_RELEASE\n" in out_text
    assert "action_exit_code=0\n" in out_text
    assert "verifier_exit_code=0\n" in out_text
    assert "exit_code=0\n" in out_text
    assert "PCAOB AS 2201" in sum_pass.read_text(encoding="utf-8")

    # 2. Signed HOLD with fail_on_hold=False vs True (Finding 21: exit_code & action_exit_code align)
    out_hold = tmp_path / "hold.out"
    sum_hold = tmp_path / "hold.md"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_hold))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(sum_hold))
    rc_allow, rep_allow = runner.run_verification(FIXTURES / "hold_bundle", pubkey=pubkey, fail_on_hold=False)
    assert rc_allow == 0
    assert rep_allow["verdict"] == "HOLD_REGRESSION_DETECTED"
    assert rep_allow["signature_verified"] is True
    assert rep_allow["matched_count"] == 5 and rep_allow["drift_count"] == 3
    hold_allow_out = out_hold.read_text(encoding="utf-8")
    assert "action_exit_code=0\n" in hold_allow_out
    assert "verifier_exit_code=0\n" in hold_allow_out
    assert "exit_code=0\n" in hold_allow_out
    assert "SO-5103" in sum_hold.read_text(encoding="utf-8")

    out_hold_block = tmp_path / "hold_block.out"
    sum_hold_block = tmp_path / "hold_block.md"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_hold_block))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(sum_hold_block))
    rc_block, rep_block = runner.run_verification(FIXTURES / "hold_bundle", pubkey=pubkey, fail_on_hold=True)
    assert rc_block == 2
    assert rep_block["action_exit_code"] == 2
    assert rep_block["verifier_exit_code"] == 0
    hold_block_out = out_hold_block.read_text(encoding="utf-8")
    assert "action_exit_code=2\n" in hold_block_out
    assert "verifier_exit_code=0\n" in hold_block_out
    assert "exit_code=2\n" in hold_block_out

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

    # 6. Unsigned downgrade (never PASS_READY_FOR_RELEASE)
    rc_unsigned, rep_unsigned = runner.run_verification(FIXTURES / "pass_bundle", pubkey=None, fail_on_hold=True)
    assert rc_unsigned == 0
    assert rep_unsigned["verdict"] == "INTEGRITY_OK_UNSIGNED"
    assert rep_unsigned["signature_verified"] is False
