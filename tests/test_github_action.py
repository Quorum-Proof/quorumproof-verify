"""Tests for the composite GitHub Action (action.yml + scripts/run_verify.py)."""

from __future__ import annotations

import hashlib
import importlib.util
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "action"


def _load_runner():
    spec = importlib.util.spec_from_file_location("qp_action_run_verify", ROOT / "scripts" / "run_verify.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_action_yml_structure_and_sha_pinning() -> None:
    text = (ROOT / "action.yml").read_text(encoding="utf-8")
    for token in (
        "name:",
        "author:",
        "description:",
        "branding:",
        "inputs:",
        "outputs:",
        "runs:",
        "using: 'composite'",
        "bundle_sha256:",
        "matched_count:",
        "drift_count:",
        "verdict:",
    ):
        assert token in text, f"Missing action.yml token: {token}"
    uses_refs = re.findall(r"uses:\s*(\S+)", text)
    assert uses_refs, "Expected at least one uses: step in action.yml"
    for ref in uses_refs:
        assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", ref), f"Unpinned action in action.yml: {ref}"
    assert "${{ inputs." not in text.split("run:")[-1]


def test_action_runner_pass_hold_tamper_and_unsigned(tmp_path: Path, monkeypatch) -> None:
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
    assert "PCAOB AS 2201" in sum_pass.read_text(encoding="utf-8")

    # 2. Signed HOLD with fail_on_hold=False vs True
    out_hold = tmp_path / "hold.out"
    sum_hold = tmp_path / "hold.md"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out_hold))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(sum_hold))
    rc_allow, rep_allow = runner.run_verification(FIXTURES / "hold_bundle", pubkey=pubkey, fail_on_hold=False)
    assert rc_allow == 0
    assert rep_allow["verdict"] == "HOLD_REGRESSION_DETECTED"
    assert rep_allow["signature_verified"] is True
    assert rep_allow["matched_count"] == 5 and rep_allow["drift_count"] == 3
    assert "SO-5103" in sum_hold.read_text(encoding="utf-8")

    rc_block, _ = runner.run_verification(FIXTURES / "hold_bundle", pubkey=pubkey, fail_on_hold=True)
    assert rc_block == 2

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

    # 5. Unsigned downgrade (never PASS_READY_FOR_RELEASE)
    rc_unsigned, rep_unsigned = runner.run_verification(FIXTURES / "pass_bundle", pubkey=None, fail_on_hold=True)
    assert rc_unsigned == 0
    assert rep_unsigned["verdict"] == "INTEGRITY_OK_UNSIGNED"
    assert rep_unsigned["signature_verified"] is False
