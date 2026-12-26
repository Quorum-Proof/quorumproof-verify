"""Regression tests closing all 9 false-accept parity bugs and SLH-DSA witness verification.

Each case mirrors a stored verdict in the QuorumProof three-verifier parity corpus
(0 false accepts permitted; no gap allowlist).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import stat
import subprocess
from pathlib import Path
from typing import Any

import pytest
from quorumproof_verify.cli import main


def _digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _find_slh_openssl() -> str | None:
    if os.name == "nt":
        return None
    my_uid = os.getuid()
    for candidate in (
        "/opt/homebrew/opt/openssl@4/bin/openssl",
        "/opt/homebrew/opt/openssl@3.5/bin/openssl",
        "/opt/homebrew/bin/openssl",
        "/usr/local/bin/openssl",
        "/usr/bin/openssl",
    ):
        try:
            resolved = os.path.realpath(candidate)
            st = os.lstat(resolved)
            if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o022) != 0:
                continue
            if st.st_uid not in (0, my_uid):
                continue
        except OSError:
            continue
        try:
            probe = subprocess.run(
                [resolved, "list", "-signature-algorithms"],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C", "OPENSSL_CONF": "/dev/null"},
            )
        except (OSError, subprocess.TimeoutExpired):
            continue
        if probe.returncode == 0 and "SLH-DSA-SHA2-256f" in probe.stdout:
            return resolved
    return None


def _build_signed_bundle(
    tmp_path: Path,
    *,
    cents: int = 12500,
    extra_evidence: dict[str, Any] | None = None,
    extra_files: dict[str, bytes] | None = None,
    envelope_mutator: Any = None,
    evidence_mutator: Any = None,
    legacy: bool = False,
) -> tuple[Path, Path]:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    bundle_dir = tmp_path / "bundle"
    bundle_dir.mkdir(parents=True, exist_ok=True)

    payload = {
        "check_id": "CHK-01",
        "category": "invoice-total",
        "invoice_or_order": "ORD-9001",
        "passed": True,
        "expected_cents": cents,
        "actual_cents": cents,
        "delta_cents": 0,
        "prev_hash": "0" * 64,
    }
    entry_hash = _digest(_canonical_json(payload))
    evidence: dict[str, Any] = {
        "pack": "order_to_invoice",
        "llm_calls_in_verdict_path": 0,
        "checks": [dict(payload, entry_hash=entry_hash, detail="Exact match")],
        "chain_head_sha256": entry_hash,
        "summary": {"total_checks": 1, "passed": 1, "failed": 0},
        "verdict": "PASS_READY_FOR_RELEASE",
    }
    if extra_evidence:
        evidence.update(extra_evidence)

    evidence_text = json.dumps(evidence, indent=2, sort_keys=True) + "\n"
    if evidence_mutator is not None:
        evidence_text = evidence_mutator(evidence_text)
    (bundle_dir / "evidence_bundle.json").write_bytes(evidence_text.encode("utf-8"))
    (bundle_dir / "RELEASE-SIGNOFF.md").write_bytes(b"# Release signoff\n")

    manifest_files = ["evidence_bundle.json", "RELEASE-SIGNOFF.md"]
    if extra_files:
        for rel, content in sorted(extra_files.items()):
            target = bundle_dir / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(content)
            manifest_files.append(rel)

    manifest_bytes = "".join(
        f"{_digest((bundle_dir / name).read_bytes())}  {name}\n" for name in manifest_files
    ).encode("utf-8")
    (bundle_dir / "MANIFEST.sha256").write_bytes(manifest_bytes)

    key = Ed25519PrivateKey.generate()
    pub_pem = key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    pub_path = tmp_path / "trusted-ed25519.pub.pem"
    pub_path.write_bytes(pub_pem)
    if legacy:
        (bundle_dir / "MANIFEST.sha256.sig").write_bytes(key.sign(manifest_bytes))
        return bundle_dir, pub_path

    manifest_sha = _digest(manifest_bytes)
    key_id = "ed25519:" + _digest(pub_pem.strip())[:16]
    sig_payload = {
        "alg": "ed25519",
        "key_id": key_id,
        "manifest_sha256": manifest_sha,
        "purpose": "quorumproof.manifest.v2",
        "schema": "quorumproof.sig-envelope/2",
    }
    sig = key.sign(b"QUORUMPROOF-MANIFEST-V2\x00" + _canonical_json(sig_payload))
    envelope: dict[str, Any] = {
        "schema": "quorumproof.sig-envelope/2",
        "purpose": "quorumproof.manifest.v2",
        "manifest_sha256": manifest_sha,
        "signatures": [
            {
                "alg": "ed25519",
                "key_id": key_id,
                "sig_b64": base64.b64encode(sig).decode("ascii"),
            }
        ],
    }
    if envelope_mutator is not None:
        envelope_mutator(envelope)
    (bundle_dir / "MANIFEST.sig.json").write_text(
        json.dumps(envelope, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return bundle_dir, pub_path


def _invoke(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, dict[str, Any]]:
    code = main([*args, "--json"])
    captured = capsys.readouterr()
    assert captured.err == ""
    report = json.loads(captured.out)
    assert report["exit_code"] == code
    return code, report


@pytest.mark.parametrize("cents", [1 << 63, (1 << 64) - 1, (1 << 64) + 1])
def test_refuses_cents_beyond_int64(tmp_path: Path, capsys: pytest.CaptureFixture[str], cents: int) -> None:
    bundle_dir, pub_path = _build_signed_bundle(tmp_path, cents=cents)
    code, report = _invoke(capsys, "bundle", str(bundle_dir), "--pubkey", str(pub_path), "--strict")
    assert code == 3
    assert report["error"] == "CHECK_CENTS_OUT_OF_INT64_RANGE"


@pytest.mark.parametrize("cents", [(1 << 63) - 1, -(1 << 63)])
def test_accepts_the_last_cents_that_fit_int64(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], cents: int
) -> None:
    bundle_dir, pub_path = _build_signed_bundle(tmp_path, cents=cents)
    code, report = _invoke(capsys, "bundle", str(bundle_dir), "--pubkey", str(pub_path), "--strict")
    assert (code, report["verdict"]) == (0, "PASS_READY_FOR_RELEASE")


def test_refuses_cents_negative_beyond_int64(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bundle_dir, pub_path = _build_signed_bundle(tmp_path, cents=-(1 << 63) - 1)
    code, report = _invoke(capsys, "bundle", str(bundle_dir), "--pubkey", str(pub_path), "--strict")
    assert code == 3
    assert report["error"] == "CHECK_CENTS_OUT_OF_INT64_RANGE"


def test_refuses_envelope_unknown_alg_entry(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    def add_unknown(env: dict[str, Any]) -> None:
        env["signatures"].append(
            {"alg": "x-unknown", "key_id": "x-unknown:0000000000000000", "sig_b64": "AA=="}
        )

    bundle_dir, pub_path = _build_signed_bundle(tmp_path, envelope_mutator=add_unknown)
    code, report = _invoke(capsys, "bundle", str(bundle_dir), "--pubkey", str(pub_path), "--strict")
    assert code == 3
    assert report["error"] == "ENVELOPE_UNKNOWN_ALG"


def test_refuses_envelope_uppercase_alg_entry(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    def upper_alg(env: dict[str, Any]) -> None:
        env["signatures"][0]["alg"] = "ED25519"

    bundle_dir, pub_path = _build_signed_bundle(tmp_path, envelope_mutator=upper_alg)
    code, report = _invoke(capsys, "bundle", str(bundle_dir), "--pubkey", str(pub_path), "--strict")
    assert code == 3
    assert report["error"] == "ENVELOPE_ALGORITHM_CASE_INVALID"


@pytest.mark.parametrize("bad_schema", ["quorumproof.bundle/9", "quorumproof.bundle/2", None, 1])
def test_refuses_unsupported_bundle_schema(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], bad_schema: Any
) -> None:
    bundle_dir, pub_path = _build_signed_bundle(
        tmp_path, extra_evidence={"bundle_schema": bad_schema}
    )
    code, report = _invoke(capsys, "bundle", str(bundle_dir), "--pubkey", str(pub_path), "--strict")
    assert code == 3
    assert report["error"] == "UNSUPPORTED_BUNDLE_SCHEMA"


def test_accepts_explicit_bundle_schema_v1(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bundle_dir, pub_path = _build_signed_bundle(
        tmp_path, extra_evidence={"bundle_schema": "quorumproof.bundle/1"}
    )
    code, report = _invoke(capsys, "bundle", str(bundle_dir), "--pubkey", str(pub_path), "--strict")
    assert code == 0
    assert report["verdict"] == "PASS_READY_FOR_RELEASE"


@pytest.mark.parametrize("bad_calls", [3, -1, True, False, "0", 0.0, None])
def test_refuses_nonzero_or_invalid_llm_calls(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], bad_calls: Any
) -> None:
    bundle_dir, pub_path = _build_signed_bundle(
        tmp_path, extra_evidence={"llm_calls_in_verdict_path": bad_calls}
    )
    code, report = _invoke(capsys, "bundle", str(bundle_dir), "--pubkey", str(pub_path), "--strict")
    assert code == 3
    assert report["error"] == "NONZERO_LLM_CALLS_IN_VERDICT_PATH"


def test_refuses_finance_recon_unbound(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bundle_dir, pub_path = _build_signed_bundle(
        tmp_path, extra_evidence={"pack": "finance_recon"}
    )
    code, report = _invoke(capsys, "bundle", str(bundle_dir), "--pubkey", str(pub_path), "--strict")
    assert code == 3
    assert report["error"] == "MISSING_CANONICAL_VERDICT"


def test_accepts_finance_recon_with_bound_canonical_verdict_and_refuses_mismatch(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cv_bytes = (
        json.dumps(
            {
                "pack": "finance_recon",
                "verdict": "PASS_READY_FOR_RELEASE",
                "summary": {"total_checks": 1, "passed": 1, "failed": 0},
            },
            sort_keys=True,
        )
        + "\n"
    ).encode("utf-8")
    ok_dir = tmp_path / "ok"
    bundle_dir, pub_path = _build_signed_bundle(
        ok_dir,
        extra_evidence={
            "pack": "finance_recon",
            "input_context": {"canonical_verdict_sha256": _digest(cv_bytes)},
        },
        extra_files={"canonical_verdict.json": cv_bytes},
    )
    code, report = _invoke(capsys, "bundle", str(bundle_dir), "--pubkey", str(pub_path), "--strict")
    assert code == 0
    assert report["verdict"] == "PASS_READY_FOR_RELEASE"

    bad_dir = tmp_path / "bad_digest"
    b2, p2 = _build_signed_bundle(
        bad_dir,
        extra_evidence={
            "pack": "finance_recon",
            "input_context": {"canonical_verdict_sha256": "0" * 64},
        },
        extra_files={"canonical_verdict.json": cv_bytes},
    )
    c2, r2 = _invoke(capsys, "bundle", str(b2), "--pubkey", str(p2), "--strict")
    assert c2 == 3
    assert r2["error"] == "CANONICAL_VERDICT_DIGEST_MISMATCH"

    mismatch_cv = (
        json.dumps(
            {
                "pack": "finance_recon",
                "verdict": "HOLD_REGRESSION_DETECTED",
                "summary": {"total_checks": 1, "passed": 1, "failed": 0},
            },
            sort_keys=True,
        )
        + "\n"
    ).encode("utf-8")
    bad_parity = tmp_path / "bad_parity"
    b3, p3 = _build_signed_bundle(
        bad_parity,
        extra_evidence={
            "pack": "finance_recon",
            "input_context": {"canonical_verdict_sha256": _digest(mismatch_cv)},
        },
        extra_files={"canonical_verdict.json": mismatch_cv},
    )
    c3, r3 = _invoke(capsys, "bundle", str(b3), "--pubkey", str(p3), "--strict")
    assert c3 == 3
    assert r3["error"] == "CANONICAL_VERDICT_PARITY_MISMATCH"


def test_refuses_compliance_classification_marker(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bundle_dir, pub_path = _build_signed_bundle(
        tmp_path,
        extra_evidence={"classification": "INTERNAL_COMPLIANCE_EVIDENCE_PRE_EXAMINATION"},
    )
    code, report = _invoke(capsys, "bundle", str(bundle_dir), "--pubkey", str(pub_path), "--strict")
    assert code == 3
    assert report["error"] == "COMPLIANCE_SCHEMA_MISMATCH"


@pytest.mark.parametrize("marker_file", ["compliance_metadata.json", "COMPLIANCE-CROSSWALK.md"])
def test_refuses_compliance_file_pinned(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], marker_file: str
) -> None:
    bundle_dir, pub_path = _build_signed_bundle(
        tmp_path, extra_files={marker_file: b"{}\n"}
    )
    code, report = _invoke(capsys, "bundle", str(bundle_dir), "--pubkey", str(pub_path), "--strict")
    assert code == 3
    assert report["error"] == "COMPLIANCE_SCHEMA_MISMATCH"


def test_release_policy_refuses_ed25519_pin_only(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bundle_dir, pub_path = _build_signed_bundle(tmp_path)
    code, report = _invoke(
        capsys,
        "bundle",
        str(bundle_dir),
        "--pubkey",
        str(pub_path),
        "--release-policy",
        "--strict",
    )
    assert code == 3
    assert report["error"] == "RELEASE_POLICY_UNSATISFIED"


def test_require_slh_dsa_without_pubkey_refuses(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bundle_dir, pub_path = _build_signed_bundle(tmp_path)
    code, report = _invoke(
        capsys,
        "bundle",
        str(bundle_dir),
        "--pubkey",
        str(pub_path),
        "--require-slh-dsa",
        "--strict",
    )
    assert code == 3
    assert report["error"] == "SLH_DSA_PUBKEY_REQUIRED_BY_POLICY"


def test_slh_dsa_witness_valid_and_corrupted(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ossl = _find_slh_openssl()
    if ossl is None:
        pytest.skip("System OpenSSL with SLH-DSA-SHA2-256f not available")

    slh_priv = tmp_path / "trusted-slh.priv.pem"
    slh_pub = tmp_path / "trusted-slh.pub.pem"
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "LANG": "C", "OPENSSL_CONF": "/dev/null"}
    subprocess.run(
        [ossl, "genpkey", "-algorithm", "SLH-DSA-SHA2-256f", "-out", str(slh_priv)],
        check=True,
        capture_output=True,
        env=env,
        timeout=30,
    )
    subprocess.run(
        [ossl, "pkey", "-in", str(slh_priv), "-pubout", "-out", str(slh_pub)],
        check=True,
        capture_output=True,
        env=env,
        timeout=30,
    )
    slh_pub_bytes = slh_pub.read_bytes()
    slh_kid = "slh-dsa-sha2-256f:" + _digest(slh_pub_bytes.strip())[:16]

    def attach_slh(envelope: dict[str, Any]) -> None:
        sig_payload = {
            "alg": "slh-dsa-sha2-256f",
            "key_id": slh_kid,
            "manifest_sha256": envelope["manifest_sha256"],
            "purpose": "quorumproof.manifest.v2",
            "schema": "quorumproof.sig-envelope/2",
        }
        msg_p = tmp_path / "slh-msg.bin"
        sig_p = tmp_path / "slh-sig.bin"
        msg_p.write_bytes(b"QUORUMPROOF-MANIFEST-V2\x00" + _canonical_json(sig_payload))
        subprocess.run(
            [ossl, "pkeyutl", "-sign", "-inkey", str(slh_priv), "-rawin", "-in", str(msg_p), "-out", str(sig_p)],
            check=True,
            capture_output=True,
            env=env,
            timeout=30,
        )
        envelope["signatures"].append(
            {
                "alg": "slh-dsa-sha2-256f",
                "key_id": slh_kid,
                "sig_b64": base64.b64encode(sig_p.read_bytes()).decode("ascii"),
            }
        )

    bundle_dir, ed_pub = _build_signed_bundle(tmp_path, envelope_mutator=attach_slh)

    code, report = _invoke(
        capsys,
        "bundle",
        str(bundle_dir),
        "--pubkey",
        str(ed_pub),
        "--slh-dsa-pubkey",
        str(slh_pub),
        "--require-slh-dsa",
        "--strict",
    )
    assert code == 0
    assert report["signature_verified"] is True
    assert report["verdict"] == "PASS_READY_FOR_RELEASE"
    assert report["suites_verified"] == ["ed25519", "slh-dsa-sha2-256f"]

    # Even with valid Ed25519 + SLH-DSA, --release-policy still fails closed without tripwire anchor
    rp_code, rp_report = _invoke(
        capsys,
        "bundle",
        str(bundle_dir),
        "--pubkey",
        str(ed_pub),
        "--slh-dsa-pubkey",
        str(slh_pub),
        "--require-slh-dsa",
        "--release-policy",
        "--strict",
    )
    assert rp_code == 3
    assert rp_report["error"] == "RELEASE_POLICY_UNSATISFIED"

    # Flip one bit in SLH-DSA signature -> MUST refuse
    env_path = bundle_dir / "MANIFEST.sig.json"
    env_doc = json.loads(env_path.read_text(encoding="utf-8"))
    for s in env_doc["signatures"]:
        if s["alg"] == "slh-dsa-sha2-256f":
            raw = bytearray(base64.b64decode(s["sig_b64"]))
            raw[len(raw) // 2] ^= 0x01
            s["sig_b64"] = base64.b64encode(bytes(raw)).decode("ascii")
    env_path.write_text(json.dumps(env_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    bad_code, bad_report = _invoke(
        capsys,
        "bundle",
        str(bundle_dir),
        "--pubkey",
        str(ed_pub),
        "--slh-dsa-pubkey",
        str(slh_pub),
        "--require-slh-dsa",
        "--strict",
    )
    assert bad_code == 3
    assert bad_report["error"] == "SLH_DSA_SIGNATURE_INVALID"


def test_slh_dsa_negative_pem_and_missing_envelope(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bundle_dir, ed_pub = _build_signed_bundle(tmp_path)
    # Non-SLH public key PEM passed to --slh-dsa-pubkey -> rejected
    code, report = _invoke(
        capsys,
        "bundle",
        str(bundle_dir),
        "--pubkey",
        str(ed_pub),
        "--slh-dsa-pubkey",
        str(ed_pub),
        "--require-slh-dsa",
        "--strict",
    )
    assert code == 3
    assert report["error"] == "SLH_DSA_PUBKEY_ALGORITHM_MISMATCH"

    # Syntactically valid SLH-DSA SPKI DER header + 64 dummy bytes, but envelope lacks SLH signature -> rejected
    slh_prefix = bytes.fromhex("3050300b0609608648016503040319034100")
    dummy_der = slh_prefix + (b"\x42" * 64)
    dummy_pem = (
        "-----BEGIN PUBLIC KEY-----\n"
        + base64.b64encode(dummy_der).decode("ascii")
        + "\n-----END PUBLIC KEY-----\n"
    ).encode("ascii")
    dummy_slh_pub = tmp_path / "dummy-slh.pub.pem"
    dummy_slh_pub.write_bytes(dummy_pem)

    c2, r2 = _invoke(
        capsys,
        "bundle",
        str(bundle_dir),
        "--pubkey",
        str(ed_pub),
        "--slh-dsa-pubkey",
        str(dummy_slh_pub),
        "--require-slh-dsa",
        "--strict",
    )
    assert c2 == 3
    assert r2["error"] == "ENVELOPE_MISSING_SLH_DSA_SIGNATURE"

    # Missing envelope with --slh-dsa-pubkey -> rejected
    (bundle_dir / "MANIFEST.sig.json").unlink()
    c3, r3 = _invoke(
        capsys,
        "bundle",
        str(bundle_dir),
        "--slh-dsa-pubkey",
        str(dummy_slh_pub),
        "--require-slh-dsa",
        "--strict",
    )
    assert c3 == 3
    assert r3["error"] == "MISSING_SLH_DSA_ENVELOPE"

    # A valid legacy signature is accepted where it is allowed, and never stands in for SLH-DSA
    legacy_dir, legacy_pub = _build_signed_bundle(tmp_path / "legacy", legacy=True)
    allowed = ("bundle", str(legacy_dir), "--pubkey", str(legacy_pub), "--allow-legacy-sig", "--strict")
    c4, r4 = _invoke(capsys, *allowed)
    assert (c4, r4["suites_verified"]) == (0, ["ed25519-legacy"])
    c5, r5 = _invoke(capsys, *allowed, "--slh-dsa-pubkey", str(dummy_slh_pub), "--require-slh-dsa")
    assert (c5, r5["error"]) == (3, "MISSING_SLH_DSA_ENVELOPE")


def test_refuses_non_finite_float_in_evidence_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    def add_overflow(raw: str) -> str:
        assert raw.count('"pack": "order_to_invoice",') == 1
        return raw.replace('"pack": "order_to_invoice",', '"overflow": 1e999, "pack": "order_to_invoice",')

    # Hashed and signed with the overflow in it, so nothing else is wrong with the bundle
    bundle_dir, pub_path = _build_signed_bundle(tmp_path, evidence_mutator=add_overflow)
    code, report = _invoke(capsys, "bundle", str(bundle_dir), "--pubkey", str(pub_path), "--strict")
    assert code == 3
    assert report["error"] == "EVIDENCE_JSON_INVALID"
