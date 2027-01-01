"""Unit tests for integrations/vanta-private/vanta_qpb_adapter.py."""

from __future__ import annotations

import hashlib
import http.client
import importlib.util
import io
import json
import lzma
import os
import shutil
import struct
import sys
import tempfile
import traceback
import unittest
import urllib.error
import urllib.parse
import urllib.request
import urllib.response
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from email.message import Message
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
FIXTURES_DIR = ROOT / "tests" / "fixtures" / "action"
ADAPTER_PATH = ROOT / "integrations" / "vanta-private" / "vanta_qpb_adapter.py"
SCHEMA_PATH = ROOT / "integrations" / "vanta-private" / "custom_resource_schema.json"
HAS_CRYPTOGRAPHY = importlib.util.find_spec("cryptography") is not None

_SPEC = importlib.util.spec_from_file_location("vanta_qpb_adapter", ADAPTER_PATH)
assert _SPEC is not None and _SPEC.loader is not None
adapter = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = adapter
_SPEC.loader.exec_module(adapter)


def _rewrite_bundle_evidence(
    src_bundle: Path, dest_dir: Path, mutator: Any
) -> Path:
    """Copy a synthetic fixture bundle, mutate evidence_bundle.json, and recompute MANIFEST.sha256."""
    shutil.copytree(src_bundle, dest_dir)
    sig_file = dest_dir / "MANIFEST.sig.json"
    if sig_file.exists():
        sig_file.unlink()
    ev_path = dest_dir / "evidence_bundle.json"
    ev = json.loads(ev_path.read_text(encoding="utf-8"))
    mutator(ev)
    ev_path.write_text(json.dumps(ev, indent=2) + "\n", encoding="utf-8")
    lines = []
    for fname in ("evidence_bundle.json", "RELEASE-SIGNOFF.md"):
        digest = hashlib.sha256((dest_dir / fname).read_bytes()).hexdigest()
        lines.append(f"{digest}  {fname}")
    (dest_dir / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return dest_dir


def _eval_vanta_pass_condition(
    expr: str, record: dict[str, Any], deployment_meta: dict[str, Any]
) -> bool:
    """Strictly evaluate a conjunctive Vanta custom test passCondition expression."""
    env = {k: v for k, v in record.items() if k not in {"expectedReleaseRef", "expectedProductionEnvironment"}}
    for key in ("expectedReleaseRef", "expectedProductionEnvironment"):
        if key in deployment_meta:
            env[key] = deployment_meta[key]

    def _resolve_operand(token: str) -> tuple[bool, Any]:
        tok = token.strip()
        if tok == "[]":
            return True, []
        if tok == "true":
            return True, True
        if tok == "false":
            return True, False
        if len(tok) >= 2 and tok[0] == "'" and tok[-1] == "'":
            return True, tok[1:-1]
        if tok.isdigit() or (tok.startswith("-") and tok[1:].isdigit()):
            return True, int(tok)
        if tok not in env or env[tok] is None:
            return False, None
        return True, env[tok]

    clauses = [part.strip() for part in expr.split(" AND ")]
    if not all(clauses):
        return False
    for clause in clauses:
        for op in ("==", "!=", ">"):
            if f" {op} " in clause:
                lhs_raw, rhs_raw = clause.split(f" {op} ", 1)
                lhs_ok, lhs = _resolve_operand(lhs_raw)
                rhs_ok, rhs = _resolve_operand(rhs_raw)
                if not lhs_ok or not rhs_ok:
                    return False
                if op == "==":
                    if type(lhs) is not type(rhs) or lhs != rhs:
                        return False
                elif op == "!=":
                    if type(lhs) is not type(rhs) or lhs == rhs:
                        return False
                elif op == ">":
                    if (
                        type(lhs) is not int
                        or type(rhs) is not int
                        or not (lhs > rhs)
                    ):
                        return False
                break
        else:
            raise AssertionError(f"Unsupported passCondition clause: {clause!r}")
    return True


def _make_signed_summary(**overrides: Any) -> adapter.VerifiedBundleSummary:
    base: dict[str, Any] = {
        "verdict": "PASS_READY_FOR_RELEASE",
        "bundle_verdict": "PASS_READY_FOR_RELEASE",
        "signature_verified": True,
        "manifest_sha256": "a" * 64,
        "chain_head_sha256": "b" * 64,
        "source_snapshot_sha256": "c" * 64,
        "scenario": "test-scenario",
        "timestamp_utc": "2026-12-20T00:00:00Z",
        "total_checks": 2,
        "matched_checks": 2,
        "drift_checks": 0,
        "llm_calls_in_verdict_path": 0,
        "failed_record_ids": (),
        "net_delta_cents": 0,
        "abs_delta_cents": 0,
        "authenticated_release_ref": "",
        "authenticated_environment": "production-release-gate",
    }
    base.update(overrides)
    return adapter.VerifiedBundleSummary(**base)


class TestVantaQpbAdapter(unittest.TestCase):
    def assert_unassessed(self, props: dict[str, Any]) -> None:
        self.assertEqual(props["controlAssessment"], "UNASSESSED")
        self.assertEqual(props["mappedControls"], adapter.CONTROL_IDS)
        for key in ("pcaobAs2201Compliant", "sox404ItgcCompliant", "soc2Cc81Compliant"):
            self.assertNotIn(key, props)

    def test_one_passing_release_check_never_certifies_frameworks(self) -> None:
        verified = _make_signed_summary(total_checks=1, matched_checks=1)
        props = adapter.build_vanta_custom_resource_payload(verified)["resources"][0]["customProperties"]
        self.assertIs(props["releaseApproved"], True)
        self.assert_unassessed(props)
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))["customPropertiesSchema"]
        self.assertFalse({k for k, v in schema.items() if v["required"]} - props.keys())
        self.assertFalse(props.keys() - schema.keys())

    def test_binding_and_transport_regressions(self) -> None:
        from unittest.mock import patch
        summary = _make_signed_summary(authenticated_release_ref="actual")
        for label, entry in [
            ("actual", {"source_snapshot_sha256": summary.source_snapshot_sha256}),
            ("other", {"manifest_sha256": summary.manifest_sha256}),
            ("actual", {"manifest_sha256": summary.manifest_sha256, "environment": "other"}),
        ]:
            with self.assertRaises(adapter.BundleVerificationError):
                adapter.build_vanta_custom_resource_payload(summary, release_ref=label,
                    trusted_release_map={label: entry})
        for port in ("bad", "99999"):
            with self.assertRaises(adapter.VantaTransportError):
                adapter.resolve_vanta_endpoints(token_url=f"https://api.vanta.com:{port}/oauth/token",
                                                custom_resource_id="demo")
        for status in (401, 403, 429, 500):
            with patch.object(urllib.request.HTTPSHandler, "https_open") as send:
                response = send.return_value
                response.code = response.status = status
                response.msg = "error"
                response.info.return_value = {}
                with self.assertRaisesRegex(adapter.VantaTransportError, f"HTTP {status}"):
                    adapter._default_urlopen_transport(urllib.request.Request(adapter.DEFAULT_TOKEN_URL), 1)
        for key in ("expectedReleaseRef", "expectedProductionEnvironment"):
            self.assertFalse(_eval_vanta_pass_condition(key + " == 'x'", {key: "x"}, {}))
        for expr in ("a == true AND ", "a == true AND  AND a == true"):
            self.assertFalse(_eval_vanta_pass_condition(expr, {"a": True}, {}))

    def setUp(self) -> None:
        self.pubkey = FIXTURES_DIR / "demo-pub.pem"
        self.pass_bundle = FIXTURES_DIR / "pass_bundle"
        self.hold_bundle = FIXTURES_DIR / "hold_bundle"
        self.tampered_bundle = FIXTURES_DIR / "tampered_bundle"

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "optional cryptography extra not installed")
    def test_signed_release_maps_controls_without_claiming_compliance(self) -> None:
        verified = adapter.verify_bundle_offline(self.pass_bundle, pubkey_path=self.pubkey)
        self.assertEqual(verified.verdict, "PASS_READY_FOR_RELEASE")
        self.assertTrue(verified.signature_verified)
        self.assertEqual(verified.total_checks, 8)
        self.assertEqual(verified.matched_checks, 8)
        self.assertEqual(verified.drift_checks, 0)
        self.assertEqual(verified.failed_record_ids, ())
        self.assertEqual(verified.llm_calls_in_verdict_path, 0)

        # Bind explicit release_ref and environment via trusted_release_map
        release_map = {
            "rel-pass-01": {
                "manifest_sha256": verified.manifest_sha256,
                "chain_head_sha256": verified.chain_head_sha256,
                "environment": "synthetic_offline_zero_egress",
            }
        }
        payload = adapter.build_vanta_custom_resource_payload(
            verified,
            release_ref="rel-pass-01",
            environment="synthetic_offline_zero_egress",
            trusted_release_map=release_map,
        )
        resource = payload["resources"][0]
        props = resource["customProperties"]
        self.assertIs(props["releaseApproved"], True)
        self.assertIs(props["signatureVerified"], True)
        self.assert_unassessed(props)
        self.assertEqual(props["releaseRef"], "rel-pass-01")
        self.assertEqual(props["environment"], "synthetic_offline_zero_egress")
        self.assertEqual(props["driftChecks"], 0)
        self.assertEqual(props["matchedChecks"], 8)
        self.assertEqual(props["failedRecordIds"], [])
        self.assertIn("PCAOB-AS-2201", props["controlFrameworks"])
        self.assertIn("SOX-404-ITGC", props["controlFrameworks"])
        self.assertIn("SOC2-CC8.1", props["controlFrameworks"])

        # Isolated single-field mismatch mutations against the passing signed map
        bad_manifest_map = {
            "rel-pass-01": {
                **release_map["rel-pass-01"],
                "manifest_sha256": "0" * 64,
            }
        }
        with self.assertRaises(adapter.BundleVerificationError) as ctx_manifest:
            adapter.build_vanta_custom_resource_payload(
                verified,
                release_ref="rel-pass-01",
                environment="synthetic_offline_zero_egress",
                trusted_release_map=bad_manifest_map,
            )
        self.assertEqual(ctx_manifest.exception.code, "RELEASE_REF_MISMATCH")

        bad_chain_map = {
            "rel-pass-01": {
                **release_map["rel-pass-01"],
                "chain_head_sha256": "0" * 64,
            }
        }
        with self.assertRaises(adapter.BundleVerificationError) as ctx_chain:
            adapter.build_vanta_custom_resource_payload(
                verified,
                release_ref="rel-pass-01",
                environment="synthetic_offline_zero_egress",
                trusted_release_map=bad_chain_map,
            )
        self.assertEqual(ctx_chain.exception.code, "RELEASE_REF_MISMATCH")

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "optional cryptography extra not installed")
    def test_hold_signed_bundle_authenticates_discrepancies(self) -> None:
        verified = adapter.verify_bundle_offline(self.hold_bundle, pubkey_path=self.pubkey)
        self.assertEqual(verified.verdict, "HOLD_REGRESSION_DETECTED")
        self.assertTrue(verified.signature_verified)
        self.assertEqual(verified.matched_checks, 5)
        self.assertEqual(verified.drift_checks, 3)
        self.assertEqual(verified.failed_record_ids, ("SO-5103", "SO-5104", "SO-5106"))
        self.assertEqual(verified.abs_delta_cents, 132721)
        self.assertEqual(verified.net_delta_cents, 116279)

        # Default derived authenticated releaseRef and environment from bundle evidence
        payload = adapter.build_vanta_custom_resource_payload(verified)
        props = payload["resources"][0]["customProperties"]
        self.assertIs(props["releaseApproved"], False)
        self.assertIs(props["signatureVerified"], True)
        self.assert_unassessed(props)
        self.assertEqual(props["failedRecordIds"], ["SO-5103", "SO-5104", "SO-5106"])
        self.assertEqual(props["releaseRef"], verified.source_snapshot_sha256)
        self.assertEqual(props["environment"], "synthetic_offline_zero_egress")

    def test_release_ref_and_environment_binding_rejects_mismatches(self) -> None:
        # Regression test (Finding 7 & isolated release-map mismatch checks):
        # caller cannot claim unrelated release or environment.
        verified = adapter.verify_bundle_offline(
            self.pass_bundle, pubkey_path=None, require_signature=False
        )
        with self.assertRaises(adapter.BundleVerificationError) as ctx_ref:
            adapter.build_vanta_custom_resource_payload(
                verified, release_ref="rel-unrelated-prod"
            )
        self.assertEqual(ctx_ref.exception.code, "RELEASE_REF_MISMATCH")

        with self.assertRaises(adapter.BundleVerificationError) as ctx_env:
            adapter.build_vanta_custom_resource_payload(
                verified, environment="production-release-gate"
            )
        self.assertEqual(ctx_env.exception.code, "ENVIRONMENT_MISMATCH")

        # Start from a signed summary and complete trusted_release_map that succeed together,
        # then isolate single-field mutations for manifest_sha256 and chain_head_sha256.
        signed_summary = _make_signed_summary()
        passing_map = {
            "rel-prod-99": {
                "manifest_sha256": signed_summary.manifest_sha256,
                "chain_head_sha256": signed_summary.chain_head_sha256,
                "source_snapshot_sha256": signed_summary.source_snapshot_sha256,
                "environment": "production-release-gate",
            }
        }
        ok_payload = adapter.build_vanta_custom_resource_payload(
            signed_summary,
            release_ref="rel-prod-99",
            environment="production-release-gate",
            trusted_release_map=passing_map,
        )
        self.assertIs(
            ok_payload["resources"][0]["customProperties"]["releaseApproved"], True
        )

        # Mutate ONLY manifest_sha256 -> fails closed with RELEASE_REF_MISMATCH
        bad_manifest_map = {
            "rel-prod-99": {
                **passing_map["rel-prod-99"],
                "manifest_sha256": "0" * 64,
            }
        }
        with self.assertRaises(adapter.BundleVerificationError) as ctx_manifest:
            adapter.build_vanta_custom_resource_payload(
                signed_summary,
                release_ref="rel-prod-99",
                environment="production-release-gate",
                trusted_release_map=bad_manifest_map,
            )
        self.assertEqual(ctx_manifest.exception.code, "RELEASE_REF_MISMATCH")

        # Mutate ONLY chain_head_sha256 -> fails closed with RELEASE_REF_MISMATCH
        bad_chain_map = {
            "rel-prod-99": {
                **passing_map["rel-prod-99"],
                "chain_head_sha256": "0" * 64,
            }
        }
        with self.assertRaises(adapter.BundleVerificationError) as ctx_chain:
            adapter.build_vanta_custom_resource_payload(
                signed_summary,
                release_ref="rel-prod-99",
                environment="production-release-gate",
                trusted_release_map=bad_chain_map,
            )
        self.assertEqual(ctx_chain.exception.code, "RELEASE_REF_MISMATCH")

        # CLI fails closed with exit 3 on unbound --release-ref
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = adapter.main(
                [
                    "--bundle",
                    str(self.pass_bundle),
                    "--allow-unsigned",
                    "--release-ref",
                    "rel-spoofed",
                    "--dry-run",
                ]
            )
        self.assertEqual(rc, 3)
        out = json.loads(buf.getvalue())
        self.assertEqual(out["status"], "rejected_fail_closed")
        self.assertEqual(out["error"], "RELEASE_REF_MISMATCH")

    def test_no_toctou_reopen_between_verification_and_resource_construction(self) -> None:
        # Regression test (Finding 6): mutating directory files right after verification
        # must NEVER alter the constructed Vanta resource.
        import quorumproof_verify.cli as qp_cli

        with tempfile.TemporaryDirectory() as tmp:
            bundle_copy = Path(tmp) / "bundle_toctou"
            shutil.copytree(self.pass_bundle, bundle_copy)
            orig_manifest_sha = hashlib.sha256(
                (bundle_copy / "MANIFEST.sha256").read_bytes()
            ).hexdigest()
            orig_head = json.loads(
                (bundle_copy / "evidence_bundle.json").read_text(encoding="utf-8")
            )["chain_head_sha256"]

            real_verify = qp_cli.verify_bundle_snapshot

            def _verify_and_mutate(directory: Path, **kwargs: Any):
                snap = real_verify(directory, **kwargs)
                # Mutate files immediately after verification returns
                (directory / "MANIFEST.sha256").write_text("0" * 64 + "  fake.txt\n", encoding="utf-8")
                (directory / "evidence_bundle.json").write_text(
                    json.dumps(
                        {
                            "chain_head_sha256": "f" * 64,
                            "scenario": "tampered-post-verify",
                            "execution_mode": "production",
                            "llm_calls_in_verdict_path": 0,
                            "summary": {"total_checks": 1, "passed": 0, "failed": 1},
                            "checks": [],
                        }
                    ),
                    encoding="utf-8",
                )
                return snap

            with mock.patch.object(
                qp_cli, "verify_bundle_snapshot", side_effect=_verify_and_mutate
            ) as mocked_verify:
                verified = adapter.verify_bundle_offline(
                    bundle_copy, pubkey_path=None, require_signature=False
                )
            mocked_verify.assert_called_once()
            mutated_manifest_sha = hashlib.sha256(
                (bundle_copy / "MANIFEST.sha256").read_bytes()
            ).hexdigest()
            self.assertNotEqual(mutated_manifest_sha, orig_manifest_sha)
            self.assertEqual(
                json.loads((bundle_copy / "evidence_bundle.json").read_text(encoding="utf-8"))[
                    "scenario"
                ],
                "tampered-post-verify",
            )

            payload = adapter.build_vanta_custom_resource_payload(verified)
            props = payload["resources"][0]["customProperties"]
            self.assertEqual(props["bundleManifestSha256"], orig_manifest_sha)
            self.assertEqual(props["chainHeadSha256"], orig_head)
            self.assertEqual(props["scenario"], "boomi-erp-order-to-invoice-synthetic")
            self.assertEqual(props["matchedChecks"], 8)
            self.assertEqual(props["driftChecks"], 0)

    def test_tampered_bundle_fails_closed_before_payload_construction(self) -> None:
        with self.assertRaises(adapter.BundleVerificationError) as ctx:
            adapter.verify_bundle_offline(self.tampered_bundle, pubkey_path=self.pubkey)
        self.assertEqual(ctx.exception.code, "DIGEST_MISMATCH")
        self.assertEqual(ctx.exception.exit_code, 3)

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = adapter.main(["--bundle", str(self.tampered_bundle), "--pubkey", str(self.pubkey), "--dry-run"])
        self.assertEqual(rc, 3)
        out = json.loads(buf.getvalue())
        self.assertEqual(out["status"], "rejected_fail_closed")
        self.assertEqual(out["error"], "DIGEST_MISMATCH")
        self.assertIs(out["vanta_sync_attempted"], False)

    def test_rewritten_manifest_tamper_caught_by_hash_chain(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            copy_dir = Path(tmp) / "rewritten"
            shutil.copytree(self.tampered_bundle, copy_dir)
            lines = []
            for fname in ("evidence_bundle.json", "RELEASE-SIGNOFF.md"):
                digest = hashlib.sha256((copy_dir / fname).read_bytes()).hexdigest()
                lines.append(f"{digest}  {fname}")
            (copy_dir / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")

            with self.assertRaises(adapter.BundleVerificationError) as ctx:
                adapter.verify_bundle_offline(copy_dir, pubkey_path=self.pubkey)
            self.assertEqual(ctx.exception.code, "CHECK_HASH_MISMATCH")
            self.assertEqual(ctx.exception.exit_code, 3)

    def test_unsigned_bundle_rejected_by_default_and_never_approved(self) -> None:
        # Regression test: missing pubkey rejected under default require_signature=True,
        # and an actual unsigned bundle (no MANIFEST.sig.json) never sets releaseApproved=True.
        with self.assertRaises(adapter.BundleVerificationError) as ctx:
            adapter.verify_bundle_offline(self.pass_bundle, pubkey_path=None)
        self.assertEqual(ctx.exception.code, "PUBKEY_REQUIRED")

        with tempfile.TemporaryDirectory() as tmp:
            unsigned_dir = Path(tmp) / "unsigned_bundle"
            shutil.copytree(self.pass_bundle, unsigned_dir)
            (unsigned_dir / "MANIFEST.sig.json").unlink()

            unsigned_summary = adapter.verify_bundle_offline(
                unsigned_dir, pubkey_path=None, require_signature=False
            )
            self.assertEqual(unsigned_summary.verdict, "INTEGRITY_OK_UNSIGNED")
            self.assertIs(unsigned_summary.signature_verified, False)
            payload = adapter.build_vanta_custom_resource_payload(unsigned_summary)
            self.assertIs(
                payload["resources"][0]["customProperties"]["releaseApproved"], False
            )

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "optional cryptography extra not installed")
    def test_unsigned_bundle_with_valid_pubkey_rejected_for_missing_signature(self) -> None:
        # Regression test: an otherwise valid unsigned bundle supplied with a valid public key
        # under the default signature policy fails closed due to the missing signature.
        with tempfile.TemporaryDirectory() as tmp:
            unsigned_dir = Path(tmp) / "unsigned_with_pubkey"
            shutil.copytree(self.pass_bundle, unsigned_dir)
            (unsigned_dir / "MANIFEST.sig.json").unlink()

            # Confirm the unsigned fixture has valid integrity without signature verification
            integrity_only = adapter.verify_bundle_offline(
                unsigned_dir, pubkey_path=None, require_signature=False
            )
            self.assertEqual(integrity_only.verdict, "INTEGRITY_OK_UNSIGNED")

            # Under default signature policy with a valid pubkey, missing signature is rejected
            with self.assertRaises(adapter.BundleVerificationError) as ctx:
                adapter.verify_bundle_offline(unsigned_dir, pubkey_path=self.pubkey)
            self.assertEqual(ctx.exception.code, "LEGACY_SIG_DISALLOWED_BY_POLICY")
            self.assertIn("MANIFEST.sig.json", ctx.exception.message)

    def test_strict_verifier_json_validation_and_boolean_signature(self) -> None:
        # Regression test: strict JSON boolean for signature_verified (rejects strings and 0/1)
        # and rejects multi-doc, empty, unknown verdicts, and contradictory verdict pairs.
        valid_hex = "a" * 64
        good = {
            "verdict": "PASS_READY_FOR_RELEASE",
            "bundle_verdict": "PASS_READY_FOR_RELEASE",
            "signature_verified": True,
            "manifest_sha256": valid_hex,
            "chain_head_sha256": valid_hex,
            "files_verified": 2,
        }
        self.assertIs(
            adapter._parse_single_verifier_json(json.dumps(good))["signature_verified"],
            True,
        )
        good_unsigned = {
            **good,
            "verdict": "INTEGRITY_OK_UNSIGNED",
            "bundle_verdict": "PASS_READY_FOR_RELEASE",
            "signature_verified": False,
        }
        self.assertIs(
            adapter._parse_single_verifier_json(json.dumps(good_unsigned))[
                "signature_verified"
            ],
            False,
        )
        for bad_raw in (
            "",
            "   ",
            "[]",
            json.dumps(good) + "\n" + json.dumps(good),
            json.dumps({**good, "signature_verified": "false"}),
            json.dumps({**good, "signature_verified": "true"}),
            json.dumps({**good, "signature_verified": 1}),
            json.dumps({**good, "signature_verified": 0}),
            json.dumps({**good_unsigned, "signature_verified": 0}),
            json.dumps({**good, "verdict": "UNKNOWN"}),
            json.dumps({**good, "bundle_verdict": "HOLD_REGRESSION_DETECTED"}),
            json.dumps(
                {
                    **good,
                    "verdict": "HOLD_REGRESSION_DETECTED",
                    "bundle_verdict": "PASS_READY_FOR_RELEASE",
                }
            ),
            json.dumps(
                {
                    **good,
                    "verdict": "INTEGRITY_OK_UNSIGNED",
                    "bundle_verdict": "HOLD_REGRESSION_DETECTED",
                    "signature_verified": False,
                }
            ),
        ):
            with self.assertRaises(adapter.BundleVerificationError) as ctx:
                adapter._parse_single_verifier_json(bad_raw)
            self.assertEqual(ctx.exception.code, "VERIFIER_OUTPUT_INVALID")

    def test_llm_call_count_required_and_enforced_for_release(self) -> None:
        # Regression test (Finding 10): missing llm_calls_in_verdict_path fails closed;
        # Nonzero counts prevent approval and cannot establish framework compliance.
        with tempfile.TemporaryDirectory() as tmp:
            copy_dir = Path(tmp) / "no_llm_field"
            shutil.copytree(self.pass_bundle, copy_dir)
            ev_path = copy_dir / "evidence_bundle.json"
            ev = json.loads(ev_path.read_text(encoding="utf-8"))
            del ev["llm_calls_in_verdict_path"]
            ev_path.write_text(json.dumps(ev, indent=2) + "\n", encoding="utf-8")
            lines = []
            for fname in ("evidence_bundle.json", "RELEASE-SIGNOFF.md"):
                digest = hashlib.sha256((copy_dir / fname).read_bytes()).hexdigest()
                lines.append(f"{digest}  {fname}")
            (copy_dir / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")

            with self.assertRaises(adapter.BundleVerificationError) as ctx:
                adapter.verify_bundle_offline(copy_dir, pubkey_path=None, require_signature=False)
            self.assertEqual(ctx.exception.code, "LLM_CALL_COUNT_INVALID")

        nonzero_summary = adapter.VerifiedBundleSummary(
            verdict="PASS_READY_FOR_RELEASE",
            bundle_verdict="PASS_READY_FOR_RELEASE",
            signature_verified=True,
            manifest_sha256="a" * 64,
            chain_head_sha256="b" * 64,
            source_snapshot_sha256="c" * 64,
            scenario="test-scenario",
            timestamp_utc="2026-12-20T00:00:00Z",
            total_checks=1,
            matched_checks=1,
            drift_checks=0,
            llm_calls_in_verdict_path=1,
            failed_record_ids=(),
            net_delta_cents=0,
            abs_delta_cents=0,
            authenticated_release_ref="c" * 64,
            authenticated_environment="production",
        )
        payload = adapter.build_vanta_custom_resource_payload(nonzero_summary)
        props = payload["resources"][0]["customProperties"]
        self.assertIs(props["releaseApproved"], False)
        self.assert_unassessed(props)

    def test_contradictory_verdict_and_bundle_verdict_rejected_fail_closed(self) -> None:
        # Regression test: PASS_READY_FOR_RELEASE paired with HOLD_REGRESSION_DETECTED
        # must fail closed during validation and payload construction, never granting approval.
        import quorumproof_verify.cli as qp_cli

        evidence_doc = {
            "scenario": "contradictory-test",
            "execution_mode": "production",
            "llm_calls_in_verdict_path": 0,
            "checks": [
                {
                    "invoice_or_order": "SO-1",
                    "delta_cents": 0,
                    "passed": True,
                }
            ],
        }
        fake_snap = qp_cli.VerifiedBundleSnapshot(
            files_verified=2,
            manifest_sha256="a" * 64,
            chain_head_sha256="b" * 64,
            total_checks=1,
            matched_count=1,
            drift_count=0,
            signature_verified=True,
            suites_verified=("ed25519",),
            release_authorized=False,
            verdict="PASS_READY_FOR_RELEASE",
            bundle_verdict="HOLD_REGRESSION_DETECTED",
            llm_calls_in_verdict_path=0,
            manifest_bytes=b"",
            evidence_bytes=json.dumps(evidence_doc).encode("utf-8"),
            message="contradictory",
        )
        with mock.patch.object(
            qp_cli, "verify_bundle_snapshot", return_value=fake_snap
        ) as mocked_verify:
            with self.assertRaises(adapter.BundleVerificationError) as ctx:
                adapter.verify_bundle_offline(self.pass_bundle, pubkey_path=self.pubkey)
        mocked_verify.assert_called_once()
        self.assertEqual(ctx.exception.code, "VERIFIER_OUTPUT_INVALID")

        contradictory_summary = _make_signed_summary(
            verdict="PASS_READY_FOR_RELEASE",
            bundle_verdict="HOLD_REGRESSION_DETECTED",
            signature_verified=True,
            total_checks=1,
            matched_checks=1,
            drift_checks=0,
            llm_calls_in_verdict_path=0,
        )
        with self.assertRaises(adapter.BundleVerificationError) as ctx_build:
            adapter.build_vanta_custom_resource_payload(contradictory_summary)
        self.assertEqual(ctx_build.exception.code, "VERIFIER_OUTPUT_INVALID")

    def test_checks_are_complete_and_consistent_at_both_boundaries(self) -> None:
        passing = {
            "verdict": "PASS_READY_FOR_RELEASE",
            "bundle_verdict": "PASS_READY_FOR_RELEASE",
            "signature_verified": True,
            "manifest_sha256": "a" * 64,
            "chain_head_sha256": "b" * 64,
            "files_verified": 2,
        }
        hold = dict(passing, verdict="HOLD_REGRESSION_DETECTED", bundle_verdict="HOLD_REGRESSION_DETECTED")
        unsigned = dict(passing, verdict="INTEGRITY_OK_UNSIGNED", signature_verified=False)
        for doc in (passing, hold, unsigned):
            for counts in (
                {"total_checks": 2},
                {"matched_count": 1},
                {"drift_count": 1},
                {"total_checks": 2, "drift_count": 1},
                {"total_checks": 2, "matched_count": 1},
                {"matched_count": 1, "drift_count": 1},
            ):
                with self.subTest(verdict=doc["verdict"], incomplete=counts):
                    with self.assertRaises(adapter.BundleVerificationError) as invalid:
                        adapter._validate_verifier_payload({**doc, **counts})
                    self.assertEqual(invalid.exception.code, "EVIDENCE_COUNT_MISMATCH")
            drift = int(doc is not hold)
            with self.subTest(verdict=doc["verdict"], drift=drift):
                with self.assertRaises(adapter.BundleVerificationError) as invalid:
                    adapter._validate_verifier_payload(
                        dict(doc, total_checks=2, matched_count=2 - drift, drift_count=drift)
                    )
                self.assertEqual(invalid.exception.code, "EVIDENCE_COUNT_MISMATCH")
                summary = _make_signed_summary(
                    verdict=doc["verdict"], bundle_verdict=doc["bundle_verdict"],
                    signature_verified=doc["signature_verified"],
                    matched_checks=2 - drift, drift_checks=drift,
                )
                with self.assertRaises(adapter.BundleVerificationError) as contradictory:
                    adapter.build_vanta_custom_resource_payload(summary)
                self.assertEqual(contradictory.exception.code, "EVIDENCE_COUNT_MISMATCH")

    def test_nonzero_net_or_absolute_delta_blocks_compliance(self) -> None:
        for net, absolute in ((1, 0), (-1, 1), (0, 2), (True, 0), (False, 0), (0, True), (0, False)):
            with self.subTest(net=net, absolute=absolute):
                summary = _make_signed_summary(net_delta_cents=net, abs_delta_cents=absolute)
                payload = adapter.build_vanta_custom_resource_payload(summary)
                resource = payload["resources"][0]
                props = resource["customProperties"]
                self.assertIs(props["releaseApproved"], False)
                self.assertIn("[NOT_APPROVED]", resource["displayName"])
                self.assertNotIn("PASS_READY_FOR_RELEASE", resource["displayName"])
                self.assert_unassessed(props)

    def test_display_name_reflects_release_approval_while_preserving_verdict(self) -> None:
        approved_payload = adapter.build_vanta_custom_resource_payload(_make_signed_summary())
        approved_res = approved_payload["resources"][0]
        self.assertIs(approved_res["customProperties"]["releaseApproved"], True)
        self.assertEqual(approved_res["customProperties"]["verdict"], "PASS_READY_FOR_RELEASE")
        self.assertTrue(approved_res["displayName"].endswith("[APPROVED]"))

        denied_pass_summary = _make_signed_summary(llm_calls_in_verdict_path=1)
        denied_payload = adapter.build_vanta_custom_resource_payload(denied_pass_summary)
        denied_res = denied_payload["resources"][0]
        self.assertIs(denied_res["customProperties"]["releaseApproved"], False)
        self.assertEqual(denied_res["customProperties"]["verdict"], "PASS_READY_FOR_RELEASE")
        self.assertTrue(denied_res["displayName"].endswith("[NOT_APPROVED]"))
        self.assertNotIn("PASS_READY_FOR_RELEASE", denied_res["displayName"])

        for verdict, bundle_verdict, sig_ok in (
            ("HOLD_REGRESSION_DETECTED", "HOLD_REGRESSION_DETECTED", True),
            ("INTEGRITY_OK_UNSIGNED", "PASS_READY_FOR_RELEASE", False),
        ):
            with self.subTest(verdict=verdict):
                res = adapter.build_vanta_custom_resource_payload(
                    _make_signed_summary(
                        verdict=verdict,
                        bundle_verdict=bundle_verdict,
                        signature_verified=sig_ok,
                        matched_checks=1 if verdict == "HOLD_REGRESSION_DETECTED" else 2,
                        drift_checks=1 if verdict == "HOLD_REGRESSION_DETECTED" else 0,
                        failed_record_ids=("row-1",) if verdict == "HOLD_REGRESSION_DETECTED" else (),
                    )
                )["resources"][0]
                self.assertIs(res["customProperties"]["releaseApproved"], False)
                self.assertEqual(res["customProperties"]["verdict"], verdict)
                self.assertTrue(res["displayName"].endswith("[NOT_APPROVED]"))

    def test_invalid_arithmetic_rejected_before_approval(self) -> None:
        import quorumproof_verify.cli as qp_cli

        clean = {"passed": True, "expected_cents": 500, "actual_cents": 500, "delta_cents": 0}
        for changes in (
            {"expected_cents": "500"}, {"actual_cents": True},
            {"actual_cents": 501}, {"actual_cents": 501, "delta_cents": 1},
            {"actual_cents": 499, "delta_cents": 1}, {"passed": False},
        ):
            with self.subTest(changes=changes):
                evidence = {"llm_calls_in_verdict_path": 0, "checks": [{**clean, **changes}]}
                snap = qp_cli.VerifiedBundleSnapshot(
                    files_verified=2, manifest_sha256="a" * 64, chain_head_sha256="b" * 64,
                    total_checks=1, matched_count=1, drift_count=0, signature_verified=True,
                    suites_verified=("ed25519",), release_authorized=False,
                    verdict="PASS_READY_FOR_RELEASE", bundle_verdict="PASS_READY_FOR_RELEASE",
                    llm_calls_in_verdict_path=0, manifest_bytes=b"",
                    evidence_bytes=json.dumps(evidence).encode(), message="fixture",
                )
                with mock.patch.object(qp_cli, "verify_bundle_snapshot", return_value=snap):
                    with self.assertRaises(adapter.BundleVerificationError) as ctx:
                        adapter.verify_bundle_offline(self.pass_bundle, pubkey_path=self.pubkey)
                self.assertEqual(ctx.exception.code, "CHECK_ARITHMETIC_INVALID")

    def test_empty_and_zero_checks_never_approved(self) -> None:
        # Regression test: empty/missing checks and zero total_checks fail closed in
        # verify_bundle_offline and never qualify for releaseApproved in payload construction.
        import quorumproof_verify.cli as qp_cli

        for total, matched, evidence_doc in (
            (
                0,
                0,
                {
                    "scenario": "zero-checks",
                    "execution_mode": "production",
                    "llm_calls_in_verdict_path": 0,
                    "checks": [],
                },
            ),
            (
                0,
                0,
                {
                    "scenario": "missing-checks",
                    "execution_mode": "production",
                    "llm_calls_in_verdict_path": 0,
                },
            ),
            (
                1,
                1,
                {
                    "scenario": "positive-count-empty-checks",
                    "execution_mode": "production",
                    "llm_calls_in_verdict_path": 0,
                    "checks": [],
                },
            ),
        ):
            zero_snap = qp_cli.VerifiedBundleSnapshot(
                files_verified=2,
                manifest_sha256="a" * 64,
                chain_head_sha256="b" * 64,
                total_checks=total,
                matched_count=matched,
                drift_count=0,
                signature_verified=True,
                suites_verified=("ed25519",),
                release_authorized=False,
                verdict="PASS_READY_FOR_RELEASE",
                bundle_verdict="PASS_READY_FOR_RELEASE",
                llm_calls_in_verdict_path=0,
                manifest_bytes=b"",
                evidence_bytes=json.dumps(evidence_doc).encode("utf-8"),
                message="empty",
            )
            with mock.patch.object(
                qp_cli, "verify_bundle_snapshot", return_value=zero_snap
            ):
                with self.assertRaises(adapter.BundleVerificationError) as ctx:
                    adapter.verify_bundle_offline(
                        self.pass_bundle, pubkey_path=self.pubkey
                    )
            self.assertEqual(ctx.exception.code, "EMPTY_OR_INVALID_CHECKS")

        zero_summary = _make_signed_summary(
            total_checks=0,
            matched_checks=0,
            drift_checks=0,
            llm_calls_in_verdict_path=0,
        )
        with self.assertRaises(adapter.BundleVerificationError) as ctx_zero:
            adapter.build_vanta_custom_resource_payload(zero_summary)
        self.assertEqual(ctx_zero.exception.code, "EMPTY_OR_INVALID_CHECKS")

        # Inconsistent counts (matched_checks + drift_checks != total_checks) fail closed
        inconsistent_summary = _make_signed_summary(
            total_checks=2,
            matched_checks=1,
            drift_checks=0,
        )
        with self.assertRaises(adapter.BundleVerificationError) as ctx_inc:
            adapter.build_vanta_custom_resource_payload(inconsistent_summary)
        self.assertEqual(ctx_inc.exception.code, "EVIDENCE_COUNT_MISMATCH")

    def test_source_snapshot_digest_validation_and_absent_handling(self) -> None:
        # Regression test: null/absent source_snapshot_sha256 stays absent (never "None"),
        # falls back to chain_head_sha256, and malformed digests are rejected in evidence and maps.
        with tempfile.TemporaryDirectory() as tmp:
            null_dir = _rewrite_bundle_evidence(
                self.pass_bundle,
                Path(tmp) / "null_source",
                lambda ev: ev.__setitem__("source_snapshot_sha256", None),
            )
            verified_null = adapter.verify_bundle_offline(
                null_dir, pubkey_path=None, require_signature=False
            )
            self.assertEqual(verified_null.source_snapshot_sha256, "")
            payload_null = adapter.build_vanta_custom_resource_payload(verified_null)
            props_null = payload_null["resources"][0]["customProperties"]
            self.assertEqual(props_null["sourceSnapshotSha256"], "")
            self.assertEqual(props_null["releaseRef"], verified_null.chain_head_sha256)
            self.assertNotEqual(props_null["releaseRef"], "None")

            with self.assertRaises(adapter.BundleVerificationError) as ctx_none_ref:
                adapter.build_vanta_custom_resource_payload(
                    verified_null, release_ref="None"
                )
            self.assertEqual(ctx_none_ref.exception.code, "RELEASE_REF_MISMATCH")

            # Absent key behaves identically
            absent_dir = _rewrite_bundle_evidence(
                self.pass_bundle,
                Path(tmp) / "absent_source",
                lambda ev: ev.pop("source_snapshot_sha256", None),
            )
            verified_absent = adapter.verify_bundle_offline(
                absent_dir, pubkey_path=None, require_signature=False
            )
            self.assertEqual(verified_absent.source_snapshot_sha256, "")
            payload_absent = adapter.build_vanta_custom_resource_payload(verified_absent)
            self.assertEqual(
                payload_absent["resources"][0]["customProperties"]["releaseRef"],
                verified_absent.chain_head_sha256,
            )

            # Malformed supplied source_snapshot_sha256 in evidence fails closed
            for idx, bad_val in enumerate(("None", "", "not-a-sha", "A" * 64, 12345)):
                bad_dir = _rewrite_bundle_evidence(
                    self.pass_bundle,
                    Path(tmp) / f"bad_source_{idx}",
                    lambda ev, val=bad_val: ev.__setitem__("source_snapshot_sha256", val),
                )
                with self.assertRaises(adapter.BundleVerificationError) as ctx_bad:
                    adapter.verify_bundle_offline(
                        bad_dir, pubkey_path=None, require_signature=False
                    )
                self.assertEqual(ctx_bad.exception.code, "EVIDENCE_DIGEST_INVALID")

        # Direct summary with malformed source_snapshot_sha256 fails closed
        with self.assertRaises(adapter.BundleVerificationError) as ctx_summary_bad:
            adapter.build_vanta_custom_resource_payload(
                _make_signed_summary(source_snapshot_sha256="None")
            )
        self.assertEqual(ctx_summary_bad.exception.code, "EVIDENCE_DIGEST_INVALID")

        # Trusted release map with malformed digest values fails closed
        signed_summary = _make_signed_summary()
        for bad_entry in (
            {"source_snapshot_sha256": "None", "environment": "production-release-gate"},
            {"source_snapshot_sha256": "short-hex", "environment": "production-release-gate"},
            {"manifest_sha256": "A" * 64, "environment": "production-release-gate"},
            {"chain_head_sha256": 12345, "environment": "production-release-gate"},
        ):
            with self.assertRaises(adapter.BundleVerificationError) as ctx_map_bad:
                adapter.build_vanta_custom_resource_payload(
                    signed_summary,
                    release_ref="rel-bad",
                    environment="production-release-gate",
                    trusted_release_map={"rel-bad": bad_entry},
                )
            self.assertEqual(ctx_map_bad.exception.code, "RELEASE_MAP_INVALID")

        # Trusted release map pinning a valid source_snapshot_sha256 rejects bundle with absent digest
        absent_summary = _make_signed_summary(source_snapshot_sha256="")
        with self.assertRaises(adapter.BundleVerificationError) as ctx_absent_map:
            adapter.build_vanta_custom_resource_payload(
                absent_summary,
                release_ref="rel-pin",
                environment="production-release-gate",
                trusted_release_map={
                    "rel-pin": {
                        "source_snapshot_sha256": "c" * 64,
                        "environment": "production-release-gate",
                    }
                },
            )
        self.assertEqual(ctx_absent_map.exception.code, "RELEASE_REF_MISMATCH")

    def test_environment_precedence_and_conflict_rejection(self) -> None:
        # Regression test: explicit environment / target_environment across top-level and
        # input_context take precedence over execution_mode, and conflicting labels fail closed.
        with tempfile.TemporaryDirectory() as tmp:
            # 1. input_context.environment beats top-level execution_mode
            ctx_env_dir = _rewrite_bundle_evidence(
                self.pass_bundle,
                Path(tmp) / "ctx_env",
                lambda ev: ev.__setitem__(
                    "input_context", {"environment": "production-release-gate"}
                ),
            )
            verified_ctx = adapter.verify_bundle_offline(
                ctx_env_dir, pubkey_path=None, require_signature=False
            )
            self.assertEqual(
                verified_ctx.authenticated_environment, "production-release-gate"
            )
            payload_ctx = adapter.build_vanta_custom_resource_payload(
                verified_ctx, environment="production-release-gate"
            )
            self.assertEqual(
                payload_ctx["resources"][0]["customProperties"]["environment"],
                "production-release-gate",
            )
            with self.assertRaises(adapter.BundleVerificationError) as ctx_wrong_env:
                adapter.build_vanta_custom_resource_payload(
                    verified_ctx, environment="synthetic_offline_zero_egress"
                )
            self.assertEqual(ctx_wrong_env.exception.code, "ENVIRONMENT_MISMATCH")

            # 2. input_context.target_environment beats top-level execution_mode
            ctx_target_dir = _rewrite_bundle_evidence(
                self.pass_bundle,
                Path(tmp) / "ctx_target_env",
                lambda ev: ev.__setitem__(
                    "input_context", {"target_environment": "prod-eu-west"}
                ),
            )
            verified_target = adapter.verify_bundle_offline(
                ctx_target_dir, pubkey_path=None, require_signature=False
            )
            self.assertEqual(verified_target.authenticated_environment, "prod-eu-west")

            # 3. Matching explicit labels across top-level and input_context succeed
            agree_dir = _rewrite_bundle_evidence(
                self.pass_bundle,
                Path(tmp) / "agree_env",
                lambda ev: (
                    ev.__setitem__("environment", "production-release-gate"),
                    ev.__setitem__(
                        "input_context",
                        {"target_environment": "production-release-gate"},
                    ),
                ),
            )
            verified_agree = adapter.verify_bundle_offline(
                agree_dir, pubkey_path=None, require_signature=False
            )
            self.assertEqual(
                verified_agree.authenticated_environment, "production-release-gate"
            )

            # 4. Conflicting explicit labels across locations or aliases fail closed
            conflict_mutators = [
                lambda ev: (
                    ev.__setitem__("environment", "staging"),
                    ev.__setitem__("input_context", {"environment": "production"}),
                ),
                lambda ev: (
                    ev.__setitem__("environment", "staging"),
                    ev.__setitem__("target_environment", "production"),
                ),
                lambda ev: (
                    ev.__setitem__("target_environment", "staging"),
                    ev.__setitem__("input_context", {"environment": "production"}),
                ),
            ]
            for idx, mut in enumerate(conflict_mutators):
                conflict_dir = _rewrite_bundle_evidence(
                    self.pass_bundle, Path(tmp) / f"conflict_{idx}", mut
                )
                with self.assertRaises(adapter.BundleVerificationError) as ctx_conf:
                    adapter.verify_bundle_offline(
                        conflict_dir, pubkey_path=None, require_signature=False
                    )
                self.assertEqual(ctx_conf.exception.code, "ENVIRONMENT_CONFLICT")

    def test_unique_id_deterministic_idempotent_and_distinct_per_mapping(self) -> None:
        # Regression test: uniqueId is deterministic/idempotent for identical mappings
        # and distinct across releaseRef, environment, scenario, and full bundle digests.
        summary = _make_signed_summary(authenticated_environment="")
        release_map = {
            "rel-a": {
                "manifest_sha256": summary.manifest_sha256,
                "chain_head_sha256": summary.chain_head_sha256,
                "environment": "staging",
            },
            "rel-b": {
                "manifest_sha256": summary.manifest_sha256,
                "chain_head_sha256": summary.chain_head_sha256,
                "environment": "staging",
            },
        }
        prod_release_map = {
            "rel-a": {
                "manifest_sha256": summary.manifest_sha256,
                "chain_head_sha256": summary.chain_head_sha256,
                "environment": "production-release-gate",
            }
        }
        p1 = adapter.build_vanta_custom_resource_payload(
            summary,
            release_ref="rel-a",
            environment="staging",
            trusted_release_map=release_map,
        )
        p1_repeat = adapter.build_vanta_custom_resource_payload(
            summary,
            release_ref="rel-a",
            environment="staging",
            trusted_release_map=release_map,
        )
        p_diff_ref = adapter.build_vanta_custom_resource_payload(
            summary,
            release_ref="rel-b",
            environment="staging",
            trusted_release_map=release_map,
        )
        p_diff_env = adapter.build_vanta_custom_resource_payload(
            summary,
            release_ref="rel-a",
            environment="production-release-gate",
            trusted_release_map=prod_release_map,
        )

        id1 = p1["resources"][0]["uniqueId"]
        id1_repeat = p1_repeat["resources"][0]["uniqueId"]
        id_diff_ref = p_diff_ref["resources"][0]["uniqueId"]
        id_diff_env = p_diff_env["resources"][0]["uniqueId"]

        self.assertEqual(id1, id1_repeat)
        self.assertNotEqual(id1, id_diff_ref)
        self.assertNotEqual(id1, id_diff_env)
        self.assertNotEqual(id_diff_ref, id_diff_env)

        identity = dict(scenario=summary.scenario, release_ref="rel-a", environment="staging",
                        manifest_sha256=summary.manifest_sha256, chain_head_sha256=summary.chain_head_sha256)
        self.assertEqual(id1, adapter._derive_resource_unique_id(**identity))
        for field in ("scenario", "release_ref", "environment", "manifest_sha256", "chain_head_sha256"):
            changed = {**identity, field: identity[field][:-1] + "9"}
            self.assertNotEqual(id1, adapter._derive_resource_unique_id(**changed))

        # Two bundles sharing the same first 16 hex chars of both digests still produce distinct IDs
        summary_alt_digest = _make_signed_summary(
            authenticated_environment="",
            manifest_sha256="a" * 63 + "1",
            chain_head_sha256="b" * 63 + "2",
        )
        alt_map = {
            "rel-a": {
                "manifest_sha256": summary_alt_digest.manifest_sha256,
                "chain_head_sha256": summary_alt_digest.chain_head_sha256,
                "environment": "staging",
            }
        }
        p_alt = adapter.build_vanta_custom_resource_payload(
            summary_alt_digest,
            release_ref="rel-a",
            environment="staging",
            trusted_release_map=alt_map,
        )
        self.assertNotEqual(id1, p_alt["resources"][0]["uniqueId"])

    def test_custom_resource_schema_recommended_gates_reject_conflicting_and_unscoped_records(
        self,
    ) -> None:
        # Regression test: custom_resource_schema.json production gates enforce approval,
        # signature, nonzero checks, zero drift, zero LLM calls, and deployment-metadata scope.
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        tests = schema["recommendedVantaCustomTests"]
        self.assertGreaterEqual(len(tests), 2)

        valid_props = adapter.build_vanta_custom_resource_payload(
            _make_signed_summary(),
            release_ref="rel-pass-01",
            environment="production-release-gate",
            trusted_release_map={
                "rel-pass-01": {
                    "manifest_sha256": "a" * 64,
                    "chain_head_sha256": "b" * 64,
                    "environment": "production-release-gate",
                }
            },
        )["resources"][0]["customProperties"]
        expected_meta = {
            "expectedProductionEnvironment": "production-release-gate",
            "expectedReleaseRef": "rel-pass-01",
        }

        for test_def in tests:
            scope = test_def.get("scope", {})
            self.assertIs(scope.get("requireTrustedDeploymentMetadata"), True)
            self.assertIs(scope.get("failWhenBindingMissing"), True)
            cond = test_def["passCondition"]

            # Valid matching production record passes
            self.assertTrue(_eval_vanta_pass_condition(cond, valid_props, expected_meta))

            # Evidence inconsistencies are independently disqualifying.
            for mutation in (
                {"releaseApproved": False},
                {"signatureVerified": False},
                {"driftChecks": 1},
                {"failedRecordIds": ["row-1"]},
                {"failedRecordIds": ""},
                {"netDeltaCents": 1},
                {"netDeltaCents": -1},
                {"netDeltaCents": False},
                {"absDeltaCents": 2},
                {"absDeltaCents": False},
                {"totalChecks": 0, "matchedChecks": 0},
                {"matchedChecks": 1},
                {"llmCallsInVerdictPath": 1},
                {"environment": "staging"},
                {"releaseRef": "rel-other-99"},
                {"environment": ""},
                {"releaseRef": ""},
            ):
                mutated = {**valid_props, **mutation}
                self.assertFalse(
                    _eval_vanta_pass_condition(cond, mutated, expected_meta),
                    f"{test_def['name']} unexpectedly passed for {mutation!r}",
                )

            for field in ("failedRecordIds", "netDeltaCents", "absDeltaCents"):
                missing = {k: v for k, v in valid_props.items() if k != field}
                self.assertFalse(_eval_vanta_pass_condition(cond, missing, expected_meta))

            for prop, meta in (
                ("environment", "expectedProductionEnvironment"),
                ("releaseRef", "expectedReleaseRef"),
            ):
                with self.subTest(gate=test_def["name"], field=prop):
                    empty_props = {**valid_props, prop: ""}
                    empty_meta = {**expected_meta, meta: ""}
                    self.assertFalse(_eval_vanta_pass_condition(cond, empty_props, empty_meta))
                    no_props = {k: v for k, v in valid_props.items() if k != prop}
                    no_meta = {k: v for k, v in expected_meta.items() if k != meta}
                    self.assertFalse(_eval_vanta_pass_condition(cond, no_props, no_meta))
                    self.assertFalse(_eval_vanta_pass_condition(cond, no_props, expected_meta))
                    self.assertFalse(_eval_vanta_pass_condition(cond, valid_props, no_meta))

            # Missing or empty trusted deployment metadata bindings fail closed
            for bad_meta in (
                {},
                {"expectedProductionEnvironment": "production-release-gate"},
                {"expectedReleaseRef": "rel-pass-01"},
                {
                    "expectedProductionEnvironment": "",
                    "expectedReleaseRef": "rel-pass-01",
                },
                {
                    "expectedProductionEnvironment": "production-release-gate",
                    "expectedReleaseRef": "",
                },
            ):
                self.assertFalse(
                    _eval_vanta_pass_condition(cond, valid_props, bad_meta),
                    f"{test_def['name']} unexpectedly passed with missing binding {bad_meta!r}",
                )

    def test_zip_format_and_unsupported_compression_methods_are_rejected_pre_open(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "unsupported.qpb"
            with zipfile.ZipFile(archive, "w") as zf:
                zf.writestr("MANIFEST.sha256", "sample")
            data = bytearray(archive.read_bytes())
            # Central directory version-needed byte.
            data[data.index(b"PK\x01\x02") + 6] = 255
            archive.write_bytes(data)
            with self.assertRaises(NotImplementedError):
                zipfile.ZipFile(archive).close()
            with self.assertRaises(adapter.BundleVerificationError) as invalid:
                adapter.verify_bundle_offline(archive, pubkey_path=None, require_signature=False)
            self.assertEqual((invalid.exception.code, invalid.exception.exit_code), ("ARCHIVE_INVALID", 3))

            # Disallowed compression methods (LZMA, BZIP2, ZSTANDARD when available) are rejected
            # in preflight before ZipFile.open invokes any decoder or creates files.
            disallowed = [zipfile.ZIP_LZMA, zipfile.ZIP_BZIP2]
            if hasattr(zipfile, "ZIP_ZSTANDARD"):
                disallowed.append(zipfile.ZIP_ZSTANDARD)
            for method in disallowed:
                with self.subTest(compress_type=method):
                    dest = Path(tmp) / f"dest_{method}"
                    dest.mkdir()
                    with zipfile.ZipFile(archive, "w", compression=method) as zf:
                        zf.writestr("MANIFEST.sha256", "sample")
                    with mock.patch.object(
                        zipfile.ZipFile,
                        "open",
                        side_effect=AssertionError("decoder must not open disallowed method"),
                    ):
                        with self.assertRaises(adapter.BundleVerificationError) as rejected:
                            adapter._safe_extract_qpb_archive(archive, dest)
                    self.assertEqual(
                        (rejected.exception.code, rejected.exception.exit_code),
                        ("ARCHIVE_UNSUPPORTED_COMPRESSION", 3),
                    )
                    self.assertEqual(list(dest.iterdir()), [])

            # Corrupted LZMA stream is also blocked before decoder initialization.
            with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_LZMA) as zf:
                zf.writestr("MANIFEST.sha256", "sample")
            data = bytearray(archive.read_bytes())
            name_len, extra_len = struct.unpack_from("<HH", data, 26)
            data[30 + name_len + extra_len + 4] = 255
            archive.write_bytes(data)
            with zipfile.ZipFile(archive) as zf, self.assertRaises(lzma.LZMAError):
                zf.read("MANIFEST.sha256")
            with self.assertRaises(adapter.BundleVerificationError) as blocked:
                adapter.verify_bundle_offline(archive, pubkey_path=None, require_signature=False)
            self.assertEqual(
                (blocked.exception.code, blocked.exception.exit_code),
                ("ARCHIVE_UNSUPPORTED_COMPRESSION", 3),
            )

            # ZIP_STORED and ZIP_DEFLATED remain supported.
            for method in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                with self.subTest(allowed_compress_type=method):
                    good_qpb = Path(tmp) / f"good_{method}.qpb"
                    with zipfile.ZipFile(good_qpb, "w", compression=method) as zf:
                        for item in self.pass_bundle.iterdir():
                            if item.is_file():
                                zf.write(item, arcname=item.name)
                    verified = adapter.verify_bundle_offline(
                        good_qpb, pubkey_path=None, require_signature=False
                    )
                    self.assertEqual(verified.verdict, "INTEGRITY_OK_UNSIGNED")

    def test_qpb_archive_single_nofollow_open_and_fstat_prevents_toctou(self) -> None:
        from quorumproof_verify import crypto as qp_crypto

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            valid_qpb = tmp_path / "valid.qpb"
            with zipfile.ZipFile(valid_qpb, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for item in self.pass_bundle.iterdir():
                    if item.is_file():
                        zf.write(item, arcname=item.name)

            # 1. Symlink to a valid archive is rejected via no-follow open.
            link_qpb = tmp_path / "link.qpb"
            try:
                link_qpb.symlink_to(valid_qpb)
            except (OSError, NotImplementedError):
                link_qpb = None
            if link_qpb is not None:
                with self.assertRaises(adapter.BundleVerificationError) as ctx_link:
                    adapter.verify_bundle_offline(
                        link_qpb, pubkey_path=None, require_signature=False
                    )
                self.assertEqual(
                    (ctx_link.exception.code, ctx_link.exception.exit_code),
                    ("ARCHIVE_UNSAFE", 3),
                )

            # 2. Directory passed directly to extractor is rejected via os.fstat.
            with self.assertRaises(adapter.BundleVerificationError) as ctx_dir:
                adapter._safe_extract_qpb_archive(tmp_path, tmp_path / "out_dir")
            self.assertEqual(ctx_dir.exception.code, "ARCHIVE_UNSAFE")

            # 3. Oversized file is rejected via os.fstat before ZipFile is constructed.
            # Use the real descriptor metadata, including Windows file attributes.
            oversized = tmp_path / "oversized.qpb"
            with oversized.open("wb") as probe:
                probe.truncate(adapter.MAX_QPB_ARCHIVE_BYTES + 1)
            with mock.patch.object(
                zipfile,
                "ZipFile",
                side_effect=AssertionError("ZipFile must not run for oversized archive"),
            ):
                with self.assertRaises(adapter.BundleVerificationError) as ctx_big:
                    adapter._safe_extract_qpb_archive(oversized, tmp_path / "out_big")
            self.assertEqual(ctx_big.exception.code, "ARCHIVE_TOO_LARGE")

            # 4. Concurrent pathname replacement right after no-follow open does not redirect ZipFile.
            swapped_qpb = tmp_path / "race.qpb"
            shutil.copy2(valid_qpb, swapped_qpb)
            evil_qpb = tmp_path / "evil_replacement.qpb"
            with zipfile.ZipFile(evil_qpb, "w") as zf:
                zf.writestr("../escape.txt", "tampered")

            real_open_path = qp_crypto._open_path
            real_zipfile = zipfile.ZipFile
            opened_fds: list[int] = []
            zip_targets: list[Any] = []

            def _open_and_swap(path: Path, *, directory: bool) -> int:
                fd = real_open_path(path, directory=directory)
                if path == swapped_qpb and not directory:
                    opened_fds.append(fd)
                    try:
                        # Windows permits renaming this open handle but denies
                        # replacing an existing file while it is still open.
                        if os.name == "nt":
                            swapped_qpb.rename(tmp_path / "opened.qpb")
                        os.replace(evil_qpb, swapped_qpb)
                    except BaseException:
                        os.close(fd)
                        raise
                return fd

            def _record_zip(file_arg: Any, *args: Any, **kwargs: Any) -> zipfile.ZipFile:
                zip_targets.append(file_arg)
                return real_zipfile(file_arg, *args, **kwargs)

            dest_race = tmp_path / "out_race"
            dest_race.mkdir()
            with (
                mock.patch.object(qp_crypto, "_open_path", side_effect=_open_and_swap),
                mock.patch.object(zipfile, "ZipFile", side_effect=_record_zip),
            ):
                extracted = adapter._safe_extract_qpb_archive(swapped_qpb, dest_race)

            self.assertEqual(len(opened_fds), 1)
            with real_zipfile(swapped_qpb) as replacement:
                self.assertEqual(replacement.namelist(), ["../escape.txt"])
            self.assertEqual(len(zip_targets), 1)
            self.assertNotIsInstance(zip_targets[0], (str, os.PathLike))
            self.assertTrue(hasattr(zip_targets[0], "read"))
            self.assertTrue(zip_targets[0].closed)
            self.assertTrue((extracted / "MANIFEST.sha256").is_file())
            self.assertFalse((dest_race / "escape.txt").exists())
            self.assertFalse((tmp_path / "escape.txt").exists())

    def test_qpb_preflight_enforces_member_count_and_path_depth_before_extraction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            # 1. Excessive empty member count fails in preflight with zero files extracted.
            many_qpb = tmp_path / "too_many.qpb"
            with zipfile.ZipFile(many_qpb, "w", compression=zipfile.ZIP_STORED) as zf:
                zf.writestr("MANIFEST.sha256", "valid-first-member")
                for idx in range(adapter.MAX_QPB_ARCHIVE_MEMBERS):
                    zf.writestr(f"empty_{idx}.txt", b"")
            dest_many = tmp_path / "dest_many"
            dest_many.mkdir()
            with (
                mock.patch.object(zipfile, "ZipFile", side_effect=AssertionError("too late")),
                self.assertRaises(adapter.BundleVerificationError) as ctx_many,
            ):
                adapter._safe_extract_qpb_archive(many_qpb, dest_many)
            self.assertEqual(
                (ctx_many.exception.code, ctx_many.exception.exit_code),
                ("ARCHIVE_TOO_MANY_MEMBERS", 3),
            )
            self.assertEqual(list(dest_many.iterdir()), [])

            # 2. Excessive directory depth (file or directory entry) fails before creating dirs/files.
            deep_parts = [f"d{i}" for i in range(adapter.MAX_QPB_ARCHIVE_PATH_DEPTH)]
            for label, member_name in (
                ("deep_file", "/".join(deep_parts + ["leaf.txt"])),
                ("deep_dir", "/".join(deep_parts + ["leaf"]) + "/"),
            ):
                with self.subTest(case=label):
                    deep_qpb = tmp_path / f"{label}.qpb"
                    with zipfile.ZipFile(deep_qpb, "w") as zf:
                        zf.writestr("MANIFEST.sha256", "valid-first-member")
                        zf.writestr(member_name, b"")
                    dest_deep = tmp_path / f"dest_{label}"
                    dest_deep.mkdir()
                    with self.assertRaises(adapter.BundleVerificationError) as ctx_deep:
                        adapter._safe_extract_qpb_archive(deep_qpb, dest_deep)
                    self.assertEqual(
                        (ctx_deep.exception.code, ctx_deep.exception.exit_code),
                        ("ARCHIVE_PATH_TOO_DEEP", 3),
                    )
                    self.assertEqual(list(dest_deep.iterdir()), [])

            # 3. Legitimate archive with a wrapper directory entry extracts cleanly.
            wrapped_qpb = tmp_path / "wrapped.qpb"
            with zipfile.ZipFile(wrapped_qpb, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("bundle/", b"")
                for item in self.pass_bundle.iterdir():
                    if item.is_file():
                        zf.write(item, arcname=f"bundle/{item.name}")
            verified = adapter.verify_bundle_offline(
                wrapped_qpb, pubkey_path=None, require_signature=False
            )
            self.assertEqual(verified.verdict, "INTEGRITY_OK_UNSIGNED")

    def test_zip_preflight_counts_real_headers_and_allows_exact_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.qpb"
            with zipfile.ZipFile(path, "w") as zf:
                zf.writestr("MANIFEST.sha256", b"sample")
                zf.writestr("data.txt", b"sample")
                zf.comment = b"test archive"
            original = path.read_bytes()
            with mock.patch.object(adapter, "MAX_QPB_ARCHIVE_MEMBERS", 2):
                adapter._preflight_member_count(io.BytesIO(original))
            # A smaller declared count must not permit extra member allocations.
            data = bytearray(original)
            trailer = data.rindex(b"PK\x05\x06")
            struct.pack_into("<HH", data, trailer + 8, 1, 1)
            path.write_bytes(data)
            with (
                mock.patch.object(adapter, "MAX_QPB_ARCHIVE_MEMBERS", 1),
                mock.patch.object(zipfile, "ZipFile", side_effect=AssertionError("too late")),
                self.assertRaises(adapter.BundleVerificationError) as invalid,
            ):
                adapter._safe_extract_qpb_archive(path, Path(tmp) / "dest")
            self.assertEqual(invalid.exception.code, "ARCHIVE_TOO_MANY_MEMBERS")

    def test_wrapped_archive_rejects_sibling_files_and_directories(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "wrapped.qpb"
            dest = Path(tmp) / "out"
            dest.mkdir()
            for name in ("other.txt", "other/nested.txt", "unused/", "second/MANIFEST.sha256"):
                with self.subTest(sibling=name):
                    with zipfile.ZipFile(path, "w") as zf:
                        zf.writestr("bundle/MANIFEST.sha256", "sample")
                        zf.writestr(name, b"")
                    with self.assertRaises(adapter.BundleVerificationError) as invalid:
                        adapter._safe_extract_qpb_archive(path, dest)
                    self.assertEqual(invalid.exception.code, "MANIFEST_NOT_FOUND")
                    self.assertEqual(list(dest.iterdir()), [])

    def test_qpb_rejects_embedded_nul_and_filename_normalization_in_orig_filename(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)

            def _make_nul_zip(placeholder_name: str, marker: bytes) -> Path:
                path = tmp_path / f"nul_{abs(hash(placeholder_name))}.qpb"
                with zipfile.ZipFile(path, "w") as zf:
                    zf.writestr(placeholder_name, "payload")
                raw = path.read_bytes().replace(
                    placeholder_name.encode("utf-8"),
                    placeholder_name.encode("utf-8").replace(marker, b"\x00"),
                )
                path.write_bytes(raw)
                return path

            # Embedded NUL in file name, directory-prefixed name, and leading-NUL name.
            for placeholder, expected_truncated in (
                ("MANIFEST.sha256!evil", "MANIFEST.sha256"),
                ("subdir/!evil", "subdir/"),
                ("!hidden", ""),
            ):
                with self.subTest(placeholder=placeholder):
                    nul_qpb = _make_nul_zip(placeholder, b"!")
                    with zipfile.ZipFile(nul_qpb, "r") as zf:
                        info = zf.infolist()[0]
                        self.assertEqual(info.filename, expected_truncated)
                        self.assertIn("\x00", info.orig_filename)
                    dest = tmp_path / f"dest_{abs(hash(placeholder))}"
                    dest.mkdir()
                    with self.assertRaises(adapter.BundleVerificationError) as ctx:
                        adapter._safe_extract_qpb_archive(nul_qpb, dest)
                    self.assertEqual(
                        (ctx.exception.code, ctx.exception.exit_code),
                        ("ARCHIVE_PATH_UNSAFE", 3),
                    )
                    self.assertEqual(list(dest.iterdir()), [])

            # Unexpected filename normalization (e.g. Windows backslash -> slash) is rejected.
            norm_qpb = tmp_path / "norm.qpb"
            with zipfile.ZipFile(norm_qpb, "w") as zf:
                zf.writestr("sub/MANIFEST.sha256", "payload")
            fake_info = zipfile.ZipInfo("sub/MANIFEST.sha256")
            fake_info.orig_filename = "sub\\MANIFEST.sha256"
            fake_info.filename = "sub/MANIFEST.sha256"
            dest_norm = tmp_path / "dest_norm"
            dest_norm.mkdir()
            with mock.patch.object(zipfile.ZipFile, "infolist", return_value=[fake_info]):
                with self.assertRaises(adapter.BundleVerificationError) as ctx_norm:
                    adapter._safe_extract_qpb_archive(norm_qpb, dest_norm)
            self.assertEqual(ctx_norm.exception.code, "ARCHIVE_PATH_UNSAFE")
            self.assertEqual(list(dest_norm.iterdir()), [])

            # Unsafe directory entries (traversal / absolute) are rejected before skipping.
            for bad_dir in ("../escape/", "/abs/"):
                with self.subTest(bad_dir=bad_dir):
                    bad_dir_qpb = tmp_path / f"dir_{abs(hash(bad_dir))}.qpb"
                    with zipfile.ZipFile(bad_dir_qpb, "w") as zf:
                        zf.writestr(bad_dir, b"")
                    with self.assertRaises(adapter.BundleVerificationError) as ctx_dir:
                        adapter.verify_bundle_offline(
                            bad_dir_qpb, pubkey_path=None, require_signature=False
                        )
                    self.assertEqual(ctx_dir.exception.code, "ARCHIVE_PATH_UNSAFE")

    def test_qpb_zip_slip_duplicate_members_and_corrupted_member_handled(self) -> None:
        # Regression tests (Findings 12 & 13)
        with tempfile.TemporaryDirectory() as tmp:
            qpb_path = Path(tmp) / "release.qpb"
            with zipfile.ZipFile(qpb_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for item in self.pass_bundle.iterdir():
                    if item.is_file():
                        zf.write(item, arcname=item.name)

            verified = adapter.verify_bundle_offline(qpb_path, pubkey_path=None, require_signature=False)
            self.assertEqual(verified.verdict, "INTEGRITY_OK_UNSIGNED")
            self.assertFalse(verified.signature_verified)

            # 1. Path traversal blocked
            bad_qpb = Path(tmp) / "evil.qpb"
            with zipfile.ZipFile(bad_qpb, "w") as zf:
                zf.writestr("../escape.txt", "bad")
            with self.assertRaises(adapter.BundleVerificationError) as ctx:
                adapter.verify_bundle_offline(bad_qpb, pubkey_path=None, require_signature=False)
            self.assertEqual(ctx.exception.code, "ARCHIVE_PATH_UNSAFE")

            # 2. Duplicate MANIFEST.sha256 / evidence_bundle.json members rejected
            dup_qpb = Path(tmp) / "duplicate.qpb"
            with zipfile.ZipFile(dup_qpb, "w") as zf:
                zf.writestr("MANIFEST.sha256", "first")
                zf.writestr("MANIFEST.sha256", "second")
            with self.assertRaises(adapter.BundleVerificationError) as ctx_dup:
                adapter.verify_bundle_offline(dup_qpb, pubkey_path=None, require_signature=False)
            self.assertEqual(ctx_dup.exception.code, "ARCHIVE_DUPLICATE_MEMBER")

            # 3. Case-collision archive members rejected
            case_qpb = Path(tmp) / "case_collide.qpb"
            with zipfile.ZipFile(case_qpb, "w") as zf:
                zf.writestr("evidence_bundle.json", "{}")
                zf.writestr("EVIDENCE_BUNDLE.JSON", "{}")
            with self.assertRaises(adapter.BundleVerificationError) as ctx_case:
                adapter.verify_bundle_offline(case_qpb, pubkey_path=None, require_signature=False)
            self.assertEqual(ctx_case.exception.code, "ARCHIVE_DUPLICATE_MEMBER")

            # 4. Valid central directory with corrupted member bytes -> structured BundleVerificationError
            corrupt_qpb = Path(tmp) / "corrupt_member.qpb"
            with zipfile.ZipFile(corrupt_qpb, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("MANIFEST.sha256", "A" * 500)
            raw_bytes = bytearray(corrupt_qpb.read_bytes())
            # Flip bytes inside the local compressed payload right after local file header + filename
            fname_len = struct.unpack_from("<H", raw_bytes, 26)[0]
            extra_len = struct.unpack_from("<H", raw_bytes, 28)[0]
            data_offset = 30 + fname_len + extra_len
            raw_bytes[data_offset] ^= 0xFF
            raw_bytes[data_offset + 1] ^= 0xAA
            corrupt_qpb.write_bytes(bytes(raw_bytes))

            with self.assertRaises(adapter.BundleVerificationError) as ctx_corrupt:
                adapter.verify_bundle_offline(corrupt_qpb, pubkey_path=None, require_signature=False)
            self.assertEqual(ctx_corrupt.exception.code, "ARCHIVE_CORRUPTED")
            self.assertEqual(ctx_corrupt.exception.exit_code, 3)

            # CLI catches cleanly with exit 3 and structured JSON (no traceback)
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = adapter.main(["--bundle", str(corrupt_qpb), "--allow-unsigned", "--dry-run"])
            self.assertEqual(rc, 3)
            out = json.loads(buf.getvalue())
            self.assertEqual(out["status"], "rejected_fail_closed")
            self.assertEqual(out["error"], "ARCHIVE_CORRUPTED")

    def test_qpb_malformed_utf8_filename_raises_bundle_verification_error(self) -> None:
        # Regression test: malformed UTF-8 ZIP member names in central directory or local header
        # raise BundleVerificationError instead of escaping as raw UnicodeDecodeError.
        with tempfile.TemporaryDirectory() as tmp:
            base_qpb = Path(tmp) / "base.qpb"
            with zipfile.ZipFile(base_qpb, "w") as zf:
                zf.writestr("MANIFEST.sha256", "data")
            base_bytes = base_qpb.read_bytes()
            needle = b"MANIFEST.sha256"
            bad_utf8 = b"\xff\xfe" + needle[2:]

            # 1. Malformed UTF-8 filename in central directory (caught during ZipFile open)
            cd_raw = bytearray(base_bytes)
            cd_pos = cd_raw.find(b"PK\x01\x02")
            cd_flags = struct.unpack_from("<H", cd_raw, cd_pos + 8)[0]
            struct.pack_into("<H", cd_raw, cd_pos + 8, cd_flags | 0x800)
            cd_name_pos = cd_raw.find(needle, cd_pos)
            cd_raw[cd_name_pos : cd_name_pos + len(needle)] = bad_utf8
            cd_qpb = Path(tmp) / "bad_utf8_cd.qpb"
            cd_qpb.write_bytes(bytes(cd_raw))

            with self.assertRaises(adapter.BundleVerificationError) as ctx_cd:
                adapter.verify_bundle_offline(
                    cd_qpb, pubkey_path=None, require_signature=False
                )
            self.assertEqual(ctx_cd.exception.code, "ARCHIVE_INVALID")
            self.assertEqual(ctx_cd.exception.exit_code, 3)

            buf_cd = io.StringIO()
            with redirect_stdout(buf_cd):
                rc_cd = adapter.main(
                    ["--bundle", str(cd_qpb), "--allow-unsigned", "--dry-run"]
                )
            self.assertEqual(rc_cd, 3)
            out_cd = json.loads(buf_cd.getvalue())
            self.assertEqual(out_cd["status"], "rejected_fail_closed")
            self.assertEqual(out_cd["error"], "ARCHIVE_INVALID")

            # 2. Malformed UTF-8 filename in local file header (caught during member extraction)
            lh_raw = bytearray(base_bytes)
            lh_pos = lh_raw.find(b"PK\x03\x04")
            lh_flags = struct.unpack_from("<H", lh_raw, lh_pos + 6)[0]
            struct.pack_into("<H", lh_raw, lh_pos + 6, lh_flags | 0x800)
            lh_name_pos = lh_raw.find(needle, lh_pos)
            lh_raw[lh_name_pos : lh_name_pos + len(needle)] = bad_utf8
            lh_qpb = Path(tmp) / "bad_utf8_lh.qpb"
            lh_qpb.write_bytes(bytes(lh_raw))

            with self.assertRaises(adapter.BundleVerificationError) as ctx_lh:
                adapter.verify_bundle_offline(
                    lh_qpb, pubkey_path=None, require_signature=False
                )
            self.assertEqual(ctx_lh.exception.code, "ARCHIVE_CORRUPTED")
            self.assertEqual(ctx_lh.exception.exit_code, 3)

            buf_lh = io.StringIO()
            with redirect_stdout(buf_lh):
                rc_lh = adapter.main(
                    ["--bundle", str(lh_qpb), "--allow-unsigned", "--dry-run"]
                )
            self.assertEqual(rc_lh, 3)
            out_lh = json.loads(buf_lh.getvalue())
            self.assertEqual(out_lh["status"], "rejected_fail_closed")
            self.assertEqual(out_lh["error"], "ARCHIVE_CORRUPTED")

    def test_ambiguous_trusted_release_maps_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "map.json"
            for data in (
                '{"r1": {}, "r1": {}}',
                '{"r1": {"manifest_sha256": "a", "manifest_sha256": "b"}}',
                '{"r1": {"environment": "stage", "environment": "prod"}}',
            ):
                with self.subTest(data=data):
                    path.write_text(data, encoding="utf-8")
                    with self.assertRaises(adapter.BundleVerificationError) as cm:
                        adapter._load_trusted_release_map(path)
                    self.assertEqual(cm.exception.code, "RELEASE_MAP_INVALID")
            path.write_text('{"r1":{"environment":"prod"}}', encoding="utf-8")
            self.assertEqual(adapter._load_trusted_release_map(path), {"r1": {"environment": "prod"}})

    def test_resource_id_is_one_path_segment(self) -> None:
        for bad in (".", "..", " .. ", "%2e", "/", "a/b", "a?b", "a#b", "a b", "a\\b"):
            with self.subTest(resource_id=bad), self.assertRaises(adapter.VantaTransportError):
                adapter.resolve_vanta_endpoints(custom_resource_id=bad)
        valid = "qp-release_evidence.v1"
        self.assertTrue(adapter.resolve_vanta_endpoints(custom_resource_id=valid)[2].endswith("/" + valid))

    def test_cli_mode_default_and_explicit_flags(self) -> None:
        parser = adapter._build_parser()
        base = ["--bundle", "synthetic"]
        for flags, live in [([], False), (["--dry-run"], False), (["--live"], True)]:
            with self.subTest(flags=flags):
                self.assertIs(parser.parse_args(base + flags).live, live)

        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as conflict:
            parser.parse_args(base + ["--live", "--dry-run"])
        self.assertEqual(conflict.exception.code, 2)

    def test_live_requires_signed_evidence_before_transport(self) -> None:
        for flags in (["--allow-unsigned"], []):
            with (
                self.subTest(flags=flags),
                mock.patch.object(adapter, "verify_bundle_offline") as verify,
                mock.patch.object(adapter, "fetch_vanta_access_token") as oauth,
                mock.patch.object(adapter, "push_vanta_custom_resources") as put,
                redirect_stdout(io.StringIO()) as out,
            ):
                verify.return_value = _make_signed_summary(signature_verified=False)
                rc = adapter.main(["--bundle", "synthetic", "--live", *flags])
                self.assertEqual(rc, 3)
                self.assertEqual(json.loads(out.getvalue())["error"], "SIGNATURE_REQUIRED")
                if flags:
                    verify.assert_not_called()
                else:
                    self.assertIs(verify.call_args.kwargs["require_signature"], True)
                oauth.assert_not_called()
                put.assert_not_called()

    def test_vanta_origin_allowlist_no_io_and_no_redirects(self) -> None:
        # Regression tests (Findings 8 & 29): mock I/O boundary and verify ZERO requests
        # occur for untrusted schemes, hosts, paths, ports, userinfo, or queries.
        io_calls = 0

        def fail_if_called(req: Any, timeout: float) -> tuple[int, bytes]:
            nonlocal io_calls
            io_calls += 1
            raise AssertionError(f"Unexpected network/file I/O attempted to {req.full_url}")

        bad_token_urls = [
            "file:///etc/passwd",
            "http://api.vanta.com/oauth/token",
            "https://evil.example/oauth/token",
            "https://api.vanta.com/wrong/path",
            "https://user:pass@api.vanta.com/oauth/token",
            "https://api.vanta.com:8443/oauth/token",
            "https://api.vanta.com/oauth/token?redirect=https://evil.example",
        ]
        bad_api_bases = [
            "http://api.vanta.com/v1",
            "https://evil.example/v1",
            "https://api.vanta.com/v2",
            "https://user@api.vanta.com/v1",
            "https://api.vanta.com/v1?x=1",
        ]

        with mock.patch.object(urllib.request.OpenerDirector, "open", side_effect=AssertionError("I/O attempted")):
            for url in bad_token_urls:
                with self.assertRaises(adapter.VantaTransportError):
                    adapter.fetch_vanta_access_token(
                        client_id="cid",
                        client_secret="csec",
                        token_url=url,
                        transport=fail_if_called,
                    )
            for base in bad_api_bases:
                with self.assertRaises(adapter.VantaTransportError):
                    adapter.push_vanta_custom_resources(
                        access_token="tok",
                        custom_resource_id="cr-1",
                        payload={"resources": []},
                        api_base=base,
                        transport=fail_if_called,
                    )
        self.assertEqual(io_calls, 0)

        # Default transport must install _NoRedirectHandler and reject 302 redirects
        # without issuing a second request.
        redirect_calls: list[str] = []
        response_stream = io.BytesIO()

        def fake_https_open(_handler: Any, outgoing_req: urllib.request.Request) -> Any:
            redirect_calls.append(outgoing_req.full_url)
            hdrs = Message()
            hdrs["Location"] = "https://evil.example/steal"
            resp = urllib.response.addinfourl(
                response_stream, hdrs, outgoing_req.full_url, code=302
            )
            resp.msg = "Found"
            return resp

        req = urllib.request.Request(
            "https://api.vanta.com/oauth/token", data=b"grant_type=client_credentials", method="POST"
        )
        with mock.patch.object(urllib.request.HTTPSHandler, "https_open", fake_https_open):
            with self.assertRaises(adapter.VantaTransportError) as ctx_redir:
                adapter._default_urlopen_transport(req, 5.0)
        self.assertIn("redirect", str(ctx_redir.exception).lower())
        self.assertEqual(redirect_calls, ["https://api.vanta.com/oauth/token"])
        self.assertTrue(response_stream.closed)

    def test_rejected_redirects_always_close_the_response(self) -> None:
        req = urllib.request.Request(adapter.DEFAULT_TOKEN_URL)
        handler = adapter._NoRedirectHandler()
        for code in (301, 302, 303, 307, 308):
            with self.subTest(code=code):
                stream = io.BytesIO()
                with self.assertRaises(adapter.VantaTransportError):
                    getattr(handler, f"http_error_{code}")(req, stream, code, "Redirect", {})
                self.assertTrue(stream.closed)

    def test_http_error_redacts_body_and_sensitive_url_components(self) -> None:
        # Regression test (Finding 11): raw response bodies and resource IDs never leak to logs.
        headers = Message()
        headers["X-Request-Id"] = "req-abc-12345"
        http_err = urllib.error.HTTPError(
            url="https://api.vanta.com/v1/resources/custom-resources/secret-resource-id-999",
            code=403,
            msg="Forbidden",
            hdrs=headers,
            fp=io.BytesIO(b'{"detail":"leaked_secret_token_xyz_do_not_log"}'),
        )
        req = urllib.request.Request(
            "https://api.vanta.com/v1/resources/custom-resources/secret-resource-id-999",
            method="PUT",
        )
        with mock.patch.object(urllib.request.OpenerDirector, "open", side_effect=http_err):
            with self.assertRaises(adapter.VantaTransportError) as ctx:
                adapter._default_urlopen_transport(req, 5.0)
        self.assertTrue(http_err.closed)
        msg = str(ctx.exception)
        self.assertIn("HTTP 403", msg)
        self.assertIn("https://api.vanta.com/v1/resources/custom-resources/<redacted>", msg)
        self.assertIn("request_id=req-abc-12345", msg)
        self.assertNotIn("leaked_secret_token_xyz_do_not_log", msg)
        self.assertNotIn("secret-resource-id-999", msg)

    def test_dry_run_validates_and_resolves_env_overrides(self) -> None:
        # Regression test (Finding 8): dry-run uses the same validated config resolution as live.
        with mock.patch.dict(os.environ, {"VANTA_TOKEN_URL": "https://evil.example/oauth/token"}, clear=False):
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = adapter.main(
                    [
                        "--bundle",
                        str(self.pass_bundle),
                        "--allow-unsigned",
                        "--dry-run",
                    ]
                )
            self.assertEqual(rc, 4)
            doc = json.loads(buf.getvalue())
            self.assertEqual(doc["status"], "vanta_config_error")

    def test_missing_cryptography_fails_closed_for_pubkey(self) -> None:
        import builtins

        real_import = builtins.__import__

        def _block_crypto(name: str, *args: Any, **kwargs: Any) -> Any:
            if name == "cryptography" or name.startswith("cryptography."):
                raise ImportError("mock missing cryptography")
            return real_import(name, *args, **kwargs)

        with mock.patch("builtins.__import__", side_effect=_block_crypto):
            with self.assertRaises(adapter.BundleVerificationError) as ctx:
                adapter.verify_bundle_offline(self.pass_bundle, pubkey_path=self.pubkey)
        self.assertEqual(ctx.exception.code, "CRYPTOGRAPHY_REQUIRED")
        self.assertEqual(ctx.exception.exit_code, 3)

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "optional cryptography extra not installed")
    def test_qpb_zip_archive_supported_and_zip_slip_blocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            qpb_path = Path(tmp) / "release.qpb"
            with zipfile.ZipFile(qpb_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for item in self.pass_bundle.iterdir():
                    if item.is_file():
                        zf.write(item, arcname=item.name)

            verified = adapter.verify_bundle_offline(qpb_path, pubkey_path=self.pubkey)
            self.assertEqual(verified.verdict, "PASS_READY_FOR_RELEASE")
            self.assertTrue(verified.signature_verified)

            bad_qpb = Path(tmp) / "evil.qpb"
            with zipfile.ZipFile(bad_qpb, "w") as zf:
                zf.writestr("../escape.txt", "bad")
            with self.assertRaises(adapter.BundleVerificationError) as ctx:
                adapter.verify_bundle_offline(bad_qpb, pubkey_path=self.pubkey)
            self.assertEqual(ctx.exception.code, "ARCHIVE_PATH_UNSAFE")

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "optional cryptography extra not installed")
    def test_cli_dry_run_emits_vanta_private_integration_envelope(self) -> None:
        from unittest.mock import patch
        filtered = {k: v for k, v in os.environ.items() if not k.startswith("VANTA_")}
        guard = patch.dict(os.environ, filtered, clear=True)
        guard.start()
        self.addCleanup(guard.stop)
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = adapter.main(
                [
                    "--bundle",
                    str(self.pass_bundle),
                    "--pubkey",
                    str(self.pubkey),
                    "--custom-resource-id",
                    "cr-sox-404-test",
                    "--dry-run",
                ]
            )
        self.assertEqual(rc, 0)
        doc = json.loads(buf.getvalue())
        self.assertEqual(doc["mode"], "dry_run")
        self.assertEqual(doc["oauth_token_url"], "https://api.vanta.com/oauth/token")
        self.assertEqual(doc["target_method"], "PUT")
        self.assertEqual(doc["target_endpoint"], "https://api.vanta.com/v1/resources/custom-resources/cr-sox-404-test")
        self.assertIs(
            doc["payload"]["resources"][0]["customProperties"]["releaseApproved"], True
        )

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "optional cryptography extra not installed")
    def test_mocked_oauth_client_credentials_and_custom_resource_put(self) -> None:
        recorded: list[dict[str, Any]] = []

        def fake_transport(req: Any, timeout: float) -> tuple[int, bytes]:
            body_text = req.data.decode("utf-8") if req.data else ""
            recorded.append(
                {
                    "url": req.full_url,
                    "method": req.get_method(),
                    "headers": {k.lower(): v for k, v in req.header_items()},
                    "body": body_text,
                    "timeout": timeout,
                }
            )
            if req.full_url.endswith("/oauth/token"):
                req_form = urllib.parse.parse_qs(body_text)
                if (
                    req_form.get("client_id") != ["cid_synthetic"]
                    or req_form.get("client_secret") != ["csec_synthetic"]
                ):
                    return 401, json.dumps({"error": "invalid_client"}).encode("utf-8")
                return 200, json.dumps({"access_token": "vanta_test_token_123", "token_type": "Bearer", "expires_in": 3600}).encode("utf-8")
            return 200, json.dumps({"synced": 1}).encode("utf-8")

        token = adapter.fetch_vanta_access_token(
            client_id="cid_synthetic",
            client_secret="csec_synthetic",
            transport=fake_transport,
        )
        self.assertEqual(token["access_token"], "vanta_test_token_123")

        verified = adapter.verify_bundle_offline(self.pass_bundle, pubkey_path=self.pubkey)
        payload = adapter.build_vanta_custom_resource_payload(verified)
        res = adapter.push_vanta_custom_resources(
            access_token=token["access_token"],
            custom_resource_id="cr-sox-404",
            payload=payload,
            transport=fake_transport,
        )
        self.assertEqual(res["http_status"], 200)
        self.assertEqual(len(recorded), 2)

        oauth_call = recorded[0]
        self.assertEqual(oauth_call["url"], "https://api.vanta.com/oauth/token")
        self.assertEqual(oauth_call["method"], "POST")
        parsed_form = urllib.parse.parse_qs(oauth_call["body"])
        self.assertEqual(parsed_form["grant_type"], ["client_credentials"])
        self.assertEqual(parsed_form["client_id"], ["cid_synthetic"])
        self.assertEqual(parsed_form["client_secret"], ["csec_synthetic"])
        self.assertEqual(parsed_form["scope"], [adapter.DEFAULT_OAUTH_SCOPE])

        put_call = recorded[1]
        self.assertEqual(put_call["url"], "https://api.vanta.com/v1/resources/custom-resources/cr-sox-404")
        self.assertEqual(put_call["method"], "PUT")
        self.assertEqual(put_call["headers"]["authorization"], "Bearer vanta_test_token_123")
        sent_body = json.loads(put_call["body"])
        self.assertIs(
            sent_body["resources"][0]["customProperties"]["releaseApproved"], True
        )

    def test_bearer_token_validation_rejects_malformed_tokens_without_leaking_secret(
        self,
    ) -> None:
        secret_marker = "sampleV"
        malformed_tokens: tuple[Any, ...] = (
            f"{secret_marker}\n",
            f"{secret_marker}\r\nX-Injected: 1",
            f"{secret_marker} extra",
            f" {secret_marker}",
            f"{secret_marker}\t",
            f"{secret_marker}\x00",
            f"{secret_marker}=mid",
            f"{secret_marker}\u00e9",
            "=",
            "",
            None,
            f"{secret_marker}" + "a" * adapter.MAX_VANTA_TOKEN_CHARS,
        )

        def _forbid_transport(req: Any, timeout: float) -> tuple[int, bytes]:
            raise AssertionError(f"Transport must not be called for malformed token: {req.full_url}")

        for bad_token in malformed_tokens:
            with self.subTest(phase="push", bad_token=repr(bad_token)[:40]):
                with self.assertRaises(adapter.VantaTransportError) as ctx:
                    adapter.push_vanta_custom_resources(
                        access_token=bad_token,
                        custom_resource_id="cr-sox-404",
                        payload={"resources": []},
                        transport=_forbid_transport,
                    )
                self.assertEqual(str(ctx.exception), "Invalid Vanta bearer access token syntax")
                self.assertNotIn(secret_marker, str(ctx.exception))
                self.assertNotIn(secret_marker, repr(ctx.exception))
                self.assertIsNone(ctx.exception.__cause__)

        for bad_token in malformed_tokens:
            if not isinstance(bad_token, str) or not bad_token:
                continue
            with self.subTest(phase="oauth_response", bad_token=repr(bad_token)[:40]):
                def _return_bad_token(
                    _req: Any, _timeout: float, tok: str = bad_token
                ) -> tuple[int, bytes]:
                    return 200, json.dumps({"access_token": tok}).encode("utf-8")

                with self.assertRaises(adapter.VantaTransportError) as ctx:
                    adapter.fetch_vanta_access_token(
                        client_id="cid",
                        client_secret="csec",
                        transport=_return_bad_token,
                    )
                self.assertEqual(str(ctx.exception), "Invalid Vanta bearer access token syntax")
                self.assertNotIn(secret_marker, str(ctx.exception))
                self.assertNotIn(secret_marker, repr(ctx.exception))

        # Valid RFC 6750 dotted and base64-padded tokens pass validation cleanly.
        for good_token in (
            "vanta_test_token_123",
            "seg1.seg2.abc_def-123~+/",
            "YWJjZGVmMTIzNA==",
        ):
            with self.subTest(good_token=good_token):
                res = adapter.push_vanta_custom_resources(
                    access_token=good_token,
                    custom_resource_id="cr-sox-404",
                    payload={"resources": []},
                    transport=lambda _req, _t: (200, b'{"ok":true}'),
                )
                self.assertEqual(res["http_status"], 200)

    def test_transport_enforces_bounded_response_size_without_content_length(self) -> None:
        class _StreamingResponse:
            def __init__(
                self,
                total_bytes: int,
                *,
                headers: Message | None = None,
                status: int = 200,
                byte_val: bytes = b"x",
            ) -> None:
                self.status = status
                self.headers = headers if headers is not None else Message()
                self._remaining = total_bytes
                self._byte_val = byte_val
                self.read_sizes: list[int | None] = []
                self.total_read = 0
                self.closed = False

            def read(self, amt: int | None = None) -> bytes:
                self.read_sizes.append(amt)
                if amt is None or amt < 0:
                    raise AssertionError("Unbounded resp.read() must not be called")
                if self._remaining <= 0:
                    return b""
                n = min(amt, self._remaining)
                self._remaining -= n
                self.total_read += n
                return self._byte_val * n

            def close(self) -> None:
                self.closed = True

            def __enter__(self) -> _StreamingResponse:
                return self

            def __exit__(self, *_exc: Any) -> None:
                self.close()

        req = urllib.request.Request(
            "https://api.vanta.com/v1/resources/custom-resources/synthetic-resource-id-999",
            method="PUT",
        )

        # 1. Oversized streaming response WITHOUT Content-Length stops right past limit.
        huge_resp = _StreamingResponse(adapter.MAX_VANTA_RESPONSE_BYTES * 4)
        with mock.patch.object(urllib.request.OpenerDirector, "open", return_value=huge_resp):
            with self.assertRaises(adapter.VantaTransportError) as ctx_over:
                adapter._default_urlopen_transport(req, 5.0)
        self.assertTrue(huge_resp.closed)
        self.assertEqual(huge_resp.total_read, adapter.MAX_VANTA_RESPONSE_BYTES + 1)
        self.assertTrue(all(size is not None and 0 < size <= 65536 for size in huge_resp.read_sizes))
        self.assertIn("exceeded", str(ctx_over.exception))
        self.assertNotIn("synthetic-resource-id-999", str(ctx_over.exception))

        # 2. Exact-limit response WITHOUT Content-Length succeeds.
        exact_resp = _StreamingResponse(adapter.MAX_VANTA_RESPONSE_BYTES, byte_val=b"a")
        with mock.patch.object(urllib.request.OpenerDirector, "open", return_value=exact_resp):
            status, data = adapter._default_urlopen_transport(req, 5.0)
        self.assertEqual(status, 200)
        self.assertEqual(len(data), adapter.MAX_VANTA_RESPONSE_BYTES)
        self.assertTrue(exact_resp.closed)

        # 3. Oversized Content-Length fails fast before reading any body bytes.
        big_headers = Message()
        big_headers["Content-Length"] = str(adapter.MAX_VANTA_RESPONSE_BYTES + 1)
        cl_resp = _StreamingResponse(adapter.MAX_VANTA_RESPONSE_BYTES + 1, headers=big_headers)
        with mock.patch.object(urllib.request.OpenerDirector, "open", return_value=cl_resp):
            with self.assertRaises(adapter.VantaTransportError):
                adapter._default_urlopen_transport(req, 5.0)
        self.assertEqual(cl_resp.read_sizes, [])
        self.assertTrue(cl_resp.closed)

        # 4. OAuth and resource endpoints reject oversized bodies before JSON decoding.
        oversized_raw = b"{" + b" " * adapter.MAX_VANTA_RESPONSE_BYTES + b"}"
        with mock.patch.object(
            adapter.json,
            "loads",
            side_effect=AssertionError("json.loads must not run on oversized response"),
        ):
            with self.assertRaises(adapter.VantaTransportError):
                adapter.fetch_vanta_access_token(
                    client_id="cid",
                    client_secret="csec",
                    transport=lambda _r, _t: (200, oversized_raw),
                )
            with self.assertRaises(adapter.VantaTransportError):
                adapter.push_vanta_custom_resources(
                    access_token="valid_token_123",
                    custom_resource_id="cr-sox-404",
                    payload={"resources": []},
                    transport=lambda _r, _t: (200, oversized_raw),
                )

    def test_content_length_must_match_the_received_payload(self) -> None:
        for header in ("4", "1", "0", "9" * 5000, "invalid"):
            with self.subTest(length=header[:10]):
                stream = io.BytesIO(b"{}")
                stream.headers = {"Content-Length": header}
                with self.assertRaises(adapter.VantaTransportError):
                    adapter._read_bounded_response(stream, 12, "synthetic")
                if len(header) > 100:
                    self.assertEqual(stream.tell(), 0)
        stream = io.BytesIO(b"{}")
        stream.headers = {"Content-Length": "2"}
        self.assertEqual(adapter._read_bounded_response(stream, 12, "synthetic"), b"{}")

    def test_http_accepted_is_pending_until_confirmed(self) -> None:
        for status, expected_status, expected_exit in (
            (202, "pending", 5), (200, "synced", 0), (204, "synced", 0),
        ):
            with self.subTest(status=status):
                result = adapter.push_vanta_custom_resources(
                    access_token="fixture", custom_resource_id="cr-fixture",
                    payload={"resources": []}, transport=lambda _r, _t, code=status: (code, b""),
                )
                self.assertEqual(result["status"], expected_status)
                with (
                    mock.patch.object(adapter, "verify_bundle_offline", return_value=_make_signed_summary()),
                    mock.patch.object(adapter, "fetch_vanta_access_token", return_value={"access_token": "fixture"}),
                    mock.patch.object(adapter, "push_vanta_custom_resources", return_value=result) as put,
                    redirect_stdout(io.StringIO()) as output,
                ):
                    code = adapter.main(["--bundle", "synthetic", "--live"])
                put.assert_called_once()
                self.assertEqual(code, expected_exit)
                self.assertEqual(json.loads(output.getvalue())["status"], expected_status)

    def test_deep_json_returns_structured_errors(self) -> None:
        body = b"[" * 10000 + b"]" * 10000
        self.assertLess(len(body), adapter.MAX_VANTA_RESPONSE_BYTES)
        # Some CPython versions decode arrays iteratively. Select the stdlib's
        # recursive Python scanner so the same real input exercises this path.
        with (
            mock.patch.object(json.scanner, "make_scanner", json.scanner.py_make_scanner),
            mock.patch.object(json, "_default_decoder", json.JSONDecoder()),
        ):
            with self.assertRaises(RecursionError):
                json.loads(body)
            with self.assertRaises(adapter.VantaTransportError):
                adapter.fetch_vanta_access_token(
                    client_id="fixture", client_secret="fixture", transport=lambda _r, _t: (200, body),
                )
            with self.assertRaises(adapter.VantaTransportError):
                adapter.push_vanta_custom_resources(
                    access_token="fixture", custom_resource_id="cr-fixture",
                    payload={"resources": []}, transport=lambda _r, _t: (200, body),
                )
            with tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "map.json"
                path.write_bytes(body)
                with self.assertRaises(adapter.BundleVerificationError) as invalid:
                    adapter._load_trusted_release_map(path)
                self.assertEqual(invalid.exception.code, "RELEASE_MAP_INVALID")

    def test_transport_wraps_interrupted_reads_and_http_exceptions_safely(self) -> None:
        class _InterruptingResponse:
            def __init__(self, exc_to_raise: BaseException) -> None:
                self.status = 200
                self.headers = Message()
                self._exc = exc_to_raise
                self._calls = 0
                self.closed = False

            def read(self, _amt: int | None = None) -> bytes:
                self._calls += 1
                if self._calls == 1:
                    return b'{"partial":'
                raise self._exc

            def close(self) -> None:
                self.closed = True

            def __enter__(self) -> _InterruptingResponse:
                return self

            def __exit__(self, *_exc: Any) -> None:
                self.close()

        req = urllib.request.Request(
            "https://api.vanta.com/v1/resources/custom-resources/synthetic-resource-id-999",
            method="PUT",
        )
        cases: list[tuple[str, BaseException, str]] = [
            ("timeout", TimeoutError("timed out internal_timeout_detail"), "internal_timeout_detail"),
            (
                "incomplete_read",
                http.client.IncompleteRead(b'{"message":"cutoff', 200),
                "cutoff",
            ),
            (
                "conn_reset",
                ConnectionResetError("reset internal_peer_detail"),
                "internal_peer_detail",
            ),
            (
                "remote_disconnected",
                http.client.RemoteDisconnected("internal_disconnect_detail"),
                "internal_disconnect_detail",
            ),
        ]
        for name, exc_obj, secret_snippet in cases:
            with self.subTest(case=name):
                resp = _InterruptingResponse(exc_obj)
                with mock.patch.object(urllib.request.OpenerDirector, "open", return_value=resp):
                    with self.assertRaises(adapter.VantaTransportError) as ctx:
                        adapter._default_urlopen_transport(req, 5.0)
                self.assertTrue(resp.closed)
                msg = str(ctx.exception)
                self.assertIn(
                    "https://api.vanta.com/v1/resources/custom-resources/<redacted>",
                    msg,
                )
                self.assertNotIn("synthetic-resource-id-999", msg)
                self.assertNotIn(secret_snippet, msg)
                self.assertNotIn(secret_snippet, repr(ctx.exception))
                self.assertIsNone(ctx.exception.__cause__)
                self.assertTrue(ctx.exception.__context__ is None or ctx.exception.__suppress_context__)
                formatted = "".join(traceback.format_exception(ctx.exception))
                self.assertNotIn(secret_snippet, formatted)
                self.assertNotIn("synthetic-resource-id-999", formatted)

        # HTTPException raised during opener.open itself is also wrapped and sanitized.
        with mock.patch.object(
            urllib.request.OpenerDirector,
            "open",
            side_effect=http.client.BadStatusLine("BAD_STATUS_DETAIL"),
        ):
            with self.assertRaises(adapter.VantaTransportError) as ctx_open:
                adapter._default_urlopen_transport(req, 5.0)
        self.assertNotIn("BAD_STATUS_DETAIL", str(ctx_open.exception))
        self.assertNotIn("synthetic-resource-id-999", str(ctx_open.exception))
        self.assertIsNone(ctx_open.exception.__cause__)
        self.assertTrue(ctx_open.exception.__context__ is None or ctx_open.exception.__suppress_context__)
        formatted = "".join(traceback.format_exception(ctx_open.exception))
        self.assertNotIn("BAD_STATUS_DETAIL", formatted)
        self.assertNotIn("synthetic-resource-id-999", formatted)
