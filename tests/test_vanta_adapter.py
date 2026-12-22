"""Unit tests for integrations/vanta-private/vanta_qpb_adapter.py."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import shutil
import struct
import sys
import tempfile
import unittest
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from contextlib import redirect_stdout
from email.message import Message
from pathlib import Path
from typing import Any
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
FIXTURES_DIR = ROOT / "tests" / "fixtures" / "action"
ADAPTER_PATH = ROOT / "integrations" / "vanta-private" / "vanta_qpb_adapter.py"
HAS_CRYPTOGRAPHY = importlib.util.find_spec("cryptography") is not None

_SPEC = importlib.util.spec_from_file_location("vanta_qpb_adapter", ADAPTER_PATH)
assert _SPEC is not None and _SPEC.loader is not None
adapter = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = adapter
_SPEC.loader.exec_module(adapter)


class TestVantaQpbAdapter(unittest.TestCase):
    def setUp(self) -> None:
        self.pubkey = FIXTURES_DIR / "demo-pub.pem"
        self.pass_bundle = FIXTURES_DIR / "pass_bundle"
        self.hold_bundle = FIXTURES_DIR / "hold_bundle"
        self.tampered_bundle = FIXTURES_DIR / "tampered_bundle"

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "optional cryptography extra not installed")
    def test_pass_signed_bundle_maps_compliant_sox_and_soc2_controls(self) -> None:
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
                "environment": "production-release-gate",
            }
        }
        payload = adapter.build_vanta_custom_resource_payload(
            verified,
            release_ref="rel-pass-01",
            environment="production-release-gate",
            trusted_release_map=release_map,
        )
        resource = payload["resources"][0]
        props = resource["customProperties"]
        self.assertTrue(props["releaseApproved"])
        self.assertTrue(props["signatureVerified"])
        self.assertTrue(props["pcaobAs2201Compliant"])
        self.assertTrue(props["sox404ItgcCompliant"])
        self.assertTrue(props["soc2Cc81Compliant"])
        self.assertEqual(props["releaseRef"], "rel-pass-01")
        self.assertEqual(props["environment"], "production-release-gate")
        self.assertEqual(props["driftChecks"], 0)
        self.assertEqual(props["matchedChecks"], 8)
        self.assertEqual(props["failedRecordIds"], [])
        self.assertIn("PCAOB-AS-2201", props["controlFrameworks"])
        self.assertIn("SOX-404-ITGC", props["controlFrameworks"])
        self.assertIn("SOC2-CC8.1", props["controlFrameworks"])

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "optional cryptography extra not installed")
    def test_hold_signed_bundle_authenticates_non_compliant_discrepancies(self) -> None:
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
        self.assertFalse(props["releaseApproved"])
        self.assertTrue(props["signatureVerified"])
        self.assertFalse(props["pcaobAs2201Compliant"])
        self.assertFalse(props["sox404ItgcCompliant"])
        self.assertFalse(props["soc2Cc81Compliant"])
        self.assertEqual(props["failedRecordIds"], ["SO-5103", "SO-5104", "SO-5106"])
        self.assertEqual(props["releaseRef"], verified.source_snapshot_sha256)
        self.assertEqual(props["environment"], "synthetic_offline_zero_egress")

    def test_release_ref_and_environment_binding_rejects_mismatches(self) -> None:
        # Regression test (Finding 7): caller cannot claim unrelated release or environment.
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

        # Trusted release map with wrong manifest_sha256 fails closed
        bad_map = {
            "rel-prod-99": {
                "manifest_sha256": "0" * 64,
                "environment": "production-release-gate",
            }
        }
        with self.assertRaises(adapter.BundleVerificationError) as ctx_map:
            adapter.build_vanta_custom_resource_payload(
                verified,
                release_ref="rel-prod-99",
                environment="production-release-gate",
                trusted_release_map=bad_map,
            )
        self.assertEqual(ctx_map.exception.code, "RELEASE_REF_MISMATCH")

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

            with mock.patch.object(qp_cli, "verify_bundle_snapshot", side_effect=_verify_and_mutate):
                verified = adapter.verify_bundle_offline(
                    bundle_copy, pubkey_path=None, require_signature=False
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
        self.assertFalse(out["vanta_sync_attempted"])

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
        # Regression test (Finding 28): omit require_signature to assert the true default.
        with self.assertRaises(adapter.BundleVerificationError) as ctx:
            adapter.verify_bundle_offline(self.pass_bundle, pubkey_path=None)
        self.assertEqual(ctx.exception.code, "PUBKEY_REQUIRED")

        unsigned_summary = adapter.verify_bundle_offline(
            self.pass_bundle, pubkey_path=None, require_signature=False
        )
        self.assertEqual(unsigned_summary.verdict, "INTEGRITY_OK_UNSIGNED")
        self.assertFalse(unsigned_summary.signature_verified)
        payload = adapter.build_vanta_custom_resource_payload(unsigned_summary)
        self.assertFalse(payload["resources"][0]["customProperties"]["releaseApproved"])

    def test_strict_verifier_json_validation_and_boolean_signature(self) -> None:
        # Regression test (Finding 9): string "false", empty, multi-doc, and bad types fail closed.
        valid_hex = "a" * 64
        good = {
            "verdict": "PASS_READY_FOR_RELEASE",
            "bundle_verdict": "PASS_READY_FOR_RELEASE",
            "signature_verified": True,
            "manifest_sha256": valid_hex,
            "chain_head_sha256": valid_hex,
            "files_verified": 2,
        }
        self.assertEqual(
            adapter._parse_single_verifier_json(json.dumps(good))["signature_verified"],
            True,
        )
        for bad_raw in (
            "",
            "   ",
            "[]",
            json.dumps(good) + "\n" + json.dumps(good),
            json.dumps({**good, "signature_verified": "false"}),
            json.dumps({**good, "signature_verified": "true"}),
            json.dumps({**good, "verdict": "UNKNOWN"}),
        ):
            with self.assertRaises(adapter.BundleVerificationError) as ctx:
                adapter._parse_single_verifier_json(bad_raw)
            self.assertEqual(ctx.exception.code, "VERIFIER_OUTPUT_INVALID")

    def test_llm_call_count_required_and_enforced_in_compliance_flags(self) -> None:
        # Regression test (Finding 10): missing llm_calls_in_verdict_path fails closed;
        # nonzero count forces releaseApproved and PCAOB/SOX/SOC2 compliance flags to False.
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
        self.assertFalse(props["releaseApproved"])
        self.assertFalse(props["pcaobAs2201Compliant"])
        self.assertFalse(props["sox404ItgcCompliant"])
        self.assertFalse(props["soc2Cc81Compliant"])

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

        # Redirect handler must reject 302 redirects fail-closed
        handler = adapter._NoRedirectHandler()
        req = urllib.request.Request("https://api.vanta.com/oauth/token", method="POST")
        with self.assertRaises(adapter.VantaTransportError) as ctx_redir:
            handler.redirect_request(req, None, 302, "Found", Message(), "https://evil.example/steal")
        self.assertIn("redirect", str(ctx_redir.exception).lower())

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
        self.assertTrue(doc["payload"]["resources"][0]["customProperties"]["releaseApproved"])

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "optional cryptography extra not installed")
    def test_mocked_oauth_client_credentials_and_custom_resource_put(self) -> None:
        recorded: list[dict[str, Any]] = []

        def fake_transport(req: Any, timeout: float) -> tuple[int, bytes]:
            recorded.append(
                {
                    "url": req.full_url,
                    "method": req.get_method(),
                    "headers": {k.lower(): v for k, v in req.header_items()},
                    "body": req.data.decode("utf-8") if req.data else "",
                    "timeout": timeout,
                }
            )
            if req.full_url.endswith("/oauth/token"):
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
        self.assertEqual(parsed_form["scope"], [adapter.DEFAULT_OAUTH_SCOPE])

        put_call = recorded[1]
        self.assertEqual(put_call["url"], "https://api.vanta.com/v1/resources/custom-resources/cr-sox-404")
        self.assertEqual(put_call["method"], "PUT")
        self.assertEqual(put_call["headers"]["authorization"], "Bearer vanta_test_token_123")
        sent_body = json.loads(put_call["body"])
        self.assertTrue(sent_body["resources"][0]["customProperties"]["releaseApproved"])
