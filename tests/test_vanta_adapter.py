"""Unit tests for integrations/vanta-private/vanta_qpb_adapter.py."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import shutil
import sys
import tempfile
import unittest
import urllib.parse
import zipfile
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any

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

        payload = adapter.build_vanta_custom_resource_payload(verified, release_ref="rel-pass-01")
        resource = payload["resources"][0]
        props = resource["customProperties"]
        self.assertTrue(props["releaseApproved"])
        self.assertTrue(props["signatureVerified"])
        self.assertTrue(props["pcaobAs2201Compliant"])
        self.assertTrue(props["sox404ItgcCompliant"])
        self.assertTrue(props["soc2Cc81Compliant"])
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

        payload = adapter.build_vanta_custom_resource_payload(verified, release_ref="rel-hold-01")
        props = payload["resources"][0]["customProperties"]
        self.assertFalse(props["releaseApproved"])
        self.assertTrue(props["signatureVerified"])
        self.assertFalse(props["pcaobAs2201Compliant"])
        self.assertFalse(props["sox404ItgcCompliant"])
        self.assertFalse(props["soc2Cc81Compliant"])
        self.assertEqual(props["failedRecordIds"], ["SO-5103", "SO-5104", "SO-5106"])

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
        with self.assertRaises(adapter.BundleVerificationError) as ctx:
            adapter.verify_bundle_offline(self.pass_bundle, pubkey_path=None, require_signature=True)
        self.assertEqual(ctx.exception.code, "PUBKEY_REQUIRED")

        unsigned_summary = adapter.verify_bundle_offline(
            self.pass_bundle, pubkey_path=None, require_signature=False
        )
        self.assertEqual(unsigned_summary.verdict, "INTEGRITY_OK_UNSIGNED")
        self.assertFalse(unsigned_summary.signature_verified)
        payload = adapter.build_vanta_custom_resource_payload(unsigned_summary)
        self.assertFalse(payload["resources"][0]["customProperties"]["releaseApproved"])

    def test_qpb_zip_slip_blocked_and_unsigned_archive_supported(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            qpb_path = Path(tmp) / "release.qpb"
            with zipfile.ZipFile(qpb_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for item in self.pass_bundle.iterdir():
                    if item.is_file():
                        zf.write(item, arcname=item.name)

            verified = adapter.verify_bundle_offline(qpb_path, pubkey_path=None, require_signature=False)
            self.assertEqual(verified.verdict, "INTEGRITY_OK_UNSIGNED")
            self.assertFalse(verified.signature_verified)

            bad_qpb = Path(tmp) / "evil.qpb"
            with zipfile.ZipFile(bad_qpb, "w") as zf:
                zf.writestr("../escape.txt", "bad")
            with self.assertRaises(adapter.BundleVerificationError) as ctx:
                adapter.verify_bundle_offline(bad_qpb, pubkey_path=None, require_signature=False)
            self.assertEqual(ctx.exception.code, "ARCHIVE_PATH_UNSAFE")

    def test_https_scheme_enforced_for_vanta_urls(self) -> None:
        with self.assertRaises(adapter.VantaTransportError):
            adapter.fetch_vanta_access_token(
                client_id="cid",
                client_secret="csec",
                token_url="file:///etc/passwd",
            )
        with self.assertRaises(adapter.VantaTransportError):
            adapter.push_vanta_custom_resources(
                access_token="tok",
                custom_resource_id="cr-1",
                payload={"resources": []},
                api_base="http://api.vanta.com/v1",
            )

    def test_missing_cryptography_fails_closed_for_pubkey(self) -> None:
        import builtins
        from unittest import mock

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
