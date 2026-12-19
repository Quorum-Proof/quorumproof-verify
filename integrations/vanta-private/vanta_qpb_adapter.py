#!/usr/bin/env python3
"""Pure-stdlib Vanta Private Integration adapter for QuorumProof .qpb evidence bundles.

Architectural rationale (Vanta platform constraint):
  Vanta restricts Custom Resources and Custom Tests exclusively to Private Integrations.
  Public Vanta marketplace integrations cannot register or push Custom Resources.
  This single-tenant adapter uses Vanta's Private Integration OAuth 2.0 `client_credentials`
  flow (`POST https://api.vanta.com/oauth/token`) and syncs offline-verified QuorumProof
  release evidence into `PUT https://api.vanta.com/v1/resources/custom-resources/{id}` so
  Vanta Custom Tests can evaluate PCAOB AS 2201, SOX 404 ITGC, and SOC 2 CC8.1 controls.

Fail-closed invariants:
  1. Every bundle is verified offline via `quorumproof-verify bundle --strict --json` BEFORE
     any Vanta payload is constructed or transmitted.
  2. Tampered, broken-chain, or invalid bundles raise `BundleVerificationError` (exit 3)
     and NEVER generate a Vanta resource record.
  3. Unsigned bundles are rejected by default (`require_signature=True`) and can never emit
     `releaseApproved: true`.
  4. Authentic signed HOLD bundles emit `releaseApproved: false` with exact discrepancy counts
     and failed record IDs so Vanta Custom Tests flag the change as non-compliant until fixed.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

DEFAULT_TOKEN_URL = "https://api.vanta.com/oauth/token"
DEFAULT_API_BASE = "https://api.vanta.com/v1"
DEFAULT_OAUTH_SCOPE = "connectors.self:write-resource connectors.self:read-resource"
MAX_QPB_ARCHIVE_BYTES = 32 * 1024 * 1024
CONTROL_FRAMEWORKS = ["PCAOB-AS-2201", "SOX-404-ITGC", "SOC2-CC8.1"]
CONTROL_IDS = [
    "PCAOB-AS-2201.50-REPERFORMANCE",
    "PCAOB-AS-2110.B4-DATA-CONVERSION",
    "SOX-404-ITGC-CHANGE-CONTROL",
    "SOC2-CC8.1-CHANGE-MANAGEMENT",
]


class BundleVerificationError(RuntimeError):
    """Raised when offline bundle verification fails closed."""

    def __init__(self, code: str, message: str, exit_code: int = 3) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.exit_code = exit_code


class VantaTransportError(RuntimeError):
    """Raised when Vanta OAuth or Custom Resource HTTP delivery fails."""


@dataclass(frozen=True)
class VerifiedBundleSummary:
    verdict: str
    bundle_verdict: str
    signature_verified: bool
    manifest_sha256: str
    chain_head_sha256: str
    source_snapshot_sha256: str
    scenario: str
    timestamp_utc: str
    total_checks: int
    matched_checks: int
    drift_checks: int
    llm_calls_in_verdict_path: int
    failed_record_ids: tuple[str, ...]
    net_delta_cents: int
    abs_delta_cents: int


def _safe_extract_qpb_archive(archive_path: Path, dest_dir: Path) -> Path:
    if not archive_path.is_file() or archive_path.is_symlink():
        raise BundleVerificationError("ARCHIVE_UNSAFE", f"Archive {archive_path} must be a regular file")
    if archive_path.stat().st_size > MAX_QPB_ARCHIVE_BYTES:
        raise BundleVerificationError("ARCHIVE_TOO_LARGE", "Archive exceeds 32 MiB safety limit")
    try:
        zf = zipfile.ZipFile(archive_path, "r")
    except zipfile.BadZipFile as exc:
        raise BundleVerificationError("ARCHIVE_INVALID", f"Invalid .qpb zip archive: {exc}") from exc

    total_uncompressed = 0
    with zf:
        for info in zf.infolist():
            name = info.filename
            if not name or name.endswith("/"):
                continue
            if name.startswith("/") or "\\" in name or any(part in ("", ".", "..") for part in name.split("/")):
                raise BundleVerificationError("ARCHIVE_PATH_UNSAFE", f"Unsafe member path {name!r}")
            # Reject symlinks and non-regular file modes stored in zip external_attr
            mode = (info.external_attr >> 16) & 0o170000
            if mode == 0o120000:
                raise BundleVerificationError("ARCHIVE_SYMLINK_DISALLOWED", f"Symlink member disallowed: {name!r}")
            if mode not in (0, 0o100000):
                raise BundleVerificationError("ARCHIVE_UNSAFE_FILE_TYPE", f"Non-regular archive member disallowed: {name!r}")
            if info.file_size > MAX_QPB_ARCHIVE_BYTES or total_uncompressed + info.file_size > MAX_QPB_ARCHIVE_BYTES:
                raise BundleVerificationError("ARCHIVE_UNCOMPRESSED_TOO_LARGE", "Uncompressed archive exceeds limit")
            target = (dest_dir / name).resolve()
            if dest_dir.resolve() not in target.parents:
                raise BundleVerificationError("ARCHIVE_PATH_ESCAPE", f"Member escapes root: {name!r}")
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, target.open("wb") as dst:
                while chunk := src.read(65536):
                    total_uncompressed += len(chunk)
                    if total_uncompressed > MAX_QPB_ARCHIVE_BYTES:
                        raise BundleVerificationError(
                            "ARCHIVE_UNCOMPRESSED_TOO_LARGE", "Uncompressed archive exceeds limit"
                        )
                    dst.write(chunk)

    if (dest_dir / "MANIFEST.sha256").is_file():
        return dest_dir
    subdirs = [p for p in dest_dir.iterdir() if p.is_dir() and (p / "MANIFEST.sha256").is_file()]
    if len(subdirs) == 1:
        return subdirs[0]
    raise BundleVerificationError("MANIFEST_NOT_FOUND", "Archive does not contain a root MANIFEST.sha256 bundle")


def verify_bundle_offline(
    bundle_path: Path,
    *,
    pubkey_path: Path | None = None,
    allow_legacy_sig: bool = False,
    require_signature: bool = True,
) -> VerifiedBundleSummary:
    """Verify a bundle directory or .qpb archive strictly offline before Vanta sync."""
    from quorumproof_verify.cli import main as qp_main
    from quorumproof_verify.crypto import (
        EVIDENCE,
        MANIFEST,
        open_dir_nofollow,
        required_file,
        sha256_bytes,
    )

    if require_signature and pubkey_path is None:
        raise BundleVerificationError(
            "PUBKEY_REQUIRED",
            "Trusted Ed25519 --pubkey is required unless --allow-unsigned is explicitly set.",
        )

    temp_ctx = tempfile.TemporaryDirectory() if bundle_path.is_file() else None
    try:
        target_dir = (
            _safe_extract_qpb_archive(bundle_path, Path(temp_ctx.name))
            if temp_ctx is not None
            else bundle_path
        )

        cli_args = ["bundle", str(target_dir), "--strict", "--json"]
        if pubkey_path is not None:
            cli_args.extend(["--pubkey", str(pubkey_path)])
        if allow_legacy_sig:
            cli_args.append("--allow-legacy-sig")

        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with redirect_stdout(out_buf), redirect_stderr(err_buf):
            exit_code = qp_main(cli_args)

        raw_out = out_buf.getvalue().strip()
        parsed: dict[str, Any] = json.loads(raw_out.splitlines()[-1]) if raw_out else {}
        if exit_code != 0:
            raise BundleVerificationError(
                str(parsed.get("error") or "BUNDLE_VERIFICATION_FAILED"),
                str(parsed.get("message") or f"quorumproof-verify exited with {exit_code}"),
                exit_code=exit_code,
            )

        signature_verified = bool(parsed.get("signature_verified", False))
        if require_signature and not signature_verified:
            raise BundleVerificationError(
                "UNSIGNED_BUNDLE_DISALLOWED",
                "Refusing to sync unsigned bundle while require_signature=True",
            )

        root_fd = open_dir_nofollow(target_dir)
        try:
            manifest_bytes = required_file(root_fd, MANIFEST, 4 * 1024 * 1024)
            evidence_bytes = required_file(root_fd, EVIDENCE, 64 * 1024 * 1024)
        finally:
            os.close(root_fd)

        manifest_sha256 = sha256_bytes(manifest_bytes)
        evidence = json.loads(evidence_bytes.decode("utf-8"))
        checks = list(evidence.get("checks", []))
        summary = evidence.get("summary", {})
        matched_checks = int(summary.get("passed", 0))
        total_checks = int(summary.get("total_checks", len(checks)))
        drift_checks = int(summary.get("failed", total_checks - matched_checks))

        failed_ids = tuple(
            str(item.get("invoice_or_order", ""))
            for item in checks
            if not bool(item.get("passed"))
        )
        net_delta = sum(int(item.get("delta_cents", 0)) for item in checks)
        abs_delta = sum(abs(int(item.get("delta_cents", 0))) for item in checks)

        return VerifiedBundleSummary(
            verdict=str(parsed.get("verdict", "")),
            bundle_verdict=str(parsed.get("bundle_verdict", "")),
            signature_verified=signature_verified,
            manifest_sha256=manifest_sha256,
            chain_head_sha256=str(evidence.get("chain_head_sha256", "")),
            source_snapshot_sha256=str(evidence.get("source_snapshot_sha256", "")),
            scenario=str(evidence.get("scenario", "quorumproof-release")),
            timestamp_utc=str(evidence.get("timestamp_utc", "")),
            total_checks=total_checks,
            matched_checks=matched_checks,
            drift_checks=drift_checks,
            llm_calls_in_verdict_path=int(evidence.get("llm_calls_in_verdict_path", 0)),
            failed_record_ids=failed_ids,
            net_delta_cents=net_delta,
            abs_delta_cents=abs_delta,
        )
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()


def build_vanta_custom_resource_payload(
    verified: VerifiedBundleSummary,
    *,
    environment: str = "production-release-gate",
    external_url: str = "https://quorumproof.com/tools/offline-evidence-bundle-verifier/",
    release_ref: str = "",
) -> dict[str, Any]:
    """Map a verified QuorumProof bundle summary into Vanta Custom Resource PUT schema."""
    release_approved = (
        verified.verdict == "PASS_READY_FOR_RELEASE"
        and verified.signature_verified is True
        and verified.drift_checks == 0
    )
    short_head = verified.chain_head_sha256[:16] if verified.chain_head_sha256 else verified.manifest_sha256[:16]
    unique_id = f"qpb:{verified.scenario}:{short_head}"
    display_name = (
        f"QuorumProof Release Gate ({verified.scenario}) [{verified.verdict}]"
        if not release_ref
        else f"QuorumProof Release Gate ({verified.scenario} @ {release_ref}) [{verified.verdict}]"
    )

    resource = {
        "uniqueId": unique_id,
        "displayName": display_name,
        "externalUrl": external_url,
        "customProperties": {
            "verdict": verified.verdict,
            "releaseApproved": release_approved,
            "signatureVerified": verified.signature_verified,
            "bundleManifestSha256": verified.manifest_sha256,
            "chainHeadSha256": verified.chain_head_sha256,
            "sourceSnapshotSha256": verified.source_snapshot_sha256,
            "scenario": verified.scenario,
            "environment": environment,
            "releaseRef": release_ref or short_head,
            "evaluatedAtUtc": verified.timestamp_utc,
            "totalChecks": verified.total_checks,
            "matchedChecks": verified.matched_checks,
            "driftChecks": verified.drift_checks,
            "netDeltaCents": verified.net_delta_cents,
            "absDeltaCents": verified.abs_delta_cents,
            "failedRecordIds": list(verified.failed_record_ids),
            "llmCallsInVerdictPath": verified.llm_calls_in_verdict_path,
            "controlFrameworks": list(CONTROL_FRAMEWORKS),
            "mappedControls": list(CONTROL_IDS),
            "pcaobAs2201Compliant": release_approved,
            "sox404ItgcCompliant": release_approved,
            "soc2Cc81Compliant": release_approved,
        },
    }
    return {"resources": [resource]}


HttpTransport = Callable[[urllib.request.Request, float], tuple[int, bytes]]


def _default_urlopen_transport(req: urllib.request.Request, timeout: float) -> tuple[int, bytes]:
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), resp.read()
    except urllib.error.HTTPError as exc:
        body = exc.read()
        raise VantaTransportError(f"HTTP {exc.code} from {req.full_url}: {body.decode('utf-8', 'replace')[:400]}") from exc
    except urllib.error.URLError as exc:
        raise VantaTransportError(f"Network error contacting {req.full_url}: {exc.reason}") from exc


def _require_https_url(url: str, label: str) -> str:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise VantaTransportError(f"{label} must be an https:// URL with a host")
    return url


def fetch_vanta_access_token(
    *,
    client_id: str,
    client_secret: str,
    scope: str = DEFAULT_OAUTH_SCOPE,
    token_url: str = DEFAULT_TOKEN_URL,
    timeout: float = 15.0,
    transport: HttpTransport = _default_urlopen_transport,
) -> dict[str, Any]:
    """Exchange Vanta Private Integration client_credentials for a Bearer access token."""
    if not client_id or not client_secret:
        raise VantaTransportError("VANTA_CLIENT_ID and VANTA_CLIENT_SECRET are required for live OAuth exchange.")
    _require_https_url(token_url, "token_url")
    form_body = urllib.parse.urlencode(
        {
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
            "scope": scope,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        token_url,
        data=form_body,
        method="POST",
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Accept": "application/json",
            "User-Agent": "quorumproof-vanta-private-adapter/1.0",
        },
    )
    status, raw = transport(req, timeout)
    if status < 200 or status >= 300:
        raise VantaTransportError(f"Token endpoint returned HTTP {status}")
    token_obj = json.loads(raw.decode("utf-8"))
    if not isinstance(token_obj, dict) or not token_obj.get("access_token"):
        raise VantaTransportError("Token response missing access_token")
    return token_obj


def push_vanta_custom_resources(
    *,
    access_token: str,
    custom_resource_id: str,
    payload: dict[str, Any],
    api_base: str = DEFAULT_API_BASE,
    timeout: float = 15.0,
    transport: HttpTransport = _default_urlopen_transport,
) -> dict[str, Any]:
    """Sync verified QuorumProof Custom Resources to Vanta Private Integration API."""
    if not custom_resource_id.strip():
        raise VantaTransportError("VANTA_CUSTOM_RESOURCE_ID is required.")
    _require_https_url(api_base, "api_base")
    encoded_id = urllib.parse.quote(custom_resource_id.strip(), safe="")
    url = f"{api_base.rstrip('/')}/resources/custom-resources/{encoded_id}"
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="PUT",
        headers={
            "Authorization": f"Bearer {access_token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "quorumproof-vanta-private-adapter/1.0",
        },
    )
    status, raw = transport(req, timeout)
    if status < 200 or status >= 300:
        raise VantaTransportError(f"Custom resource sync returned HTTP {status}")
    return {
        "http_status": status,
        "endpoint": url,
        "response": json.loads(raw.decode("utf-8")) if raw.strip() else {},
    }


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verify a QuorumProof .qpb or bundle directory offline and emit or sync a "
            "Vanta Private Integration Custom Resource payload (PCAOB AS 2201 / SOX 404 / SOC 2 CC8.1)."
        )
    )
    parser.add_argument("--bundle", required=True, type=Path, help="Path to evidence bundle directory or .qpb archive.")
    parser.add_argument("--pubkey", type=Path, default=None, help="Path to trusted Ed25519 public key PEM.")
    parser.add_argument("--allow-legacy-sig", action="store_true", help="Accept legacy raw MANIFEST.sha256.sig.")
    parser.add_argument(
        "--allow-unsigned",
        action="store_true",
        help="Allow unsigned bundles (never sets releaseApproved=true).",
    )
    parser.add_argument("--environment", default="production-release-gate", help="Deployment environment label.")
    parser.add_argument("--release-ref", default="", help="Git commit SHA, change ticket, or release identifier.")
    parser.add_argument(
        "--external-url",
        default="https://quorumproof.com/tools/offline-evidence-bundle-verifier/",
        help="Reference URL stored on the Vanta Custom Resource.",
    )
    parser.add_argument(
        "--custom-resource-id",
        default=os.environ.get("VANTA_CUSTOM_RESOURCE_ID", "qp-release-evidence-bundle"),
        help="Vanta Private Integration Custom Resource ID.",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", default=True, help="Verify and print payload without network calls (default).")
    mode.add_argument("--live", action="store_true", help="Authenticate via Vanta Private Integration OAuth and PUT payload.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        verified = verify_bundle_offline(
            args.bundle.expanduser(),
            pubkey_path=args.pubkey.expanduser() if args.pubkey else None,
            allow_legacy_sig=args.allow_legacy_sig,
            require_signature=not args.allow_unsigned,
        )
    except BundleVerificationError as exc:
        print(
            json.dumps(
                {
                    "status": "rejected_fail_closed",
                    "error": exc.code,
                    "message": exc.message,
                    "vanta_sync_attempted": False,
                },
                indent=2,
            )
        )
        return exc.exit_code

    payload = build_vanta_custom_resource_payload(
        verified,
        environment=args.environment,
        external_url=args.external_url,
        release_ref=args.release_ref,
    )
    endpoint = f"{DEFAULT_API_BASE}/resources/custom-resources/{urllib.parse.quote(args.custom_resource_id, safe='')}"

    if not args.live:
        print(
            json.dumps(
                {
                    "mode": "dry_run",
                    "vanta_integration_type": "private_integration_client_credentials",
                    "oauth_token_url": DEFAULT_TOKEN_URL,
                    "oauth_scope": DEFAULT_OAUTH_SCOPE,
                    "target_method": "PUT",
                    "target_endpoint": endpoint,
                    "payload": payload,
                },
                indent=2,
            )
        )
        return 0

    try:
        token_data = fetch_vanta_access_token(
            client_id=os.environ.get("VANTA_CLIENT_ID", ""),
            client_secret=os.environ.get("VANTA_CLIENT_SECRET", ""),
            scope=os.environ.get("VANTA_OAUTH_SCOPE", DEFAULT_OAUTH_SCOPE),
            token_url=os.environ.get("VANTA_TOKEN_URL", DEFAULT_TOKEN_URL),
        )
        sync_result = push_vanta_custom_resources(
            access_token=str(token_data["access_token"]),
            custom_resource_id=args.custom_resource_id,
            payload=payload,
            api_base=os.environ.get("VANTA_API_BASE", DEFAULT_API_BASE),
        )
    except VantaTransportError as exc:
        print(json.dumps({"status": "vanta_sync_error", "message": str(exc)}, indent=2))
        return 4

    print(
        json.dumps(
            {
                "mode": "live",
                "status": "synced",
                "http_status": sync_result["http_status"],
                "endpoint": sync_result["endpoint"],
                "uniqueId": payload["resources"][0]["uniqueId"],
                "verdict": verified.verdict,
                "releaseApproved": payload["resources"][0]["customProperties"]["releaseApproved"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
