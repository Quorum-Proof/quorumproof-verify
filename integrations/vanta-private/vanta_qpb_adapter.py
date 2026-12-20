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
  1. Every bundle is verified offline in a single descriptor-pinned pass BEFORE any Vanta
     payload is constructed or transmitted; files are never reopened post-verification.
  2. Tampered, broken-chain, corrupted-archive, or invalid bundles raise
     `BundleVerificationError` (exit 3) and NEVER generate a Vanta resource record.
  3. Unsigned bundles are rejected by default (`require_signature=True`) and can never emit
     `releaseApproved: true`.
  4. Release reference and environment labels are strictly bound to authenticated evidence
     or an independently trusted release mapping before setting approval/compliance flags.
  5. Live and dry-run endpoints are restricted to allowlisted Vanta HTTPS origins and paths
     with redirects rejected and response bodies excluded from error logs.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

DEFAULT_TOKEN_URL = "https://api.vanta.com/oauth/token"
DEFAULT_API_BASE = "https://api.vanta.com/v1"
DEFAULT_OAUTH_SCOPE = "connectors.self:write-resource connectors.self:read-resource"
ALLOWED_VANTA_HOSTS = frozenset({"api.vanta.com"})
TOKEN_ENDPOINT_PATH = "/oauth/token"
API_BASE_PATH = "/v1"
MAX_QPB_ARCHIVE_BYTES = 32 * 1024 * 1024
CONTROL_FRAMEWORKS = ["PCAOB-AS-2201", "SOX-404-ITGC", "SOC2-CC8.1"]
CONTROL_IDS = [
    "PCAOB-AS-2201.50-REPERFORMANCE",
    "PCAOB-AS-2110.B4-DATA-CONVERSION",
    "SOX-404-ITGC-CHANGE-CONTROL",
    "SOC2-CC8.1-CHANGE-MANAGEMENT",
]
SUPPORTED_VERDICTS = frozenset(
    {"PASS_READY_FOR_RELEASE", "HOLD_REGRESSION_DETECTED", "INTEGRITY_OK_UNSIGNED"}
)
SUPPORTED_BUNDLE_VERDICTS = frozenset(
    {"PASS_READY_FOR_RELEASE", "HOLD_REGRESSION_DETECTED"}
)
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
DIAGNOSTIC_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


class BundleVerificationError(RuntimeError):
    """Raised when offline bundle verification or evidence binding fails closed."""

    def __init__(self, code: str, message: str, exit_code: int = 3) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message
        self.exit_code = exit_code


class VantaTransportError(RuntimeError):
    """Raised when Vanta OAuth or Custom Resource configuration or HTTP delivery fails."""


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
    authenticated_release_ref: str = ""
    authenticated_environment: str = ""


def _parse_single_verifier_json(raw_out: str) -> dict[str, Any]:
    """Parse exactly one complete JSON object from verifier output."""
    if not isinstance(raw_out, str) or not raw_out.strip():
        raise BundleVerificationError(
            "VERIFIER_OUTPUT_INVALID", "Verifier produced empty output"
        )
    try:
        parsed = json.loads(raw_out)
    except ValueError as exc:
        raise BundleVerificationError(
            "VERIFIER_OUTPUT_INVALID", "Verifier output is not a single valid JSON document"
        ) from exc
    if not isinstance(parsed, dict):
        raise BundleVerificationError(
            "VERIFIER_OUTPUT_INVALID", "Verifier output must be a JSON object"
        )
    return _validate_verifier_payload(parsed)


def _validate_verifier_payload(parsed: Mapping[str, Any]) -> dict[str, Any]:
    """Validate required fields and strict types on a verifier result payload."""
    verdict = parsed.get("verdict")
    bundle_verdict = parsed.get("bundle_verdict")
    sig_verified = parsed.get("signature_verified")
    manifest_sha256 = parsed.get("manifest_sha256")
    chain_head_sha256 = parsed.get("chain_head_sha256")
    files_verified = parsed.get("files_verified")

    if not isinstance(verdict, str) or verdict not in SUPPORTED_VERDICTS:
        raise BundleVerificationError(
            "VERIFIER_OUTPUT_INVALID", f"Unsupported or missing verdict: {verdict!r}"
        )
    if not isinstance(bundle_verdict, str) or bundle_verdict not in SUPPORTED_BUNDLE_VERDICTS:
        raise BundleVerificationError(
            "VERIFIER_OUTPUT_INVALID",
            f"Unsupported or missing bundle_verdict: {bundle_verdict!r}",
        )
    if type(sig_verified) is not bool:
        raise BundleVerificationError(
            "VERIFIER_OUTPUT_INVALID",
            f"signature_verified must be a literal JSON boolean, got {type(sig_verified).__name__}",
        )
    if not isinstance(manifest_sha256, str) or not SHA256_HEX_RE.fullmatch(manifest_sha256):
        raise BundleVerificationError(
            "VERIFIER_OUTPUT_INVALID", "manifest_sha256 must be a 64-char hex digest"
        )
    if not isinstance(chain_head_sha256, str) or not SHA256_HEX_RE.fullmatch(chain_head_sha256):
        raise BundleVerificationError(
            "VERIFIER_OUTPUT_INVALID", "chain_head_sha256 must be a 64-char hex digest"
        )
    if type(files_verified) is not int or files_verified <= 0:
        raise BundleVerificationError(
            "VERIFIER_OUTPUT_INVALID", "files_verified must be a positive integer"
        )
    if verdict == "PASS_READY_FOR_RELEASE" and sig_verified is not True:
        raise BundleVerificationError(
            "VERIFIER_OUTPUT_INVALID",
            "PASS_READY_FOR_RELEASE requires signature_verified == true",
        )
    if verdict == "INTEGRITY_OK_UNSIGNED" and sig_verified is not False:
        raise BundleVerificationError(
            "VERIFIER_OUTPUT_INVALID",
            "INTEGRITY_OK_UNSIGNED cannot have signature_verified == true",
        )
    return dict(parsed)


def _safe_extract_qpb_archive(archive_path: Path, dest_dir: Path) -> Path:
    from quorumproof_verify.crypto import fold_relpath

    if not archive_path.is_file() or archive_path.is_symlink():
        raise BundleVerificationError(
            "ARCHIVE_UNSAFE", f"Archive {archive_path} must be a regular file"
        )
    try:
        archive_size = archive_path.stat().st_size
    except OSError as exc:
        raise BundleVerificationError(
            "ARCHIVE_UNREADABLE", f"Cannot inspect archive {archive_path}: {exc}"
        ) from exc
    if archive_size > MAX_QPB_ARCHIVE_BYTES:
        raise BundleVerificationError(
            "ARCHIVE_TOO_LARGE", "Archive exceeds 32 MiB safety limit"
        )

    try:
        zf = zipfile.ZipFile(archive_path, "r")
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError) as exc:
        raise BundleVerificationError(
            "ARCHIVE_INVALID", f"Invalid .qpb zip archive: {exc}"
        ) from exc

    total_uncompressed = 0
    seen_targets: set[str] = set()
    seen_folded: set[str] = set()
    dest_resolved = dest_dir.resolve()
    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)

    try:
        with zf:
            for info in zf.infolist():
                name = info.filename
                if not name or name.endswith("/"):
                    continue
                if (
                    name.startswith("/")
                    or "\\" in name
                    or "\x00" in name
                    or any(part in ("", ".", "..") for part in name.split("/"))
                ):
                    raise BundleVerificationError(
                        "ARCHIVE_PATH_UNSAFE", f"Unsafe member path {name!r}"
                    )
                mode = (info.external_attr >> 16) & 0o170000
                if mode == 0o120000:
                    raise BundleVerificationError(
                        "ARCHIVE_SYMLINK_DISALLOWED",
                        f"Symlink member disallowed: {name!r}",
                    )
                if mode not in (0, 0o100000):
                    raise BundleVerificationError(
                        "ARCHIVE_UNSAFE_FILE_TYPE",
                        f"Non-regular archive member disallowed: {name!r}",
                    )
                if (
                    info.file_size > MAX_QPB_ARCHIVE_BYTES
                    or total_uncompressed + info.file_size > MAX_QPB_ARCHIVE_BYTES
                ):
                    raise BundleVerificationError(
                        "ARCHIVE_UNCOMPRESSED_TOO_LARGE",
                        "Uncompressed archive exceeds limit",
                    )

                normalized_rel = "/".join(name.split("/"))
                folded_rel = fold_relpath(normalized_rel)
                if normalized_rel in seen_targets or folded_rel in seen_folded:
                    raise BundleVerificationError(
                        "ARCHIVE_DUPLICATE_MEMBER",
                        f"Duplicate or colliding archive member disallowed: {name!r}",
                    )
                seen_targets.add(normalized_rel)
                seen_folded.add(folded_rel)

                target = (dest_resolved / normalized_rel).resolve()
                if dest_resolved not in target.parents:
                    raise BundleVerificationError(
                        "ARCHIVE_PATH_ESCAPE", f"Member escapes root: {name!r}"
                    )
                target.parent.mkdir(parents=True, exist_ok=True)
                try:
                    fd = os.open(target, open_flags, 0o600)
                except FileExistsError as exc:
                    raise BundleVerificationError(
                        "ARCHIVE_DUPLICATE_MEMBER",
                        f"Filesystem destination collision for archive member: {name!r}",
                    ) from exc
                with os.fdopen(fd, "wb") as dst, zf.open(info, "r") as src:
                    while chunk := src.read(65536):
                        total_uncompressed += len(chunk)
                        if total_uncompressed > MAX_QPB_ARCHIVE_BYTES:
                            raise BundleVerificationError(
                                "ARCHIVE_UNCOMPRESSED_TOO_LARGE",
                                "Uncompressed archive exceeds limit",
                            )
                        dst.write(chunk)
    except BundleVerificationError:
        raise
    except (
        zipfile.BadZipFile,
        zipfile.LargeZipFile,
        zlib.error,
        EOFError,
        RuntimeError,
        OSError,
    ) as exc:
        raise BundleVerificationError(
            "ARCHIVE_CORRUPTED", f"Corrupted or unreadable .qpb archive member: {exc}"
        ) from exc

    if (dest_resolved / "MANIFEST.sha256").is_file():
        return dest_resolved
    subdirs = [
        p
        for p in dest_resolved.iterdir()
        if p.is_dir() and (p / "MANIFEST.sha256").is_file()
    ]
    if len(subdirs) == 1:
        return subdirs[0]
    raise BundleVerificationError(
        "MANIFEST_NOT_FOUND",
        "Archive does not contain a root MANIFEST.sha256 bundle",
    )


def _extract_authenticated_str(evidence: Mapping[str, Any], *keys: str) -> str:
    for key in keys:
        val = evidence.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    input_ctx = evidence.get("input_context")
    if isinstance(input_ctx, Mapping):
        for key in keys:
            val = input_ctx.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return ""


def verify_bundle_offline(
    bundle_path: Path,
    *,
    pubkey_path: Path | None = None,
    allow_legacy_sig: bool = False,
    require_signature: bool = True,
) -> VerifiedBundleSummary:
    """Verify a bundle directory or .qpb archive strictly offline in a single pass."""
    from quorumproof_verify.cli import verify_bundle_snapshot
    from quorumproof_verify.crypto import CliError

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

        try:
            snapshot = verify_bundle_snapshot(
                target_dir,
                pubkey=pubkey_path,
                allow_legacy_sig=allow_legacy_sig,
            )
        except CliError as exc:
            raise BundleVerificationError(exc.code, str(exc), exit_code=3) from exc

        verified_payload = _validate_verifier_payload(snapshot.to_cli_result())
        signature_verified = verified_payload["signature_verified"] is True
        if require_signature and not signature_verified:
            raise BundleVerificationError(
                "UNSIGNED_BUNDLE_DISALLOWED",
                "Refusing to sync unsigned bundle while require_signature=True",
            )

        evidence = snapshot.evidence
        if not isinstance(evidence, Mapping):
            raise BundleVerificationError(
                "EVIDENCE_INVALID", "Verified snapshot did not contain an evidence object"
            )

        raw_llm_calls = evidence.get("llm_calls_in_verdict_path")
        if type(raw_llm_calls) is not int or raw_llm_calls < 0:
            raise BundleVerificationError(
                "LLM_CALL_COUNT_INVALID",
                "Verified evidence must explicitly record a nonnegative integer llm_calls_in_verdict_path",
            )

        checks = list(evidence.get("checks", []))
        matched_checks = snapshot.matched_count
        drift_checks = snapshot.drift_count
        total_checks = snapshot.total_checks
        if len(checks) != total_checks or matched_checks + drift_checks != total_checks:
            raise BundleVerificationError(
                "EVIDENCE_COUNT_MISMATCH",
                "Verified check count disagrees with evidence checks array",
            )

        failed_ids = tuple(
            str(item.get("invoice_or_order", ""))
            for item in checks
            if not bool(item.get("passed"))
        )
        net_delta = sum(int(item["delta_cents"]) for item in checks)
        abs_delta = sum(abs(int(item["delta_cents"])) for item in checks)

        auth_release_ref = _extract_authenticated_str(
            evidence, "release_ref", "commit_sha", "git_sha", "release_id"
        )
        auth_environment = _extract_authenticated_str(
            evidence, "environment", "target_environment", "execution_mode"
        )

        return VerifiedBundleSummary(
            verdict=str(verified_payload["verdict"]),
            bundle_verdict=str(verified_payload["bundle_verdict"]),
            signature_verified=signature_verified,
            manifest_sha256=snapshot.manifest_sha256,
            chain_head_sha256=snapshot.chain_head_sha256,
            source_snapshot_sha256=str(evidence.get("source_snapshot_sha256", "")),
            scenario=str(evidence.get("scenario", "quorumproof-release")),
            timestamp_utc=str(evidence.get("timestamp_utc", "")),
            total_checks=total_checks,
            matched_checks=matched_checks,
            drift_checks=drift_checks,
            llm_calls_in_verdict_path=raw_llm_calls,
            failed_record_ids=failed_ids,
            net_delta_cents=net_delta,
            abs_delta_cents=abs_delta,
            authenticated_release_ref=auth_release_ref,
            authenticated_environment=auth_environment,
        )
    finally:
        if temp_ctx is not None:
            temp_ctx.cleanup()


def _resolve_bound_release_and_environment(
    verified: VerifiedBundleSummary,
    *,
    release_ref: str,
    environment: str,
    trusted_release_map: Mapping[str, Mapping[str, Any]] | None,
) -> tuple[str, str]:
    """Bind release_ref and environment to authenticated evidence or trusted release map."""
    req_ref = release_ref.strip()
    req_env = environment.strip()

    if trusted_release_map is not None:
        if not req_ref:
            raise BundleVerificationError(
                "RELEASE_REF_REQUIRED",
                "release_ref is required when validating against trusted_release_map",
            )
        entry = trusted_release_map.get(req_ref)
        if not isinstance(entry, Mapping):
            raise BundleVerificationError(
                "RELEASE_REF_MISMATCH",
                f"release_ref {req_ref!r} is not present in trusted_release_map",
            )
        anchor_fields = {
            "manifest_sha256": verified.manifest_sha256,
            "chain_head_sha256": verified.chain_head_sha256,
            "source_snapshot_sha256": verified.source_snapshot_sha256,
        }
        matched_anchors = 0
        for field_name, actual_val in anchor_fields.items():
            if field_name in entry and entry[field_name] is not None:
                expected_val = entry[field_name]
                if not isinstance(expected_val, str) or not expected_val.strip():
                    raise BundleVerificationError(
                        "RELEASE_MAP_INVALID",
                        f"Trusted release map entry for {req_ref!r} has invalid {field_name}",
                    )
                if expected_val.strip() != actual_val:
                    raise BundleVerificationError(
                        "RELEASE_REF_MISMATCH",
                        f"Bundle {field_name} does not match trusted release map for {req_ref!r}",
                    )
                matched_anchors += 1
        if matched_anchors == 0:
            raise BundleVerificationError(
                "RELEASE_MAP_INVALID",
                f"Trusted release map entry for {req_ref!r} must pin at least one SHA-256 digest",
            )
        mapped_env = entry.get("environment")
        if mapped_env is not None:
            if not isinstance(mapped_env, str) or not mapped_env.strip():
                raise BundleVerificationError(
                    "RELEASE_MAP_INVALID",
                    f"Trusted release map entry for {req_ref!r} has invalid environment",
                )
            bound_env = mapped_env.strip()
            if req_env and req_env != bound_env:
                raise BundleVerificationError(
                    "ENVIRONMENT_MISMATCH",
                    f"Requested environment {req_env!r} differs from trusted release map environment {bound_env!r}",
                )
            return req_ref, bound_env
        bound_env = verified.authenticated_environment
        if not bound_env:
            raise BundleVerificationError(
                "ENVIRONMENT_UNBOUND",
                "Verified evidence lacks an authenticated environment label",
            )
        if req_env and req_env != bound_env:
            raise BundleVerificationError(
                "ENVIRONMENT_MISMATCH",
                f"Requested environment {req_env!r} differs from authenticated evidence environment {bound_env!r}",
            )
        return req_ref, bound_env

    # No external release map: strictly bind against authenticated evidence anchors.
    if verified.authenticated_release_ref:
        allowed_refs = {verified.authenticated_release_ref}
        default_ref = verified.authenticated_release_ref
    else:
        allowed_refs = {
            anchor
            for anchor in (
                verified.source_snapshot_sha256,
                verified.chain_head_sha256,
                verified.manifest_sha256,
            )
            if anchor
        }
        default_ref = (
            verified.source_snapshot_sha256
            or verified.chain_head_sha256
            or verified.manifest_sha256
        )

    if req_ref:
        if req_ref not in allowed_refs:
            raise BundleVerificationError(
                "RELEASE_REF_MISMATCH",
                f"Caller release_ref {req_ref!r} is not bound to authenticated bundle evidence",
            )
        resolved_ref = req_ref
    else:
        if not default_ref:
            raise BundleVerificationError(
                "RELEASE_REF_UNBOUND",
                "Verified bundle has no authenticated release reference or cryptographic anchor",
            )
        resolved_ref = default_ref

    bound_env = verified.authenticated_environment
    if not bound_env:
        raise BundleVerificationError(
            "ENVIRONMENT_UNBOUND",
            "Verified evidence lacks an authenticated environment or execution_mode label",
        )
    if req_env and req_env != bound_env:
        raise BundleVerificationError(
            "ENVIRONMENT_MISMATCH",
            f"Caller environment {req_env!r} differs from authenticated evidence environment {bound_env!r}",
        )
    return resolved_ref, bound_env


def build_vanta_custom_resource_payload(
    verified: VerifiedBundleSummary,
    *,
    environment: str = "",
    external_url: str = "https://quorumproof.com/tools/offline-evidence-bundle-verifier/",
    release_ref: str = "",
    trusted_release_map: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Map a verified QuorumProof bundle summary into Vanta Custom Resource PUT schema."""
    if (
        type(verified.llm_calls_in_verdict_path) is not int
        or verified.llm_calls_in_verdict_path < 0
    ):
        raise BundleVerificationError(
            "LLM_CALL_COUNT_INVALID",
            "llm_calls_in_verdict_path must be a nonnegative integer",
        )

    resolved_release_ref, resolved_environment = _resolve_bound_release_and_environment(
        verified,
        release_ref=release_ref,
        environment=environment,
        trusted_release_map=trusted_release_map,
    )

    zero_llm_calls = verified.llm_calls_in_verdict_path == 0
    release_approved = (
        verified.verdict == "PASS_READY_FOR_RELEASE"
        and verified.signature_verified is True
        and verified.drift_checks == 0
        and zero_llm_calls
    )
    pcaob_compliant = release_approved and zero_llm_calls
    sox_compliant = release_approved and zero_llm_calls
    soc2_compliant = release_approved and zero_llm_calls

    short_head = (
        verified.chain_head_sha256[:16]
        if verified.chain_head_sha256
        else verified.manifest_sha256[:16]
    )
    unique_id = f"qpb:{verified.scenario}:{short_head}"
    display_name = (
        f"QuorumProof Release Gate ({verified.scenario} @ {resolved_release_ref[:16]}) "
        f"[{verified.verdict}]"
    )

    resource = {
        "uniqueId": unique_id,
        "displayName": display_name,
        "externalUrl": external_url,
        "customProperties": {
            "verdict": verified.verdict,
            "releaseApproved": release_approved,
            "signatureVerified": verified.signature_verified is True,
            "bundleManifestSha256": verified.manifest_sha256,
            "chainHeadSha256": verified.chain_head_sha256,
            "sourceSnapshotSha256": verified.source_snapshot_sha256,
            "scenario": verified.scenario,
            "environment": resolved_environment,
            "releaseRef": resolved_release_ref,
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
            "pcaobAs2201Compliant": pcaob_compliant,
            "sox404ItgcCompliant": sox_compliant,
            "soc2Cc81Compliant": soc2_compliant,
        },
    }
    return {"resources": [resource]}


HttpTransport = Callable[[urllib.request.Request, float], tuple[int, bytes]]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed redirect handler that prevents credentials/evidence from leaving Vanta."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> None:
        endpoint_label = _sanitize_endpoint_for_log(req.full_url)
        raise VantaTransportError(
            f"Rejected unexpected HTTP {code} redirect from {endpoint_label}"
        )


def _sanitize_endpoint_for_log(url: str) -> str:
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname or "<invalid-host>"
    path = parsed.path or "/"
    if path.startswith(f"{API_BASE_PATH}/resources/custom-resources/"):
        path = f"{API_BASE_PATH}/resources/custom-resources/<redacted>"
    return f"{parsed.scheme or 'unknown'}://{host}{path}"


def _extract_allowlisted_diagnostic_id(headers: Any) -> str:
    if headers is None:
        return "none"
    for header_name in ("X-Request-Id", "X-Correlation-Id", "Vanta-Request-Id"):
        raw = headers.get(header_name)
        if isinstance(raw, str):
            candidate = raw.strip()
            if DIAGNOSTIC_ID_RE.fullmatch(candidate):
                return candidate
    return "none"


def _validate_vanta_url(url: str, *, label: str, expected_path: str) -> str:
    if not isinstance(url, str) or not url.strip():
        raise VantaTransportError(f"{label} must be a trusted Vanta https:// URL")
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme != "https":
        raise VantaTransportError(f"{label} must use https://")
    if parsed.username is not None or parsed.password is not None:
        raise VantaTransportError(f"{label} must not contain credentials/userinfo")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_VANTA_HOSTS:
        raise VantaTransportError(
            f"{label} host {host!r} is not in allowlisted Vanta API hosts"
        )
    if parsed.port not in (None, 443):
        raise VantaTransportError(f"{label} must use standard HTTPS port 443")
    if parsed.query or parsed.fragment:
        raise VantaTransportError(f"{label} must not contain query or fragment components")
    norm_path = parsed.path.rstrip("/") or "/"
    if norm_path != expected_path:
        raise VantaTransportError(
            f"{label} path must be exactly {expected_path!r}"
        )
    return f"https://{host}{expected_path}"


def resolve_vanta_endpoints(
    *,
    token_url: str = DEFAULT_TOKEN_URL,
    api_base: str = DEFAULT_API_BASE,
    custom_resource_id: str,
) -> tuple[str, str, str]:
    """Validate and resolve canonical Vanta OAuth and Custom Resource URLs."""
    if not isinstance(custom_resource_id, str) or not custom_resource_id.strip():
        raise VantaTransportError("VANTA_CUSTOM_RESOURCE_ID is required.")
    clean_token_url = _validate_vanta_url(
        token_url, label="token_url", expected_path=TOKEN_ENDPOINT_PATH
    )
    clean_api_base = _validate_vanta_url(
        api_base, label="api_base", expected_path=API_BASE_PATH
    )
    encoded_id = urllib.parse.quote(custom_resource_id.strip(), safe="")
    resource_endpoint = f"{clean_api_base}/resources/custom-resources/{encoded_id}"
    return clean_token_url, clean_api_base, resource_endpoint


def _build_restricted_opener() -> urllib.request.OpenerDirector:
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.HTTPSHandler())
    opener.add_handler(_NoRedirectHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    return opener


def _default_urlopen_transport(
    req: urllib.request.Request, timeout: float
) -> tuple[int, bytes]:
    endpoint_label = _sanitize_endpoint_for_log(req.full_url)
    parsed = urllib.parse.urlparse(req.full_url)
    host = (parsed.hostname or "").lower()
    if (
        parsed.scheme != "https"
        or host not in ALLOWED_VANTA_HOSTS
        or parsed.port not in (None, 443)
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
    ):
        raise VantaTransportError(
            f"Refusing to contact untrusted destination {endpoint_label}"
        )

    opener = _build_restricted_opener()
    try:
        with opener.open(req, timeout=timeout) as resp:
            status = int(resp.status)
            if 300 <= status < 400:
                raise VantaTransportError(
                    f"Rejected unexpected HTTP {status} redirect from {endpoint_label}"
                )
            return status, resp.read()
    except VantaTransportError:
        raise
    except urllib.error.HTTPError as exc:
        diag_id = _extract_allowlisted_diagnostic_id(exc.headers)
        raise VantaTransportError(
            f"HTTP {exc.code} from {endpoint_label} (request_id={diag_id})"
        ) from exc
    except urllib.error.URLError as exc:
        raise VantaTransportError(
            f"Network error contacting {endpoint_label}"
        ) from exc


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
        raise VantaTransportError(
            "VANTA_CLIENT_ID and VANTA_CLIENT_SECRET are required for live OAuth exchange."
        )
    validated_token_url = _validate_vanta_url(
        token_url, label="token_url", expected_path=TOKEN_ENDPOINT_PATH
    )
    form_body = urllib.parse.urlencode(
        {
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
            "scope": scope,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        validated_token_url,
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
        raise VantaTransportError(
            f"HTTP {status} from {_sanitize_endpoint_for_log(validated_token_url)}"
        )
    try:
        token_obj = json.loads(raw.decode("utf-8"))
    except ValueError as exc:
        raise VantaTransportError("Token endpoint returned non-JSON response") from exc
    if not isinstance(token_obj, dict) or not isinstance(token_obj.get("access_token"), str) or not token_obj["access_token"]:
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
    _, _, url = resolve_vanta_endpoints(
        token_url=DEFAULT_TOKEN_URL,
        api_base=api_base,
        custom_resource_id=custom_resource_id,
    )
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
        raise VantaTransportError(
            f"HTTP {status} from {_sanitize_endpoint_for_log(url)}"
        )
    try:
        parsed_resp = json.loads(raw.decode("utf-8")) if raw.strip() else {}
    except ValueError as exc:
        raise VantaTransportError("Custom resource endpoint returned non-JSON response") from exc
    return {
        "http_status": status,
        "endpoint": _sanitize_endpoint_for_log(url),
        "response": parsed_resp,
    }


def _load_trusted_release_map(path: Path | None) -> Mapping[str, Mapping[str, Any]] | None:
    if path is None:
        return None
    try:
        raw = path.read_text(encoding="utf-8")
        doc = json.loads(raw)
    except (OSError, ValueError) as exc:
        raise BundleVerificationError(
            "RELEASE_MAP_INVALID", f"Unable to load trusted release map: {exc}"
        ) from exc
    if not isinstance(doc, dict):
        raise BundleVerificationError(
            "RELEASE_MAP_INVALID", "Trusted release map JSON root must be an object"
        )
    return doc


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verify a QuorumProof .qpb or bundle directory offline and emit or sync a "
            "Vanta Private Integration Custom Resource payload (PCAOB AS 2201 / SOX 404 / SOC 2 CC8.1)."
        )
    )
    parser.add_argument(
        "--bundle",
        required=True,
        type=Path,
        help="Path to evidence bundle directory or .qpb archive.",
    )
    parser.add_argument(
        "--pubkey", type=Path, default=None, help="Path to trusted Ed25519 public key PEM."
    )
    parser.add_argument(
        "--allow-legacy-sig",
        action="store_true",
        help="Accept legacy raw MANIFEST.sha256.sig.",
    )
    parser.add_argument(
        "--allow-unsigned",
        action="store_true",
        help="Allow unsigned bundles (never sets releaseApproved=true).",
    )
    parser.add_argument(
        "--environment",
        default="",
        help="Expected environment label (must match authenticated evidence or --release-map).",
    )
    parser.add_argument(
        "--release-ref",
        default="",
        help="Expected release identifier (must match authenticated evidence or --release-map).",
    )
    parser.add_argument(
        "--release-map",
        type=Path,
        default=None,
        help="Optional JSON file mapping release_ref to pinned bundle SHA-256 digests and environment.",
    )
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
    mode.add_argument(
        "--dry-run",
        action="store_true",
        default=True,
        help="Verify and print payload without network calls (default).",
    )
    mode.add_argument(
        "--live",
        action="store_true",
        help="Authenticate via Vanta Private Integration OAuth and PUT payload.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        release_map = _load_trusted_release_map(
            args.release_map.expanduser() if args.release_map else None
        )
        verified = verify_bundle_offline(
            args.bundle.expanduser(),
            pubkey_path=args.pubkey.expanduser() if args.pubkey else None,
            allow_legacy_sig=args.allow_legacy_sig,
            require_signature=not args.allow_unsigned,
        )
        payload = build_vanta_custom_resource_payload(
            verified,
            environment=args.environment,
            external_url=args.external_url,
            release_ref=args.release_ref,
            trusted_release_map=release_map,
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

    token_url_cfg = os.environ.get("VANTA_TOKEN_URL", DEFAULT_TOKEN_URL)
    api_base_cfg = os.environ.get("VANTA_API_BASE", DEFAULT_API_BASE)
    scope_cfg = os.environ.get("VANTA_OAUTH_SCOPE", DEFAULT_OAUTH_SCOPE)

    try:
        resolved_token_url, resolved_api_base, resolved_endpoint = (
            resolve_vanta_endpoints(
                token_url=token_url_cfg,
                api_base=api_base_cfg,
                custom_resource_id=args.custom_resource_id,
            )
        )
    except VantaTransportError as exc:
        print(json.dumps({"status": "vanta_config_error", "message": str(exc)}, indent=2))
        return 4

    if not args.live:
        print(
            json.dumps(
                {
                    "mode": "dry_run",
                    "vanta_integration_type": "private_integration_client_credentials",
                    "oauth_token_url": resolved_token_url,
                    "oauth_scope": scope_cfg,
                    "target_method": "PUT",
                    "target_endpoint": resolved_endpoint,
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
            scope=scope_cfg,
            token_url=resolved_token_url,
        )
        sync_result = push_vanta_custom_resources(
            access_token=str(token_data["access_token"]),
            custom_resource_id=args.custom_resource_id,
            payload=payload,
            api_base=resolved_api_base,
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
