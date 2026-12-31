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
     or an independently trusted release mapping before setting release approval.
     Framework mappings identify review scope only. Controls remain unassessed.
  5. Live and dry-run endpoints are restricted to allowlisted Vanta HTTPS origins and paths
     with redirects rejected and response bodies excluded from error logs.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import http.client
import io
import json
import os
import re
import stat
import struct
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
MAX_QPB_ARCHIVE_MEMBERS = 1024
MAX_QPB_ARCHIVE_PATH_DEPTH = 16
ALLOWED_QPB_COMPRESS_TYPES = frozenset({zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED})
MAX_VANTA_RESPONSE_BYTES = 1024 * 1024
MAX_VANTA_TOKEN_CHARS = 16384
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
RESOURCE_ID_RE = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]*")
DIAGNOSTIC_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
BEARER_TOKEN_RE = re.compile(r"\A[A-Za-z0-9._~+/-]+=*\Z")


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
    except (ValueError, RecursionError):
        raise BundleVerificationError(
            "VERIFIER_OUTPUT_INVALID", "Verifier output is not a single valid JSON document"
        ) from None
    if not isinstance(parsed, dict):
        raise BundleVerificationError(
            "VERIFIER_OUTPUT_INVALID", "Verifier output must be a JSON object"
        )
    return _validate_verifier_payload(parsed)


def _validate_verdict_consistency(
    verdict: Any, bundle_verdict: Any, signature_verified: Any
) -> None:
    """Enforce exact consistency between effective verdict, bundle_verdict, and signature_verified."""
    if not isinstance(verdict, str) or verdict not in SUPPORTED_VERDICTS:
        raise BundleVerificationError(
            "VERIFIER_OUTPUT_INVALID", f"Unsupported or missing verdict: {verdict!r}"
        )
    if (
        not isinstance(bundle_verdict, str)
        or bundle_verdict not in SUPPORTED_BUNDLE_VERDICTS
    ):
        raise BundleVerificationError(
            "VERIFIER_OUTPUT_INVALID",
            f"Unsupported or missing bundle_verdict: {bundle_verdict!r}",
        )
    if type(signature_verified) is not bool:
        raise BundleVerificationError(
            "VERIFIER_OUTPUT_INVALID",
            f"signature_verified must be a literal JSON boolean, got {type(signature_verified).__name__}",
        )
    expected_verdict = (
        bundle_verdict
        if signature_verified or bundle_verdict != "PASS_READY_FOR_RELEASE"
        else "INTEGRITY_OK_UNSIGNED"
    )
    if verdict != expected_verdict:
        raise BundleVerificationError(
            "VERIFIER_OUTPUT_INVALID",
            (
                f"Contradictory verdict {verdict!r} for bundle_verdict "
                f"{bundle_verdict!r} with signature_verified={signature_verified}"
            ),
        )


def _validate_required_sha256(
    value: Any, *, field_name: str, error_code: str
) -> str:
    if not isinstance(value, str) or not SHA256_HEX_RE.fullmatch(value):
        raise BundleVerificationError(
            error_code,
            f"{field_name} must be a 64-char lowercase hex SHA-256 digest",
        )
    return value


def _validate_optional_evidence_sha256(value: Any, *, field_name: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, str) or not SHA256_HEX_RE.fullmatch(value):
        raise BundleVerificationError(
            "EVIDENCE_DIGEST_INVALID",
            f"{field_name} must be a 64-char lowercase hex SHA-256 digest when supplied",
        )
    return value


def _validate_verifier_payload(parsed: Mapping[str, Any]) -> dict[str, Any]:
    """Validate required fields and strict types on a verifier result payload."""
    verdict = parsed.get("verdict")
    bundle_verdict = parsed.get("bundle_verdict")
    sig_verified = parsed.get("signature_verified")
    manifest_sha256 = parsed.get("manifest_sha256")
    chain_head_sha256 = parsed.get("chain_head_sha256")
    files_verified = parsed.get("files_verified")

    _validate_verdict_consistency(verdict, bundle_verdict, sig_verified)
    _validate_required_sha256(
        manifest_sha256,
        field_name="manifest_sha256",
        error_code="VERIFIER_OUTPUT_INVALID",
    )
    _validate_required_sha256(
        chain_head_sha256,
        field_name="chain_head_sha256",
        error_code="VERIFIER_OUTPUT_INVALID",
    )
    if type(files_verified) is not int or files_verified <= 0:
        raise BundleVerificationError(
            "VERIFIER_OUTPUT_INVALID", "files_verified must be a positive integer"
        )
    counters = ("total_checks", "matched_count", "drift_count")
    if any(key in parsed for key in counters):
        if not all(key in parsed for key in counters):
            raise BundleVerificationError(
                "EVIDENCE_COUNT_MISMATCH", "Verifier check counts must be supplied together"
            )
        _validate_counts(bundle_verdict, *(parsed[key] for key in counters))
    return dict(parsed)


def _validate_counts(bundle_verdict: str, total: int, matched: int, drift: int) -> None:
    if type(total) is not int or total <= 0:
        raise BundleVerificationError(
            "EMPTY_OR_INVALID_CHECKS", "total_checks must be a positive integer"
        )
    if (
        type(matched) is not int or matched < 0
        or type(drift) is not int or drift < 0
        or matched + drift != total
    ):
        raise BundleVerificationError(
            "EVIDENCE_COUNT_MISMATCH", "Check counts must be nonnegative integers summing to total_checks"
        )
    if bundle_verdict == "PASS_READY_FOR_RELEASE" and drift:
        raise BundleVerificationError(
            "EVIDENCE_COUNT_MISMATCH", "PASS_READY_FOR_RELEASE requires zero drift"
        )
    if bundle_verdict == "HOLD_REGRESSION_DETECTED" and not drift:
        raise BundleVerificationError(
            "EVIDENCE_COUNT_MISMATCH", "HOLD_REGRESSION_DETECTED requires at least one drift check"
        )


def _preflight_member_count(stream: io.BytesIO) -> None:
    """Count central headers before ZipFile allocates one ZipInfo for every entry."""
    # Use the same bounded trailer reader as ZipFile, including ZIP64 and comments.
    end_record = zipfile._EndRecData(stream)
    if not end_record:
        raise zipfile.BadZipFile("Missing end of central directory")
    declared = end_record[zipfile._ECD_ENTRIES_TOTAL]
    directory_size = end_record[zipfile._ECD_SIZE]
    end = end_record[zipfile._ECD_LOCATION]
    if end_record[zipfile._ECD_SIGNATURE] == zipfile.stringEndArchive64:
        # Older Python versions keep the classic trailer position for ZIP64.
        stream.seek(end)
        if stream.read(4) == zipfile.stringEndArchive:
            end -= zipfile.sizeEndCentDir64 + zipfile.sizeEndCentDir64Locator
    if directory_size > end:
        raise zipfile.BadZipFile("Invalid central directory bounds")
    stream.seek(end - directory_size)
    count = 0
    while stream.tell() < end:
        count += 1
        if max(count, declared) > MAX_QPB_ARCHIVE_MEMBERS:
            raise BundleVerificationError(
                "ARCHIVE_TOO_MANY_MEMBERS", f"Archive exceeds {MAX_QPB_ARCHIVE_MEMBERS} member limit"
            )
        # ZIP central file header, followed by name, extra and comment fields.
        header = stream.read(46)
        if len(header) != 46 or not header.startswith(b"PK\x01\x02"):
            raise zipfile.BadZipFile("Invalid central file header")
        stream.seek(sum(struct.unpack_from("<HHH", header, 28)), os.SEEK_CUR)
    if stream.tell() != end or count != declared:
        raise zipfile.BadZipFile("Inconsistent central directory")
    stream.seek(0)


def _safe_extract_qpb_archive(archive_path: Path, dest_dir: Path) -> Path:
    from quorumproof_verify import crypto as qp_crypto

    try:
        archive_fd = qp_crypto._open_path(archive_path, directory=False)
    except qp_crypto.CliError as exc:
        raise BundleVerificationError(exc.code, str(exc), exit_code=3) from exc
    except OSError as exc:
        if exc.errno in (
            errno.ELOOP,
            errno.EISDIR,
            getattr(errno, "EMLINK", -1),
            getattr(errno, "EFTYPE", -1),
        ):
            raise BundleVerificationError(
                "ARCHIVE_UNSAFE", f"Archive {archive_path} must be a regular file"
            ) from exc
        raise BundleVerificationError(
            "ARCHIVE_UNREADABLE", f"Cannot inspect archive {archive_path}: {exc}"
        ) from exc

    archive_stream = None
    try:
        try:
            archive_stat = os.fstat(archive_fd)
        except OSError as exc:
            raise BundleVerificationError(
                "ARCHIVE_UNREADABLE", f"Cannot inspect archive {archive_path}: {exc}"
            ) from exc
        if not stat.S_ISREG(archive_stat.st_mode):
            raise BundleVerificationError(
                "ARCHIVE_UNSAFE", f"Archive {archive_path} must be a regular file"
            )
        if archive_stat.st_size > MAX_QPB_ARCHIVE_BYTES:
            raise BundleVerificationError(
                "ARCHIVE_TOO_LARGE", "Archive exceeds 32 MiB safety limit"
            )
        try:
            archive_stream = os.fdopen(archive_fd, "rb")
        except OSError as exc:
            raise BundleVerificationError(
                "ARCHIVE_UNREADABLE", f"Cannot open archive {archive_path}: {exc}"
            ) from exc
    finally:
        if archive_stream is None:
            os.close(archive_fd)

    dest_resolved = dest_dir.resolve()
    open_flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )

    # Both the preflight and ZipFile must see the same bytes even if the
    # descriptor's contents change between reads. Keep the snapshot bounded.
    with archive_stream:
        try:
            raw_archive = archive_stream.read(MAX_QPB_ARCHIVE_BYTES + 1)
        except OSError as exc:
            raise BundleVerificationError("ARCHIVE_UNREADABLE", "Cannot read archive") from exc
    if len(raw_archive) > MAX_QPB_ARCHIVE_BYTES:
        raise BundleVerificationError("ARCHIVE_TOO_LARGE", "Archive exceeds 32 MiB safety limit")

    with io.BytesIO(raw_archive) as snapshot:
        try:
            _preflight_member_count(snapshot)
            zf = zipfile.ZipFile(snapshot, "r")
        except (
            zipfile.BadZipFile,
            zipfile.LargeZipFile,
            NotImplementedError,
            UnicodeDecodeError,
            OSError,
        ) as exc:
            raise BundleVerificationError(
                "ARCHIVE_INVALID", f"Invalid .qpb zip archive: {exc}"
            ) from exc

        try:
            with zf:
                infos = zf.infolist()
                if len(infos) > MAX_QPB_ARCHIVE_MEMBERS:
                    raise BundleVerificationError(
                        "ARCHIVE_TOO_MANY_MEMBERS",
                        f"Archive exceeds {MAX_QPB_ARCHIVE_MEMBERS} member limit",
                    )

                planned_files: list[tuple[zipfile.ZipInfo, Path]] = []
                seen_targets: set[str] = set()
                seen_folded: set[str] = set()
                seen_dir_folded: set[str] = set()
                top_level: set[str] = set()
                declared_uncompressed = 0

                for info in infos:
                    orig_name = info.orig_filename
                    if (
                        not isinstance(orig_name, str)
                        or not orig_name
                        or "\x00" in orig_name
                        or orig_name != info.filename
                        or orig_name.startswith("/")
                        or "\\" in orig_name
                    ):
                        raise BundleVerificationError(
                            "ARCHIVE_PATH_UNSAFE", f"Unsafe member path {orig_name!r}"
                        )
                    is_dir = orig_name.endswith("/")
                    rel = orig_name[:-1] if is_dir else orig_name
                    parts = rel.split("/")
                    if not rel or any(part in ("", ".", "..") for part in parts):
                        raise BundleVerificationError(
                            "ARCHIVE_PATH_UNSAFE", f"Unsafe member path {orig_name!r}"
                        )
                    top_level.add(parts[0])
                    if len(parts) > MAX_QPB_ARCHIVE_PATH_DEPTH:
                        raise BundleVerificationError(
                            "ARCHIVE_PATH_TOO_DEEP",
                            (
                                f"Archive member path depth exceeds "
                                f"{MAX_QPB_ARCHIVE_PATH_DEPTH}: {orig_name!r}"
                            ),
                        )

                    mode = (info.external_attr >> 16) & 0o170000
                    if mode == 0o120000:
                        raise BundleVerificationError(
                            "ARCHIVE_SYMLINK_DISALLOWED",
                            f"Symlink member disallowed: {orig_name!r}",
                        )
                    if info.compress_type not in ALLOWED_QPB_COMPRESS_TYPES:
                        raise BundleVerificationError(
                            "ARCHIVE_UNSUPPORTED_COMPRESSION",
                            f"Unsupported ZIP compression method {info.compress_type} for {orig_name!r}",
                        )
                    if is_dir:
                        if mode not in (0, 0o040000) or info.file_size != 0:
                            raise BundleVerificationError(
                                "ARCHIVE_UNSAFE_FILE_TYPE",
                                f"Non-regular archive member disallowed: {orig_name!r}",
                            )
                        dir_target = (dest_resolved / rel).resolve()
                        if dest_resolved not in dir_target.parents:
                            raise BundleVerificationError(
                                "ARCHIVE_PATH_ESCAPE", f"Member escapes root: {orig_name!r}"
                            )
                        seen_dir_folded.add(qp_crypto.fold_relpath("/".join(parts)))
                        continue
                    if mode not in (0, 0o100000):
                        raise BundleVerificationError(
                            "ARCHIVE_UNSAFE_FILE_TYPE",
                            f"Non-regular archive member disallowed: {orig_name!r}",
                        )
                    if (
                        info.file_size < 0
                        or info.file_size > MAX_QPB_ARCHIVE_BYTES
                        or declared_uncompressed + info.file_size > MAX_QPB_ARCHIVE_BYTES
                    ):
                        raise BundleVerificationError(
                            "ARCHIVE_UNCOMPRESSED_TOO_LARGE",
                            "Uncompressed archive exceeds limit",
                        )
                    declared_uncompressed += info.file_size

                    normalized_rel = "/".join(parts)
                    folded_rel = qp_crypto.fold_relpath(normalized_rel)
                    if normalized_rel in seen_targets or folded_rel in seen_folded:
                        raise BundleVerificationError(
                            "ARCHIVE_DUPLICATE_MEMBER",
                            f"Duplicate or colliding archive member disallowed: {orig_name!r}",
                        )
                    seen_targets.add(normalized_rel)
                    seen_folded.add(folded_rel)
                    for depth_idx in range(1, len(parts)):
                        seen_dir_folded.add(
                            qp_crypto.fold_relpath("/".join(parts[:depth_idx]))
                        )

                    target = (dest_resolved / normalized_rel).resolve()
                    if dest_resolved not in target.parents:
                        raise BundleVerificationError(
                            "ARCHIVE_PATH_ESCAPE", f"Member escapes root: {orig_name!r}"
                        )
                    planned_files.append((info, target))

                if seen_folded & seen_dir_folded:
                    raise BundleVerificationError(
                        "ARCHIVE_DUPLICATE_MEMBER",
                        "Archive member collides with directory path",
                    )

                if "MANIFEST.sha256" in seen_targets:
                    root = dest_resolved
                elif len(top_level) == 1 and f"{next(iter(top_level))}/MANIFEST.sha256" in seen_targets:
                    root = dest_resolved / next(iter(top_level))
                else:
                    raise BundleVerificationError(
                        "MANIFEST_NOT_FOUND", "Archive requires one bundle root with no siblings"
                    )

                total_uncompressed = 0
                for info, target in planned_files:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    try:
                        fd = os.open(target, open_flags, 0o600)
                    except FileExistsError as exc:
                        raise BundleVerificationError(
                            "ARCHIVE_DUPLICATE_MEMBER",
                            f"Filesystem destination collision for archive member: {info.orig_filename!r}",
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
            UnicodeDecodeError,
            NotImplementedError,
            OSError,
        ) as exc:
            raise BundleVerificationError(
                "ARCHIVE_CORRUPTED", f"Corrupted or unreadable .qpb archive member: {exc}"
            ) from exc

    return root


def _collect_distinct_context_strings(
    evidence: Mapping[str, Any], keys: tuple[str, ...], *, error_code: str
) -> list[str]:
    input_ctx = evidence.get("input_context")
    locations: list[Mapping[str, Any]] = [evidence]
    if isinstance(input_ctx, Mapping):
        locations.append(input_ctx)

    seen: list[str] = []
    for loc in locations:
        for key in keys:
            if key not in loc or loc[key] is None:
                continue
            raw_val = loc[key]
            if not isinstance(raw_val, str):
                raise BundleVerificationError(
                    error_code,
                    f"Verified evidence {key!r} must be a string, got {type(raw_val).__name__}",
                )
            cleaned = raw_val.strip()
            if cleaned and cleaned not in seen:
                seen.append(cleaned)
    return seen


def _extract_authenticated_environment(evidence: Mapping[str, Any]) -> str:
    """Resolve explicit environment labels across top-level and input_context before execution_mode."""
    explicit = _collect_distinct_context_strings(
        evidence,
        ("environment", "target_environment"),
        error_code="ENVIRONMENT_INVALID",
    )
    if len(explicit) > 1:
        raise BundleVerificationError(
            "ENVIRONMENT_CONFLICT",
            f"Conflicting explicit environment labels in verified evidence: {explicit!r}",
        )
    if len(explicit) == 1:
        return explicit[0]

    fallback = _collect_distinct_context_strings(
        evidence,
        ("execution_mode",),
        error_code="ENVIRONMENT_INVALID",
    )
    if len(fallback) > 1:
        raise BundleVerificationError(
            "ENVIRONMENT_CONFLICT",
            f"Conflicting execution_mode labels in verified evidence: {fallback!r}",
        )
    return fallback[0] if fallback else ""


def _extract_authenticated_release_ref(evidence: Mapping[str, Any]) -> str:
    """Resolve release reference labels by key precedence across top-level and input_context."""
    for key in ("release_ref", "commit_sha", "git_sha", "release_id"):
        values = _collect_distinct_context_strings(
            evidence,
            (key,),
            error_code="RELEASE_REF_INVALID",
        )
        if len(values) > 1:
            raise BundleVerificationError(
                "RELEASE_REF_CONFLICT",
                f"Conflicting {key!r} labels in verified evidence: {values!r}",
            )
        if len(values) == 1:
            return values[0]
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

        try:
            evidence = snapshot.evidence
        except CliError as exc:
            raise BundleVerificationError(exc.code, str(exc), exit_code=3) from exc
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

        raw_checks = evidence.get("checks")
        if not isinstance(raw_checks, list) or len(raw_checks) == 0:
            raise BundleVerificationError(
                "EMPTY_OR_INVALID_CHECKS",
                "Verified evidence must contain a nonempty checks array",
            )
        matched_checks = snapshot.matched_count
        drift_checks = snapshot.drift_count
        total_checks = snapshot.total_checks
        if (
            type(total_checks) is not int
            or type(matched_checks) is not int
            or type(drift_checks) is not int
            or total_checks <= 0
            or matched_checks < 0
            or drift_checks < 0
        ):
            raise BundleVerificationError(
                "EMPTY_OR_INVALID_CHECKS",
                "Verified evidence must record positive total_checks and nonnegative check counts",
            )
        if (
            len(raw_checks) != total_checks
            or matched_checks + drift_checks != total_checks
        ):
            raise BundleVerificationError(
                "EVIDENCE_COUNT_MISMATCH",
                "Verified check count disagrees with evidence checks array",
            )

        failed_ids_list: list[str] = []
        computed_matched = 0
        computed_drift = 0
        net_delta = 0
        abs_delta = 0
        for idx, item in enumerate(raw_checks):
            if not isinstance(item, Mapping):
                raise BundleVerificationError(
                    "CHECK_TYPE_INVALID",
                    f"Evidence check at index {idx} must be a mapping",
                )
            passed_val = item.get("passed")
            delta_val = item.get("delta_cents")
            if type(passed_val) is not bool or type(delta_val) is not int:
                raise BundleVerificationError(
                    "CHECK_TYPE_INVALID",
                    f"Evidence check at index {idx} must have boolean passed and integer delta_cents",
                )
            expected = item.get("expected_cents")
            actual = item.get("actual_cents")
            if (type(expected) is not int or type(actual) is not int
                    or actual - expected != delta_val or passed_val != (delta_val == 0)):
                raise BundleVerificationError(
                    "CHECK_ARITHMETIC_INVALID", f"Inconsistent evidence check {idx}"
                )
            if passed_val:
                computed_matched += 1
            else:
                computed_drift += 1
                rec_id = item.get("invoice_or_order")
                failed_ids_list.append(rec_id if isinstance(rec_id, str) else "")
            net_delta += delta_val
            abs_delta += abs(delta_val)

        if computed_matched != matched_checks or computed_drift != drift_checks:
            raise BundleVerificationError(
                "EVIDENCE_COUNT_MISMATCH",
                "Recomputed check pass/drift counts disagree with verified summary counts",
            )

        bundle_verdict = str(verified_payload["bundle_verdict"])
        _validate_counts(bundle_verdict, total_checks, matched_checks, drift_checks)

        failed_ids = tuple(failed_ids_list)
        source_snapshot_sha256 = _validate_optional_evidence_sha256(
            evidence.get("source_snapshot_sha256"),
            field_name="source_snapshot_sha256",
        )
        auth_release_ref = _extract_authenticated_release_ref(evidence)
        auth_environment = _extract_authenticated_environment(evidence)

        raw_scenario = evidence.get("scenario")
        scenario = (
            raw_scenario.strip()
            if isinstance(raw_scenario, str) and raw_scenario.strip()
            else "quorumproof-release"
        )
        raw_timestamp = evidence.get("timestamp_utc")
        timestamp_utc = raw_timestamp.strip() if isinstance(raw_timestamp, str) else ""

        return VerifiedBundleSummary(
            verdict=str(verified_payload["verdict"]),
            bundle_verdict=bundle_verdict,
            signature_verified=signature_verified,
            manifest_sha256=snapshot.manifest_sha256,
            chain_head_sha256=snapshot.chain_head_sha256,
            source_snapshot_sha256=source_snapshot_sha256,
            scenario=scenario,
            timestamp_utc=timestamp_utc,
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

    manifest_sha256 = _validate_required_sha256(
        verified.manifest_sha256,
        field_name="manifest_sha256",
        error_code="EVIDENCE_DIGEST_INVALID",
    )
    chain_head_sha256 = _validate_required_sha256(
        verified.chain_head_sha256,
        field_name="chain_head_sha256",
        error_code="EVIDENCE_DIGEST_INVALID",
    )
    if verified.source_snapshot_sha256 in ("", None):
        source_snapshot_sha256 = ""
    else:
        source_snapshot_sha256 = _validate_required_sha256(
            verified.source_snapshot_sha256,
            field_name="source_snapshot_sha256",
            error_code="EVIDENCE_DIGEST_INVALID",
        )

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
            "manifest_sha256": manifest_sha256,
            "chain_head_sha256": chain_head_sha256,
            "source_snapshot_sha256": source_snapshot_sha256,
        }
        matched_anchors = 0
        for field_name, actual_val in anchor_fields.items():
            if field_name in entry and entry[field_name] is not None:
                expected_val = entry[field_name]
                if not isinstance(expected_val, str) or not SHA256_HEX_RE.fullmatch(
                    expected_val
                ):
                    raise BundleVerificationError(
                        "RELEASE_MAP_INVALID",
                        (
                            f"Trusted release map entry for {req_ref!r} has malformed "
                            f"{field_name}; expected 64-char lowercase hex SHA-256"
                        ),
                    )
                if not actual_val or expected_val != actual_val:
                    raise BundleVerificationError(
                        "RELEASE_REF_MISMATCH",
                        f"Bundle {field_name} does not match trusted release map for {req_ref!r}",
                    )
                matched_anchors += 1
        if matched_anchors == 0 or not any(
            entry.get(field) for field in ("manifest_sha256", "chain_head_sha256")
        ):
            raise BundleVerificationError(
                "RELEASE_MAP_INVALID",
                f"Trusted release map entry for {req_ref!r} must pin the manifest or chain-head digest",
            )
        if verified.authenticated_release_ref and req_ref != verified.authenticated_release_ref:
            raise BundleVerificationError("RELEASE_REF_MISMATCH", "Authenticated release differs")
        mapped_env = entry.get("environment")
        if mapped_env is not None:
            if not isinstance(mapped_env, str) or not mapped_env.strip():
                raise BundleVerificationError(
                    "RELEASE_MAP_INVALID",
                    f"Trusted release map entry for {req_ref!r} has invalid environment",
                )
            bound_env = mapped_env.strip()
            if verified.authenticated_environment and bound_env != verified.authenticated_environment:
                raise BundleVerificationError("ENVIRONMENT_MISMATCH", "Authenticated environment differs")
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
                source_snapshot_sha256,
                chain_head_sha256,
                manifest_sha256,
            )
            if anchor
        }
        default_ref = (
            source_snapshot_sha256
            or chain_head_sha256
            or manifest_sha256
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


def _derive_resource_unique_id(
    *,
    scenario: str,
    release_ref: str,
    environment: str,
    manifest_sha256: str,
    chain_head_sha256: str,
) -> str:
    """Derive a deterministic Vanta uniqueId from scenario, release, env, and full bundle digests."""
    identity_doc = json.dumps(
        {
            "scenario": scenario,
            "release_ref": release_ref,
            "environment": environment,
            "manifest_sha256": manifest_sha256,
            "chain_head_sha256": chain_head_sha256,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    identity_digest = hashlib.sha256(identity_doc).hexdigest()
    scenario_slug = (
        re.sub(r"[^A-Za-z0-9._-]+", "-", scenario).strip("-")[:48] or "bundle"
    )
    return f"qpb:{scenario_slug}:{identity_digest}"


def build_vanta_custom_resource_payload(
    verified: VerifiedBundleSummary,
    *,
    environment: str = "",
    external_url: str = "https://quorumproof.com/tools/offline-evidence-bundle-verifier/",
    release_ref: str = "",
    trusted_release_map: Mapping[str, Mapping[str, Any]] | None = None,
) -> dict[str, Any]:
    """Map a verified QuorumProof bundle summary into Vanta Custom Resource PUT schema."""
    _validate_verdict_consistency(
        verified.verdict, verified.bundle_verdict, verified.signature_verified
    )
    if (
        type(verified.llm_calls_in_verdict_path) is not int
        or verified.llm_calls_in_verdict_path < 0
    ):
        raise BundleVerificationError(
            "LLM_CALL_COUNT_INVALID",
            "llm_calls_in_verdict_path must be a nonnegative integer",
        )
    _validate_counts(
        verified.bundle_verdict, verified.total_checks, verified.matched_checks, verified.drift_checks
    )

    resolved_release_ref, resolved_environment = _resolve_bound_release_and_environment(
        verified,
        release_ref=release_ref,
        environment=environment,
        trusted_release_map=trusted_release_map,
    )

    normalized_source_snapshot = (
        "" if verified.source_snapshot_sha256 in ("", None) else verified.source_snapshot_sha256
    )

    zero_llm_calls = verified.llm_calls_in_verdict_path == 0
    release_approved = (
        verified.verdict == "PASS_READY_FOR_RELEASE"
        and verified.bundle_verdict == "PASS_READY_FOR_RELEASE"
        and verified.signature_verified is True
        and verified.total_checks > 0
        and verified.matched_checks == verified.total_checks
        and verified.drift_checks == 0
        and len(verified.failed_record_ids) == 0
        and type(verified.abs_delta_cents) is int and verified.abs_delta_cents == 0
        and type(verified.net_delta_cents) is int and verified.net_delta_cents == 0
        and zero_llm_calls
    )

    unique_id = _derive_resource_unique_id(
        scenario=verified.scenario,
        release_ref=resolved_release_ref,
        environment=resolved_environment,
        manifest_sha256=verified.manifest_sha256,
        chain_head_sha256=verified.chain_head_sha256,
    )
    gate_status = "APPROVED" if release_approved else "NOT_APPROVED"
    display_name = (
        f"QuorumProof Release Gate ({verified.scenario} @ {resolved_release_ref[:16]}) "
        f"[{gate_status}]"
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
            "sourceSnapshotSha256": normalized_source_snapshot,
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
            # Release checks do not authenticate a control-by-control assessment.
            "controlAssessment": "UNASSESSED",
        },
    }
    return {"resources": [resource]}


HttpTransport = Callable[[urllib.request.Request, float], tuple[int, bytes]]


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Fail-closed redirect handler that prevents credentials/evidence from leaving Vanta."""

    def http_error_302(
        self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any
    ) -> None:
        # Reject before urllib parses or resolves an untrusted Location header.
        try:
            endpoint = _sanitize_endpoint_for_log(req.full_url)
            raise VantaTransportError(f"Rejected unexpected HTTP {code} redirect from {endpoint}")
        finally:
            fp.close()

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302

    def redirect_request(
        self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any, newurl: str
    ) -> None:
        self.http_error_302(req, fp, code, msg, headers)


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
    try:
        parsed = urllib.parse.urlparse(url.strip())
        port = parsed.port
    except ValueError:
        raise VantaTransportError(f"{label} has an invalid host or port") from None
    if parsed.scheme != "https":
        raise VantaTransportError(f"{label} must use https://")
    if parsed.username is not None or parsed.password is not None:
        raise VantaTransportError(f"{label} must not contain credentials/userinfo")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_VANTA_HOSTS:
        raise VantaTransportError(
            f"{label} host {host!r} is not in allowlisted Vanta API hosts"
        )
    if port not in (None, 443):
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
    if not RESOURCE_ID_RE.fullmatch(custom_resource_id):
        raise VantaTransportError("Invalid Vanta custom resource identifier.")
    encoded_id = urllib.parse.quote(custom_resource_id, safe="")
    resource_endpoint = f"{clean_api_base}/resources/custom-resources/{encoded_id}"
    return clean_token_url, clean_api_base, resource_endpoint


def _build_restricted_opener() -> urllib.request.OpenerDirector:
    opener = urllib.request.OpenerDirector()
    opener.add_handler(urllib.request.HTTPSHandler())
    opener.add_handler(_NoRedirectHandler())
    opener.add_handler(urllib.request.HTTPDefaultErrorHandler())
    opener.add_handler(urllib.request.HTTPErrorProcessor())
    return opener


def _validate_bearer_token(access_token: Any) -> str:
    if (
        not isinstance(access_token, str)
        or not access_token
        or len(access_token) > MAX_VANTA_TOKEN_CHARS
        or not BEARER_TOKEN_RE.fullmatch(access_token)
    ):
        raise VantaTransportError("Invalid Vanta bearer access token syntax")
    return access_token


def _read_bounded_response(resp: Any, limit: int, endpoint_label: str) -> bytes:
    headers = getattr(resp, "headers", None)
    if headers is None and hasattr(resp, "info"):
        headers = resp.info()
    declared = None
    if headers is not None and hasattr(headers, "get"):
        raw_len = headers.get("Content-Length")
        if raw_len is not None:
            if not isinstance(raw_len, str) or not re.fullmatch(r"[0-9]+", raw_len.strip()):
                raise VantaTransportError(f"Invalid Content-Length from {endpoint_label}")
            digits = raw_len.strip().lstrip("0") or "0"
            if len(digits) > len(str(limit)) or int(digits) > limit:
                raise VantaTransportError(
                    f"Response from {endpoint_label} exceeded {limit} byte limit"
                )
            declared = int(digits)
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = resp.read(min(65536, limit + 1 - total))
        if not chunk:
            break
        if not isinstance(chunk, (bytes, bytearray)):
            raise VantaTransportError(f"Invalid response payload from {endpoint_label}")
        total += len(chunk)
        if total > limit:
            raise VantaTransportError(
                f"Response from {endpoint_label} exceeded {limit} byte limit"
            )
        chunks.append(bytes(chunk))
    if declared is not None and total != declared:
        raise VantaTransportError(f"Content-Length mismatch from {endpoint_label}")
    return b"".join(chunks)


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
            return status, _read_bounded_response(
                resp, MAX_VANTA_RESPONSE_BYTES, endpoint_label
            )
    except VantaTransportError:
        raise
    except urllib.error.HTTPError as exc:
        try:
            diag_id = _extract_allowlisted_diagnostic_id(exc.headers)
            raise VantaTransportError(
                f"HTTP {exc.code} from {endpoint_label} (request_id={diag_id})"
            ) from exc
        finally:
            exc.close()
    except urllib.error.URLError as exc:
        raise VantaTransportError(
            f"Network error contacting {endpoint_label}"
        ) from exc
    except (OSError, http.client.HTTPException):
        raise VantaTransportError(
            f"Transport error contacting {endpoint_label}"
        ) from None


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
    if len(raw) > MAX_VANTA_RESPONSE_BYTES:
        raise VantaTransportError(
            f"Response from {_sanitize_endpoint_for_log(validated_token_url)} exceeded {MAX_VANTA_RESPONSE_BYTES} byte limit"
        )
    try:
        token_obj = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        raise VantaTransportError("Token endpoint returned invalid JSON") from None
    if not isinstance(token_obj, dict) or not isinstance(token_obj.get("access_token"), str) or not token_obj["access_token"]:
        raise VantaTransportError("Token response missing access_token")
    _validate_bearer_token(token_obj["access_token"])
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
    validated_token = _validate_bearer_token(access_token)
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
            "Authorization": f"Bearer {validated_token}",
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
    if len(raw) > MAX_VANTA_RESPONSE_BYTES:
        raise VantaTransportError(
            f"Response from {_sanitize_endpoint_for_log(url)} exceeded {MAX_VANTA_RESPONSE_BYTES} byte limit"
        )
    try:
        parsed_resp = json.loads(raw.decode("utf-8")) if raw.strip() else {}
    except (ValueError, RecursionError):
        raise VantaTransportError("Custom resource endpoint returned invalid JSON") from None
    return {
        "status": "pending" if status == 202 else "synced",
        "http_status": status,
        "endpoint": _sanitize_endpoint_for_log(url),
        "response": parsed_resp,
    }


def _unique_release_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate key in trusted release map")
    return result


def _load_trusted_release_map(path: Path | None) -> Mapping[str, Mapping[str, Any]] | None:
    if path is None:
        return None
    try:
        raw = path.read_text(encoding="utf-8")
        doc = json.loads(raw, object_pairs_hook=_unique_release_object)
    except (OSError, ValueError, RecursionError):
        raise BundleVerificationError(
            "RELEASE_MAP_INVALID", "Unable to load trusted release map"
        ) from None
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
        help="Allow unsigned bundles for dry runs only. They cannot be approved.",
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
        help="Vanta resource ID using ASCII letters, digits, underscores, hyphens and non-leading dots.",
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--dry-run",
        dest="live",
        action="store_false",
        help="Verify and print payload without network calls (default).",
    )
    mode.add_argument(
        "--live",
        action="store_true",
        help="Authenticate via Vanta Private Integration OAuth and PUT payload.",
    )
    parser.set_defaults(live=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)

    try:
        if args.live and args.allow_unsigned:
            raise BundleVerificationError(
                "SIGNATURE_REQUIRED", "Live synchronization cannot accept unsigned evidence."
            )
        release_map = _load_trusted_release_map(
            args.release_map.expanduser() if args.release_map else None
        )
        verified = verify_bundle_offline(
            args.bundle.expanduser(),
            pubkey_path=args.pubkey.expanduser() if args.pubkey else None,
            allow_legacy_sig=args.allow_legacy_sig,
            require_signature=args.live or not args.allow_unsigned,
        )
        if args.live and verified.signature_verified is not True:
            raise BundleVerificationError(
                "SIGNATURE_REQUIRED", "Live synchronization requires a verified signature."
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
                "status": sync_result["status"],
                "http_status": sync_result["http_status"],
                "endpoint": sync_result["endpoint"],
                "uniqueId": payload["resources"][0]["uniqueId"],
                "verdict": verified.verdict,
                "releaseApproved": payload["resources"][0]["customProperties"]["releaseApproved"],
            },
            indent=2,
        )
    )
    return 5 if sync_result["status"] == "pending" else 0


if __name__ == "__main__":
    raise SystemExit(main())
