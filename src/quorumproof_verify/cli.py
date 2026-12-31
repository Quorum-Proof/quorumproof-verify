"""Command-line checks for evidence bundles, generic manifests, and rounding drift."""

from __future__ import annotations

import argparse
import os
import json
import stat
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn

from . import __version__
from .crypto import (
    ENVELOPE,
    EVIDENCE,
    LEGACY_SIGNATURE,
    MANIFEST,
    SIGNOFF,
    CliError,
    build_signature_envelope,
    canonical_json,
    fold_path_part,
    fold_relpath,
    is_unsafe_manifest_path,
    json_object,
    open_dir_nofollow,
    parse_manifest,
    read_at,
    read_regular_file,
    required_file,
    sha256_at,
    sha256_at_with_size,
    sha256_bytes,
    verify_signature,
    verify_slh_dsa_signature,
    walk_regular_files,
    write_regular_file,
)
from .rounding import compare_rounding, run_batch_rounding

CHECK_LABELS = ("check_id", "category", "invoice_or_order")
CHECK_CENTS = ("expected_cents", "actual_cents", "delta_cents")
_INT64_MIN = -(1 << 63)
_INT64_MAX = (1 << 63) - 1
MAX_BUNDLE_MANIFEST_ENTRIES = 1024
MAX_BUNDLE_LISTED_BYTES = 256 * 1024 * 1024
CANONICAL_VERDICT = "canonical_verdict.json"
COMPLIANCE_FILES = frozenset({"compliance_metadata.json", "COMPLIANCE-CROSSWALK.md"})


class ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise CliError("ARGUMENTS_INVALID", message)


@dataclass(frozen=True)
class VerifiedBundleSnapshot:
    """Immutable single-pass verification result bound to the exact verified bytes."""

    files_verified: int
    manifest_sha256: str
    chain_head_sha256: str
    total_checks: int
    matched_count: int
    drift_count: int
    signature_verified: bool
    suites_verified: tuple[str, ...]
    release_authorized: bool
    verdict: str
    bundle_verdict: str
    llm_calls_in_verdict_path: int | None
    manifest_bytes: bytes
    evidence_bytes: bytes
    message: str

    @property
    def evidence(self) -> dict[str, Any]:
        """Return a fresh parsed copy derived from the verified evidence bytes."""
        return json_object(self.evidence_bytes, "EVIDENCE_JSON_INVALID", EVIDENCE)

    def to_cli_result(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "files_verified": self.files_verified,
            "manifest_sha256": self.manifest_sha256,
            "chain_head_sha256": self.chain_head_sha256,
            "total_checks": self.total_checks,
            "matched_count": self.matched_count,
            "drift_count": self.drift_count,
            "signature_verified": self.signature_verified,
            "suites_verified": list(self.suites_verified),
            "release_authorized": self.release_authorized,
            "verdict": self.verdict,
            "bundle_verdict": self.bundle_verdict,
        }
        if self.llm_calls_in_verdict_path is not None:
            result["llm_calls_in_verdict_path"] = self.llm_calls_in_verdict_path
        return result


def _verify_chain_details(
    raw: bytes,
    *,
    manifest_entries: Mapping[str, str] | None = None,
    canonical_verdict: bytes | None = None,
) -> tuple[str, dict[str, Any], int, int, str]:
    bundle = json_object(raw, "EVIDENCE_JSON_INVALID", EVIDENCE)
    entries_set = set(manifest_entries or ())

    if (
        bundle.get("suite") == "soc2_iso27001_shared_controls"
        or bundle.get("pack") == "soc2_iso27001_shared_controls"
        or bundle.get("classification") == "INTERNAL_COMPLIANCE_EVIDENCE_PRE_EXAMINATION"
        or bool(COMPLIANCE_FILES & entries_set)
    ):
        raise CliError(
            "COMPLIANCE_SCHEMA_MISMATCH",
            "Compliance evidence bundles require quorumproof.bundle/2 verification",
        )

    if "bundle_schema" in bundle and bundle["bundle_schema"] != "quorumproof.bundle/1":
        raise CliError(
            "UNSUPPORTED_BUNDLE_SCHEMA",
            f"Unsupported bundle_schema {bundle['bundle_schema']!r}",
        )

    if "llm_calls_in_verdict_path" in bundle:
        calls = bundle["llm_calls_in_verdict_path"]
        if type(calls) is not int or calls != 0:
            raise CliError(
                "NONZERO_LLM_CALLS_IN_VERDICT_PATH",
                "Evidence bundle must record llm_calls_in_verdict_path == 0",
                1,
            )

    checks = bundle.get("checks")
    if not isinstance(checks, list) or not checks:
        raise CliError(
            "EMPTY_OR_INVALID_CHECKS", "Evidence must contain at least one check"
        )

    previous = "0" * 64
    passed_count = 0
    for index, check in enumerate(checks):
        if (
            not isinstance(check, dict)
            or any(not isinstance(check.get(field), str) for field in CHECK_LABELS)
            or any(type(check.get(field)) is not int for field in CHECK_CENTS)
            or not isinstance(check.get("passed"), bool)
        ):
            raise CliError(
                "CHECK_TYPE_INVALID", f"Invalid evidence check at index {index}"
            )
        if any(
            not (_INT64_MIN <= check[field] <= _INT64_MAX) for field in CHECK_CENTS
        ):
            raise CliError(
                "CHECK_CENTS_OUT_OF_INT64_RANGE",
                f"Check cents exceed signed 64-bit integer range at index {index}",
                1,
            )
        if check.get("prev_hash") != previous:
            raise CliError(
                "CHAIN_BREAK", f"Previous hash mismatch at check index {index}", 1
            )

        delta = check["actual_cents"] - check["expected_cents"]
        if check["delta_cents"] != delta:
            raise CliError(
                "CHECK_DELTA_MISMATCH", f"Delta mismatch at check index {index}", 1
            )
        if check["passed"] != (delta == 0):
            raise CliError(
                "CHECK_PASSED_PARITY_MISMATCH",
                f"Pass flag mismatch at check index {index}",
                1,
            )

        payload = {
            field: check[field]
            for field in (*CHECK_LABELS, *CHECK_CENTS, "passed", "prev_hash")
        }
        previous = sha256_bytes(canonical_json(payload))
        if check.get("entry_hash") != previous:
            raise CliError(
                "CHECK_HASH_MISMATCH", f"Entry hash mismatch at check index {index}", 1
            )
        passed_count += int(check["passed"])

    if bundle.get("chain_head_sha256") != previous:
        raise CliError("CHAIN_HEAD_MISMATCH", "Evidence chain head differs", 1)

    summary = bundle.get("summary")
    if not isinstance(summary, dict):
        raise CliError("SUMMARY_INVALID", "Evidence must contain a summary object")
    counts = {"total_checks": len(checks), "passed": passed_count}
    if "failed" in summary:
        counts["failed"] = len(checks) - passed_count
    if any(
        type(summary.get(key)) is not int or summary[key] != count
        for key, count in counts.items()
    ):
        raise CliError(
            "SUMMARY_COUNT_MISMATCH", "Summary counts differ from evidence checks", 1
        )

    verdict = (
        "PASS_READY_FOR_RELEASE"
        if passed_count == len(checks)
        else "HOLD_REGRESSION_DETECTED"
    )
    if bundle.get("verdict") != verdict:
        raise CliError(
            "VERDICT_MISMATCH", "Summary verdict differs from evidence checks", 1
        )

    if bundle.get("pack") == "finance_recon":
        if CANONICAL_VERDICT not in entries_set or canonical_verdict is None:
            raise CliError(
                "MISSING_CANONICAL_VERDICT",
                "finance_recon requires canonical_verdict.json pinned in MANIFEST.sha256",
            )
        input_ctx = bundle.get("input_context")
        expected_cv_sha = (
            input_ctx.get("canonical_verdict_sha256")
            if isinstance(input_ctx, dict)
            else None
        )
        actual_cv_sha = sha256_bytes(canonical_verdict)
        if not isinstance(expected_cv_sha, str) or expected_cv_sha != actual_cv_sha:
            raise CliError(
                "CANONICAL_VERDICT_DIGEST_MISMATCH",
                "canonical_verdict.json digest does not match evidence_bundle.json",
                1,
            )
        cv_doc = json_object(
            canonical_verdict, "CANONICAL_VERDICT_INVALID_JSON", CANONICAL_VERDICT
        )
        cv_sum = cv_doc.get("summary") if isinstance(cv_doc.get("summary"), dict) else {}
        if (
            cv_doc.get("pack") != "finance_recon"
            or cv_doc.get("verdict") != verdict
            or any(
                type(cv_sum.get(k)) is not int
                or type(summary.get(k)) is not int
                or cv_sum[k] != summary[k]
                for k in ("passed", "failed", "total_checks")
            )
        ):
            raise CliError(
                "CANONICAL_VERDICT_PARITY_MISMATCH",
                "canonical_verdict.json disagrees with evidence_bundle.json",
                1,
            )
    failed_count = len(checks) - passed_count
    return verdict, bundle, passed_count, failed_count, previous


def _verify_chain(
    raw: bytes,
    *,
    manifest_entries: Mapping[str, str] | None = None,
    canonical_verdict: bytes | None = None,
) -> str:
    verdict, _, _, _, _ = _verify_chain_details(
        raw,
        manifest_entries=manifest_entries,
        canonical_verdict=canonical_verdict,
    )
    return verdict


def verify_bundle_snapshot(
    directory: Path,
    *,
    pubkey: Path | None = None,
    slh_dsa_pubkey: Path | None = None,
    require_slh_dsa: bool = False,
    release_policy: bool = False,
    allow_legacy_sig: bool = False,
) -> VerifiedBundleSnapshot:
    """Verify a bundle directory in one descriptor-pinned pass and return authenticated metadata."""
    if allow_legacy_sig and pubkey is None:
        raise CliError("ARGUMENTS_INVALID", "--allow-legacy-sig requires --pubkey")
    if require_slh_dsa and slh_dsa_pubkey is None:
        raise CliError(
            "SLH_DSA_PUBKEY_REQUIRED_BY_POLICY",
            "--require-slh-dsa requires --slh-dsa-pubkey",
        )

    root_fd = open_dir_nofollow(directory)
    try:
        manifest = required_file(root_fd, MANIFEST, 4 * 1024 * 1024)
        entries = parse_manifest(manifest, required=(EVIDENCE, SIGNOFF))
        if len(entries) > MAX_BUNDLE_MANIFEST_ENTRIES:
            raise CliError(
                "MANIFEST_ENTRY_LIMIT",
                f"MANIFEST.sha256 exceeds {MAX_BUNDLE_MANIFEST_ENTRIES} entries",
            )
        remaining = MAX_BUNDLE_LISTED_BYTES
        evidence = b""
        canonical_verdict: bytes | None = None
        for name, expected in entries.items():
            file_limit = min(64 * 1024 * 1024, remaining)
            if name == EVIDENCE:
                evidence = required_file(root_fd, name, file_limit)
                actual = sha256_bytes(evidence)
                consumed = len(evidence)
            elif name == CANONICAL_VERDICT:
                canonical_verdict = required_file(root_fd, name, file_limit)
                actual = sha256_bytes(canonical_verdict)
                consumed = len(canonical_verdict)
            else:
                try:
                    actual, consumed = sha256_at_with_size(
                        root_fd, name, limit=file_limit
                    )
                except FileNotFoundError as exc:
                    raise CliError(
                        "BUNDLE_FILE_MISSING", f"Missing {name!r}"
                    ) from exc
            remaining -= consumed
            if actual != expected:
                raise CliError("DIGEST_MISMATCH", f"SHA-256 mismatch for {name!r}", 1)
        verdict, parsed_evidence, passed_count, failed_count, chain_head = (
            _verify_chain_details(
                evidence,
                manifest_entries=entries,
                canonical_verdict=canonical_verdict,
            )
        )
        suites_verified: list[str] = []
        if pubkey is not None:
            suites_verified.append(
                verify_signature(root_fd, manifest, pubkey, allow_legacy_sig)
            )
        if slh_dsa_pubkey is not None:
            suites_verified.append(
                verify_slh_dsa_signature(root_fd, manifest, slh_dsa_pubkey)
            )
    finally:
        os.close(root_fd)

    if release_policy:
        raise CliError(
            "RELEASE_POLICY_UNSATISFIED",
            "Release policy requires classical + Category-5 SLH-DSA + signed tripwire anchor; "
            "this verifier cannot verify a tripwire anchor",
            3,
        )

    signed = bool(suites_verified)
    # Reserve PASS_READY_FOR_RELEASE strictly for signature-verified bundles;
    # unsigned hash-chain checks report INTEGRITY_OK_UNSIGNED so forged manifests cannot pass as release-ready.
    effective_verdict = (
        verdict
        if signed or verdict != "PASS_READY_FOR_RELEASE"
        else "INTEGRITY_OK_UNSIGNED"
    )
    if not signed:
        signature = "unsigned SHA-256 integrity only"
    elif suites_verified == ["ed25519"] or suites_verified == ["ed25519-legacy"]:
        signature = "Ed25519 signature verified"
    else:
        signature = f"{' + '.join(suites_verified)} signature verified"
    message = (
        f"Verified {len(entries)} files ({signature}). Verdict {effective_verdict}."
    )
    llm_calls_raw = parsed_evidence.get("llm_calls_in_verdict_path")
    if "llm_calls_in_verdict_path" in parsed_evidence and (
        type(llm_calls_raw) is not int or llm_calls_raw < 0
    ):
        raise CliError("INVALID_LLM_COUNT", "Expected a nonnegative integer call count", 1)
    llm_calls = llm_calls_raw
    return VerifiedBundleSnapshot(
        files_verified=len(entries),
        manifest_sha256=sha256_bytes(manifest),
        chain_head_sha256=chain_head,
        total_checks=passed_count + failed_count,
        matched_count=passed_count,
        drift_count=failed_count,
        signature_verified=signed,
        suites_verified=tuple(suites_verified),
        release_authorized=False,
        verdict=effective_verdict,
        bundle_verdict=verdict,
        llm_calls_in_verdict_path=llm_calls,
        manifest_bytes=manifest,
        evidence_bytes=evidence,
        message=message,
    )


def _bundle(args: argparse.Namespace) -> int:
    snapshot = verify_bundle_snapshot(
        args.directory,
        pubkey=args.pubkey,
        slh_dsa_pubkey=args.slh_dsa_pubkey,
        require_slh_dsa=args.require_slh_dsa,
        release_policy=args.release_policy,
        allow_legacy_sig=args.allow_legacy_sig,
    )
    return _report(args, snapshot.to_cli_result(), 0, snapshot.message)


def _relpath_inside(root: Path, target: Path) -> str | None:
    if target.name in ("", ".", ".."):
        return None
    if ".." in target.parts:
        try:
            if not target.parent.is_dir():
                return None
        except OSError:
            return None
    try:
        root_real = Path(os.path.realpath(root))
        parent_real = Path(os.path.realpath(target.parent))
    except OSError:
        return None

    tail: list[str] = [target.name]
    cur = parent_real
    while True:
        try:
            if os.path.lexists(cur) and os.path.lexists(root_real) and os.path.samefile(cur, root_real):
                return "/".join(reversed(tail))
        except OSError:
            return None
        if cur == cur.parent:
            return None
        tail.append(cur.name)
        cur = cur.parent


def _canon_no_leaf_follow(target: Path) -> Path:
    parent = target.parent if str(target.parent) else Path(".")
    try:
        parent_real = Path(os.path.realpath(parent))
    except OSError:
        parent_real = Path(os.path.abspath(parent))
    return parent_real / target.name


def _dir_is_case_insensitive(directory: Path) -> bool:
    try:
        if not directory.is_dir():
            return False
    except OSError:
        return False
    probe = directory.name.swapcase()
    if probe != directory.name:
        swapped = directory.parent / probe
        try:
            if swapped.exists() and os.path.samefile(directory, swapped):
                return True
            if directory.exists() and not swapped.exists():
                return False
        except OSError:
            pass
    return sys.platform == "darwin" or os.name == "nt"


def _existing_ancestor_and_tail(canon_path: Path) -> tuple[Path, tuple[str, ...]]:
    tail = [canon_path.name]
    cur = canon_path.parent
    while cur != cur.parent:
        try:
            exists = os.path.lexists(cur)
        except OSError:
            exists = False
        if exists:
            break
        tail.append(cur.name)
        cur = cur.parent
    tail.reverse()
    return cur, tuple(tail)


def _fold_path_part(part: str) -> str:
    return fold_path_part(part)


def _target_inode(target: Path) -> tuple[int, int] | None:
    try:
        st = os.lstat(target)
    except OSError:
        return None
    if stat.S_ISREG(st.st_mode):
        return (st.st_dev, st.st_ino)
    return None


def _same_output_target(a: Path, b: Path) -> bool:
    try:
        if os.path.lexists(a) and os.path.lexists(b):
            sa = os.lstat(a)
            sb = os.lstat(b)
            if (sa.st_dev, sa.st_ino) == (sb.st_dev, sb.st_ino):
                return True
    except OSError:
        pass
    ca = _canon_no_leaf_follow(a)
    cb = _canon_no_leaf_follow(b)
    if ca == cb:
        return True
    anc_a, tail_a = _existing_ancestor_and_tail(ca)
    anc_b, tail_b = _existing_ancestor_and_tail(cb)
    try:
        if os.path.lexists(anc_a) and os.path.lexists(anc_b) and os.path.samefile(anc_a, anc_b):
            if tail_a == tail_b:
                return True
            if (
                len(tail_a) == len(tail_b)
                and _dir_is_case_insensitive(anc_a)
                and [_fold_path_part(part) for part in tail_a]
                == [_fold_path_part(part) for part in tail_b]
            ):
                return True
    except OSError:
        pass
    return False


def _manifest_create(args: argparse.Namespace) -> int:
    if args.envelope is not None and args.sign_key is None:
        raise CliError("ARGUMENTS_INVALID", "--envelope requires --sign-key")

    output_path: Path = args.output or (args.directory / MANIFEST)
    envelope_path: Path | None = (
        (args.envelope or (args.directory / ENVELOPE)) if args.sign_key else None
    )

    if envelope_path is not None and _same_output_target(output_path, envelope_path):
        raise CliError(
            "ARGUMENTS_INVALID", "--output and --envelope must refer to distinct files"
        )
    if args.sign_key is not None and (
        _same_output_target(output_path, args.sign_key)
        or (envelope_path is not None and _same_output_target(envelope_path, args.sign_key))
    ):
        raise CliError(
            "ARGUMENTS_INVALID", "Refusing to overwrite --sign-key with output file"
        )

    root_fd = open_dir_nofollow(args.directory, error_code="UNSAFE_MANIFEST_ROOT")
    try:
        skip_rels = [MANIFEST, ENVELOPE, LEGACY_SIGNATURE]
        skip_folded_inodes: list[tuple[str, tuple[int, int]]] = []
        for default_name in (MANIFEST, ENVELOPE, LEGACY_SIGNATURE):
            ino = _target_inode(args.directory / default_name)
            if ino is not None:
                skip_folded_inodes.append((fold_relpath(default_name), ino))
        for target in (output_path, envelope_path):
            if target is not None:
                rel = _relpath_inside(args.directory, target)
                if rel:
                    skip_rels.append(rel)
                    ino = _target_inode(target)
                    if ino is not None:
                        skip_folded_inodes.append((fold_relpath(rel), ino))
        files, left_out = walk_regular_files(
            root_fd,
            excludes=args.exclude or (),
            extra_skip_relpaths=skip_rels,
            skip_folded_inodes=skip_folded_inodes,
        )
        if not files:
            raise CliError(
                "MANIFEST_EMPTY", "No regular files found to include in manifest"
            )
        lines: list[str] = []
        for rel in files:
            if is_unsafe_manifest_path(rel):
                raise CliError(
                    "UNSAFE_MANIFEST_PATH",
                    f"Filename {rel!r} cannot be safely represented in {MANIFEST}",
                )
            try:
                digest = sha256_at(root_fd, rel)
            except FileNotFoundError as exc:
                raise CliError("BUNDLE_FILE_MISSING", f"Missing {rel!r}") from exc
            except OSError as exc:
                raise CliError("BUNDLE_FILE_UNREADABLE", f"Cannot safely read {rel!r}") from exc
            lines.append(f"{digest}  {rel}\n")
    finally:
        os.close(root_fd)

    try:
        manifest_bytes = "".join(lines).encode("utf-8")
    except UnicodeEncodeError as exc:
        raise CliError(
            "UNSAFE_MANIFEST_PATH",
            f"Manifest contains non-UTF-8 filename characters: {exc}",
        ) from exc
    if len(manifest_bytes) > 4 * 1024 * 1024:
        raise CliError(
            "MANIFEST_TOO_LARGE", "Generated MANIFEST.sha256 exceeds 4 MiB verification limit"
        )
    envelope_bytes = (
        build_signature_envelope(manifest_bytes, args.sign_key)
        if args.sign_key is not None
        else None
    )
    write_regular_file(output_path, manifest_bytes, "MANIFEST_WRITE_FAILED")
    if envelope_bytes is not None and envelope_path is not None:
        write_regular_file(envelope_path, envelope_bytes, "ENVELOPE_WRITE_FAILED")

    manifest_sha = sha256_bytes(manifest_bytes)
    result: dict[str, Any] = {
        "files_hashed": len(files),
        "manifest_path": str(output_path),
        "manifest_sha256": manifest_sha,
        "signed": envelope_path is not None,
        "skipped_by_default": left_out,
    }
    if envelope_path is not None:
        result["envelope_path"] = str(envelope_path)
    sig_note = f" and signed {envelope_path.name}" if envelope_path else ""
    message = (
        f"Wrote {len(files)} SHA-256 digests to {output_path}{sig_note} "
        f"(manifest SHA-256 {manifest_sha[:12]})."
        + (f" Left out: {', '.join(left_out)}." if left_out else "")
    )
    return _report(args, result, 0, message, command_label="manifest create")


def _manifest_verify(args: argparse.Namespace) -> int:
    if args.allow_legacy_sig and args.pubkey is None:
        raise CliError("ARGUMENTS_INVALID", "--allow-legacy-sig requires --pubkey")
    if args.envelope is not None and args.pubkey is None:
        raise CliError("ARGUMENTS_INVALID", "--envelope requires --pubkey")

    manifest_path: Path = args.manifest or (args.directory / MANIFEST)
    manifest_rel = _relpath_inside(args.directory, manifest_path)
    envelope_rel = (
        _relpath_inside(args.directory, args.envelope) if args.envelope is not None else None
    )

    root_fd = open_dir_nofollow(args.directory, error_code="UNSAFE_MANIFEST_ROOT")
    try:
        if manifest_rel:
            manifest_bytes = required_file(root_fd, manifest_rel, 4 * 1024 * 1024)
        else:
            manifest_bytes = read_regular_file(
                manifest_path, 4 * 1024 * 1024, "BUNDLE_FILE_MISSING", MANIFEST
            )
        entries = parse_manifest(manifest_bytes)
        for name, expected in entries.items():
            try:
                actual = sha256_at(root_fd, name)
            except FileNotFoundError as exc:
                raise CliError("BUNDLE_FILE_MISSING", f"Missing {name!r}") from exc
            except OSError as exc:
                raise CliError("BUNDLE_FILE_UNREADABLE", f"Cannot safely read {name!r}") from exc
            if actual != expected:
                raise CliError("DIGEST_MISMATCH", f"SHA-256 mismatch for {name!r}", 1)

        skip_rels = [MANIFEST, ENVELOPE, LEGACY_SIGNATURE]
        skip_folded_inodes: list[tuple[str, tuple[int, int]]] = []
        for default_name in (MANIFEST, ENVELOPE, LEGACY_SIGNATURE):
            ino = _target_inode(args.directory / default_name)
            if ino is not None:
                skip_folded_inodes.append((fold_relpath(default_name), ino))
        effective_envelope = args.envelope or (args.directory / ENVELOPE)
        effective_envelope_rel = _relpath_inside(args.directory, effective_envelope)
        for target, rel in (
            (manifest_path, manifest_rel),
            (effective_envelope, effective_envelope_rel),
        ):
            if rel:
                if rel not in skip_rels:
                    skip_rels.append(rel)
                if target is not None:
                    ino = _target_inode(target)
                    if ino is not None:
                        skip_folded_inodes.append((fold_relpath(rel), ino))
        refuse_extra = args.strict or args.fail_on_extra
        present_files, not_checked = walk_regular_files(
            root_fd,
            excludes=args.exclude or (),
            extra_skip_relpaths=skip_rels,
            skip_folded_inodes=skip_folded_inodes,
            default_excludes=not refuse_extra,
        )
        extra_files = sorted(set(present_files) - set(entries))
        if extra_files and refuse_extra:
            preview = ", ".join(extra_files[:5])
            raise CliError(
                "MANIFEST_EXTRA_FILES",
                f"Unexpected unmanifested files ({len(extra_files)}): {preview}. "
                "Use --exclude for files that are meant to be there",
                1,
            )

        if args.pubkey is not None:
            verify_signature(
                root_fd,
                manifest_bytes,
                args.pubkey,
                args.allow_legacy_sig,
                envelope_path=args.envelope,
                envelope_rel=envelope_rel,
            )
    finally:
        os.close(root_fd)

    signed = args.pubkey is not None
    verdict = "ED25519_VERIFIED" if signed else "SHA256_INTEGRITY_OK_UNSIGNED"
    result = {
        "files_verified": len(entries),
        "manifest_sha256": sha256_bytes(manifest_bytes),
        "extra_files_count": len(extra_files),
        "extra_files": extra_files,
        "skipped_by_default": not_checked,
        "signature_verified": signed,
        "verdict": verdict,
    }
    sig_note = "Ed25519 signature verified" if signed else "unsigned SHA-256 integrity only"
    message = f"Verified {len(entries)} files ({sig_note}). Verdict {verdict}."
    if not_checked:
        message += f" Not checked: {', '.join(not_checked)}."
    return _report(args, result, 0, message, command_label="manifest verify")


def _rounding(args: argparse.Namespace) -> int:
    source: Path | None = args.input or args.csv or args.tsv or args.json_input
    provided_sources = sum(
        x is not None for x in (args.input, args.csv, args.tsv, args.json_input)
    )
    if provided_sources > 1:
        raise CliError(
            "ARGUMENTS_INVALID",
            "Specify only one of --input, --csv, --tsv, or --json-input",
        )
    if source is not None:
        if args.amount is not None or args.rate is not None:
            raise CliError(
                "ARGUMENTS_INVALID",
                "Batch file inputs cannot be combined with --amount or --rate",
            )
        explicit_fmt = args.format
        if args.csv is not None:
            explicit_fmt = explicit_fmt or "csv"
        elif args.tsv is not None:
            explicit_fmt = explicit_fmt or "tsv"
        elif args.json_input is not None:
            explicit_fmt = explicit_fmt or "json"
        batch = run_batch_rounding(
            source,
            fmt=explicit_fmt,
            amount_col=args.amount_col,
            rate_col=args.rate_col,
            id_col=args.id_col,
            rate_unit=args.rate_unit,
            only_drift=args.only_drift,
        )
        drift_count = int(batch["drift_count"])
        if not args.json:
            for row in batch["rows"]:
                prefix = f"Line {row['line']}"
                if "id" in row:
                    prefix += f" [{row['id']}]"
                print(f"{prefix}  {_rounding_line(row)}")
            print(
                f"Totals: exact={batch['total_exact']}  .NET={batch['total_dotnet']}  "
                f"SQL Server={batch['total_sql_server']}  net_drift={batch['total_drift']}  "
                f"abs_drift={batch['abs_total_drift']}"
            )
        exit_code = 0 if args.no_fail_on_drift else int(drift_count > 0)
        message = f"{drift_count} of {batch['rows_checked']} rows show drift."
        return _report(args, batch, exit_code, message)

    if args.amount is None or args.rate is None:
        raise CliError(
            "ARGUMENTS_INVALID",
            "Supply --amount and --rate together, or pass --csv/--tsv/--json-input/--input",
        )
    comparison = compare_rounding(args.amount, args.rate, rate_unit=args.rate_unit)
    exit_code = 0 if args.no_fail_on_drift else int(comparison["drift"] != "0.00")
    return _report(args, comparison, exit_code, _rounding_line(comparison))


def _parser() -> argparse.ArgumentParser:
    parser = ArgumentParser(
        description="Verify release manifests, QuorumProof bundles, and .NET vs SQL Server rounding offline",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--version", action="version", version=f"%(prog)s {__version__}"
    )
    parser.add_argument(
        "--json", action="store_true", help="Write one JSON object to stdout"
    )
    commands = parser.add_subparsers(dest="command", required=True)

    bundle = commands.add_parser(
        "bundle", help="Verify a QuorumProof evidence bundle directory", allow_abbrev=False
    )
    bundle.add_argument("directory", type=Path)
    bundle.add_argument(
        "--strict",
        action="store_true",
        help="Return exit 3 for every bundle verification failure",
    )
    bundle.add_argument(
        "--pubkey",
        type=Path,
        metavar="PEM",
        help="Verify with a trusted Ed25519 public key (requires [cryptography])",
    )
    bundle.add_argument(
        "--slh-dsa-pubkey",
        type=Path,
        metavar="PEM",
        help="Verify a Category-5 FIPS-205 SLH-DSA witness with a trusted public key PEM",
    )
    bundle.add_argument(
        "--require-slh-dsa",
        action="store_true",
        help="Fail closed unless a valid Category-5 FIPS-205 SLH-DSA witness is verified",
    )
    bundle.add_argument(
        "--release-policy",
        action="store_true",
        help="Enforce full release policy (classical + Category-5 SLH-DSA + tripwire anchor); fails closed without tripwire support",
    )
    bundle.add_argument(
        "--allow-legacy-sig",
        action="store_true",
        help="Accept a raw signature for a bundle without an envelope",
    )

    manifest = commands.add_parser(
        "manifest",
        help="Create or verify SHA-256 MANIFEST.sha256 for any release folder",
        allow_abbrev=False,
    )
    manifest_sub = manifest.add_subparsers(dest="manifest_action", required=True)

    m_create = manifest_sub.add_parser(
        "create",
        help="Hash all regular files in a directory into MANIFEST.sha256",
        allow_abbrev=False,
    )
    m_create.add_argument("directory", type=Path)
    m_create.add_argument(
        "--output",
        type=Path,
        metavar="FILE",
        help="Output manifest path (default: <directory>/MANIFEST.sha256)",
    )
    m_create.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Filename or relative path glob to skip (repeatable)",
    )
    m_create.add_argument(
        "--sign-key",
        type=Path,
        metavar="PEM",
        help="Sign manifest with an unencrypted Ed25519 private key (requires [cryptography])",
    )
    m_create.add_argument(
        "--envelope",
        type=Path,
        metavar="FILE",
        help="Signature envelope output path (default: <directory>/MANIFEST.sig.json)",
    )

    m_verify = manifest_sub.add_parser(
        "verify",
        help="Verify a directory against MANIFEST.sha256 offline",
        allow_abbrev=False,
    )
    m_verify.add_argument("directory", type=Path)
    m_verify.add_argument(
        "--manifest",
        type=Path,
        metavar="FILE",
        help="Manifest path (default: <directory>/MANIFEST.sha256)",
    )
    m_verify.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="Glob pattern ignored during extra-file detection (repeatable)",
    )
    m_verify.add_argument(
        "--strict",
        action="store_true",
        help="Fail on unmanifested extra files and return exit 3 on any verification failure",
    )
    m_verify.add_argument(
        "--fail-on-extra",
        action="store_true",
        help="Fail with exit 1 if unmanifested files exist in the directory",
    )
    m_verify.add_argument(
        "--pubkey",
        type=Path,
        metavar="PEM",
        help="Verify Ed25519 signature with trusted public key (requires [cryptography])",
    )
    m_verify.add_argument(
        "--envelope",
        type=Path,
        metavar="FILE",
        help="Signature envelope path (default: <directory>/MANIFEST.sig.json)",
    )
    m_verify.add_argument(
        "--allow-legacy-sig",
        action="store_true",
        help="Accept legacy raw signature if MANIFEST.sig.json is absent",
    )

    rounding = commands.add_parser(
        "rounding",
        help="Compare .NET MidpointRounding.ToEven vs SQL Server ROUND()",
        allow_abbrev=False,
    )
    rounding.add_argument("--amount")
    rounding.add_argument(
        "--rate", help="Multiplier as fraction (0.0575) or percent (with --rate-unit percent)"
    )
    rounding.add_argument(
        "--input",
        type=Path,
        metavar="FILE",
        help="Batch CSV, TSV, or JSON file (or '-' with --format)",
    )
    rounding.add_argument(
        "--csv",
        type=Path,
        metavar="FILE",
        help="UTF-8 CSV with amount and rate columns",
    )
    rounding.add_argument(
        "--tsv",
        type=Path,
        metavar="FILE",
        help="UTF-8 TSV with amount and rate columns",
    )
    rounding.add_argument(
        "--json-input",
        type=Path,
        metavar="FILE",
        help="UTF-8 JSON array (or {'rows': [...]}) with amount and rate keys",
    )
    rounding.add_argument(
        "--format",
        choices=("csv", "tsv", "json"),
        help="Explicit input format (auto-detected from extension otherwise)",
    )
    rounding.add_argument(
        "--amount-col", default="amount", help="Column/key name for base amount (default: amount)"
    )
    rounding.add_argument(
        "--rate-col", default="rate", help="Column/key name for rate (default: rate)"
    )
    rounding.add_argument(
        "--id-col", default=None, help="Optional column/key name to preserve row IDs"
    )
    rounding.add_argument(
        "--rate-unit",
        choices=("fraction", "percent"),
        default="fraction",
        help="Interpret rates as fraction (0.0575) or percent (5.75)",
    )
    rounding.add_argument(
        "--only-drift",
        action="store_true",
        help="Include only drifting rows in 'rows' output (totals remain full batch)",
    )
    rounding.add_argument(
        "--no-fail-on-drift",
        action="store_true",
        help="Return exit 0 instead of 1 when valid input contains rounding drift",
    )

    commands.add_parser(
        "mcp",
        help="Run offline stdlib-only MCP JSON-RPC 2.0 server over stdio",
        allow_abbrev=False,
    )

    for command in (bundle, rounding, m_create, m_verify):
        command.add_argument(
            "--json",
            action="store_true",
            default=argparse.SUPPRESS,
            help="Write one JSON object to stdout",
        )
    return parser


def _rounding_line(row: Mapping[str, object]) -> str:
    return f".NET {row['dotnet']}  SQL Server {row['sql_server']}  drift {row['drift']}  exact {row['exact']}"


def _report(
    args: argparse.Namespace,
    result: Mapping[str, object],
    exit_code: int,
    message: str,
    *,
    command_label: str | None = None,
) -> int:
    if args.json:
        status = "pass"
        if exit_code:
            status = "drift" if args.command == "rounding" else "tamper"
        print(
            json.dumps(
                {
                    "command": command_label or args.command,
                    "exit_code": exit_code,
                    "status": status,
                    **result,
                }
            )
        )
    else:
        print(message)
    return exit_code


def main(argv: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if argv is None else argv
    if os.name == "nt" and hasattr(sys.stdout, "reconfigure"):
        # Redirected output uses the ANSI code page, which cannot hold every file name.
        sys.stdout.reconfigure(errors="backslashreplace")
    args = None
    try:
        args = _parser().parse_args(arguments)
        if args.command == "bundle":
            return _bundle(args)
        if args.command == "manifest":
            if args.manifest_action == "create":
                return _manifest_create(args)
            return _manifest_verify(args)
        if args.command == "mcp":
            from .mcp_server import serve_stdio

            return serve_stdio()
        return _rounding(args)
    except CliError as exc:
        strict = (
            args is not None
            and args.command in ("bundle", "manifest")
            and getattr(args, "strict", False)
        )
        exit_code = 3 if strict else exc.exit_code
        json_output = args.json if args is not None else "--json" in arguments
        cmd_name = None
        if args is not None:
            cmd_name = (
                f"manifest {args.manifest_action}"
                if args.command == "manifest" and getattr(args, "manifest_action", None)
                else args.command
            )
        if json_output:
            print(
                json.dumps(
                    {
                        "command": cmd_name,
                        "exit_code": exit_code,
                        "status": "tamper" if exc.exit_code == 1 else "invalid",
                        "error": exc.code,
                        "message": str(exc),
                    }
                )
            )
        else:
            print(f"{exc.code}: {exc}", file=sys.stderr)
        return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
