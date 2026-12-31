#!/usr/bin/env python3
"""Composite GitHub Action runner for quorumproof-verify strict offline checks.

Reads inputs from environment variables (or CLI flags for direct local execution),
invokes single-pass descriptor-pinned bundle verification, emits structured GitHub
Actions outputs, and writes a Markdown signoff table to GITHUB_STEP_SUMMARY.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Mapping

TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
FALSE_VALUES = frozenset({"0", "false", "no", "off"})
SUPPORTED_VERDICTS = frozenset(
    {"PASS_READY_FOR_RELEASE", "HOLD_REGRESSION_DETECTED", "INTEGRITY_OK_UNSIGNED"}
)
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_LINE_BREAK_RE = re.compile(r"[\r\n\x0b\x0c\x85\u2028\u2029]")
_BACKTICK_RUN_RE = re.compile(r"`+")
_REQUIRED_CHECK_STR_FIELDS = ("check_id", "invoice_or_order")
_REQUIRED_CHECK_INT_FIELDS = ("expected_cents", "actual_cents", "delta_cents")
MAX_STEP_SUMMARY_BYTES = 1024 * 1024
# A final, bounded correction must fit even if the full diagnostic does not.
_FAILURE_NOTICE_BYTES = 256


def _expand_input_path(raw: str, *, name: str) -> Path:
    """Expand user home prefixes without stripping path whitespace or leaking RuntimeError."""
    try:
        return Path(raw).expanduser()
    except RuntimeError as exc:
        raise ValueError(f"Cannot expand home directory in {name}: {exc}") from exc


def _parse_bool(raw: str | None, *, default: bool = False, name: str = "boolean input") -> bool:
    """Strictly parse explicit boolean strings; preserve default only when unset/empty."""
    if raw is None or raw == "":
        return default
    stripped = raw.strip()
    if not stripped:
        raise ValueError(f"Invalid whitespace-only boolean value for {name}: {raw!r}")
    lowered = stripped.lower()
    if lowered in TRUE_VALUES:
        return True
    if lowered in FALSE_VALUES:
        return False
    raise ValueError(
        f"Invalid boolean value for {name}: {raw!r} (expected one of true/false/1/0/yes/no/on/off)"
    )


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"Verifier JSON output contains duplicate key {key!r}")
        obj[key] = value
    return obj


def _reject_json_constant(constant: str) -> Any:
    raise ValueError(f"Verifier JSON output contains nonstandard constant {constant!r}")


def _parse_verifier_json_output(raw_stdout: str) -> dict[str, Any]:
    """Parse one complete JSON object from verifier output, rejecting malformed or ambiguous text."""
    if not isinstance(raw_stdout, str) or not raw_stdout.strip():
        raise ValueError("Verifier produced empty output")
    try:
        decoded = json.loads(
            raw_stdout,
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_json_constant,
        )
    except json.JSONDecodeError as exc:
        raise ValueError("Verifier emitted non-JSON output") from exc
    if not isinstance(decoded, dict):
        raise ValueError("Verifier JSON output must be a JSON object")
    return decoded


def _validate_check_item(item: Any, index: int) -> dict[str, Any]:
    """Validate one check ledger entry and return a defensive normalized copy."""
    if not isinstance(item, Mapping):
        raise ValueError(f"Verified check at index {index} must be a mapping")

    for field in _REQUIRED_CHECK_STR_FIELDS:
        if field not in item or not isinstance(item[field], str):
            raise ValueError(f"Verified check at index {index} missing or non-string {field!r}")

    if "category" in item and not isinstance(item["category"], str):
        raise ValueError(f"Verified check at index {index} has non-string 'category'")

    for field in _REQUIRED_CHECK_INT_FIELDS:
        if field not in item or type(item[field]) is not int:
            raise ValueError(f"Verified check at index {index} missing or non-integer {field!r}")

    if "passed" not in item or type(item["passed"]) is not bool:
        raise ValueError(f"Verified check at index {index} must have a boolean 'passed' field")

    expected_cents: int = item["expected_cents"]
    actual_cents: int = item["actual_cents"]
    delta_cents: int = item["delta_cents"]
    passed: bool = item["passed"]

    if actual_cents - expected_cents != delta_cents:
        raise ValueError(f"Verified check at index {index} has inconsistent delta_cents")
    if passed is not (delta_cents == 0):
        raise ValueError(f"Verified check at index {index} has passed/delta_cents mismatch")

    return {
        "check_id": item["check_id"],
        "invoice_or_order": item["invoice_or_order"],
        "expected_cents": expected_cents,
        "actual_cents": actual_cents,
        "delta_cents": delta_cents,
        "passed": passed,
    }


def _validate_verified_result(
    payload: Mapping[str, Any],
    *,
    checks: Any,
    expect_signature: bool | None = None,
) -> tuple[str, bool, str, str, int, int, list[dict[str, Any]], int | None]:
    """Validate strict field types and invariants on verified bundle metadata."""
    verdict = payload.get("verdict")
    if not isinstance(verdict, str) or verdict not in SUPPORTED_VERDICTS:
        raise ValueError(f"Unsupported or missing verifier verdict: {verdict!r}")

    sig_raw = payload.get("signature_verified")
    if type(sig_raw) is not bool:
        raise ValueError(f"signature_verified must be a JSON boolean, got {type(sig_raw).__name__}")
    signature_verified = sig_raw is True

    if expect_signature is True and not signature_verified:
        raise ValueError("Trusted pubkey was supplied, so signature_verified must be true")
    if expect_signature is False and signature_verified:
        raise ValueError("No trusted pubkey was supplied, so signature_verified must be false")

    bundle_sha256 = payload.get("manifest_sha256")
    if not isinstance(bundle_sha256, str) or not SHA256_HEX_RE.fullmatch(bundle_sha256):
        raise ValueError("Verified manifest_sha256 is missing or malformed")

    chain_head_sha256 = payload.get("chain_head_sha256")
    if not isinstance(chain_head_sha256, str) or not SHA256_HEX_RE.fullmatch(chain_head_sha256):
        raise ValueError("Verified chain_head_sha256 is missing or malformed")

    matched_count = payload.get("matched_count")
    drift_count = payload.get("drift_count")
    if type(matched_count) is not int or matched_count < 0:
        raise ValueError("Verified matched_count must be a nonnegative integer")
    if type(drift_count) is not int or drift_count < 0:
        raise ValueError("Verified drift_count must be a nonnegative integer")

    if not isinstance(checks, list) or not checks:
        raise ValueError("Verified checks list must be a non-empty list")
    if len(checks) != matched_count + drift_count:
        raise ValueError("Verified checks list length is inconsistent with counts")

    if "total_checks" in payload:
        total_checks = payload["total_checks"]
        if type(total_checks) is not int or total_checks != len(checks):
            raise ValueError("Verified total_checks disagrees with checks list length")

    validated_checks: list[dict[str, Any]] = []
    computed_matched = 0
    computed_drift = 0
    for idx, item in enumerate(checks):
        validated = _validate_check_item(item, idx)
        if validated["passed"]:
            computed_matched += 1
        else:
            computed_drift += 1
        validated_checks.append(validated)

    if computed_matched != matched_count or computed_drift != drift_count:
        raise ValueError(
            f"Verified check ledger counts (matched={computed_matched}, drift={computed_drift}) "
            f"disagree with reported counts (matched={matched_count}, drift={drift_count})"
        )

    expected_bundle_verdict = (
        "PASS_READY_FOR_RELEASE" if computed_drift == 0 else "HOLD_REGRESSION_DETECTED"
    )
    if "bundle_verdict" in payload:
        bundle_verdict = payload["bundle_verdict"]
        if not isinstance(bundle_verdict, str) or bundle_verdict != expected_bundle_verdict:
            raise ValueError(
                f"Verifier bundle_verdict {bundle_verdict!r} disagrees with expected "
                f"{expected_bundle_verdict!r}"
            )

    expected_verdict = (
        "HOLD_REGRESSION_DETECTED"
        if computed_drift > 0
        else ("PASS_READY_FOR_RELEASE" if signature_verified else "INTEGRITY_OK_UNSIGNED")
    )
    if verdict != expected_verdict:
        raise ValueError(
            f"Verifier verdict {verdict!r} disagrees with expected {expected_verdict!r}"
        )

    llm_calls: int | None = None
    if "llm_calls_in_verdict_path" in payload:
        raw_llm = payload["llm_calls_in_verdict_path"]
        if type(raw_llm) is not int or raw_llm != 0:
            raise ValueError("llm_calls_in_verdict_path must be integer 0")
        llm_calls = raw_llm

    return (
        verdict,
        signature_verified,
        bundle_sha256,
        chain_head_sha256,
        computed_matched,
        computed_drift,
        validated_checks,
        llm_calls,
    )


def _sanitize_single_line(raw: Any) -> str:
    return _LINE_BREAK_RE.sub(" ", str(raw))


def _write_text_append(stream, data: bytes) -> None:
    pending = memoryview(data)
    while pending:
        written = stream.write(pending)
        if not written or written < 0 or written > len(pending):
            raise OSError("append made no progress")
        pending = pending[written:]
    stream.flush()


def _is_windows_reparse_point(st: os.stat_result) -> bool:
    attrs = getattr(st, "st_file_attributes", 0)
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return bool(reparse_flag and (attrs & reparse_flag))


def _open_publication_fd(target: str | os.PathLike[str], _flags: int) -> int:
    """Open a regular publication destination without following symlinks; create missing files with 0600."""
    target_path = os.fspath(target)
    base_flags = (
        os.O_RDWR
        | os.O_APPEND
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    nofollow = getattr(os, "O_NOFOLLOW", 0)

    fd = -1
    created = False
    for _ in range(3):
        if nofollow == 0:
            try:
                pre_lst = os.lstat(target_path)
            except FileNotFoundError:
                pre_lst = None
            if pre_lst is not None:
                if stat.S_ISLNK(pre_lst.st_mode) or _is_windows_reparse_point(pre_lst):
                    raise OSError("GitHub file must not be a symlink")
                if not stat.S_ISREG(pre_lst.st_mode):
                    raise OSError("GitHub file must be a regular file")

        try:
            fd = os.open(target_path, base_flags | nofollow)
            created = False
            break
        except FileNotFoundError:
            try:
                fd = os.open(
                    target_path,
                    base_flags | os.O_CREAT | os.O_EXCL | nofollow,
                    0o600,
                )
                created = True
                break
            except FileExistsError:
                continue
    else:
        raise OSError("GitHub file changed concurrently during open")

    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise OSError("GitHub file must be a regular file")
        if nofollow == 0:
            post_lst = os.lstat(target_path)
            if stat.S_ISLNK(post_lst.st_mode) or _is_windows_reparse_point(post_lst):
                raise OSError("GitHub file must not be a symlink")
            if not os.path.samestat(post_lst, fst):
                raise OSError("GitHub file changed concurrently during open")
        if created and hasattr(os, "fchmod"):
            if stat.S_IMODE(fst.st_mode) != 0o600:
                os.fchmod(fd, 0o600)
        if hasattr(os, "O_NONBLOCK") and hasattr(os, "set_blocking"):
            os.set_blocking(fd, True)
    except BaseException:
        os.close(fd)
        raise
    return fd


def _open_publication_stream(path: str):
    """Open and exclusively lock a regular publication file without following symlinks."""
    stream = open(path, "a+b", buffering=0, opener=_open_publication_fd)
    try:
        fd = stream.fileno()
        # The OS releases these locks when the descriptor closes. Fail on
        # contention instead of deadlocking on aliased summary/output files.
        if os.name == "nt":
            import msvcrt

            stream.seek(0)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BaseException:
        try:
            stream.close()
        except OSError:
            pass
        raise
    return stream


def _stream_needs_leading_newline(stream, size: int) -> bool:
    if size <= 0:
        return False
    stream.seek(size - 1)
    return stream.read(1) != b"\n"


def _append_locked(stream, data: bytes, *, max_total_bytes: int | None = None) -> None:
    if not data:
        return
    size = os.fstat(stream.fileno()).st_size
    if _stream_needs_leading_newline(stream, size):
        data = b"\n" + data
    if max_total_bytes is not None and size + len(data) > max_total_bytes:
        raise OSError(
            f"Append of {len(data)} bytes would exceed {max_total_bytes}-byte limit "
            f"(current size {size})"
        )
    stream.seek(0, os.SEEK_END)
    _write_text_append(stream, data)


@contextmanager
def _publication(
    path: str | None, content: str, *, retry_of: tuple[os.stat_result, bytes] | None = None,
):
    """Open, lock, and append to a shared GitHub destination without truncating concurrent writes."""
    if not path:
        yield
        return
    data = content.encode("utf-8")
    stream = _open_publication_stream(path)
    try:
        if retry_of is not None:
            # A short write can end inside a key. A bare key on its own line
            # prevents the runner from parsing subsequent failure overrides.
            # Only complete our own prefix on the same inode, never truncate.
            before, attempted = retry_of
            current = os.fstat(stream.fileno())
            length = current.st_size - before.st_size
            if os.path.samestat(before, current) and 0 < length < len(attempted):
                stream.seek(before.st_size)
                prefix = stream.read(length)
                if prefix == attempted[:length]:
                    fragment = prefix.rsplit(b"\n", 1)[-1]
                    if fragment and b"=" not in fragment:
                        stream.seek(0, os.SEEK_END)
                        _write_text_append(stream, b"=\n")
        _append_locked(stream, data)
        yield
    except BaseException:
        try:
            stream.close()
        except OSError:
            pass
        raise
    stream.close()


def _build_outputs(
    *,
    verdict: str,
    bundle_sha256: str,
    chain_head_sha256: str,
    matched_count: int,
    drift_count: int,
    signature_verified: bool,
    action_exit_code: int,
    verifier_exit_code: int,
) -> dict[str, str]:
    return {
        "bundle_sha256": bundle_sha256,
        "chain_head_sha256": chain_head_sha256,
        "matched_count": str(matched_count),
        "drift_count": str(drift_count),
        "signature_verified": "true" if signature_verified else "false",
        "action_exit_code": str(action_exit_code),
        "verifier_exit_code": str(verifier_exit_code),
        "exit_code": str(action_exit_code),
        # The verdict commits the record. Never publish PASS before its metadata.
        "verdict": verdict,
    }


def _render_outputs(outputs: Mapping[str, str]) -> str:
    return "".join(
        f"{key}={_sanitize_single_line(value)}\n" for key, value in outputs.items()
    )


def _write_outputs(outputs: Mapping[str, str]) -> None:
    with _publication(os.environ.get("GITHUB_OUTPUT"), _render_outputs(outputs)):
        pass


def _format_cents(cents: int) -> str:
    sign = "-" if cents < 0 else ""
    whole, frac = divmod(abs(cents), 100)
    return f"{sign}${whole:,}.{frac:02d}"


def _format_delta_cents(cents: int) -> str:
    if cents == 0:
        return "$0.00"
    sign = "+" if cents > 0 else "-"
    whole, frac = divmod(abs(cents), 100)
    return f"{sign}${whole:,}.{frac:02d}"


def _md_cell(raw: Any) -> str:
    """Encode a reversible JSON string body with no raw Markdown delimiters."""
    return (json.dumps(str(raw), ensure_ascii=True)[1:-1]
            .replace(chr(96), "\\u0060")
            .replace("|", "\\u007c")
            .replace("<", "\\u003c")
            .replace(">", "\\u003e")
            .replace("&", "\\u0026")
            .replace(" ", "\\u0020"))


def _md_code_span(raw: Any) -> str:
    """Render arbitrary text inside a safely delimited CommonMark inline code span."""
    # Escape invisible formatting controls and unpaired surrogates before
    # measuring UTF-8 length. Keep backticks for the CommonMark fence below.
    text = json.dumps(_sanitize_single_line(raw), ensure_ascii=True)[1:-1]
    if not text:
        return "`(none)`"
    max_run = max((len(m.group(0)) for m in _BACKTICK_RUN_RE.finditer(text)), default=0)
    fence = "`" * (max_run + 1)
    needs_padding = (
        text.startswith("`")
        or text.endswith("`")
        or (text.startswith(" ") and text.endswith(" ") and bool(text.strip()))
    )
    if needs_padding:
        return f"{fence} {text} {fence}"
    return f"{fence}{text}{fence}"


def _render_step_summary(
    *,
    bundle_dir: Path,
    verdict: str,
    bundle_sha256: str,
    chain_head_sha256: str,
    matched_count: int,
    drift_count: int,
    signature_verified: bool,
    action_exit_code: int,
    verifier_exit_code: int,
    llm_calls_in_verdict_path: int | None,
    error_code: str,
    error_message: str,
    checks: list[dict[str, Any]],
    max_bytes: int = MAX_STEP_SUMMARY_BYTES,
) -> str:
    if type(max_bytes) is not int or max_bytes < 0:
        raise ValueError(f"Step summary byte budget must be a nonnegative integer, got {max_bytes!r}")

    validated_checks = [_validate_check_item(item, idx) for idx, item in enumerate(checks)]

    llm_cell = str(llm_calls_in_verdict_path) if llm_calls_in_verdict_path is not None else "unavailable"
    header_lines: list[str] = [
        "## QuorumProof Offline Release Verification",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Verdict | `{_md_cell(verdict)}` |",
        f"| Bundle Directory | `{_md_cell(bundle_dir)}` |",
        f"| Manifest SHA-256 | `{_md_cell(bundle_sha256 or 'unavailable')}` |",
        f"| Chain Head SHA-256 | `{_md_cell(chain_head_sha256 or 'unavailable')}` |",
        f"| Ed25519 Signature | `{'verified' if signature_verified else 'not_verified'}` |",
        f"| Matched Checks | `{matched_count}` |",
        f"| Drift Checks | `{drift_count}` |",
        f"| Action Exit Code | `{action_exit_code}` |",
        f"| Verifier Exit Code | `{verifier_exit_code}` |",
        f"| LLM Calls in Verdict Path | `{_md_cell(llm_cell)}` |",
        "| Control Mapping | `PCAOB AS 2201 / SOX 404 ITGC / SOC 2 CC8.1` |",
    ]

    if error_code:
        header_lines.extend(
            [
                "",
                "### Failure Details (Fail-Closed)",
                "",
                f"- Error Code: `{_md_cell(error_code)}`",
                f"- Message: {_md_code_span(error_message)}",
            ]
        )

    def _lines_utf8_bytes(seq: list[str]) -> int:
        return sum(len(line.encode("utf-8")) + 1 for line in seq)

    header_bytes = _lines_utf8_bytes(header_lines)
    if header_bytes > max_bytes:
        raise ValueError(
            f"Step summary header requires {header_bytes} UTF-8 bytes, exceeding budget of {max_bytes} bytes"
        )

    if not validated_checks:
        return "\n".join(header_lines) + "\n"

    ledger_header_lines = [
        "",
        "### Verified Check Ledger",
        "",
        "| Check ID | Record | Expected | Actual | Delta | Status |",
        "| --- | --- | ---: | ---: | ---: | --- |",
    ]
    ledger_header_bytes = _lines_utf8_bytes(ledger_header_lines)
    total_checks = len(validated_checks)
    total_hold = sum(1 for item in validated_checks if not item["passed"])

    def _omission_lines(omitted_count: int, omitted_hold: int) -> list[str]:
        return [
            "",
            (
                f"_Omitted {omitted_count} of {total_checks} verified check ledger "
                f"entries ({omitted_hold} HOLD) to stay within the {max_bytes}-byte "
                "step summary UTF-8 budget._"
            ),
        ]

    rendered_rows: list[tuple[str, int, bool]] = []
    used_bytes = header_bytes + ledger_header_bytes
    truncated = False

    if used_bytes > max_bytes:
        truncated = True
    else:
        for validated in validated_checks:
            status = "PASS" if validated["passed"] else "HOLD"
            row = "| `{check_id}` | `{rec}` | {exp} | {act} | {delta} | `{status}` |".format(
                check_id=_md_cell(validated["check_id"]),
                rec=_md_cell(validated["invoice_or_order"]),
                exp=_format_cents(validated["expected_cents"]),
                act=_format_cents(validated["actual_cents"]),
                delta=_format_delta_cents(validated["delta_cents"]),
                status=status,
            )
            row_bytes = len(row.encode("utf-8")) + 1
            if used_bytes + row_bytes > max_bytes:
                truncated = True
                break
            rendered_rows.append((row, row_bytes, validated["passed"]))
            used_bytes += row_bytes

    if not truncated:
        lines = header_lines + ledger_header_lines + [row for row, _, _ in rendered_rows]
    else:
        included_hold = sum(1 for _, _, passed in rendered_rows if not passed)
        omitted_count = total_checks - len(rendered_rows)
        omitted_hold = total_hold - included_hold
        notice_lines = _omission_lines(omitted_count, omitted_hold)
        notice_bytes = _lines_utf8_bytes(notice_lines)

        while rendered_rows and used_bytes + notice_bytes > max_bytes:
            _, popped_bytes, popped_passed = rendered_rows.pop()
            used_bytes -= popped_bytes
            omitted_count += 1
            if not popped_passed:
                omitted_hold += 1
            notice_lines = _omission_lines(omitted_count, omitted_hold)
            notice_bytes = _lines_utf8_bytes(notice_lines)

        if rendered_rows and used_bytes + notice_bytes <= max_bytes:
            lines = (
                header_lines
                + ledger_header_lines
                + [row for row, _, _ in rendered_rows]
                + notice_lines
            )
        else:
            omitted_count = total_checks
            omitted_hold = total_hold
            notice_lines = _omission_lines(omitted_count, omitted_hold)
            notice_bytes = _lines_utf8_bytes(notice_lines)
            if header_bytes + notice_bytes > max_bytes:
                raise ValueError(
                    f"Step summary requires {header_bytes + notice_bytes} UTF-8 bytes, "
                    f"exceeding budget of {max_bytes} bytes"
                )
            lines = header_lines + notice_lines

    result = "\n".join(lines) + "\n"
    if len(result.encode("utf-8")) > max_bytes:
        raise ValueError(f"Rendered step summary exceeded UTF-8 byte budget of {max_bytes} bytes")
    return result


def _publish_step_summary(
    summary_path: str, summary_kwargs: Mapping[str, Any], *, correction: bool = False
) -> None:
    stream = _open_publication_stream(summary_path)
    try:
        st = os.fstat(stream.fileno())
        needs_nl = _stream_needs_leading_newline(stream, st.st_size)
        remaining = MAX_STEP_SUMMARY_BYTES - st.st_size - (1 if needs_nl else 0)
        if remaining < 0:
            raise OSError(
                f"GITHUB_STEP_SUMMARY already exceeds {MAX_STEP_SUMMARY_BYTES}-byte limit"
            )
        try:
            rendered = _render_step_summary(**summary_kwargs, max_bytes=remaining)
        except ValueError:
            if not correction:
                raise
            code = summary_kwargs["error_code"]
            rendered = (
                "\n**Publication failed. Disregard the preceding verification.**\n\n"
                f"Verdict: TAMPER_OR_INVALID. Action exit code: 3. Error: {code}.\n"
            )
            if len(rendered.encode("utf-8")) > min(remaining, _FAILURE_NOTICE_BYTES):
                raise
        _append_locked(
            stream,
            rendered.encode("utf-8"),
            max_total_bytes=MAX_STEP_SUMMARY_BYTES,
        )
    except BaseException:
        try:
            stream.close()
        except OSError:
            pass
        raise
    stream.close()


def _write_step_summary(
    *,
    bundle_dir: Path,
    verdict: str,
    bundle_sha256: str,
    chain_head_sha256: str,
    matched_count: int,
    drift_count: int,
    signature_verified: bool,
    action_exit_code: int,
    verifier_exit_code: int,
    llm_calls_in_verdict_path: int | None,
    error_code: str,
    error_message: str,
    checks: list[dict[str, Any]],
) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    _publish_step_summary(
        summary_path,
        {
            "bundle_dir": bundle_dir,
            "verdict": verdict,
            "bundle_sha256": bundle_sha256,
            "chain_head_sha256": chain_head_sha256,
            "matched_count": matched_count,
            "drift_count": drift_count,
            "signature_verified": signature_verified,
            "action_exit_code": action_exit_code,
            "verifier_exit_code": verifier_exit_code,
            "llm_calls_in_verdict_path": llm_calls_in_verdict_path,
            "error_code": error_code,
            "error_message": error_message,
            "checks": checks,
        },
    )


def _build_report(
    *,
    action_exit_code: int,
    verifier_exit_code: int,
    verdict: str,
    bundle_sha256: str,
    chain_head_sha256: str,
    matched_count: int,
    drift_count: int,
    signature_verified: bool,
    error_code: str,
    error_message: str,
) -> dict[str, Any]:
    return {
        "action_exit_code": action_exit_code,
        "verifier_exit_code": verifier_exit_code,
        "verdict": verdict,
        "bundle_sha256": bundle_sha256,
        "chain_head_sha256": chain_head_sha256,
        "matched_count": matched_count,
        "drift_count": drift_count,
        "signature_verified": signature_verified,
        "error": error_code or None,
        "message": error_message or None,
    }


def _print_report(text: str) -> None:
    try:
        print(text, flush=True)
    except BrokenPipeError:
        if __name__ == "__main__" and sys.stdout is sys.__stdout__:
            # CPython retries a buffered flush at shutdown and otherwise
            # replaces the action's failure code with exit status 120.
            with open(os.devnull, "wb") as sink:
                os.dup2(sink.fileno(), sys.stdout.fileno())
        raise


def _same_destination(summary_path: str | None, output_path: str | None) -> bool:
    """Detect aliases before a second lock attempt can obscure the conflict."""
    if not summary_path or not output_path:
        return False
    if os.path.normcase(os.path.abspath(summary_path)) == os.path.normcase(os.path.abspath(output_path)):
        return True
    try:
        return os.path.samestat(os.lstat(summary_path), os.lstat(output_path))
    except (OSError, ValueError):
        # The destination may not exist yet. Also check both open descriptors.
        return False


def _emit_result(
    *,
    bundle_dir: Path,
    verdict: str,
    bundle_sha256: str,
    chain_head_sha256: str,
    matched_count: int,
    drift_count: int,
    signature_verified: bool,
    action_exit_code: int,
    verifier_exit_code: int,
    llm_calls_in_verdict_path: int | None,
    error_code: str,
    error_message: str,
    checks: list[dict[str, Any]],
) -> tuple[int, dict[str, Any]]:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")

    def _fail_closed_state(code: str, message: str) -> tuple[int, dict[str, str], dict[str, Any], str]:
        fail_outputs = _build_outputs(
            verdict="TAMPER_OR_INVALID",
            bundle_sha256="",
            chain_head_sha256="",
            matched_count=0,
            drift_count=0,
            signature_verified=False,
            action_exit_code=3,
            verifier_exit_code=3,
        )
        fail_report = _build_report(
            action_exit_code=3,
            verifier_exit_code=3,
            verdict="TAMPER_OR_INVALID",
            bundle_sha256="",
            chain_head_sha256="",
            matched_count=0,
            drift_count=0,
            signature_verified=False,
            error_code=code,
            error_message=message,
        )
        return 3, fail_outputs, fail_report, json.dumps(fail_report, sort_keys=True)

    # 1. Render complete summary, outputs, and JSON report in memory before writing any file.
    summary_kwargs: dict[str, Any] = {
        "bundle_dir": bundle_dir,
        "verdict": verdict,
        "bundle_sha256": bundle_sha256,
        "chain_head_sha256": chain_head_sha256,
        "matched_count": matched_count,
        "drift_count": drift_count,
        "signature_verified": signature_verified,
        "action_exit_code": action_exit_code,
        "verifier_exit_code": verifier_exit_code,
        "llm_calls_in_verdict_path": llm_calls_in_verdict_path,
        "error_code": error_code,
        "error_message": error_message,
        "checks": checks,
    }
    try:
        summary_markdown = _render_step_summary(**summary_kwargs)
        outputs = _build_outputs(
            verdict=verdict,
            bundle_sha256=bundle_sha256,
            chain_head_sha256=chain_head_sha256,
            matched_count=matched_count,
            drift_count=drift_count,
            signature_verified=signature_verified,
            action_exit_code=action_exit_code,
            verifier_exit_code=verifier_exit_code,
        )
        report = _build_report(
            action_exit_code=action_exit_code,
            verifier_exit_code=verifier_exit_code,
            verdict=verdict,
            bundle_sha256=bundle_sha256,
            chain_head_sha256=chain_head_sha256,
            matched_count=matched_count,
            drift_count=drift_count,
            signature_verified=signature_verified,
            error_code=error_code,
            error_message=error_message,
        )
        report_json = json.dumps(report, sort_keys=True)
    except (ValueError, TypeError, KeyError) as exc:
        err_msg = f"Failed to format verification summary: {exc}"
        action_exit_code, outputs, report, report_json = _fail_closed_state(
            "SUMMARY_FORMAT_FAILED", err_msg
        )
        summary_kwargs = {
            "bundle_dir": bundle_dir,
            "verdict": "TAMPER_OR_INVALID",
            "bundle_sha256": "",
            "chain_head_sha256": "",
            "matched_count": 0,
            "drift_count": 0,
            "signature_verified": False,
            "action_exit_code": 3,
            "verifier_exit_code": 3,
            "llm_calls_in_verdict_path": None,
            "error_code": "SUMMARY_FORMAT_FAILED",
            "error_message": err_msg,
            "checks": [],
        }
        try:
            summary_markdown = _render_step_summary(**summary_kwargs)
        except (ValueError, TypeError, KeyError):
            summary_kwargs["bundle_dir"] = Path("<omitted>")
            summary_kwargs["error_message"] = err_msg[:4096]
            summary_markdown = _render_step_summary(**summary_kwargs)

    # 2. Validate, lock, write, and close both files before emitting stdout so
    # close errors never follow an authoritative success report on stdout.
    # Never truncate shared destinations; append fail-closed overrides instead.
    output_path = os.environ.get("GITHUB_OUTPUT")
    code = "STEP_SUMMARY_WRITE_FAILED"
    summary_stream = None
    output_stream = None
    output_attempt = None
    destination_conflict = _same_destination(summary_path, output_path)
    try:
        if destination_conflict:
            code = "GITHUB_OUTPUT_WRITE_FAILED"
            raise OSError("GITHUB_OUTPUT and GITHUB_STEP_SUMMARY must not reference the same file")
        summary_data = b""
        summary_st = None
        if summary_path:
            summary_stream = _open_publication_stream(summary_path)
            summary_st = os.fstat(summary_stream.fileno())
            needs_nl = _stream_needs_leading_newline(summary_stream, summary_st.st_size)
            remaining = MAX_STEP_SUMMARY_BYTES - summary_st.st_size - (1 if needs_nl else 0)
            if action_exit_code == 0:
                remaining -= _FAILURE_NOTICE_BYTES
            if remaining < 0:
                raise OSError(
                    f"GITHUB_STEP_SUMMARY already exceeds {MAX_STEP_SUMMARY_BYTES}-byte limit"
                )
            summary_data = summary_markdown.encode("utf-8")
            if len(summary_data) > remaining:
                summary_markdown = _render_step_summary(**summary_kwargs, max_bytes=remaining)
                summary_data = summary_markdown.encode("utf-8")

        code = "GITHUB_OUTPUT_WRITE_FAILED"
        if output_path:
            output_stream = _open_publication_stream(output_path)
            if summary_st is not None and os.path.samestat(
                summary_st, os.fstat(output_stream.fileno())
            ):
                destination_conflict = True
                raise OSError(
                    "GITHUB_OUTPUT and GITHUB_STEP_SUMMARY must not reference the same file"
                )

        if summary_stream is not None:
            code = "STEP_SUMMARY_WRITE_FAILED"
            stream_to_close = summary_stream
            summary_stream = None
            try:
                _append_locked(
                    stream_to_close,
                    summary_data,
                    max_total_bytes=MAX_STEP_SUMMARY_BYTES,
                )
            except BaseException:
                try:
                    stream_to_close.close()
                except OSError:
                    pass
                raise
            stream_to_close.close()

        if output_stream is not None:
            code = "GITHUB_OUTPUT_WRITE_FAILED"
            stream_to_close = output_stream
            output_stream = None
            try:
                output_data = _render_outputs(outputs).encode("utf-8")
                before = os.fstat(stream_to_close.fileno())
                prefix = b"\n" if _stream_needs_leading_newline(stream_to_close, before.st_size) else b""
                output_attempt = before, prefix + output_data
                _append_locked(stream_to_close, output_data)
            except BaseException:
                try:
                    stream_to_close.close()
                except OSError:
                    pass
                raise
            stream_to_close.close()

        code = "STDOUT_WRITE_FAILED"
        _print_report(report_json)
    except (OSError, UnicodeError, ValueError) as exc:
        for leftover in (output_stream, summary_stream):
            if leftover is not None:
                try:
                    leftover.close()
                except OSError:
                    pass
        output_stream = None
        summary_stream = None
        message = f"Publication failed: {exc}"
        action_exit_code, failed, report, _ = _fail_closed_state(code, message)
        failure_summary_kwargs: dict[str, Any] = {
            "bundle_dir": bundle_dir,
            "verdict": "TAMPER_OR_INVALID",
            "bundle_sha256": "",
            "chain_head_sha256": "",
            "matched_count": 0,
            "drift_count": 0,
            "signature_verified": False,
            "action_exit_code": 3,
            "verifier_exit_code": 3,
            "llm_calls_in_verdict_path": None,
            "error_code": code,
            "error_message": message,
            "checks": [],
        }
        if summary_path and not destination_conflict and not _same_destination(summary_path, output_path):
            try:
                _publish_step_summary(summary_path, failure_summary_kwargs, correction=True)
            except (OSError, UnicodeError, ValueError) as retry:
                report["message"] += f". Could not publish GITHUB_STEP_SUMMARY: {retry}"
        if output_path:
            try:
                with _publication(output_path, _render_outputs(failed), retry_of=output_attempt):
                    pass
            except (OSError, UnicodeError, ValueError) as retry:
                report["message"] += f". Could not publish GITHUB_OUTPUT: {retry}"
        failure_json = json.dumps(report, sort_keys=True)
        if code == "STDOUT_WRITE_FAILED":
            print(failure_json, file=sys.stderr, flush=True)
        else:
            try:
                _print_report(failure_json)
            except (OSError, UnicodeError, ValueError):
                print(failure_json, file=sys.stderr, flush=True)
    finally:
        for leftover in (output_stream, summary_stream):
            if leftover is not None:
                try:
                    leftover.close()
                except OSError:
                    pass
    return action_exit_code, report


def run_verification(
    bundle_dir: Path,
    pubkey: Path | None = None,
    allow_legacy_sig: bool = False,
    fail_on_hold: bool = True,
    allow_unsigned: bool = False,
) -> tuple[int, dict[str, Any]]:
    from quorumproof_verify.cli import verify_bundle_snapshot
    from quorumproof_verify.crypto import CliError

    for flag_name, flag_val in (
        ("allow_legacy_sig", allow_legacy_sig),
        ("fail_on_hold", fail_on_hold),
        ("allow_unsigned", allow_unsigned),
    ):
        if type(flag_val) is not bool:
            return _emit_result(
                bundle_dir=bundle_dir,
                verdict="TAMPER_OR_INVALID",
                bundle_sha256="",
                chain_head_sha256="",
                matched_count=0,
                drift_count=0,
                signature_verified=False,
                action_exit_code=3,
                verifier_exit_code=3,
                llm_calls_in_verdict_path=None,
                error_code="INVALID_BOOLEAN_INPUT",
                error_message=f"{flag_name} must be a boolean",
                checks=[],
            )

    try:
        snapshot = verify_bundle_snapshot(
            bundle_dir,
            pubkey=pubkey,
            allow_legacy_sig=allow_legacy_sig,
        )
    except CliError as exc:
        return _emit_result(
            bundle_dir=bundle_dir,
            verdict="TAMPER_OR_INVALID",
            bundle_sha256="",
            chain_head_sha256="",
            matched_count=0,
            drift_count=0,
            signature_verified=False,
            action_exit_code=3,
            verifier_exit_code=3,
            llm_calls_in_verdict_path=None,
            error_code=exc.code,
            error_message=str(exc),
            checks=[],
        )

    try:
        cli_result = snapshot.to_cli_result() if hasattr(snapshot, "to_cli_result") else snapshot
        if not isinstance(cli_result, Mapping):
            raise ValueError("Verifier did not return a JSON-compatible object")
        evidence_doc = snapshot.evidence if hasattr(snapshot, "evidence") else None
        if not isinstance(evidence_doc, Mapping):
            raise ValueError("Missing verified evidence")
        calls = evidence_doc.get("llm_calls_in_verdict_path")
        if type(calls) is not int or calls != 0:
            raise ValueError("Verified evidence must record zero LLM calls")
        if "llm_calls_in_verdict_path" not in cli_result:
            cli_result = dict(cli_result, llm_calls_in_verdict_path=calls)
        raw_checks = evidence_doc.get("checks") if isinstance(evidence_doc, Mapping) else None
        (
            verdict,
            signature_verified,
            bundle_sha256,
            chain_head_sha256,
            matched_count,
            drift_count,
            checks,
            llm_calls,
        ) = _validate_verified_result(
            cli_result,
            checks=raw_checks,
            expect_signature=(pubkey is not None),
        )
    except ValueError as exc:
        return _emit_result(
            bundle_dir=bundle_dir,
            verdict="TAMPER_OR_INVALID",
            bundle_sha256="",
            chain_head_sha256="",
            matched_count=0,
            drift_count=0,
            signature_verified=False,
            action_exit_code=3,
            verifier_exit_code=3,
            llm_calls_in_verdict_path=None,
            error_code="VERIFIER_OUTPUT_INVALID",
            error_message=str(exc),
            checks=[],
        )

    cli_exit = 0
    error_code = ""
    error_message = ""
    if not signature_verified and not allow_unsigned:
        final_exit = 3
        error_code = "SIGNATURE_REQUIRED"
        error_message = (
            "Unsigned verification cannot pass the default release gate; "
            "supply a trusted --pubkey / QP_PUBKEY or explicitly set "
            "--allow-unsigned / QP_ALLOW_UNSIGNED=true for integrity-only verification."
        )
    elif fail_on_hold and verdict == "HOLD_REGRESSION_DETECTED":
        final_exit = 2
    else:
        final_exit = cli_exit

    return _emit_result(
        bundle_dir=bundle_dir,
        verdict=verdict,
        bundle_sha256=bundle_sha256,
        chain_head_sha256=chain_head_sha256,
        matched_count=matched_count,
        drift_count=drift_count,
        signature_verified=signature_verified,
        action_exit_code=final_exit,
        verifier_exit_code=cli_exit,
        llm_calls_in_verdict_path=llm_calls,
        error_code=error_code,
        error_message=error_message,
        checks=checks,
    )


class _ActionParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        raise ValueError(message)


def main(argv: list[str] | None = None) -> int:
    parser = _ActionParser(allow_abbrev=False,
        description="Run QuorumProof strict offline bundle verification for GitHub Actions."
    )
    parser.add_argument(
        "--bundle-dir",
        default=os.environ.get("QP_BUNDLE_DIR", ""),
        help="Path to evidence bundle directory.",
    )
    parser.add_argument(
        "--pubkey",
        default=os.environ.get("QP_PUBKEY", ""),
        help="Optional path to trusted Ed25519 public key PEM.",
    )
    parser.add_argument(
        "--allow-legacy-sig",
        default=os.environ.get("QP_ALLOW_LEGACY_SIG", ""),
        help="true or false (default: false).",
    )
    parser.add_argument(
        "--fail-on-hold",
        default=os.environ.get("QP_FAIL_ON_HOLD", ""),
        help="true or false (default: true).",
    )
    parser.add_argument(
        "--allow-unsigned",
        default=os.environ.get("QP_ALLOW_UNSIGNED", ""),
        help="true or false (default: false). Explicitly allow unsigned integrity-only verification when no pubkey is supplied.",
    )
    try:
        args = parser.parse_args(argv)
    except ValueError as exc:
        return _emit_result(
            bundle_dir=Path("."), verdict="TAMPER_OR_INVALID", bundle_sha256="",
            chain_head_sha256="", matched_count=0, drift_count=0, signature_verified=False,
            action_exit_code=3, verifier_exit_code=3, llm_calls_in_verdict_path=None,
            error_code="INVALID_ARGUMENTS", error_message=str(exc), checks=[],
        )[0]

    if not args.bundle_dir.strip():
        exit_code, _ = _emit_result(
            bundle_dir=Path(args.bundle_dir or "."),
            verdict="TAMPER_OR_INVALID",
            bundle_sha256="",
            chain_head_sha256="",
            matched_count=0,
            drift_count=0,
            signature_verified=False,
            action_exit_code=3,
            verifier_exit_code=3,
            llm_calls_in_verdict_path=None,
            error_code="BUNDLE_DIR_REQUIRED",
            error_message="Set QP_BUNDLE_DIR or pass --bundle-dir.",
            checks=[],
        )
        return exit_code

    try:
        bundle_dir = _expand_input_path(args.bundle_dir, name="QP_BUNDLE_DIR")
    except ValueError as exc:
        exit_code, _ = _emit_result(
            bundle_dir=Path(args.bundle_dir),
            verdict="TAMPER_OR_INVALID",
            bundle_sha256="",
            chain_head_sha256="",
            matched_count=0,
            drift_count=0,
            signature_verified=False,
            action_exit_code=3,
            verifier_exit_code=3,
            llm_calls_in_verdict_path=None,
            error_code="INVALID_PATH_INPUT",
            error_message=str(exc),
            checks=[],
        )
        return exit_code

    if args.pubkey != "" and not args.pubkey.strip():
        exit_code, _ = _emit_result(
            bundle_dir=bundle_dir,
            verdict="TAMPER_OR_INVALID",
            bundle_sha256="",
            chain_head_sha256="",
            matched_count=0,
            drift_count=0,
            signature_verified=False,
            action_exit_code=3,
            verifier_exit_code=3,
            llm_calls_in_verdict_path=None,
            error_code="INVALID_PUBKEY_INPUT",
            error_message="QP_PUBKEY / --pubkey cannot be whitespace-only.",
            checks=[],
        )
        return exit_code

    try:
        pubkey_path = (
            _expand_input_path(args.pubkey, name="QP_PUBKEY") if args.pubkey else None
        )
    except ValueError as exc:
        exit_code, _ = _emit_result(
            bundle_dir=bundle_dir,
            verdict="TAMPER_OR_INVALID",
            bundle_sha256="",
            chain_head_sha256="",
            matched_count=0,
            drift_count=0,
            signature_verified=False,
            action_exit_code=3,
            verifier_exit_code=3,
            llm_calls_in_verdict_path=None,
            error_code="INVALID_PATH_INPUT",
            error_message=str(exc),
            checks=[],
        )
        return exit_code

    try:
        allow_legacy_sig = _parse_bool(
            args.allow_legacy_sig, default=False, name="QP_ALLOW_LEGACY_SIG"
        )
        fail_on_hold = _parse_bool(
            args.fail_on_hold, default=True, name="QP_FAIL_ON_HOLD"
        )
        allow_unsigned = _parse_bool(
            args.allow_unsigned, default=False, name="QP_ALLOW_UNSIGNED"
        )
    except ValueError as exc:
        exit_code, _ = _emit_result(
            bundle_dir=bundle_dir,
            verdict="TAMPER_OR_INVALID",
            bundle_sha256="",
            chain_head_sha256="",
            matched_count=0,
            drift_count=0,
            signature_verified=False,
            action_exit_code=3,
            verifier_exit_code=3,
            llm_calls_in_verdict_path=None,
            error_code="INVALID_BOOLEAN_INPUT",
            error_message=str(exc),
            checks=[],
        )
        return exit_code

    exit_code, _ = run_verification(
        bundle_dir=bundle_dir,
        pubkey=pubkey_path,
        allow_legacy_sig=allow_legacy_sig,
        fail_on_hold=fail_on_hold,
        allow_unsigned=allow_unsigned,
    )
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
