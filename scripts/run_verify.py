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


def _parse_verifier_json_output(raw_stdout: str) -> dict[str, Any]:
    """Parse one complete JSON object from verifier output, rejecting malformed or ambiguous text."""
    if not isinstance(raw_stdout, str) or not raw_stdout.strip():
        raise ValueError("Verifier produced empty output")
    try:
        decoded = json.loads(raw_stdout)
    except ValueError as exc:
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
    if stream.write(data) != len(data):
        raise OSError("short append")
    stream.flush()


@contextmanager
def _publication(path: str | None, content: str):
    """Hold the original file open until all later publication steps commit."""
    if not path:
        yield
        return
    data = content.encode("utf-8")
    with Path(path).open("a+b", buffering=0) as stream:
        fd = stream.fileno()
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("GitHub file must be a regular file")
        # The OS releases these locks when the descriptor closes. Fail on
        # contention instead of deadlocking on aliased summary/output files.
        if os.name == "nt":
            import msvcrt
            stream.seek(0)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        original = os.fstat(fd).st_size
        try:
            _write_text_append(stream, data)
            yield
        except BaseException as error:
            try:
                # Never discard a different writer's suffix, even when the
                # writer did not participate in our advisory lock protocol.
                end = os.fstat(fd).st_size
                stream.seek(original)
                if (not original <= end <= original + len(data)
                        or stream.read(len(data) + 1) != data[:end - original]):
                    raise OSError("file changed during publication")
                os.ftruncate(fd, original)
            except OSError as failure:
                raise OSError(f"{error}. Rollback failed: {failure}") from failure
            raise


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
        "verdict": verdict,
        "bundle_sha256": bundle_sha256,
        "chain_head_sha256": chain_head_sha256,
        "matched_count": str(matched_count),
        "drift_count": str(drift_count),
        "signature_verified": "true" if signature_verified else "false",
        "action_exit_code": str(action_exit_code),
        "verifier_exit_code": str(verifier_exit_code),
        "exit_code": str(action_exit_code),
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
    text = _sanitize_single_line(raw)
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
) -> str:
    llm_cell = str(llm_calls_in_verdict_path) if llm_calls_in_verdict_path is not None else "unavailable"
    lines: list[str] = [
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
        lines.extend(
            [
                "",
                "### Failure Details (Fail-Closed)",
                "",
                f"- Error Code: `{_md_cell(error_code)}`",
                f"- Message: {_md_code_span(error_message)}",
            ]
        )

    if checks:
        lines.extend(
            [
                "",
                "### Verified Check Ledger",
                "",
                "| Check ID | Record | Expected | Actual | Delta | Status |",
                "| --- | --- | ---: | ---: | ---: | --- |",
            ]
        )
        for idx, item in enumerate(checks):
            validated = _validate_check_item(item, idx)
            status = "PASS" if validated["passed"] else "HOLD"
            lines.append(
                "| `{check_id}` | `{rec}` | {exp} | {act} | {delta} | `{status}` |".format(
                    check_id=_md_cell(validated["check_id"]),
                    rec=_md_cell(validated["invoice_or_order"]),
                    exp=_format_cents(validated["expected_cents"]),
                    act=_format_cents(validated["actual_cents"]),
                    delta=_format_delta_cents(validated["delta_cents"]),
                    status=status,
                )
            )

    lines.append("")
    return "\n".join(lines)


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
    rendered = _render_step_summary(
        bundle_dir=bundle_dir,
        verdict=verdict,
        bundle_sha256=bundle_sha256,
        chain_head_sha256=chain_head_sha256,
        matched_count=matched_count,
        drift_count=drift_count,
        signature_verified=signature_verified,
        action_exit_code=action_exit_code,
        verifier_exit_code=verifier_exit_code,
        llm_calls_in_verdict_path=llm_calls_in_verdict_path,
        error_code=error_code,
        error_message=error_message,
        checks=checks,
    )
    with _publication(summary_path, rendered):
        pass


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
    try:
        summary_markdown = _render_step_summary(
            bundle_dir=bundle_dir,
            verdict=verdict,
            bundle_sha256=bundle_sha256,
            chain_head_sha256=chain_head_sha256,
            matched_count=matched_count,
            drift_count=drift_count,
            signature_verified=signature_verified,
            action_exit_code=action_exit_code,
            verifier_exit_code=verifier_exit_code,
            llm_calls_in_verdict_path=llm_calls_in_verdict_path,
            error_code=error_code,
            error_message=error_message,
            checks=checks,
        )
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
        summary_markdown = _render_step_summary(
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
            error_code="SUMMARY_FORMAT_FAILED",
            error_message=err_msg,
            checks=[],
        )

    # Keep both file appends provisional through the stdout flush. A failure
    # rolls them back in reverse order before publishing a failure verdict.
    output_path = os.environ.get("GITHUB_OUTPUT")
    code = "STEP_SUMMARY_WRITE_FAILED"
    try:
        with _publication(summary_path, summary_markdown):
            code = "GITHUB_OUTPUT_WRITE_FAILED"
            with _publication(output_path, _render_outputs(outputs)):
                code = "STDOUT_WRITE_FAILED"
                _print_report(report_json)
    except (OSError, UnicodeError, ValueError) as exc:
        message = f"Publication failed: {exc}"
        action_exit_code, failed, report, _ = _fail_closed_state(code, message)
        failure_summary = _render_step_summary(
            bundle_dir=bundle_dir, verdict="TAMPER_OR_INVALID", bundle_sha256="",
            chain_head_sha256="", matched_count=0, drift_count=0, signature_verified=False,
            action_exit_code=3, verifier_exit_code=3, llm_calls_in_verdict_path=None,
            error_code=code, error_message=message, checks=[],
        )
        for target, path, text in (
            ("GITHUB_STEP_SUMMARY", summary_path, failure_summary),
            ("GITHUB_OUTPUT", output_path, _render_outputs(failed)),
        ):
            try:
                with _publication(path, text):
                    pass
            except (OSError, UnicodeError, ValueError) as retry:
                report["message"] += f". Could not publish {target}: {retry}"
        failure_json = json.dumps(report, sort_keys=True)
        if code == "STDOUT_WRITE_FAILED":
            print(failure_json, file=sys.stderr, flush=True)
        else:
            try:
                _print_report(failure_json)
            except (OSError, UnicodeError, ValueError):
                print(failure_json, file=sys.stderr, flush=True)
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
