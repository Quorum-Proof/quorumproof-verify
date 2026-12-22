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
from pathlib import Path
from typing import Any, Mapping

TRUE_VALUES = frozenset({"1", "true", "yes", "on"})
FALSE_VALUES = frozenset({"0", "false", "no", "off"})
SUPPORTED_VERDICTS = frozenset(
    {"PASS_READY_FOR_RELEASE", "HOLD_REGRESSION_DETECTED", "INTEGRITY_OK_UNSIGNED"}
)
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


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


def _validate_verified_result(
    payload: Mapping[str, Any],
    *,
    checks: Any,
) -> tuple[str, bool, str, str, int, int, list[dict[str, Any]], int | None]:
    """Validate strict field types and invariants on verified bundle metadata."""
    verdict = payload.get("verdict")
    if not isinstance(verdict, str) or verdict not in SUPPORTED_VERDICTS:
        raise ValueError(f"Unsupported or missing verifier verdict: {verdict!r}")

    sig_raw = payload.get("signature_verified")
    if type(sig_raw) is not bool:
        raise ValueError(f"signature_verified must be a JSON boolean, got {type(sig_raw).__name__}")
    signature_verified = sig_raw is True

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

    if not isinstance(checks, list) or len(checks) != matched_count + drift_count:
        raise ValueError("Verified checks list is unavailable or inconsistent with counts")

    if verdict == "PASS_READY_FOR_RELEASE" and (not signature_verified or drift_count != 0):
        raise ValueError("PASS_READY_FOR_RELEASE requires signature_verified=true and drift_count=0")
    if verdict == "HOLD_REGRESSION_DETECTED" and drift_count == 0:
        raise ValueError("HOLD_REGRESSION_DETECTED requires drift_count > 0")
    if verdict == "INTEGRITY_OK_UNSIGNED" and (signature_verified or drift_count != 0):
        raise ValueError("INTEGRITY_OK_UNSIGNED requires signature_verified=false and drift_count=0")

    llm_calls: int | None = None
    if "llm_calls_in_verdict_path" in payload:
        raw_llm = payload["llm_calls_in_verdict_path"]
        if type(raw_llm) is not int or raw_llm < 0:
            raise ValueError("llm_calls_in_verdict_path must be a nonnegative integer")
        llm_calls = raw_llm

    return (
        verdict,
        signature_verified,
        bundle_sha256,
        chain_head_sha256,
        matched_count,
        drift_count,
        list(checks),
        llm_calls,
    )


def _write_outputs(outputs: dict[str, str]) -> None:
    out_path = os.environ.get("GITHUB_OUTPUT")
    if not out_path:
        return
    with Path(out_path).open("a", encoding="utf-8") as handle:
        for key, value in outputs.items():
            clean_val = str(value).replace("\r", " ").replace("\n", " ")
            handle.write(f"{key}={clean_val}\n")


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
    return str(raw).replace("\\", "\\\\").replace("|", "\\|").replace("`", "'").replace("\r", " ").replace("\n", " ")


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
                f"- Message: {_md_cell(error_message)}",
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
        for item in checks:
            status = "PASS" if item.get("passed") else "HOLD"
            lines.append(
                "| `{check_id}` | `{rec}` | {exp} | {act} | {delta} | `{status}` |".format(
                    check_id=_md_cell(item.get("check_id", "")),
                    rec=_md_cell(item.get("invoice_or_order", "")),
                    exp=_format_cents(int(item.get("expected_cents", 0))),
                    act=_format_cents(int(item.get("actual_cents", 0))),
                    delta=_format_delta_cents(int(item.get("delta_cents", 0))),
                    status=status,
                )
            )

    lines.append("")
    with Path(summary_path).open("a", encoding="utf-8") as handle:
        handle.write("\n".join(lines))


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
    outputs = {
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
    _write_outputs(outputs)
    _write_step_summary(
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

    report: dict[str, Any] = {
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
    print(json.dumps(report, sort_keys=True))
    return action_exit_code, report


def run_verification(
    bundle_dir: Path,
    pubkey: Path | None = None,
    allow_legacy_sig: bool = False,
    fail_on_hold: bool = True,
) -> tuple[int, dict[str, Any]]:
    from quorumproof_verify.cli import verify_bundle_snapshot
    from quorumproof_verify.crypto import CliError

    if type(allow_legacy_sig) is not bool:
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
            error_message="allow_legacy_sig must be a boolean",
            checks=[],
        )
    if type(fail_on_hold) is not bool:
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
            error_message="fail_on_hold must be a boolean",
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
        raw_checks = snapshot.evidence.get("checks") if hasattr(snapshot, "evidence") and isinstance(snapshot.evidence, Mapping) else None
        (
            verdict,
            signature_verified,
            bundle_sha256,
            chain_head_sha256,
            matched_count,
            drift_count,
            checks,
            llm_calls,
        ) = _validate_verified_result(cli_result, checks=raw_checks)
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
    final_exit = 2 if (fail_on_hold and verdict == "HOLD_REGRESSION_DETECTED") else cli_exit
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
        error_code="",
        error_message="",
        checks=checks,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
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
    args = parser.parse_args(argv)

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

    if args.pubkey != "" and not args.pubkey.strip():
        exit_code, _ = _emit_result(
            bundle_dir=Path(args.bundle_dir).expanduser(),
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
        allow_legacy_sig = _parse_bool(
            args.allow_legacy_sig, default=False, name="QP_ALLOW_LEGACY_SIG"
        )
        fail_on_hold = _parse_bool(
            args.fail_on_hold, default=True, name="QP_FAIL_ON_HOLD"
        )
    except ValueError as exc:
        exit_code, _ = _emit_result(
            bundle_dir=Path(args.bundle_dir).expanduser(),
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

    pubkey_path = Path(args.pubkey.strip()).expanduser() if args.pubkey else None
    exit_code, _ = run_verification(
        bundle_dir=Path(args.bundle_dir).expanduser(),
        pubkey=pubkey_path,
        allow_legacy_sig=allow_legacy_sig,
        fail_on_hold=fail_on_hold,
    )
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
