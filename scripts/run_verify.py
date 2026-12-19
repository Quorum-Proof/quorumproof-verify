#!/usr/bin/env python3
"""Composite GitHub Action runner for quorumproof-verify strict offline checks.

Reads inputs from environment variables (or CLI flags for direct local execution),
invokes `quorumproof_verify.cli.main` in strict mode, emits structured GitHub
Actions outputs, and writes a Markdown signoff table to GITHUB_STEP_SUMMARY.
"""

from __future__ import annotations

import argparse
import io
import json
import os
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any


def _parse_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None or raw == "":
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _safe_read_bundle_metadata(bundle_dir: Path) -> tuple[str, dict[str, Any]]:
    """Read MANIFEST.sha256 digest and evidence_bundle.json using O_NOFOLLOW."""
    from quorumproof_verify.crypto import (
        EVIDENCE,
        MANIFEST,
        CliError,
        open_dir_nofollow,
        required_file,
        sha256_bytes,
    )

    try:
        root_fd = open_dir_nofollow(bundle_dir)
    except (CliError, OSError):
        return "", {}
    try:
        manifest_sha = ""
        try:
            manifest_bytes = required_file(root_fd, MANIFEST, 4 * 1024 * 1024)
            manifest_sha = sha256_bytes(manifest_bytes)
        except (CliError, OSError):
            manifest_sha = ""

        evidence_doc: dict[str, Any] = {}
        try:
            ev_bytes = required_file(root_fd, EVIDENCE, 64 * 1024 * 1024)
            parsed = json.loads(ev_bytes.decode("utf-8"))
            if isinstance(parsed, dict):
                evidence_doc = parsed
        except (CliError, OSError, ValueError):
            evidence_doc = {}
        return manifest_sha, evidence_doc
    finally:
        os.close(root_fd)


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
    exit_code: int,
    error_code: str,
    error_message: str,
    checks: list[dict[str, Any]],
) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return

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
        f"| Verifier Exit Code | `{exit_code}` |",
        "| LLM Calls in Verdict Path | `0` |",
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


def run_verification(
    bundle_dir: Path,
    pubkey: Path | None = None,
    allow_legacy_sig: bool = False,
    fail_on_hold: bool = True,
) -> tuple[int, dict[str, Any]]:
    from quorumproof_verify.cli import main as qp_main

    cli_args = ["bundle", str(bundle_dir), "--strict", "--json"]
    if pubkey is not None:
        cli_args.extend(["--pubkey", str(pubkey)])
    if allow_legacy_sig:
        cli_args.append("--allow-legacy-sig")

    stdout_buf = io.StringIO()
    stderr_buf = io.StringIO()
    with redirect_stdout(stdout_buf), redirect_stderr(stderr_buf):
        cli_exit = qp_main(cli_args)

    raw_stdout = stdout_buf.getvalue().strip()
    parsed: dict[str, Any] = {}
    if raw_stdout:
        try:
            decoded = json.loads(raw_stdout.splitlines()[-1])
            if isinstance(decoded, dict):
                parsed = decoded
        except ValueError:
            parsed = {"error": "VERIFIER_OUTPUT_INVALID", "message": "Verifier emitted non-JSON output"}
            if cli_exit == 0:
                cli_exit = 3

    bundle_sha256, evidence = _safe_read_bundle_metadata(bundle_dir)
    chain_head_sha256 = ""
    matched_count = 0
    drift_count = 0
    checks: list[dict[str, Any]] = []
    signature_verified = bool(parsed.get("signature_verified", False))
    error_code = str(parsed.get("error", ""))
    error_message = str(parsed.get("message", ""))

    if cli_exit == 0:
        verdict = str(parsed.get("verdict", "UNKNOWN"))
        summary = evidence.get("summary", {}) if isinstance(evidence.get("summary"), dict) else {}
        matched_count = int(summary.get("passed", 0))
        total_checks = int(summary.get("total_checks", matched_count))
        drift_count = int(summary.get("failed", total_checks - matched_count))
        chain_head_sha256 = str(evidence.get("chain_head_sha256", ""))
        raw_checks = evidence.get("checks", [])
        checks = list(raw_checks) if isinstance(raw_checks, list) else []
    else:
        verdict = "TAMPER_OR_INVALID"

    outputs = {
        "verdict": verdict,
        "bundle_sha256": bundle_sha256,
        "chain_head_sha256": chain_head_sha256,
        "matched_count": str(matched_count),
        "drift_count": str(drift_count),
        "signature_verified": "true" if signature_verified else "false",
        "exit_code": str(cli_exit),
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
        exit_code=cli_exit,
        error_code=error_code,
        error_message=error_message,
        checks=checks,
    )

    final_exit = cli_exit
    if cli_exit == 0 and fail_on_hold and verdict == "HOLD_REGRESSION_DETECTED":
        final_exit = 2

    report = {
        "action_exit_code": final_exit,
        "verifier_exit_code": cli_exit,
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
    return final_exit, report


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
        default=os.environ.get("QP_ALLOW_LEGACY_SIG", "false"),
        help="true or false.",
    )
    parser.add_argument(
        "--fail-on-hold",
        default=os.environ.get("QP_FAIL_ON_HOLD", "true"),
        help="true or false.",
    )
    args = parser.parse_args(argv)

    if not args.bundle_dir.strip():
        print(
            json.dumps(
                {
                    "action_exit_code": 3,
                    "error": "BUNDLE_DIR_REQUIRED",
                    "message": "Set QP_BUNDLE_DIR or pass --bundle-dir.",
                }
            )
        )
        return 3

    pubkey_path = Path(args.pubkey).expanduser() if args.pubkey.strip() else None
    exit_code, _ = run_verification(
        bundle_dir=Path(args.bundle_dir).expanduser(),
        pubkey=pubkey_path,
        allow_legacy_sig=_parse_bool(args.allow_legacy_sig, default=False),
        fail_on_hold=_parse_bool(args.fail_on_hold, default=True),
    )
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
