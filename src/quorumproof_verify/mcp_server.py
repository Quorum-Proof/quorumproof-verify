"""Stdlib-only offline Model Context Protocol (MCP) stdio server for quorumproof-verify.

Exposes deterministic, zero-egress verification tools over JSON-RPC 2.0 (newline-delimited
JSON on stdin/stdout) with zero third-party runtime dependencies:

1. compare_rounding: Compare .NET MidpointRounding.ToEven vs SQL Server ROUND() on one or
   more exact decimal amount/rate pairs.
2. verify_manifest_directory: Verify MANIFEST.sha256 digests in a local folder offline
   using POSIX dir_fd + O_NOFOLLOW reads or the Windows equivalent (never follows links).
3. verify_evidence_bundle: Verify a QuorumProof evidence bundle directory offline
   (MANIFEST.sha256 digests, SHA-256 check chain, integer cent deltas, verdict parity,
   and optional Ed25519 signature).
4. reconcile_multiset_rows: Detect swapped duplicate rows between two datasets using
   exact multiset counts (catching discrepancies that pass row-count, sum, and SQL EXCEPT).
"""

from __future__ import annotations

import json
import os
import re
import sys
from collections import Counter
from decimal import Decimal
from pathlib import Path
from typing import Any, BinaryIO, Mapping, TextIO

from . import __version__
from .crypto import (
    ENVELOPE,
    LEGACY_SIGNATURE,
    MANIFEST,
    CliError,
    _unique_object,
    open_dir_nofollow,
    parse_manifest,
    required_file,
    sha256_at,
    sha256_bytes,
    walk_regular_files,
)
from .rounding import compare_rounding_values

PROTOCOL_VERSION = "2024-11-05"
SUPPORTED_PROTOCOL_VERSIONS = frozenset({"2024-11-05", "2025-03-26", "2025-06-18"})
SUPPORTED_VERDICTS = frozenset(
    {"PASS_READY_FOR_RELEASE", "HOLD_REGRESSION_DETECTED", "INTEGRITY_OK_UNSIGNED"}
)
SUPPORTED_BUNDLE_VERDICTS = frozenset(
    {"PASS_READY_FOR_RELEASE", "HOLD_REGRESSION_DETECTED"}
)
_VERDICT_TO_STATUS: dict[str, str] = {
    "PASS_READY_FOR_RELEASE": "pass",
    "HOLD_REGRESSION_DETECTED": "hold",
    "INTEGRITY_OK_UNSIGNED": "unsigned",
}
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
SERVER_NAME = "quorumproof-verify"
MAX_REQUEST_BYTES = 1024 * 1024  # 1 MiB per JSON-RPC message
MAX_BATCH_ROWS = 10000

READ_ONLY_ANNOTATIONS: dict[str, bool] = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

TOOLS: list[dict[str, Any]] = [
    {
        "name": "compare_rounding",
        "description": (
            "Compare .NET MidpointRounding.ToEven vs SQL Server ROUND() using exact "
            "decimal arithmetic for one pair or a batch of rows. Zero network calls."
        ),
        "annotations": READ_ONLY_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {
                "amount": {"type": "string", "description": "Base decimal amount (e.g. '1110.00')."},
                "rate": {"type": "string", "description": "Rate as fraction ('0.0575') or percent ('5.75')."},
                "rate_unit": {
                    "type": "string",
                    "enum": ["fraction", "percent"],
                    "default": "fraction",
                    "description": "Whether rate is a fraction ('0.0575') or percent ('5.75').",
                },
                "rows": {
                    "type": "array",
                    "description": "Optional batch list of {id?, amount, rate} objects.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "string"},
                            "amount": {"type": "string"},
                            "rate": {"type": "string"},
                        },
                        "required": ["amount", "rate"],
                    },
                },
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "verify_manifest_directory",
        "description": (
            "Verify a local directory's MANIFEST.sha256 digests offline using symlink-safe "
            "POSIX dir_fd + O_NOFOLLOW reads, or the Windows equivalent."
        ),
        "annotations": READ_ONLY_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {
                "directory": {"type": "string", "description": "Path to directory containing MANIFEST.sha256."},
                "fail_on_extra": {
                    "type": "boolean",
                    "default": False,
                    "description": "Flag unmanifested extra regular files as failure.",
                },
            },
            "required": ["directory"],
            "additionalProperties": False,
        },
    },
    {
        "name": "verify_evidence_bundle",
        "description": (
            "Verify a QuorumProof evidence bundle directory offline (MANIFEST.sha256 digests, "
            "SHA-256 check chain, integer cent deltas, verdict parity, and optional Ed25519 signature)."
        ),
        "annotations": READ_ONLY_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {
                "bundle_dir": {
                    "type": "string",
                    "description": "Path to bundle directory containing MANIFEST.sha256, evidence_bundle.json, and RELEASE-SIGNOFF.md.",
                },
                "pubkey_path": {
                    "type": "string",
                    "description": "Optional path to a trusted Ed25519 public key PEM file.",
                },
                "allow_legacy_sig": {
                    "type": "boolean",
                    "default": False,
                    "description": "Accept legacy raw 64-byte MANIFEST.sha256.sig when MANIFEST.sig.json is absent.",
                },
            },
            "required": ["bundle_dir"],
            "additionalProperties": False,
        },
    },
    {
        "name": "reconcile_multiset_rows",
        "description": (
            "Compare two lists of row objects as exact multisets (equivalent to GROUP BY / "
            "EXCEPT ALL), catching swapped duplicate rows that fool count, sum, and SQL EXCEPT."
        ),
        "annotations": READ_ONLY_ANNOTATIONS,
        "inputSchema": {
            "type": "object",
            "properties": {
                "left_rows": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Baseline/source dataset rows.",
                },
                "right_rows": {
                    "type": "array",
                    "items": {"type": "object"},
                    "description": "Target/migrated dataset rows.",
                },
                "keys": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional fields to compare. Each selected field must exist in every row.",
                },
            },
            "required": ["left_rows", "right_rows"],
            "additionalProperties": False,
        },
    },
]


def _tool_compare_rounding(args: Mapping[str, Any]) -> dict[str, Any]:
    rate_unit = str(args.get("rate_unit", "fraction"))
    if rate_unit not in ("fraction", "percent"):
        raise CliError("ARGUMENTS_INVALID", "rate_unit must be 'fraction' or 'percent'")

    rows_in = args.get("rows")
    if rows_in is not None:
        if not isinstance(rows_in, list) or not rows_in:
            raise CliError("ARGUMENTS_INVALID", "'rows' must be a non-empty list")
        if len(rows_in) > MAX_BATCH_ROWS:
            raise CliError("ARGUMENTS_INVALID", f"'rows' exceeds maximum of {MAX_BATCH_ROWS}")
        out_rows = []
        drift_rows = []
        tot_exact = Decimal(0)
        tot_dotnet = Decimal(0)
        tot_sql = Decimal(0)
        tot_drift = Decimal(0)
        abs_drift = Decimal(0)
        for idx, item in enumerate(rows_in, start=1):
            if not isinstance(item, Mapping) or "amount" not in item or "rate" not in item:
                raise CliError("ARGUMENTS_INVALID", f"Row {idx} requires 'amount' and 'rate'")
            if not isinstance(item["amount"], str) or not isinstance(item["rate"], str):
                raise CliError(
                    "ARGUMENTS_INVALID",
                    f"Row {idx} 'amount' and 'rate' must be decimal strings to preserve exactness",
                )
            row, (ex, dn, sq, dr) = compare_rounding_values(
                item["amount"], item["rate"], rate_unit=rate_unit
            )
            if "id" in item and item["id"] is not None:
                row["id"] = str(item["id"])
            tot_exact += ex
            tot_dotnet += dn
            tot_sql += sq
            tot_drift += dr
            abs_drift += abs(dr)
            out_rows.append(row)
            if dr != 0:
                drift_rows.append(row)
        return {
            "status": "drift" if drift_rows else "pass",
            "rows_checked": len(out_rows),
            "matching_count": len(out_rows) - len(drift_rows),
            "drift_count": len(drift_rows),
            "total_dotnet": format(tot_dotnet, ".2f"),
            "total_sql_server": format(tot_sql, ".2f"),
            "total_drift": format(tot_drift, ".2f"),
            "abs_total_drift": format(abs_drift, ".2f"),
            "drift_rows": drift_rows,
            "rows": out_rows,
        }

    if "amount" not in args or "rate" not in args:
        raise CliError("ARGUMENTS_INVALID", "Provide 'amount' and 'rate', or 'rows'")
    if not isinstance(args["amount"], str) or not isinstance(args["rate"], str):
        raise CliError(
            "ARGUMENTS_INVALID",
            "'amount' and 'rate' must be decimal strings to preserve exactness",
        )
    row, (_, _, _, dr) = compare_rounding_values(
        args["amount"], args["rate"], rate_unit=rate_unit
    )
    return {"status": "drift" if dr != 0 else "pass", **row}


def _tool_verify_manifest_directory(args: Mapping[str, Any]) -> dict[str, Any]:
    raw_dir = args.get("directory")
    if not isinstance(raw_dir, str) or not raw_dir.strip():
        raise CliError("ARGUMENTS_INVALID", "'directory' must be a non-empty string path")
    raw_fail_on_extra = args.get("fail_on_extra", False)
    if type(raw_fail_on_extra) is not bool:
        raise CliError("ARGUMENTS_INVALID", "'fail_on_extra' must be a boolean")
    fail_on_extra = raw_fail_on_extra
    directory = Path(raw_dir)
    root_fd = open_dir_nofollow(directory, error_code="UNSAFE_MANIFEST_ROOT")
    try:
        manifest_bytes = required_file(root_fd, MANIFEST, 4 * 1024 * 1024)
        entries = parse_manifest(manifest_bytes)
        mismatches = []
        missing = []
        for name, expected in entries.items():
            try:
                actual = sha256_at(root_fd, name)
            except FileNotFoundError:
                missing.append(name)
                continue
            except OSError as exc:
                raise CliError("BUNDLE_FILE_UNREADABLE", f"Cannot safely read {name!r}") from exc
            if actual != expected:
                mismatches.append({"file": name, "expected": expected, "actual": actual})

        present_files, not_checked = walk_regular_files(
            root_fd,
            excludes=(),
            extra_skip_relpaths=[MANIFEST, ENVELOPE, LEGACY_SIGNATURE],
            skip_folded_inodes=[],
            default_excludes=not fail_on_extra,
        )
        extra_files = sorted(set(present_files) - set(entries))
    finally:
        os.close(root_fd)

    ok = not mismatches and not missing and not (fail_on_extra and extra_files)
    return {
        "status": "pass" if ok else "tamper",
        "verdict": "SHA256_INTEGRITY_OK_UNSIGNED" if ok else "VERIFICATION_FAILED",
        "files_expected": len(entries),
        "files_verified": len(entries) - len(mismatches) - len(missing),
        "manifest_sha256": sha256_bytes(manifest_bytes),
        "missing_files": missing,
        "mismatches": mismatches,
        "extra_files": extra_files,
        "skipped_by_default": not_checked,
    }


def _canonical_row_key(row: Mapping[str, Any], keys: list[str] | None, location: str) -> str:
    # A missing column is not an explicit JSON null, even when both extracts omit it.
    try:
        projected = {k: row[k] for k in keys} if keys else dict(row)
    except KeyError as exc:
        raise CliError("ARGUMENTS_INVALID", f"{location} is missing a selected field") from exc
    return json.dumps(projected, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _tool_reconcile_multiset_rows(args: Mapping[str, Any]) -> dict[str, Any]:
    left = args.get("left_rows")
    right = args.get("right_rows")
    if not isinstance(left, list) or not isinstance(right, list):
        raise CliError("ARGUMENTS_INVALID", "'left_rows' and 'right_rows' must be lists of objects")
    if len(left) > MAX_BATCH_ROWS or len(right) > MAX_BATCH_ROWS:
        raise CliError("ARGUMENTS_INVALID", f"Row lists exceed maximum of {MAX_BATCH_ROWS}")
    raw_keys = args.get("keys")
    keys: list[str] | None = None
    if raw_keys is not None:
        if not isinstance(raw_keys, list) or not all(isinstance(k, str) for k in raw_keys):
            raise CliError("ARGUMENTS_INVALID", "'keys' must be a list of strings")
        keys = list(raw_keys)

    left_counts: Counter[str] = Counter()
    right_counts: Counter[str] = Counter()
    for i, r in enumerate(left):
        if not isinstance(r, Mapping):
            raise CliError("ARGUMENTS_INVALID", f"left_rows[{i}] must be an object")
        left_counts[_canonical_row_key(r, keys, f"left_rows[{i}]")] += 1
    for i, r in enumerate(right):
        if not isinstance(r, Mapping):
            raise CliError("ARGUMENTS_INVALID", f"right_rows[{i}] must be an object")
        right_counts[_canonical_row_key(r, keys, f"right_rows[{i}]")] += 1

    set_equal = set(left_counts) == set(right_counts)
    multiset_equal = left_counts == right_counts
    diffs = []
    for k in sorted(set(left_counts) | set(right_counts)):
        lc = left_counts.get(k, 0)
        rc = right_counts.get(k, 0)
        if lc != rc:
            diffs.append({
                "row": json.loads(k),
                "left_count": lc,
                "right_count": rc,
                "delta": rc - lc,
            })

    return {
        "status": "pass" if multiset_equal else "drift",
        "left_row_count": len(left),
        "right_row_count": len(right),
        "distinct_set_equal": set_equal,
        "multiset_equal": multiset_equal,
        "duplicate_only_mismatch": bool(set_equal and not multiset_equal),
        "diff_count": len(diffs),
        "diffs": diffs,
    }


def _parse_verifier_json_document(raw_out: str) -> dict[str, Any]:
    """Strictly parse a single complete JSON object emitted by the verifier."""
    if not isinstance(raw_out, str) or not raw_out.strip():
        raise CliError("VERIFIER_OUTPUT_INVALID", "Verifier emitted empty output")
    try:
        parsed = json.loads(raw_out)
    except ValueError as exc:
        raise CliError("VERIFIER_OUTPUT_INVALID", "Verifier emitted malformed JSON output") from exc
    if not isinstance(parsed, dict):
        raise CliError("VERIFIER_OUTPUT_INVALID", "Verifier JSON output must be an object")
    return _validate_verified_payload(parsed)


def _validate_verified_payload(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Validate required fields and strict types on a verified bundle payload."""
    verdict = payload.get("verdict")
    bundle_verdict = payload.get("bundle_verdict")
    sig_verified = payload.get("signature_verified")
    manifest_sha256 = payload.get("manifest_sha256")
    chain_head_sha256 = payload.get("chain_head_sha256")
    matched_count = payload.get("matched_count")
    drift_count = payload.get("drift_count")
    files_verified = payload.get("files_verified")

    if not isinstance(verdict, str) or verdict not in SUPPORTED_VERDICTS:
        raise CliError("VERIFIER_OUTPUT_INVALID", f"Unsupported verifier verdict: {verdict!r}")
    if not isinstance(bundle_verdict, str) or bundle_verdict not in SUPPORTED_BUNDLE_VERDICTS:
        raise CliError("VERIFIER_OUTPUT_INVALID", f"Unsupported bundle_verdict: {bundle_verdict!r}")
    if type(sig_verified) is not bool:
        raise CliError("VERIFIER_OUTPUT_INVALID", "signature_verified must be a JSON boolean")
    if not isinstance(manifest_sha256, str) or not SHA256_HEX_RE.fullmatch(manifest_sha256):
        raise CliError("VERIFIER_OUTPUT_INVALID", "manifest_sha256 must be a 64-char hex digest")
    if not isinstance(chain_head_sha256, str) or not SHA256_HEX_RE.fullmatch(chain_head_sha256):
        raise CliError("VERIFIER_OUTPUT_INVALID", "chain_head_sha256 must be a 64-char hex digest")
    if type(matched_count) is not int or matched_count < 0:
        raise CliError("VERIFIER_OUTPUT_INVALID", "matched_count must be a nonnegative integer")
    if type(drift_count) is not int or drift_count < 0:
        raise CliError("VERIFIER_OUTPUT_INVALID", "drift_count must be a nonnegative integer")
    if type(files_verified) is not int or files_verified <= 0:
        raise CliError("VERIFIER_OUTPUT_INVALID", "files_verified must be a positive integer")
    if "total_checks" in payload:
        total_checks = payload["total_checks"]
        if type(total_checks) is not int or total_checks != matched_count + drift_count:
            raise CliError(
                "VERIFIER_OUTPUT_INVALID",
                "total_checks must equal matched_count + drift_count",
            )
    expected_verdict = (
        bundle_verdict
        if sig_verified or bundle_verdict != "PASS_READY_FOR_RELEASE"
        else "INTEGRITY_OK_UNSIGNED"
    )
    if verdict != expected_verdict:
        raise CliError(
            "VERIFIER_OUTPUT_INVALID",
            f"Inconsistent verdict {verdict!r} for bundle_verdict={bundle_verdict!r} and signature_verified={sig_verified}",
        )
    if bundle_verdict == "PASS_READY_FOR_RELEASE" and (drift_count != 0 or matched_count == 0):
        raise CliError("VERIFIER_OUTPUT_INVALID", "Inconsistent PASS_READY_FOR_RELEASE counts")
    if bundle_verdict == "HOLD_REGRESSION_DETECTED" and drift_count == 0:
        raise CliError("VERIFIER_OUTPUT_INVALID", "Inconsistent HOLD_REGRESSION_DETECTED counts")
    if "llm_calls_in_verdict_path" in payload:
        llm_calls = payload["llm_calls_in_verdict_path"]
        if type(llm_calls) is not int or llm_calls < 0:
            raise CliError("VERIFIER_OUTPUT_INVALID", "llm_calls_in_verdict_path must be a nonnegative integer")
    return dict(payload)


# Exit 1 covers both failed integrity checks and invalid input metadata.
# Unknown diagnostics stay invalid unless the verifier identifies an integrity failure.
_INTEGRITY_FAILURES = frozenset({
    "DIGEST_MISMATCH", "CHAIN_BREAK", "CHAIN_HEAD_MISMATCH", "CHECK_HASH_MISMATCH",
    "CANONICAL_VERDICT_DIGEST_MISMATCH", "CANONICAL_VERDICT_PARITY_MISMATCH",
    "ED25519_KEY_ID_MISMATCH", "ED25519_SIGNATURE_INVALID",
    "SLH_DSA_KEY_ID_MISMATCH", "SLH_DSA_SIGNATURE_INVALID",
    "ENVELOPE_MANIFEST_SHA256_MISMATCH", "MANIFEST_EXTRA_FILES",
    "CHECK_DELTA_MISMATCH", "CHECK_PASSED_PARITY_MISMATCH",
    "SUMMARY_COUNT_MISMATCH", "VERDICT_MISMATCH",
})


def _tool_verify_evidence_bundle(args: Mapping[str, Any]) -> dict[str, Any]:
    from .cli import verify_bundle_snapshot

    raw_dir = args.get("bundle_dir")
    if not isinstance(raw_dir, str) or not raw_dir.strip():
        raise CliError("ARGUMENTS_INVALID", "'bundle_dir' must be a non-empty string path")

    pubkey_path: Path | None = None
    if "pubkey_path" in args:
        pubkey_raw = args["pubkey_path"]
        if not isinstance(pubkey_raw, str) or not pubkey_raw.strip():
            raise CliError(
                "ARGUMENTS_INVALID",
                "'pubkey_path' must be a non-empty string path when supplied",
            )
        pubkey_path = Path(pubkey_raw)

    raw_legacy = args.get("allow_legacy_sig", False)
    if type(raw_legacy) is not bool:
        raise CliError("ARGUMENTS_INVALID", "'allow_legacy_sig' must be a boolean")
    allow_legacy_sig = raw_legacy

    bundle_path = Path(raw_dir)
    try:
        snapshot = verify_bundle_snapshot(
            bundle_path,
            pubkey=pubkey_path,
            allow_legacy_sig=allow_legacy_sig,
        )
    except CliError as exc:
        if exc.code == "ARGUMENTS_INVALID":
            raise
        return {
            "command": "bundle",
            "verified": False,
            "exit_code": exc.exit_code,
            "status": "tamper" if exc.exit_code == 1 and exc.code in _INTEGRITY_FAILURES else "invalid",
            "error": exc.code,
            "message": str(exc),
            "bundle_dir": str(bundle_path),
            "manifest_sha256": None,
        }

    verified_payload = _validate_verified_payload(snapshot.to_cli_result())
    result: dict[str, Any] = {
        "command": "bundle",
        **verified_payload,
        "status": _VERDICT_TO_STATUS[verified_payload["verdict"]],
        "verified": True,
        "exit_code": 0,
        "bundle_dir": str(bundle_path),
    }
    return result


TOOL_HANDLERS = {
    "compare_rounding": _tool_compare_rounding,
    "verify_manifest_directory": _tool_verify_manifest_directory,
    "verify_evidence_bundle": _tool_verify_evidence_bundle,
    "reconcile_multiset_rows": _tool_reconcile_multiset_rows,
}


def handle_message(msg: Any) -> dict[str, Any] | None:
    """Process one parsed JSON-RPC 2.0 request and return a response dict (or None for notifications)."""
    if not isinstance(msg, Mapping):
        return {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "Invalid Request: expected JSON object"},
        }
    has_id = "id" in msg
    req_id = msg.get("id")
    method = msg.get("method")
    params = msg.get("params")

    # JSON-RPC 2.0: any request object lacking an 'id' member is a notification and gets no response
    if not has_id:
        return None

    if not isinstance(method, str):
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32600, "message": "Invalid Request: missing method"},
        }

    if method == "initialize":
        client_ver = params.get("protocolVersion") if isinstance(params, Mapping) else None
        negotiated = (
            client_ver
            if isinstance(client_ver, str) and client_ver in SUPPORTED_PROTOCOL_VERSIONS
            else PROTOCOL_VERSION
        )
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": negotiated,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": __version__},
            },
        }

    if method == "ping":
        return {"jsonrpc": "2.0", "id": req_id, "result": {}}

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        if not isinstance(params, Mapping):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Invalid params: expected object"},
            }
        tool_name = params.get("name")
        arguments = params.get("arguments") or {}
        if tool_name not in TOOL_HANDLERS:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": f"Unknown tool: {tool_name!r}"},
            }
        if not isinstance(arguments, Mapping):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "Tool arguments must be an object"},
            }
        try:
            data = TOOL_HANDLERS[tool_name](arguments)
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(data, sort_keys=True)}],
                    "structuredContent": data,
                    "isError": False,
                },
            }
        except CliError as exc:
            err_payload = {"error": exc.code, "message": str(exc)}
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(err_payload, sort_keys=True)}],
                    "structuredContent": err_payload,
                    "isError": True,
                },
            }
        except Exception:
            err_payload = {"error": "TOOL_EXECUTION_ERROR", "message": "Tool execution failed"}
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": json.dumps(err_payload, sort_keys=True)}],
                    "structuredContent": err_payload,
                    "isError": True,
                },
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio(stdin: BinaryIO | None = None, stdout: TextIO | None = None) -> int:
    """Run newline-delimited JSON-RPC 2.0 MCP server loop over stdio until EOF."""
    in_stream = stdin if stdin is not None else sys.stdin.buffer
    out_stream = stdout if stdout is not None else sys.stdout
    while True:
        raw_line = in_stream.readline(MAX_REQUEST_BYTES + 1)
        if not raw_line:
            break
        if len(raw_line) > MAX_REQUEST_BYTES:
            # Drain the rest of the oversized line so its tail cannot be smuggled as a second request
            if not raw_line.endswith(b"\n"):
                while True:
                    chunk = in_stream.readline(65536)
                    if not chunk or chunk.endswith(b"\n"):
                        break
            resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Request exceeds 1 MiB limit"},
            }
            out_stream.write(json.dumps(resp) + "\n")
            out_stream.flush()
            continue
        if not raw_line.strip():
            continue
        try:
            # Two rows must not become equal on the way in: refuse bytes that are not UTF-8 and names
            # that appear twice, instead of replacing the bytes or keeping only the last value.
            msg = json.loads(raw_line.decode("utf-8").strip(), object_pairs_hook=_unique_object)
        except (RecursionError, ValueError) as exc:
            if isinstance(exc, json.JSONDecodeError):
                err_msg = exc.msg
            elif isinstance(exc, UnicodeDecodeError):
                err_msg = "Request must be UTF-8"
            elif str(exc).startswith("Duplicate JSON key"):
                err_msg = "Duplicate JSON key"
            else:
                err_msg = "Malformed or overly nested JSON"
            resp = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {err_msg}"},
            }
            out_stream.write(json.dumps(resp) + "\n")
            out_stream.flush()
            continue

        try:
            resp = handle_message(msg)
        except Exception:
            req_id = msg.get("id") if isinstance(msg, Mapping) and "id" in msg else None
            resp = (
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32603, "message": "Internal server error"},
                }
                if (isinstance(msg, Mapping) and "id" in msg)
                else None
            )
        if resp is not None:
            out_stream.write(json.dumps(resp) + "\n")
            out_stream.flush()
    return 0


def main() -> int:
    return serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
