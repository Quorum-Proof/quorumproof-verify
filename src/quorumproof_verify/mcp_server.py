"""Stdlib-only offline Model Context Protocol (MCP) stdio server for quorumproof-verify.

Exposes deterministic, zero-egress verification tools over JSON-RPC 2.0 (newline-delimited
JSON on stdin/stdout) with zero third-party runtime dependencies:

1. compare_rounding: Compare .NET MidpointRounding.ToEven vs SQL Server ROUND() on one or
   more exact decimal amount/rate pairs.
2. verify_manifest_directory: Verify MANIFEST.sha256 digests in a local folder offline
   using POSIX dir_fd + O_NOFOLLOW reads (never follows symlinks).
3. verify_evidence_bundle: Verify a QuorumProof evidence bundle directory offline
   (MANIFEST.sha256 digests, SHA-256 check chain, integer cent deltas, verdict parity,
   and optional Ed25519 signature).
4. reconcile_multiset_rows: Detect swapped duplicate rows between two datasets using
   exact multiset counts (catching discrepancies that pass row-count, sum, and SQL EXCEPT).
"""

from __future__ import annotations

import io
import json
import os
import sys
from collections import Counter
from contextlib import redirect_stderr, redirect_stdout
from decimal import Decimal
from pathlib import Path
from typing import Any, BinaryIO, Mapping, TextIO

from . import __version__
from .crypto import (
    ENVELOPE,
    EVIDENCE,
    LEGACY_SIGNATURE,
    MANIFEST,
    CliError,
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
            "POSIX dir_fd + O_NOFOLLOW reads."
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
                    "description": "Optional subset of field names to compare per row.",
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
    fail_on_extra = bool(args.get("fail_on_extra", False))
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

        present_files = walk_regular_files(
            root_fd,
            excludes=(),
            extra_skip_relpaths=[MANIFEST, ENVELOPE, LEGACY_SIGNATURE],
            skip_folded_inodes=[],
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
    }


def _canonical_row_key(row: Mapping[str, Any], keys: list[str] | None) -> str:
    projected = {k: row.get(k) for k in keys} if keys else dict(row)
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
        left_counts[_canonical_row_key(r, keys)] += 1
    for i, r in enumerate(right):
        if not isinstance(r, Mapping):
            raise CliError("ARGUMENTS_INVALID", f"right_rows[{i}] must be an object")
        right_counts[_canonical_row_key(r, keys)] += 1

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


def _tool_verify_evidence_bundle(args: Mapping[str, Any]) -> dict[str, Any]:
    from .cli import main as cli_main

    raw_dir = args.get("bundle_dir")
    if not isinstance(raw_dir, str) or not raw_dir.strip():
        raise CliError("ARGUMENTS_INVALID", "'bundle_dir' must be a non-empty string path")
    pubkey_raw = args.get("pubkey_path")
    if pubkey_raw is not None and not isinstance(pubkey_raw, str):
        raise CliError("ARGUMENTS_INVALID", "'pubkey_path' must be a string path")
    allow_legacy_sig = bool(args.get("allow_legacy_sig", False))

    bundle_path = Path(raw_dir)
    argv = ["bundle", str(bundle_path), "--strict", "--json"]
    if isinstance(pubkey_raw, str) and pubkey_raw.strip():
        argv.extend(["--pubkey", pubkey_raw.strip()])
    if allow_legacy_sig:
        argv.append("--allow-legacy-sig")

    out_buf = io.StringIO()
    err_buf = io.StringIO()
    with redirect_stdout(out_buf), redirect_stderr(err_buf):
        exit_code = cli_main(argv)

    raw_out = out_buf.getvalue().strip()
    payload: dict[str, Any] = json.loads(raw_out.splitlines()[-1]) if raw_out else {"exit_code": exit_code}

    manifest_sha256: str | None = None
    matched_count: int | None = None
    drift_count: int | None = None
    chain_head_sha256: str | None = None
    try:
        root_fd = open_dir_nofollow(bundle_path, error_code="UNSAFE_BUNDLE_ROOT")
        try:
            try:
                manifest_sha256 = sha256_bytes(required_file(root_fd, MANIFEST, 4 * 1024 * 1024))
            except (CliError, OSError):
                manifest_sha256 = None
            if exit_code == 0:
                try:
                    ev_bytes = required_file(root_fd, EVIDENCE, 64 * 1024 * 1024)
                    evidence = json.loads(ev_bytes.decode("utf-8"))
                    if isinstance(evidence, dict):
                        summary = evidence.get("summary", {})
                        if isinstance(summary, dict):
                            matched_count = int(summary.get("passed", 0))
                            total_checks = int(summary.get("total_checks", matched_count))
                            drift_count = int(summary.get("failed", total_checks - matched_count))
                        raw_head = evidence.get("chain_head_sha256")
                        if isinstance(raw_head, str):
                            chain_head_sha256 = raw_head
                except (CliError, OSError, ValueError):
                    pass
        finally:
            os.close(root_fd)
    except (CliError, OSError):
        pass

    result: dict[str, Any] = {
        **payload,
        "verified": exit_code == 0,
        "exit_code": exit_code,
        "bundle_dir": str(bundle_path),
        "manifest_sha256": manifest_sha256,
        "llm_calls_in_verdict_path": 0,
    }
    if matched_count is not None:
        result["matched_count"] = matched_count
    if drift_count is not None:
        result["drift_count"] = drift_count
    if chain_head_sha256 is not None:
        result["chain_head_sha256"] = chain_head_sha256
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
        text = raw_line.decode("utf-8", errors="replace").strip()
        if not text:
            continue
        try:
            msg = json.loads(text)
        except (json.JSONDecodeError, RecursionError, ValueError) as exc:
            err_msg = exc.msg if isinstance(exc, json.JSONDecodeError) else "Malformed or overly nested JSON"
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
