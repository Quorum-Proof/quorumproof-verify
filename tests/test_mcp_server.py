"""Tests for the offline stdlib-only MCP stdio server."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path

from quorumproof_verify.cli import main as cli_main
from quorumproof_verify.mcp_server import handle_message, serve_stdio


def test_initialize_ping_and_tools_list() -> None:
    init = handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}})
    assert init is not None
    assert init["result"]["serverInfo"]["name"] == "quorumproof-verify"
    assert "tools" in init["result"]["capabilities"]

    assert handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None

    ping = handle_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})
    assert ping == {"jsonrpc": "2.0", "id": 2, "result": {}}

    listed = handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
    assert listed is not None
    names = {t["name"] for t in listed["result"]["tools"]}
    assert names == {"compare_rounding", "verify_manifest_directory", "reconcile_multiset_rows"}


def test_tool_compare_rounding_single_and_batch() -> None:
    single = handle_message({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "compare_rounding",
            "arguments": {"amount": "1110.00", "rate": "5.75", "rate_unit": "percent"},
        },
    })
    assert single is not None
    sc = single["result"]["structuredContent"]
    assert sc["status"] == "drift"
    assert sc["dotnet"] == "63.82"
    assert sc["sql_server"] == "63.83"
    assert sc["drift"] == "0.01"

    batch = handle_message({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {
            "name": "compare_rounding",
            "arguments": {
                "rate_unit": "percent",
                "rows": [
                    {"id": "INV-1", "amount": "1110.00", "rate": "5.75"},
                    {"id": "INV-2", "amount": "100.00", "rate": "5.00"},
                ],
            },
        },
    })
    assert batch is not None
    bc = batch["result"]["structuredContent"]
    assert bc["rows_checked"] == 2
    assert bc["drift_count"] == 1
    assert bc["abs_total_drift"] == "0.01"


def test_tool_reconcile_multiset_catches_swapped_duplicates() -> None:
    left = [
        {"sku": "A", "amount": 20},
        {"sku": "A", "amount": 20},
        {"sku": "B", "amount": 20},
        {"sku": "C", "amount": 20},
        {"sku": "D", "amount": 20},
    ]
    right = [
        {"sku": "A", "amount": 20},
        {"sku": "B", "amount": 20},
        {"sku": "B", "amount": 20},
        {"sku": "C", "amount": 20},
        {"sku": "D", "amount": 20},
    ]
    res = handle_message({
        "jsonrpc": "2.0",
        "id": 20,
        "method": "tools/call",
        "params": {
            "name": "reconcile_multiset_rows",
            "arguments": {"left_rows": left, "right_rows": right},
        },
    })
    assert res is not None
    sc = res["result"]["structuredContent"]
    assert sc["status"] == "drift"
    assert sc["distinct_set_equal"] is True
    assert sc["multiset_equal"] is False
    assert sc["duplicate_only_mismatch"] is True
    assert sc["diff_count"] == 2


def test_tool_verify_manifest_directory_pass_and_tamper(tmp_path: Path) -> None:
    rel = tmp_path / "release"
    rel.mkdir()
    (rel / "ledger.csv").write_text("id,amount\n1,100.00\n", encoding="utf-8")
    assert cli_main(["manifest", "create", str(rel), "--json"]) == 0

    ok_res = handle_message({
        "jsonrpc": "2.0",
        "id": 30,
        "method": "tools/call",
        "params": {"name": "verify_manifest_directory", "arguments": {"directory": str(rel)}},
    })
    assert ok_res is not None
    assert ok_res["result"]["isError"] is False
    assert ok_res["result"]["structuredContent"]["status"] == "pass"

    # Tamper file
    (rel / "ledger.csv").write_text("id,amount\n1,999.00\n", encoding="utf-8")
    bad_res = handle_message({
        "jsonrpc": "2.0",
        "id": 31,
        "method": "tools/call",
        "params": {"name": "verify_manifest_directory", "arguments": {"directory": str(rel)}},
    })
    assert bad_res is not None
    assert bad_res["result"]["structuredContent"]["status"] == "tamper"
    assert len(bad_res["result"]["structuredContent"]["mismatches"]) == 1


def test_stdio_loop_and_cli_mcp_subprocess() -> None:
    payload = (
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}) + "\n"
        + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
        + "{bad json\n"
        + json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}) + "\n"
    )
    out = io.StringIO()
    assert serve_stdio(io.BytesIO(payload.encode("utf-8")), out) == 0
    lines = [json.loads(ln) for ln in out.getvalue().splitlines() if ln.strip()]
    assert len(lines) == 3
    assert lines[0]["id"] == 1
    assert lines[1]["error"]["code"] == -32700
    assert lines[2]["id"] == 2

    env = dict(os.environ)
    src_path = str(Path(__file__).resolve().parents[1] / "src")
    env["PYTHONPATH"] = src_path + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    proc = subprocess.run(
        [sys.executable, "-m", "quorumproof_verify.cli", "mcp"],
        input=json.dumps({"jsonrpc": "2.0", "id": 99, "method": "ping"}) + "\n",
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    assert json.loads(proc.stdout.strip()) == {"jsonrpc": "2.0", "id": 99, "result": {}}
