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
    lines = [json.loads(ln) for ln in out.getvalue().split("\n") if ln]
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


def test_security_and_robustness_edge_cases(tmp_path: Path) -> None:
    # 1. Unsupported protocolVersion falls back to server PROTOCOL_VERSION
    init_future = handle_message({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2099-01-01"},
    })
    assert init_future is not None
    assert init_future["result"]["protocolVersion"] == "2024-11-05"

    # 2. Any message without 'id' is a JSON-RPC 2.0 notification (no response)
    assert handle_message({"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "ping"}}) is None

    # 3. Numeric JSON inputs are rejected to preserve exact decimal arithmetic
    bad_num = handle_message({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "compare_rounding", "arguments": {"amount": 1110.0, "rate": "5.75"}},
    })
    assert bad_num is not None and bad_num["result"]["isError"] is True
    bad_batch_num = handle_message({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "compare_rounding",
            "arguments": {"rows": [{"amount": 1110.0, "rate": "5.75"}]},
        },
    })
    assert bad_batch_num is not None and bad_batch_num["result"]["isError"] is True

    # 4. Negative manifest checks: nonexistent dir, missing manifest, traversal '..', absolute path, escaping symlink
    missing_dir = handle_message({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {"name": "verify_manifest_directory", "arguments": {"directory": str(tmp_path / "nope")}},
    })
    assert missing_dir is not None and missing_dir["result"]["isError"] is True

    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    no_manifest = handle_message({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {"name": "verify_manifest_directory", "arguments": {"directory": str(empty_dir)}},
    })
    assert no_manifest is not None and no_manifest["result"]["isError"] is True

    trav_dir = tmp_path / "trav"
    trav_dir.mkdir()
    (trav_dir / "MANIFEST.sha256").write_text(("a" * 64) + "  ../escape.txt\n", encoding="utf-8")
    trav_res = handle_message({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {"name": "verify_manifest_directory", "arguments": {"directory": str(trav_dir)}},
    })
    assert trav_res is not None and trav_res["result"]["isError"] is True

    abs_dir = tmp_path / "absdir"
    abs_dir.mkdir()
    (abs_dir / "MANIFEST.sha256").write_text(("a" * 64) + "  /etc/hosts\n", encoding="utf-8")
    abs_res = handle_message({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": "verify_manifest_directory", "arguments": {"directory": str(abs_dir)}},
    })
    assert abs_res is not None and abs_res["result"]["isError"] is True

    outside = tmp_path / "outside.txt"
    outside.write_text("secret\n", encoding="utf-8")
    sym_dir = tmp_path / "symdir"
    sym_dir.mkdir()
    (sym_dir / "link.txt").symlink_to(outside)
    (sym_dir / "MANIFEST.sha256").write_text(("a" * 64) + "  link.txt\n", encoding="utf-8")
    sym_res = handle_message({
        "jsonrpc": "2.0",
        "id": 8,
        "method": "tools/call",
        "params": {"name": "verify_manifest_directory", "arguments": {"directory": str(sym_dir)}},
    })
    assert sym_res is not None and sym_res["result"]["isError"] is True

    # 5. Deeply nested JSON (RecursionError) and oversized line tail draining do not crash or smuggle requests
    deep_nest = ("[" * 2500) + ("]" * 2500) + "\n"
    oversized = (
        '{"jsonrpc":"2.0","id":10,"method":"ping","pad":"'
        + ("A" * (1024 * 1024 + 128))
        + '"}\n'
    )
    follow_up = json.dumps({"jsonrpc": "2.0", "id": 11, "method": "ping"}) + "\n"
    out = io.StringIO()
    assert serve_stdio(io.BytesIO((deep_nest + oversized + follow_up).encode("utf-8")), out) == 0
    resp_lines = [json.loads(ln) for ln in out.getvalue().split("\n") if ln]
    assert len(resp_lines) == 3
    assert resp_lines[0]["error"]["code"] in (-32700, -32600)
    assert resp_lines[1]["error"]["code"] == -32600
    assert resp_lines[2] == {"jsonrpc": "2.0", "id": 11, "result": {}}


def _serve(raw: bytes) -> dict:
    out = io.StringIO()
    assert serve_stdio(io.BytesIO(raw), out) == 0
    return json.loads(out.getvalue())


def test_verify_manifest_tool_counts_files_in_hidden_places(tmp_path: Path) -> None:
    (tmp_path / "data.csv").write_text("a\n", encoding="utf-8")
    assert cli_main(["manifest", "create", str(tmp_path), "--json"]) == 0
    (tmp_path / "__pycache__").mkdir()
    (tmp_path / "__pycache__" / "load.pyc").write_bytes(b"x")

    def call(**arguments: object) -> dict:
        reply = handle_message({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "verify_manifest_directory", "arguments": {"directory": str(tmp_path), **arguments}},
        })
        assert reply is not None
        return reply["result"]["structuredContent"]

    refused = call(fail_on_extra=True)
    assert refused["status"] == "tamper"
    assert refused["extra_files"] == ["__pycache__/load.pyc"]

    noted = call()
    assert noted["status"] == "pass"
    assert noted["skipped_by_default"] == ["__pycache__"]


def _reconcile_request(left: bytes, right: bytes) -> bytes:
    return (
        b'{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"reconcile_multiset_rows",'
        b'"arguments":{"left_rows":[' + left + b'],"right_rows":[' + right + b"]}}}\n"
    )


def test_rows_with_a_repeated_name_are_refused_instead_of_matched() -> None:
    reply = _serve(_reconcile_request(b'{"amount":5,"amount":10}', b'{"amount":777,"amount":10}'))
    assert reply["error"]["code"] == -32700
    assert "Duplicate JSON key" in reply["error"]["message"]


def test_rows_that_are_not_utf8_are_refused_instead_of_matched() -> None:
    reply = _serve(_reconcile_request('{"name":"André"}'.encode("latin-1"), '{"name":"Andrè"}'.encode("latin-1")))
    assert reply["error"]["code"] == -32700
    assert "UTF-8" in reply["error"]["message"]
