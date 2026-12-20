"""Tests for the offline stdlib-only MCP stdio server."""

from __future__ import annotations

import importlib.util
import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from quorumproof_verify.cli import main as cli_main
from quorumproof_verify.mcp_server import handle_message, serve_stdio

HAS_CRYPTOGRAPHY = importlib.util.find_spec("cryptography") is not None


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
    tools = listed["result"]["tools"]
    names = {t["name"] for t in tools}
    assert names == {
        "compare_rounding",
        "verify_manifest_directory",
        "verify_evidence_bundle",
        "reconcile_multiset_rows",
    }
    for tool in tools:
        ann = tool["annotations"]
        assert ann["readOnlyHint"] is True
        assert ann["destructiveHint"] is False
        assert ann["idempotentHint"] is True
        assert ann["openWorldHint"] is False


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


def test_tool_verify_evidence_bundle_unsigned_and_tamper() -> None:
    fixtures = Path(__file__).resolve().parent / "fixtures" / "action"

    unsigned_res = handle_message({
        "jsonrpc": "2.0",
        "id": 38,
        "method": "tools/call",
        "params": {
            "name": "verify_evidence_bundle",
            "arguments": {"bundle_dir": str(fixtures / "pass_bundle")},
        },
    })
    assert unsigned_res is not None and unsigned_res["result"]["isError"] is False
    usc = unsigned_res["result"]["structuredContent"]
    assert usc["verified"] is True
    assert usc["verdict"] == "INTEGRITY_OK_UNSIGNED"
    assert usc["signature_verified"] is False
    assert usc["matched_count"] == 8
    assert usc["drift_count"] == 0
    assert usc["llm_calls_in_verdict_path"] == 0

    tamper_res = handle_message({
        "jsonrpc": "2.0",
        "id": 39,
        "method": "tools/call",
        "params": {
            "name": "verify_evidence_bundle",
            "arguments": {"bundle_dir": str(fixtures / "tampered_bundle")},
        },
    })
    assert tamper_res is not None
    tsc = tamper_res["result"]["structuredContent"]
    assert tsc["verified"] is False
    assert tsc["exit_code"] == 3
    assert tsc["error"] == "DIGEST_MISMATCH"

    if not HAS_CRYPTOGRAPHY:
        nocrypto_res = handle_message({
            "jsonrpc": "2.0",
            "id": 43,
            "method": "tools/call",
            "params": {
                "name": "verify_evidence_bundle",
                "arguments": {
                    "bundle_dir": str(fixtures / "pass_bundle"),
                    "pubkey_path": str(fixtures / "demo-pub.pem"),
                },
            },
        })
        assert nocrypto_res is not None
        nsc = nocrypto_res["result"]["structuredContent"]
        assert nsc["verified"] is False
        assert nsc["exit_code"] == 3
        assert nsc["error"] == "CRYPTOGRAPHY_REQUIRED"


def test_tool_verify_evidence_bundle_pass_hold_and_tamper() -> None:
    pytest.importorskip("cryptography")
    fixtures = Path(__file__).resolve().parent / "fixtures" / "action"
    pubkey = str(fixtures / "demo-pub.pem")

    pass_res = handle_message({
        "jsonrpc": "2.0",
        "id": 40,
        "method": "tools/call",
        "params": {
            "name": "verify_evidence_bundle",
            "arguments": {"bundle_dir": str(fixtures / "pass_bundle"), "pubkey_path": pubkey},
        },
    })
    assert pass_res is not None and pass_res["result"]["isError"] is False
    psc = pass_res["result"]["structuredContent"]
    assert psc["verified"] is True
    assert psc["verdict"] == "PASS_READY_FOR_RELEASE"
    assert psc["signature_verified"] is True
    assert psc["matched_count"] == 8
    assert psc["drift_count"] == 0
    assert psc["llm_calls_in_verdict_path"] == 0

    hold_res = handle_message({
        "jsonrpc": "2.0",
        "id": 41,
        "method": "tools/call",
        "params": {
            "name": "verify_evidence_bundle",
            "arguments": {"bundle_dir": str(fixtures / "hold_bundle"), "pubkey_path": pubkey},
        },
    })
    assert hold_res is not None
    hsc = hold_res["result"]["structuredContent"]
    assert hsc["verified"] is True
    assert hsc["verdict"] == "HOLD_REGRESSION_DETECTED"
    assert hsc["matched_count"] == 5
    assert hsc["drift_count"] == 3

    tamper_res = handle_message({
        "jsonrpc": "2.0",
        "id": 42,
        "method": "tools/call",
        "params": {
            "name": "verify_evidence_bundle",
            "arguments": {"bundle_dir": str(fixtures / "tampered_bundle"), "pubkey_path": pubkey},
        },
    })
    assert tamper_res is not None
    tsc = tamper_res["result"]["structuredContent"]
    assert tsc["verified"] is False
    assert tsc["exit_code"] == 3
    assert tsc["error"] == "DIGEST_MISMATCH"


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


def test_verify_evidence_bundle_argument_validation_and_toctou_immunity(tmp_path: Path, monkeypatch) -> None:
    import hashlib
    import shutil
    import quorumproof_verify.cli as qp_cli
    from quorumproof_verify.crypto import CliError
    from quorumproof_verify.mcp_server import _parse_verifier_json_document

    fixtures = Path(__file__).resolve().parent / "fixtures" / "action"

    # Regression test (Finding 23): explicitly supplied blank/whitespace/null/non-str pubkey_path rejected
    for bad_pubkey in ("", "   ", None, 123):
        res = handle_message({
            "jsonrpc": "2.0",
            "id": 50,
            "method": "tools/call",
            "params": {
                "name": "verify_evidence_bundle",
                "arguments": {
                    "bundle_dir": str(fixtures / "pass_bundle"),
                    "pubkey_path": bad_pubkey,
                },
            },
        })
        assert res is not None and res["result"]["isError"] is True
        assert res["result"]["structuredContent"]["error"] == "ARGUMENTS_INVALID"

    # Regression test (Finding 24): non-boolean allow_legacy_sig and fail_on_extra rejected
    for bad_bool in ("false", "true", 1, 0, None):
        res_legacy = handle_message({
            "jsonrpc": "2.0",
            "id": 51,
            "method": "tools/call",
            "params": {
                "name": "verify_evidence_bundle",
                "arguments": {
                    "bundle_dir": str(fixtures / "pass_bundle"),
                    "allow_legacy_sig": bad_bool,
                },
            },
        })
        assert res_legacy is not None and res_legacy["result"]["isError"] is True
        assert res_legacy["result"]["structuredContent"]["error"] == "ARGUMENTS_INVALID"

        res_extra = handle_message({
            "jsonrpc": "2.0",
            "id": 52,
            "method": "tools/call",
            "params": {
                "name": "verify_manifest_directory",
                "arguments": {
                    "directory": str(fixtures / "pass_bundle"),
                    "fail_on_extra": bad_bool,
                },
            },
        })
        assert res_extra is not None and res_extra["result"]["isError"] is True
        assert res_extra["result"]["structuredContent"]["error"] == "ARGUMENTS_INVALID"

    # Regression test (Finding 25): complete JSON parser handles multiline + U+2028/U+2029 and rejects empty/malformed
    valid_hex = "a" * 64
    pretty_json = json.dumps(
        {
            "verdict": "PASS_READY_FOR_RELEASE",
            "bundle_verdict": "PASS_READY_FOR_RELEASE",
            "signature_verified": True,
            "manifest_sha256": valid_hex,
            "chain_head_sha256": valid_hex,
            "matched_count": 2,
            "drift_count": 0,
            "files_verified": 2,
            "note": "line1\u2028line2\u2029end",
        },
        indent=2,
        ensure_ascii=False,
    )
    parsed = _parse_verifier_json_document(pretty_json)
    assert parsed["verdict"] == "PASS_READY_FOR_RELEASE"
    assert parsed["signature_verified"] is True

    for bad_doc in (
        "",
        "   ",
        "[]",
        "{}",
        json.dumps({"verdict": "PASS_READY_FOR_RELEASE", "signature_verified": "false"}),
    ):
        with pytest.raises(CliError) as exc_info:
            _parse_verifier_json_document(bad_doc)
        assert exc_info.value.code == "VERIFIER_OUTPUT_INVALID"

    # Regression test (Finding 22): mutating files between verification and MCP reporting
    # NEVER mixes verified status with post-verification unverified bytes.
    bundle_copy = tmp_path / "mcp_toctou"
    shutil.copytree(fixtures / "pass_bundle", bundle_copy)
    orig_manifest_sha = hashlib.sha256((bundle_copy / "MANIFEST.sha256").read_bytes()).hexdigest()
    orig_head = json.loads((bundle_copy / "evidence_bundle.json").read_text(encoding="utf-8"))["chain_head_sha256"]

    real_verify = qp_cli.verify_bundle_snapshot

    def _verify_then_corrupt(directory: Path, **kwargs):
        snap = real_verify(directory, **kwargs)
        (directory / "MANIFEST.sha256").write_text("0" * 64 + "  swapped.txt\n", encoding="utf-8")
        (directory / "evidence_bundle.json").write_text(
            json.dumps({"chain_head_sha256": "f" * 64, "summary": {"total_checks": 1, "passed": 0, "failed": 1}}),
            encoding="utf-8",
        )
        return snap

    monkeypatch.setattr(qp_cli, "verify_bundle_snapshot", _verify_then_corrupt)
    res_toctou = handle_message({
        "jsonrpc": "2.0",
        "id": 53,
        "method": "tools/call",
        "params": {
            "name": "verify_evidence_bundle",
            "arguments": {"bundle_dir": str(bundle_copy)},
        },
    })
    assert res_toctou is not None and res_toctou["result"]["isError"] is False
    sc = res_toctou["result"]["structuredContent"]
    assert sc["verified"] is True
    assert sc["manifest_sha256"] == orig_manifest_sha
    assert sc["chain_head_sha256"] == orig_head
    assert sc["matched_count"] == 8
    assert sc["drift_count"] == 0
