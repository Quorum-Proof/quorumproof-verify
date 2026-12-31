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
    assert usc["status"] == "unsigned"
    assert usc["verdict"] == "INTEGRITY_OK_UNSIGNED"
    assert usc["bundle_verdict"] == "PASS_READY_FOR_RELEASE"
    assert usc["signature_verified"] is False
    assert usc["release_authorized"] is False
    assert usc["exit_code"] == 0
    assert usc["matched_count"] == 8
    assert usc["drift_count"] == 0
    assert usc["llm_calls_in_verdict_path"] == 0

    unsigned_hold_res = handle_message({
        "jsonrpc": "2.0",
        "id": 381,
        "method": "tools/call",
        "params": {
            "name": "verify_evidence_bundle",
            "arguments": {"bundle_dir": str(fixtures / "hold_bundle")},
        },
    })
    assert unsigned_hold_res is not None and unsigned_hold_res["result"]["isError"] is False
    uhsc = unsigned_hold_res["result"]["structuredContent"]
    assert uhsc["verified"] is True
    assert uhsc["status"] == "hold"
    assert uhsc["verdict"] == "HOLD_REGRESSION_DETECTED"
    assert uhsc["bundle_verdict"] == "HOLD_REGRESSION_DETECTED"
    assert uhsc["signature_verified"] is False
    assert uhsc["release_authorized"] is False
    assert uhsc["exit_code"] == 0
    assert uhsc["matched_count"] == 5
    assert uhsc["drift_count"] == 3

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
    assert tsc["exit_code"] == 1
    assert tsc["status"] == "tamper"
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
        assert nsc["status"] == "invalid"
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
    assert psc["status"] == "pass"
    assert psc["verdict"] == "PASS_READY_FOR_RELEASE"
    assert psc["bundle_verdict"] == "PASS_READY_FOR_RELEASE"
    assert psc["signature_verified"] is True
    assert psc["release_authorized"] is False
    assert psc["exit_code"] == 0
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
    assert hold_res is not None and hold_res["result"]["isError"] is False
    hsc = hold_res["result"]["structuredContent"]
    assert hsc["verified"] is True
    assert hsc["status"] == "hold"
    assert hsc["verdict"] == "HOLD_REGRESSION_DETECTED"
    assert hsc["bundle_verdict"] == "HOLD_REGRESSION_DETECTED"
    assert hsc["signature_verified"] is True
    assert hsc["release_authorized"] is False
    assert hsc["exit_code"] == 0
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
    assert tsc["exit_code"] == 1
    assert tsc["status"] == "tamper"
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
    valid_doc = {
        "verdict": "PASS_READY_FOR_RELEASE",
        "bundle_verdict": "PASS_READY_FOR_RELEASE",
        "signature_verified": True,
        "manifest_sha256": valid_hex,
        "chain_head_sha256": valid_hex,
        "matched_count": 2,
        "drift_count": 0,
        "files_verified": 2,
        "note": "line1\u2028line2\u2029end",
    }
    pretty_json = json.dumps(valid_doc, indent=2, ensure_ascii=False)
    parsed = _parse_verifier_json_document(pretty_json)
    assert parsed["verdict"] == "PASS_READY_FOR_RELEASE"
    assert parsed["signature_verified"] is True

    for bad_doc in ("", "   ", "[]", "{}"):
        with pytest.raises(CliError) as exc_info:
            _parse_verifier_json_document(bad_doc)
        assert exc_info.value.code == "VERIFIER_OUTPUT_INVALID"

    # Isolate strict boolean checking for signature_verified on an otherwise complete valid document
    for bad_sig_flag in ("false", "true", 1, 0, None):
        mutated_doc = dict(valid_doc)
        mutated_doc["signature_verified"] = bad_sig_flag
        with pytest.raises(CliError) as exc_info:
            _parse_verifier_json_document(json.dumps(mutated_doc))
        assert exc_info.value.code == "VERIFIER_OUTPUT_INVALID"
        assert "signature_verified" in str(exc_info.value)

    # Regression test (Finding 22): mutating files between verification and MCP reporting
    # NEVER mixes verified status with post-verification unverified bytes.
    bundle_copy = tmp_path / "mcp_toctou"
    shutil.copytree(fixtures / "pass_bundle", bundle_copy)
    orig_manifest_sha = hashlib.sha256((bundle_copy / "MANIFEST.sha256").read_bytes()).hexdigest()
    orig_head = json.loads((bundle_copy / "evidence_bundle.json").read_text(encoding="utf-8"))["chain_head_sha256"]

    real_verify = qp_cli.verify_bundle_snapshot
    swapped_manifest = "0" * 64 + "  swapped.txt\n"
    swapped_evidence = {
        "chain_head_sha256": "f" * 64,
        "summary": {"total_checks": 1, "passed": 0, "failed": 1},
    }
    hook_calls = 0

    def _verify_then_corrupt(directory: Path, **kwargs):
        nonlocal hook_calls
        hook_calls += 1
        snap = real_verify(directory, **kwargs)
        (directory / "MANIFEST.sha256").write_text(swapped_manifest, encoding="utf-8")
        (directory / "evidence_bundle.json").write_text(
            json.dumps(swapped_evidence),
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
    assert hook_calls == 1
    assert (bundle_copy / "MANIFEST.sha256").read_text(encoding="utf-8") == swapped_manifest
    assert json.loads((bundle_copy / "evidence_bundle.json").read_text(encoding="utf-8")) == swapped_evidence
    assert res_toctou is not None and res_toctou["result"]["isError"] is False
    sc = res_toctou["result"]["structuredContent"]
    assert sc["verified"] is True
    assert sc["status"] == "unsigned"
    assert sc["manifest_sha256"] == orig_manifest_sha
    assert sc["chain_head_sha256"] == orig_head
    assert sc["matched_count"] == 8
    assert sc["drift_count"] == 0

    # A subsequent verification against the now-corrupted directory must fail closed.
    monkeypatch.setattr(qp_cli, "verify_bundle_snapshot", real_verify)
    res_after = handle_message({
        "jsonrpc": "2.0",
        "id": 54,
        "method": "tools/call",
        "params": {
            "name": "verify_evidence_bundle",
            "arguments": {"bundle_dir": str(bundle_copy)},
        },
    })
    assert res_after is not None and res_after["result"]["isError"] is False
    after_sc = res_after["result"]["structuredContent"]
    assert after_sc["verified"] is False
    assert after_sc["exit_code"] == 3
    assert after_sc["status"] == "invalid"


def test_validate_verified_payload_verdict_parity_and_contradictions(monkeypatch) -> None:
    import quorumproof_verify.cli as qp_cli
    from quorumproof_verify.crypto import CliError
    from quorumproof_verify.mcp_server import _validate_verified_payload

    valid_hex = "b" * 64
    base = {
        "verdict": "PASS_READY_FOR_RELEASE",
        "bundle_verdict": "PASS_READY_FOR_RELEASE",
        "signature_verified": True,
        "manifest_sha256": valid_hex,
        "chain_head_sha256": valid_hex,
        "total_checks": 2,
        "matched_count": 2,
        "drift_count": 0,
        "files_verified": 3,
    }

    # All four valid CLI verdict / signature / count combinations pass
    valid_cases = [
        dict(base),
        dict(base, verdict="INTEGRITY_OK_UNSIGNED", bundle_verdict="PASS_READY_FOR_RELEASE", signature_verified=False),
        dict(base, verdict="HOLD_REGRESSION_DETECTED", bundle_verdict="HOLD_REGRESSION_DETECTED", signature_verified=True, total_checks=3, matched_count=2, drift_count=1),
        dict(base, verdict="HOLD_REGRESSION_DETECTED", bundle_verdict="HOLD_REGRESSION_DETECTED", signature_verified=False, total_checks=2, matched_count=0, drift_count=2),
    ]
    for case in valid_cases:
        validated = _validate_verified_payload(case)
        assert validated["verdict"] == case["verdict"]
        assert validated["bundle_verdict"] == case["bundle_verdict"]

    # Contradictory verdict pairs and inconsistent counts are rejected fail-closed
    invalid_cases = [
        # Signed PASS with contradictory HOLD bundle_verdict and zero drift
        dict(base, verdict="PASS_READY_FOR_RELEASE", bundle_verdict="HOLD_REGRESSION_DETECTED", signature_verified=True, matched_count=2, drift_count=0, total_checks=2),
        # Unsigned INTEGRITY_OK_UNSIGNED with contradictory HOLD bundle_verdict
        dict(base, verdict="INTEGRITY_OK_UNSIGNED", bundle_verdict="HOLD_REGRESSION_DETECTED", signature_verified=False, matched_count=2, drift_count=0, total_checks=2),
        # Signed HOLD with contradictory PASS bundle_verdict and positive drift
        dict(base, verdict="HOLD_REGRESSION_DETECTED", bundle_verdict="PASS_READY_FOR_RELEASE", signature_verified=True, matched_count=1, drift_count=1, total_checks=2),
        # Unsigned HOLD with contradictory PASS bundle_verdict and positive drift
        dict(base, verdict="HOLD_REGRESSION_DETECTED", bundle_verdict="PASS_READY_FOR_RELEASE", signature_verified=False, matched_count=1, drift_count=1, total_checks=2),
        # Unsigned bundle claiming PASS_READY_FOR_RELEASE
        dict(base, verdict="PASS_READY_FOR_RELEASE", bundle_verdict="PASS_READY_FOR_RELEASE", signature_verified=False, matched_count=2, drift_count=0, total_checks=2),
        # Signed bundle claiming INTEGRITY_OK_UNSIGNED
        dict(base, verdict="INTEGRITY_OK_UNSIGNED", bundle_verdict="PASS_READY_FOR_RELEASE", signature_verified=True, matched_count=2, drift_count=0, total_checks=2),
        # PASS with zero completed checks
        dict(base, verdict="PASS_READY_FOR_RELEASE", bundle_verdict="PASS_READY_FOR_RELEASE", signature_verified=True, matched_count=0, drift_count=0, total_checks=0),
        # PASS with nonzero drift
        dict(base, verdict="PASS_READY_FOR_RELEASE", bundle_verdict="PASS_READY_FOR_RELEASE", signature_verified=True, matched_count=1, drift_count=1, total_checks=2),
        # HOLD with zero drift
        dict(base, verdict="HOLD_REGRESSION_DETECTED", bundle_verdict="HOLD_REGRESSION_DETECTED", signature_verified=True, matched_count=2, drift_count=0, total_checks=2),
        # Mismatched total_checks
        dict(base, total_checks=99),
        dict(base, total_checks=True, matched_count=1),
    ]
    for case in invalid_cases:
        with pytest.raises(CliError) as exc_info:
            _validate_verified_payload(case)
        assert exc_info.value.code == "VERIFIER_OUTPUT_INVALID"

    # End-to-end through handle_message: a contradictory snapshot payload fails closed
    class _ContradictorySnapshot:
        def to_cli_result(self) -> dict[str, object]:
            return dict(
                base,
                verdict="PASS_READY_FOR_RELEASE",
                bundle_verdict="HOLD_REGRESSION_DETECTED",
                signature_verified=True,
                matched_count=2,
                drift_count=0,
                total_checks=2,
            )

    fixtures = Path(__file__).resolve().parent / "fixtures" / "action"
    monkeypatch.setattr(qp_cli, "verify_bundle_snapshot", lambda *a, **kw: _ContradictorySnapshot())
    res_bad = handle_message({
        "jsonrpc": "2.0",
        "id": 59,
        "method": "tools/call",
        "params": {
            "name": "verify_evidence_bundle",
            "arguments": {"bundle_dir": str(fixtures / "pass_bundle")},
        },
    })
    assert res_bad is not None and res_bad["result"]["isError"] is True
    assert res_bad["result"]["structuredContent"]["error"] == "VERIFIER_OUTPUT_INVALID"


def test_verify_evidence_bundle_preserves_pubkey_path_whitespace(tmp_path: Path, monkeypatch) -> None:
    import quorumproof_verify.cli as qp_cli

    fixtures = Path(__file__).resolve().parent / "fixtures" / "action"
    real_verify = qp_cli.verify_bundle_snapshot
    seen_pubkeys: list[Path | None] = []

    def _capture_pubkey(directory: Path, *, pubkey: Path | None = None, **kwargs):
        seen_pubkeys.append(pubkey)
        return real_verify(directory, pubkey=None, **kwargs)

    monkeypatch.setattr(qp_cli, "verify_bundle_snapshot", _capture_pubkey)
    spaced_paths = [
        str(tmp_path / " leading.pem"),
        f" {tmp_path / 'outer-leading.pem'}",
        f"{tmp_path / 'outer-trailing.pem'} ",
    ]
    for idx, raw_key in enumerate(spaced_paths, start=60):
        res = handle_message({
            "jsonrpc": "2.0",
            "id": idx,
            "method": "tools/call",
            "params": {
                "name": "verify_evidence_bundle",
                "arguments": {
                    "bundle_dir": str(fixtures / "pass_bundle"),
                    "pubkey_path": raw_key,
                },
            },
        })
        assert res is not None and res["result"]["isError"] is False
    assert seen_pubkeys == [Path(p) for p in spaced_paths]
    assert [str(p) for p in seen_pubkeys] == spaced_paths

    if not HAS_CRYPTOGRAPHY:
        return

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    monkeypatch.setattr(qp_cli, "verify_bundle_snapshot", real_verify)
    valid_pem = (fixtures / "demo-pub.pem").read_bytes()
    wrong_pem = (
        Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    )

    # Leading space in filename selects the exact file, never its stripped neighbor
    (tmp_path / "key.pem").write_bytes(valid_pem)
    (tmp_path / " key.pem").write_bytes(wrong_pem)
    res_wrong_lead = handle_message({
        "jsonrpc": "2.0",
        "id": 64,
        "method": "tools/call",
        "params": {
            "name": "verify_evidence_bundle",
            "arguments": {
                "bundle_dir": str(fixtures / "pass_bundle"),
                "pubkey_path": str(tmp_path / " key.pem"),
            },
        },
    })
    assert res_wrong_lead is not None and res_wrong_lead["result"]["isError"] is False
    wsc = res_wrong_lead["result"]["structuredContent"]
    assert wsc["verified"] is False
    assert wsc["exit_code"] == 1
    assert wsc["status"] == "tamper"
    assert wsc["error"] == "ED25519_KEY_ID_MISMATCH"

    (tmp_path / "valid.pem").write_bytes(wrong_pem)
    (tmp_path / " valid.pem").write_bytes(valid_pem)
    res_good_lead = handle_message({
        "jsonrpc": "2.0",
        "id": 65,
        "method": "tools/call",
        "params": {
            "name": "verify_evidence_bundle",
            "arguments": {
                "bundle_dir": str(fixtures / "pass_bundle"),
                "pubkey_path": str(tmp_path / " valid.pem"),
            },
        },
    })
    assert res_good_lead is not None and res_good_lead["result"]["isError"] is False
    gsc = res_good_lead["result"]["structuredContent"]
    assert gsc["verified"] is True
    assert gsc["status"] == "pass"
    assert gsc["verdict"] == "PASS_READY_FOR_RELEASE"

    # Leading whitespace on the full path must not silently resolve the stripped path
    res_padded_abs = handle_message({
        "jsonrpc": "2.0",
        "id": 66,
        "method": "tools/call",
        "params": {
            "name": "verify_evidence_bundle",
            "arguments": {
                "bundle_dir": str(fixtures / "pass_bundle"),
                "pubkey_path": f" {tmp_path / 'key.pem'}",
            },
        },
    })
    assert res_padded_abs is not None and res_padded_abs["result"]["isError"] is False
    psc = res_padded_abs["result"]["structuredContent"]
    assert psc["verified"] is False
    assert psc["exit_code"] == 3
    assert psc["status"] == "invalid"
    assert psc["error"] == "PUBKEY_INVALID"

    if os.name != "nt":
        # Trailing space in filename is valid on POSIX and must remain distinct
        (tmp_path / "trail.pem").write_bytes(valid_pem)
        (tmp_path / "trail.pem ").write_bytes(wrong_pem)
        res_wrong_trail = handle_message({
            "jsonrpc": "2.0",
            "id": 67,
            "method": "tools/call",
            "params": {
                "name": "verify_evidence_bundle",
                "arguments": {
                    "bundle_dir": str(fixtures / "pass_bundle"),
                    "pubkey_path": str(tmp_path / "trail.pem "),
                },
            },
        })
        assert res_wrong_trail is not None and res_wrong_trail["result"]["isError"] is False
        wtsc = res_wrong_trail["result"]["structuredContent"]
        assert wtsc["verified"] is False
        assert wtsc["exit_code"] == 1
        assert wtsc["status"] == "tamper"
        assert wtsc["error"] == "ED25519_KEY_ID_MISMATCH"

        (tmp_path / "ok.pem").write_bytes(wrong_pem)
        (tmp_path / "ok.pem ").write_bytes(valid_pem)
        res_good_trail = handle_message({
            "jsonrpc": "2.0",
            "id": 68,
            "method": "tools/call",
            "params": {
                "name": "verify_evidence_bundle",
                "arguments": {
                    "bundle_dir": str(fixtures / "pass_bundle"),
                    "pubkey_path": str(tmp_path / "ok.pem "),
                },
            },
        })
        assert res_good_trail is not None and res_good_trail["result"]["isError"] is False
        gtsc = res_good_trail["result"]["structuredContent"]
        assert gtsc["verified"] is True
        assert gtsc["status"] == "pass"
        assert gtsc["verdict"] == "PASS_READY_FOR_RELEASE"


def test_verify_evidence_bundle_exit_code_classification(tmp_path: Path) -> None:
    fixtures = Path(__file__).resolve().parent / "fixtures" / "action"

    # Tamper failure (DIGEST_MISMATCH) preserves verifier exit_code=1
    tamper_res = handle_message({
        "jsonrpc": "2.0",
        "id": 70,
        "method": "tools/call",
        "params": {
            "name": "verify_evidence_bundle",
            "arguments": {"bundle_dir": str(fixtures / "tampered_bundle")},
        },
    })
    assert tamper_res is not None and tamper_res["result"]["isError"] is False
    tsc = tamper_res["result"]["structuredContent"]
    assert tsc["verified"] is False
    assert tsc["exit_code"] == 1
    assert tsc["status"] == "tamper"
    assert tsc["error"] == "DIGEST_MISMATCH"

    # Structural / missing file failure preserves verifier exit_code=3
    empty_dir = tmp_path / "empty_bundle"
    empty_dir.mkdir()
    missing_res = handle_message({
        "jsonrpc": "2.0",
        "id": 71,
        "method": "tools/call",
        "params": {
            "name": "verify_evidence_bundle",
            "arguments": {"bundle_dir": str(empty_dir)},
        },
    })
    assert missing_res is not None and missing_res["result"]["isError"] is False
    msc = missing_res["result"]["structuredContent"]
    assert msc["verified"] is False
    assert msc["exit_code"] == 3
    assert msc["status"] == "invalid"
    assert msc["error"] == "BUNDLE_FILE_MISSING"


def test_verified_bundle_snapshot_evidence_blocks_nested_mutation() -> None:
    from quorumproof_verify.cli import verify_bundle_snapshot

    fixtures = Path(__file__).resolve().parent / "fixtures" / "action"
    snapshot = verify_bundle_snapshot(fixtures / "pass_bundle")
    assert isinstance(hash(snapshot), int)

    original_bytes = snapshot.evidence_bytes
    ev1 = snapshot.evidence
    assert isinstance(ev1, dict)
    assert isinstance(ev1["checks"], list)
    orig_verdict = ev1["verdict"]
    orig_check_count = len(ev1["checks"])
    orig_first_check = dict(ev1["checks"][0])
    orig_summary = dict(ev1["summary"])

    # Mutate returned evidence at top level and across nested lists/dicts
    ev1["verdict"] = "TAMPERED_VERDICT"
    ev1["checks"][0]["passed"] = False
    ev1["checks"][0]["delta_cents"] = 999999
    ev1["checks"].append({"check_id": "FORGED"})
    ev1["summary"]["passed"] = 0
    ev1["summary"]["failed"] = 99
    if isinstance(ev1.get("input_context"), dict):
        ev1["input_context"]["injected"] = "forged"
    ev1["injected_top"] = {"nested": [1, 2, 3]}

    # Subsequent reads return a clean defensive copy derived from the verified bytes
    ev2 = snapshot.evidence
    assert ev2 is not ev1
    assert ev2["checks"] is not ev1["checks"]
    assert ev2["summary"] is not ev1["summary"]
    assert ev2["verdict"] == orig_verdict
    assert len(ev2["checks"]) == orig_check_count
    assert ev2["checks"][0] == orig_first_check
    assert ev2["summary"] == orig_summary
    assert "injected_top" not in ev2
    if isinstance(ev2.get("input_context"), dict):
        assert "injected" not in ev2["input_context"]
    assert snapshot.evidence_bytes == original_bytes
    assert snapshot.to_cli_result()["matched_count"] == 8
    assert snapshot.to_cli_result()["drift_count"] == 0

    with pytest.raises(AttributeError):
        snapshot.evidence = {}  # type: ignore[misc]


def test_invalid_call_count_with_matching_digests_is_invalid(tmp_path):
    import hashlib
    from quorumproof_verify.mcp_server import _tool_verify_evidence_bundle

    folder = Path(__file__).parent / "fixtures/action/pass_bundle"
    evidence = json.loads((folder / "evidence_bundle.json").read_bytes())
    evidence["llm_calls_in_verdict_path"] = False
    data = {
        "evidence_bundle.json": json.dumps(evidence).encode(),
        "RELEASE-SIGNOFF.md": (folder / "RELEASE-SIGNOFF.md").read_bytes(),
    }
    for name, payload in data.items():
        (tmp_path / name).write_bytes(payload)
    (tmp_path / "MANIFEST.sha256").write_text(
        "".join(f"{hashlib.sha256(payload).hexdigest()}  {name}\n" for name, payload in data.items()),
        encoding="utf-8",
    )
    result = _tool_verify_evidence_bundle({"bundle_dir": str(tmp_path)})
    assert result["verified"] is False
    assert result["error"] == "NONZERO_LLM_CALLS_IN_VERDICT_PATH"
    assert result["status"] == "invalid"


def test_invalid_llm_count_error_is_not_an_integrity_failure(monkeypatch):
    from quorumproof_verify import cli
    from quorumproof_verify.mcp_server import _tool_verify_evidence_bundle

    def malformed(*args, **kwargs):
        raise cli.CliError("INVALID_LLM_COUNT", "Invalid call count", 1)

    monkeypatch.setattr(cli, "verify_bundle_snapshot", malformed)
    result = _tool_verify_evidence_bundle({"bundle_dir": "synthetic"})
    assert result["status"] == "invalid"
    assert result["verified"] is False
    assert result["error"] == "INVALID_LLM_COUNT"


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
