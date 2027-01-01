"""Exercise column selection through the public reconciliation tool."""

import pytest

from quorumproof_verify.mcp_server import handle_message


def compare(left, right, keys):
    reply = handle_message({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "reconcile_multiset_rows",
            "arguments": {"left_rows": left, "right_rows": right, "keys": keys},
        },
    })
    assert reply is not None
    return reply["result"]


@pytest.mark.parametrize("side", ["left_rows", "right_rows"])
def test_missing_column_cannot_match_null(side):
    intact = [{"id": 1, "fee": 10}, {"id": 2, "fee": None}]
    partial = [intact[0], {"id": 2}]
    left, right = (partial, intact) if side == "left_rows" else (intact, partial)
    result = compare(left, right, ["id", "fee"])
    assert result["isError"] is True
    assert result["structuredContent"]["error"] == "ARGUMENTS_INVALID"
    assert f"{side}[1]" in result["structuredContent"]["message"]


def test_misspelled_projection_cannot_hide_real_drift():
    result = compare([{"fee": 10}], [{"fee": 11}], ["fees"])
    assert result["isError"] is True
    assert result["structuredContent"]["error"] == "ARGUMENTS_INVALID"


def test_projected_nulls_and_ignored_columns():
    left = [{"id": 1, "fee": None, "batch": "old"}]
    right = [{"id": 1, "fee": None, "batch": "new"}]
    assert compare(left, right, ["id", "fee"])["structuredContent"]["status"] == "pass"
    assert compare(left, right, [])["structuredContent"]["status"] == "drift"
    right[0]["fee"] = 0
    assert compare(left, right, ["id", "fee"])["structuredContent"]["status"] == "drift"
