"""Run from a checkout with PYTHONPATH=src python examples/restore_projection.py."""

import sqlite3
from contextlib import closing

from quorumproof_verify.mcp_server import handle_message


def compare(source, restored, query):
    baseline = source.execute("SELECT id, fee_cents FROM invoices")
    actual = restored.execute(query)
    reply = handle_message({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "reconcile_multiset_rows",
            "arguments": {
                "left_rows": [dict(row) for row in baseline],
                "right_rows": [dict(row) for row in actual],
                "keys": ["id", "fee_cents"],
            },
        },
    })
    result = reply["result"]["structuredContent"]
    return result["error"] if reply["result"]["isError"] else result["status"]


def main():
    with closing(sqlite3.connect(":memory:")) as source, closing(sqlite3.connect(":memory:")) as target:
        source.row_factory = target.row_factory = sqlite3.Row
        with source:
            source.execute("CREATE TABLE invoices (id INTEGER PRIMARY KEY, fee_cents INTEGER)")
            source.execute("INSERT INTO invoices VALUES (1, NULL), (2, NULL)")
        source.backup(target)

        # Equal row counts cannot reveal an omitted nullable column.
        full = "SELECT id, fee_cents FROM invoices ORDER BY id DESC"
        checks = [
            ("restored", compare(source, target, full), "pass"),
            ("omitted column", compare(source, target, "SELECT id FROM invoices"), "ARGUMENTS_INVALID"),
        ]
        target.execute("UPDATE invoices SET fee_cents = 0 WHERE id = 1")
        checks.append(("null changed to zero", compare(source, target, full), "drift"))
        target.rollback()
        checks.append(("rolled back", compare(source, target, full), "pass"))
        for label, actual, expected in checks:
            print(f"{label}: {actual}")
            if actual != expected:
                raise SystemExit(f"Expected {expected} for {label}")


if __name__ == "__main__":
    main()
