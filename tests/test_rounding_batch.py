import json
import subprocess
import sys
from pathlib import Path

import pytest
from quorumproof_verify.cli import main


def invoke(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, dict]:
    exit_code = main([*args, "--json"])
    captured = capsys.readouterr()
    assert captured.err == ""
    report = json.loads(captured.out)
    assert report["exit_code"] == exit_code
    return exit_code, report


def test_rounding_csv_custom_columns_percent_id_and_totals(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    csv_path = tmp_path / "invoices.csv"
    csv_path.write_text(
        "\n".join(
            [
                "invoice_id,subtotal,tax_pct,notes",
                "INV-1001,1110.00,5.75,bankers rounds down",
                "INV-1002,-1110.00,5.75,negative mirrors sql away from zero",
                "INV-1003,100.00,5.75,clean row",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    code, report = invoke(
        capsys,
        "rounding",
        "--csv",
        str(csv_path),
        "--amount-col",
        "subtotal",
        "--rate-col",
        "tax_pct",
        "--id-col",
        "invoice_id",
        "--rate-unit",
        "percent",
    )
    assert code == 1
    assert report["status"] == "drift"
    assert report["format"] == "csv"
    assert report["rate_unit"] == "percent"
    assert report["rows_checked"] == 3
    assert report["matching_count"] == 1
    assert report["drift_count"] == 2
    # INV-1001 (+0.01) and INV-1002 (-0.01) offset in net total_drift while abs_total_drift catches 0.02!
    assert report["total_exact"] == "5.75"
    assert report["total_dotnet"] == "5.75"
    assert report["total_sql_server"] == "5.75"
    assert report["total_drift"] == "0.00"
    assert report["abs_total_drift"] == "0.02"
    assert report["rows"][0]["id"] == "INV-1001"
    assert report["rows"][1]["id"] == "INV-1002"
    assert report["rows"][2]["id"] == "INV-1003"


def test_rounding_only_drift_and_no_fail_on_drift(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    tsv_path = tmp_path / "batch.tsv"
    tsv_path.write_text(
        "id\tamount\trate\nA\t100.00\t0.05\nB\t1110.00\t0.0575\n",
        encoding="utf-8",
    )
    code, report = invoke(
        capsys,
        "rounding",
        "--tsv",
        str(tsv_path),
        "--id-col",
        "id",
        "--only-drift",
        "--no-fail-on-drift",
    )
    assert code == 0
    assert report["status"] == "pass"
    assert report["rows_checked"] == 2
    assert report["drift_count"] == 1
    assert len(report["rows"]) == 1
    assert report["rows"][0]["id"] == "B"
    assert report["total_drift"] == "0.01"
    assert report["abs_total_drift"] == "0.01"


def test_rounding_json_preserves_decimal_text_and_rejects_bool(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    json_path = tmp_path / "orders.json"
    json_path.write_text(
        json.dumps(
            {
                "rows": [
                    {"order": "ORD-1", "amount": 1110.0, "rate": "0.0575"},
                    {"order": "ORD-2", "amount": "200.00", "rate": "0.05"},
                ]
            }
        ),
        encoding="utf-8",
    )
    code, report = invoke(
        capsys,
        "rounding",
        "--json-input",
        str(json_path),
        "--id-col",
        "order",
    )
    assert code == 1
    assert report["format"] == "json"
    assert report["drift_count"] == 1
    assert report["rows"][0]["id"] == "ORD-1"
    assert report["rows"][0]["drift"] == "0.01"

    bad_json = tmp_path / "bad.json"
    bad_json.write_text('[{"amount": true, "rate": "0.05"}]', encoding="utf-8")
    bcode, breport = invoke(capsys, "rounding", "--json-input", str(bad_json))
    assert bcode == 3
    assert breport["error"] == "DECIMAL_INVALID"


def test_rounding_invalid_batch_headers_and_conflicting_flags(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bad_csv = tmp_path / "missing_col.csv"
    bad_csv.write_text("amount\n10.00\n", encoding="utf-8")
    code, report = invoke(capsys, "rounding", "--csv", str(bad_csv))
    assert code == 3
    assert report["error"] == "CSV_HEADER_INVALID"

    ccode, creport = invoke(
        capsys,
        "rounding",
        "--csv",
        str(bad_csv),
        "--amount",
        "10",
        "--rate",
        "0.05",
    )
    assert ccode == 3
    assert creport["error"] == "ARGUMENTS_INVALID"

    scode, sreport = invoke(capsys, "rounding", "--input", "-")
    assert scode == 3
    assert sreport["error"] == "ARGUMENTS_INVALID"


def test_rounding_cli_entrypoint_stdin_subprocess() -> None:
    exe = Path(sys.executable).parent / "quorumproof-verify"
    cmd_prefix = [str(exe)] if exe.exists() else [sys.executable, "-m", "quorumproof_verify.cli"]

    res = subprocess.run(
        [
            *cmd_prefix,
            "rounding",
            "--input",
            "-",
            "--format",
            "csv",
            "--rate-unit",
            "percent",
            "--id-col",
            "invoice",
        ],
        input="invoice,amount,rate\nINV-9,1110.00,5.75\n",
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 1
    assert "Line 2 [INV-9]" in res.stdout
    assert "abs_drift=0.01" in res.stdout

    v_res = subprocess.run(
        [*cmd_prefix, "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert v_res.returncode == 0
    assert "0.1.0" in v_res.stdout


def test_rounding_high_precision_totals_duplicate_json_keys_missing_id_and_tsv_codes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    huge = "1" + "0" * 29
    high_json = tmp_path / "huge.json"
    high_json.write_text(
        json.dumps(
            [
                {"id": "H1", "amount": f"{huge}.00", "rate": "1"},
                {"id": "D1", "amount": "1110.00", "rate": "0.0575"},
                {"id": "H2", "amount": f"-{huge}.00", "rate": "1"},
            ]
        ),
        encoding="utf-8",
    )
    code, report = invoke(
        capsys, "rounding", "--json-input", str(high_json), "--id-col", "id"
    )
    assert code == 1
    assert report["total_drift"] == "0.01"
    assert report["abs_total_drift"] == "0.01"
    assert report["total_exact"] == "63.825"

    dup_json = tmp_path / "dup.json"
    dup_json.write_text(
        '[{"amount": "1110.00", "rate": "0.0575", "rate": "0"}]', encoding="utf-8"
    )
    dcode, dreport = invoke(capsys, "rounding", "--json-input", str(dup_json))
    assert dcode == 3
    assert dreport["error"] == "JSON_INVALID"

    miss_id = tmp_path / "miss_id.json"
    miss_id.write_text('[{"amount": "100.00", "rate": "0.05"}]', encoding="utf-8")
    mcode, mreport = invoke(
        capsys, "rounding", "--json-input", str(miss_id), "--id-col", "order_id"
    )
    assert mcode == 3
    assert mreport["error"] == "JSON_ROW_INVALID"

    empty_json = tmp_path / "empty.json"
    empty_json.write_text("[]", encoding="utf-8")
    ecode, ereport = invoke(capsys, "rounding", "--json-input", str(empty_json))
    assert ecode == 3
    assert ereport["error"] == "JSON_EMPTY"

    bad_tsv = tmp_path / "bad.tsv"
    bad_tsv.write_text("amount\n10.00\n", encoding="utf-8")
    tcode, treport = invoke(capsys, "rounding", "--tsv", str(bad_tsv))
    assert tcode == 3
    assert treport["error"] == "TSV_HEADER_INVALID"

    # Extreme scale mixed with 1e-50 drift must preserve exactness; blank CSV ID must fail
    scale = "1" + "0" * 99
    ext_json = tmp_path / "extreme.json"
    ext_json.write_text(
        json.dumps(
            [
                {"id": "S1", "amount": scale, "rate": "1"},
                {"id": "S2", "amount": "0." + "0" * 49 + "1", "rate": "1"},
                {"id": "S3", "amount": f"-{scale}", "rate": "1"},
            ]
        ),
        encoding="utf-8",
    )
    xcode, xreport = invoke(capsys, "rounding", "--json-input", str(ext_json), "--id-col", "id")
    assert xcode == 0
    assert xreport["total_exact"] == "0." + "0" * 49 + "1"

    blank_id_csv = tmp_path / "blank_id.csv"
    blank_id_csv.write_text("id,amount,rate\n ,100.00,0.05\n", encoding="utf-8")
    bcode, breport = invoke(capsys, "rounding", "--csv", str(blank_id_csv), "--id-col", "id")
    assert bcode == 3
    assert breport["error"] == "CSV_ROW_INVALID"

    # Stdin OSError must produce CliError JSON (exit 3), not uncaught exception
    class BrokenStdin:
        @property
        def buffer(self):  # type: ignore[no-untyped-def]
            raise OSError("broken stdin")

    monkeypatch.setattr(sys, "stdin", BrokenStdin())
    scode, sreport = invoke(capsys, "rounding", "--input", "-", "--format", "csv")
    assert scode == 3
    assert sreport["error"] == "INPUT_INVALID"
