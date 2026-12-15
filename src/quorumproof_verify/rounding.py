"""Exact .NET MidpointRounding.ToEven vs SQL Server ROUND() rounding parity."""

from __future__ import annotations

import csv
import io
import json
import re
import sys
from collections.abc import Mapping
from decimal import ROUND_HALF_EVEN, ROUND_HALF_UP, Context, Decimal, localcontext
from pathlib import Path
from typing import Any

from .crypto import CliError, read_regular_file

DECIMAL_TEXT = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)")
CENT = Decimal("0.01")
HUNDRED = Decimal("100")
MAX_INPUT_BYTES = 32 * 1024 * 1024


def parse_decimal(text: str, label: str) -> Decimal:
    """Validate and parse a bounded fixed-point decimal string."""
    cleaned = text.strip()
    if len(cleaned) > 1024 or not DECIMAL_TEXT.fullmatch(cleaned):
        raise CliError(
            "DECIMAL_INVALID",
            f"{label} must be a fixed-point decimal of up to 1024 characters",
        )
    return Decimal(cleaned)


def _format_exact(value: Decimal) -> str:
    if not value:
        return "0"
    text = format(value, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return text or "0"


def compare_rounding_values(
    amount_text: str, rate_text: str, *, rate_unit: str = "fraction"
) -> tuple[dict[str, str], tuple[Decimal, Decimal, Decimal, Decimal]]:
    """Compare C# ToEven vs SQL Server ROUND_HALF_UP for one amount and rate."""
    amount = parse_decimal(amount_text, "Amount")
    raw_rate = parse_decimal(rate_text, "Rate")
    precision = len(amount.as_tuple().digits) + len(raw_rate.as_tuple().digits) + 8
    with localcontext(Context(prec=precision)):
        rate = raw_rate / HUNDRED if rate_unit == "percent" else raw_rate
        exact = amount * rate
        dotnet = exact.quantize(CENT, rounding=ROUND_HALF_EVEN)
        sql_server = exact.quantize(CENT, rounding=ROUND_HALF_UP)
        drift = sql_server - dotnet
    row = {
        "amount": format(amount, "f"),
        "rate": format(rate, "f"),
        "exact": _format_exact(exact),
        "dotnet": format(dotnet if dotnet else Decimal(0), ".2f"),
        "sql_server": format(sql_server if sql_server else Decimal(0), ".2f"),
        "drift": format(drift if drift else Decimal(0), ".2f"),
    }
    return row, (exact, dotnet, sql_server, drift)


def compare_rounding(
    amount_text: str, rate_text: str, *, rate_unit: str = "fraction"
) -> dict[str, str]:
    """Return formatted rounding comparison dictionary for one pair."""
    row, _ = compare_rounding_values(amount_text, rate_text, rate_unit=rate_unit)
    return row


def _read_input_text(source: Path) -> str:
    if str(source) == "-":
        raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
        if len(raw) > MAX_INPUT_BYTES:
            raise CliError("INPUT_TOO_LARGE", "Stdin input exceeds 32 MiB")
    else:
        raw = read_regular_file(
            source, MAX_INPUT_BYTES, "INPUT_INVALID", "rounding input file"
        )
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise CliError("INPUT_UTF8_INVALID", f"Input must be valid UTF-8: {exc}") from exc


def _detect_format(source: Path, explicit: str | None) -> str:
    if explicit:
        return explicit
    if str(source) == "-":
        raise CliError(
            "ARGUMENTS_INVALID", "--format is required when reading from stdin ('-')"
        )
    suffix = source.suffix.lower()
    if suffix == ".tsv":
        return "tsv"
    if suffix == ".json":
        return "json"
    return "csv"


def _iter_delimited_records(
    text: str,
    *,
    delimiter: str,
    amount_col: str,
    rate_col: str,
    id_col: str | None,
) -> list[tuple[int, str, str, str | None]]:
    records: list[tuple[int, str, str, str | None]] = []
    try:
        reader = csv.reader(io.StringIO(text, newline=""), delimiter=delimiter, strict=True)
        headers = [name.strip() for name in next(reader, [])]
        required = {amount_col, rate_col}
        if id_col:
            required.add(id_col)
        if (
            len(headers) != len(set(headers))
            or "" in headers
            or not required.issubset(headers)
        ):
            missing = ", ".join(sorted(required - set(headers)))
            detail = f" (missing: {missing})" if missing else ""
            raise CliError(
                "CSV_HEADER_INVALID",
                f"Input requires unique headers including {amount_col} and {rate_col}{detail}",
            )
        amount_idx = headers.index(amount_col)
        rate_idx = headers.index(rate_col)
        id_idx = headers.index(id_col) if id_col else None
        for fields in reader:
            if not fields:
                continue
            if len(fields) != len(headers):
                raise CliError(
                    "CSV_ROW_INVALID",
                    f"Wrong column count at CSV line {reader.line_num}",
                )
            row_id = fields[id_idx].strip() if id_idx is not None else None
            records.append((reader.line_num, fields[amount_idx], fields[rate_idx], row_id))
    except CliError:
        raise
    except (csv.Error, ValueError) as exc:
        raise CliError("CSV_INVALID", f"Cannot parse delimited input: {exc}") from exc
    return records


def _coerce_json_decimal(value: Any, label: str, line_num: int) -> str:
    if isinstance(value, bool) or value is None:
        raise CliError(
            "DECIMAL_INVALID",
            f"JSON row {line_num}: {label} must be a decimal string or integer",
        )
    if isinstance(value, (str, int)):
        return str(value)
    raise CliError(
        "DECIMAL_INVALID",
        f"JSON row {line_num}: {label} must be a string or integer",
    )


def _iter_json_records(
    text: str,
    *,
    amount_col: str,
    rate_col: str,
    id_col: str | None,
) -> list[tuple[int, str, str, str | None]]:
    def _reject_const(val: str) -> Any:
        raise ValueError(f"Invalid JSON constant {val}")

    try:
        # parse_float=str preserves exact decimal literal text without IEEE-754 float drift.
        parsed = json.loads(text, parse_float=str, parse_constant=_reject_const)
    except (ValueError, RecursionError) as exc:
        raise CliError("JSON_INVALID", f"Cannot parse UTF-8 JSON: {exc}") from exc

    if isinstance(parsed, dict):
        for key in ("rows", "items", "records"):
            if key in parsed and isinstance(parsed[key], list):
                parsed = parsed[key]
                break
    if not isinstance(parsed, list):
        raise CliError(
            "JSON_INVALID",
            "JSON input must be a list of objects or {'rows': [...]}",
        )

    records: list[tuple[int, str, str, str | None]] = []
    for index, item in enumerate(parsed, start=1):
        if not isinstance(item, Mapping):
            raise CliError("JSON_ROW_INVALID", f"JSON row {index} must be an object")
        if amount_col not in item or rate_col not in item:
            raise CliError(
                "JSON_ROW_INVALID",
                f"JSON row {index} missing required key {amount_col!r} or {rate_col!r}",
            )
        amount_s = _coerce_json_decimal(item[amount_col], amount_col, index)
        rate_s = _coerce_json_decimal(item[rate_col], rate_col, index)
        row_id = (
            str(item[id_col])
            if id_col is not None and id_col in item and item[id_col] is not None
            else None
        )
        records.append((index, amount_s, rate_s, row_id))
    return records


def run_batch_rounding(
    source: Path,
    *,
    fmt: str | None = None,
    amount_col: str = "amount",
    rate_col: str = "rate",
    id_col: str | None = None,
    rate_unit: str = "fraction",
    only_drift: bool = False,
) -> dict[str, Any]:
    """Run batch .NET ToEven vs SQL Server ROUND tie-out on CSV, TSV, or JSON."""
    resolved_fmt = _detect_format(source, fmt)
    text = _read_input_text(source)
    if resolved_fmt == "json":
        raw_records = _iter_json_records(
            text, amount_col=amount_col, rate_col=rate_col, id_col=id_col
        )
        line_prefix = "JSON row"
    else:
        delimiter = "\t" if resolved_fmt == "tsv" else ","
        raw_records = _iter_delimited_records(
            text,
            delimiter=delimiter,
            amount_col=amount_col,
            rate_col=rate_col,
            id_col=id_col,
        )
        line_prefix = "CSV line"

    if not raw_records:
        raise CliError("CSV_EMPTY", "Input requires at least one data row")

    all_rows: list[dict[str, object]] = []
    drift_rows: list[dict[str, object]] = []
    total_exact = Decimal(0)
    total_dotnet = Decimal(0)
    total_sql = Decimal(0)
    total_drift = Decimal(0)
    abs_total_drift = Decimal(0)

    for line_num, amount_s, rate_s, row_id in raw_records:
        try:
            comp, (exact, dotnet, sql_s, drift) = compare_rounding_values(
                amount_s, rate_s, rate_unit=rate_unit
            )
        except CliError as exc:
            raise CliError(exc.code, f"{line_prefix} {line_num}: {exc}") from exc
        row: dict[str, object] = {"line": line_num}
        if row_id is not None:
            row["id"] = row_id
        row.update(comp)
        all_rows.append(row)
        total_exact += exact
        total_dotnet += dotnet
        total_sql += sql_s
        total_drift += drift
        abs_total_drift += abs(drift)
        if comp["drift"] != "0.00":
            drift_rows.append(row)

    visible_rows = drift_rows if only_drift else all_rows
    return {
        "format": resolved_fmt,
        "rate_unit": rate_unit,
        "rows_checked": len(all_rows),
        "matching_count": len(all_rows) - len(drift_rows),
        "drift_count": len(drift_rows),
        "total_exact": _format_exact(total_exact),
        "total_dotnet": format(total_dotnet if total_dotnet else Decimal(0), ".2f"),
        "total_sql_server": format(total_sql if total_sql else Decimal(0), ".2f"),
        "total_drift": format(total_drift if total_drift else Decimal(0), ".2f"),
        "abs_total_drift": format(
            abs_total_drift if abs_total_drift else Decimal(0), ".2f"
        ),
        "rows": visible_rows,
        "drift_rows": drift_rows,
    }
