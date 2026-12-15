"""Exact .NET MidpointRounding.ToEven vs SQL Server ROUND() rounding parity."""

from __future__ import annotations

import csv
import io
import json
import os
import re
import stat
import sys
from collections.abc import Mapping
from decimal import ROUND_HALF_EVEN, ROUND_HALF_UP, Context, Decimal, localcontext
from pathlib import Path
from typing import Any

from .crypto import CliError, _unique_object, read_regular_file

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
        try:
            raw = sys.stdin.buffer.read(MAX_INPUT_BYTES + 1)
        except (OSError, ValueError) as exc:
            raise CliError("INPUT_INVALID", f"Cannot read stdin input: {exc}") from exc
        if len(raw) > MAX_INPUT_BYTES:
            raise CliError("INPUT_TOO_LARGE", "Stdin input exceeds 32 MiB")
    elif os.open in os.supports_dir_fd and hasattr(os, "O_NOFOLLOW"):
        raw = read_regular_file(
            source, MAX_INPUT_BYTES, "INPUT_INVALID", "rounding input file"
        )
    else:
        try:
            if source.is_symlink():
                raise CliError(
                    "INPUT_INVALID", f"Refusing symlink rounding input file: {str(source)!r}"
                )
            info = source.stat()
            if not stat.S_ISREG(info.st_mode):
                raise CliError("INPUT_INVALID", "rounding input file must be a regular file")
            if info.st_size > MAX_INPUT_BYTES:
                raise CliError(
                    "INPUT_INVALID", f"rounding input file exceeds {MAX_INPUT_BYTES} bytes"
                )
            with source.open("rb") as handle:
                raw = handle.read(MAX_INPUT_BYTES + 1)
        except CliError:
            raise
        except FileNotFoundError as exc:
            raise CliError("INPUT_INVALID", f"Missing rounding input file: {str(source)!r}") from exc
        except OSError as exc:
            raise CliError(
                "INPUT_INVALID", f"Cannot safely read rounding input file: {str(source)!r}"
            ) from exc
        if len(raw) > MAX_INPUT_BYTES:
            raise CliError(
                "INPUT_INVALID", f"rounding input file exceeds {MAX_INPUT_BYTES} bytes"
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
    fmt_name: str,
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
                f"{fmt_name}_HEADER_INVALID",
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
                    f"{fmt_name}_ROW_INVALID",
                    f"Wrong column count at {fmt_name} line {reader.line_num}",
                )
            row_id = fields[id_idx].strip() if id_idx is not None else None
            if id_idx is not None and not row_id:
                raise CliError(
                    f"{fmt_name}_ROW_INVALID",
                    f"{fmt_name} line {reader.line_num}: ID column {id_col!r} must be non-empty",
                )
            records.append((reader.line_num, fields[amount_idx], fields[rate_idx], row_id))
    except CliError:
        raise
    except (csv.Error, ValueError) as exc:
        raise CliError(f"{fmt_name}_INVALID", f"Cannot parse {fmt_name} input: {exc}") from exc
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
        # parse_float=str preserves exact decimal literal text; _unique_object rejects duplicate keys.
        parsed = json.loads(
            text,
            parse_float=str,
            parse_constant=_reject_const,
            object_pairs_hook=_unique_object,
        )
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
        row_id: str | None = None
        if id_col is not None:
            if id_col not in item or item[id_col] is None or isinstance(item[id_col], (bool, list, dict)):
                raise CliError(
                    "JSON_ROW_INVALID",
                    f"JSON row {index} missing or invalid ID key {id_col!r}",
                )
            row_id = str(item[id_col]).strip()
            if not row_id:
                raise CliError(
                    "JSON_ROW_INVALID",
                    f"JSON row {index} ID key {id_col!r} must be non-empty",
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
        empty_code = "JSON_EMPTY"
    else:
        delimiter = "\t" if resolved_fmt == "tsv" else ","
        fmt_name = "TSV" if resolved_fmt == "tsv" else "CSV"
        raw_records = _iter_delimited_records(
            text,
            delimiter=delimiter,
            fmt_name=fmt_name,
            amount_col=amount_col,
            rate_col=rate_col,
            id_col=id_col,
        )
        line_prefix = f"{fmt_name} line"
        empty_code = f"{fmt_name}_EMPTY"

    if not raw_records:
        raise CliError(empty_code, "Input requires at least one data row")

    computed_rows: list[tuple[dict[str, object], tuple[Decimal, Decimal, Decimal, Decimal]]] = []
    for line_num, amount_s, rate_s, row_id in raw_records:
        try:
            comp, vals = compare_rounding_values(
                amount_s, rate_s, rate_unit=rate_unit
            )
        except CliError as exc:
            raise CliError(exc.code, f"{line_prefix} {line_num}: {exc}") from exc
        row: dict[str, object] = {"line": line_num}
        if row_id is not None:
            row["id"] = row_id
        row.update(comp)
        computed_rows.append((row, vals))

    max_int = 1
    max_frac = 0
    for _, (exact, dotnet, sql_s, drift) in computed_rows:
        for val in (exact, dotnet, sql_s, drift):
            if val:
                max_int = max(max_int, max(1, val.adjusted() + 1))
            exp = val.as_tuple().exponent
            if isinstance(exp, int) and exp < 0:
                max_frac = max(max_frac, -exp)

    total_prec = max(128, max_int + max_frac + len(computed_rows) + 32)
    with localcontext(Context(prec=total_prec)):
        total_exact = Decimal(0)
        total_dotnet = Decimal(0)
        total_sql = Decimal(0)
        total_drift = Decimal(0)
        abs_total_drift = Decimal(0)
        all_rows: list[dict[str, object]] = []
        drift_rows: list[dict[str, object]] = []

        for row, (exact, dotnet, sql_s, drift) in computed_rows:
            all_rows.append(row)
            total_exact += exact
            total_dotnet += dotnet
            total_sql += sql_s
            total_drift += drift
            abs_total_drift += abs(drift)
            if row["drift"] != "0.00":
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
