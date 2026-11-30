"""Command-line checks for evidence bundles and rounding drift."""

from __future__ import annotations

import argparse
import base64
import binascii
import csv
import hashlib
import json
import os
import re
import stat
import sys
from collections.abc import Mapping
from contextlib import ExitStack
from decimal import ROUND_HALF_EVEN, ROUND_HALF_UP, Context, Decimal, localcontext
from pathlib import Path
from typing import Any, NoReturn

MANIFEST = "MANIFEST.sha256"
EVIDENCE = "evidence_bundle.json"
SIGNOFF = "RELEASE-SIGNOFF.md"
ENVELOPE = "MANIFEST.sig.json"
LEGACY_SIGNATURE = "MANIFEST.sha256.sig"
ENVELOPE_SCHEMA = "quorumproof.sig-envelope/2"
ENVELOPE_PURPOSE = "quorumproof.manifest.v2"
SIGNATURE_DOMAIN = b"QUORUMPROOF-MANIFEST-V2\x00"
SHA256_HEX = re.compile(r"[0-9a-f]{64}")
DECIMAL_TEXT = re.compile(r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)")
CHECK_LABELS = ("check_id", "category", "invoice_or_order")
CHECK_CENTS = ("expected_cents", "actual_cents", "delta_cents")
CENT = Decimal("0.01")


class CliError(Exception):
    def __init__(self, code: str, message: str, exit_code: int = 3) -> None:
        super().__init__(message)
        self.code = code
        self.exit_code = exit_code


class ArgumentParser(argparse.ArgumentParser):
    def error(self, message: str) -> NoReturn:
        raise CliError("ARGUMENTS_INVALID", message)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canonical_json(value: dict[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for name, value in pairs:
        if name in result:
            raise ValueError(f"Duplicate JSON key {name!r}")
        result[name] = value
    return result


def _reject_constant(value: str) -> None:
    raise ValueError(f"Invalid JSON constant {value}")


def _json_object(raw: bytes, code: str, name: str) -> dict[str, Any]:
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
        )
    except (ValueError, RecursionError) as exc:
        raise CliError(code, f"{name}: {exc}") from exc
    if not isinstance(value, dict):
        raise CliError(code, f"{name} must contain a JSON object")
    return value


def _read_at(root_fd: int, name: str, limit: int) -> bytes:
    parts = name.split("/")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with ExitStack() as stack:
        parent = root_fd
        try:
            for directory in parts[:-1]:
                parent = os.open(directory, flags | os.O_DIRECTORY, dir_fd=parent)
                stack.callback(os.close, parent)
            fd = os.open(parts[-1], flags, dir_fd=parent)
            stack.callback(os.close, fd)
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise CliError("BUNDLE_FILE_UNSAFE", f"{name!r} must be a regular file")
            if info.st_size > limit:
                raise CliError(
                    "BUNDLE_FILE_TOO_LARGE", f"{name!r} exceeds {limit} bytes"
                )
            data = bytearray()
            while chunk := os.read(fd, min(65536, limit + 1 - len(data))):
                data.extend(chunk)
                if len(data) > limit:
                    raise CliError(
                        "BUNDLE_FILE_TOO_LARGE", f"{name!r} exceeds {limit} bytes"
                    )
        except FileNotFoundError:
            raise
        except OSError as exc:
            raise CliError(
                "BUNDLE_FILE_UNREADABLE", f"Cannot safely read {name!r}"
            ) from exc
    return bytes(data)


def _required_file(root_fd: int, name: str, limit: int) -> bytes:
    try:
        return _read_at(root_fd, name, limit)
    except FileNotFoundError as exc:
        raise CliError("BUNDLE_FILE_MISSING", f"Missing {name!r}") from exc


def _parse_manifest(raw: bytes) -> dict[str, str]:
    try:
        manifest = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CliError(
            "MANIFEST_UTF8_INVALID", "MANIFEST.sha256 must contain valid UTF-8"
        ) from exc

    entries: dict[str, str] = {}
    for line_number, line in enumerate(manifest.splitlines(), start=1):
        fields = line.split()
        if not fields:
            continue
        if len(fields) != 2 or not SHA256_HEX.fullmatch(fields[0]):
            raise CliError(
                "MANIFEST_ENTRY_INVALID",
                f"Invalid digest or path on line {line_number}",
            )
        digest, name = fields
        if (
            name.startswith("~")
            or "\\" in name
            or any(ord(char) < 32 or ord(char) == 127 for char in name)
            or any(part in ("", ".", "..") for part in name.split("/"))
        ):
            raise CliError("UNSAFE_MANIFEST_PATH", f"Unsafe path on line {line_number}")
        if name in entries:
            raise CliError(
                "DUPLICATE_MANIFEST_ENTRY", f"Duplicate manifest path {name!r}"
            )
        entries[name] = digest

    for required in (EVIDENCE, SIGNOFF):
        if required not in entries:
            raise CliError("MANIFEST_ENTRY_MISSING", f"Missing digest for {required}")
    return entries


def _verify_chain(raw: bytes) -> str:
    bundle = _json_object(raw, "EVIDENCE_JSON_INVALID", EVIDENCE)
    checks = bundle.get("checks")
    if not isinstance(checks, list) or not checks:
        raise CliError(
            "EMPTY_OR_INVALID_CHECKS", "Evidence must contain at least one check"
        )

    previous = "0" * 64
    passed_count = 0
    for index, check in enumerate(checks):
        if (
            not isinstance(check, dict)
            or any(not isinstance(check.get(field), str) for field in CHECK_LABELS)
            or any(type(check.get(field)) is not int for field in CHECK_CENTS)
            or not isinstance(check.get("passed"), bool)
        ):
            raise CliError(
                "CHECK_TYPE_INVALID", f"Invalid evidence check at index {index}"
            )
        if check.get("prev_hash") != previous:
            raise CliError(
                "CHAIN_BREAK", f"Previous hash mismatch at check index {index}", 1
            )

        delta = check["actual_cents"] - check["expected_cents"]
        if check["delta_cents"] != delta:
            raise CliError(
                "CHECK_DELTA_MISMATCH", f"Delta mismatch at check index {index}", 1
            )
        if check["passed"] != (delta == 0):
            raise CliError(
                "CHECK_PASSED_PARITY_MISMATCH",
                f"Pass flag mismatch at check index {index}",
                1,
            )

        payload = {
            field: check[field]
            for field in (*CHECK_LABELS, *CHECK_CENTS, "passed", "prev_hash")
        }
        previous = _sha256(_canonical_json(payload))
        if check.get("entry_hash") != previous:
            raise CliError(
                "CHECK_HASH_MISMATCH", f"Entry hash mismatch at check index {index}", 1
            )
        passed_count += int(check["passed"])

    if bundle.get("chain_head_sha256") != previous:
        raise CliError("CHAIN_HEAD_MISMATCH", "Evidence chain head differs", 1)

    summary = bundle.get("summary")
    if not isinstance(summary, dict):
        raise CliError("SUMMARY_INVALID", "Evidence must contain a summary object")
    counts = {"total_checks": len(checks), "passed": passed_count}
    if "failed" in summary:
        counts["failed"] = len(checks) - passed_count
    if any(
        type(summary.get(key)) is not int or summary[key] != count
        for key, count in counts.items()
    ):
        raise CliError(
            "SUMMARY_COUNT_MISMATCH", "Summary counts differ from evidence checks", 1
        )

    verdict = (
        "PASS_READY_FOR_RELEASE"
        if passed_count == len(checks)
        else "HOLD_REGRESSION_DETECTED"
    )
    if bundle.get("verdict") != verdict:
        raise CliError(
            "VERDICT_MISMATCH", "Summary verdict differs from evidence checks", 1
        )
    return verdict


def _envelope_signature(raw: bytes, manifest: bytes, pem: bytes) -> tuple[bytes, bytes]:
    envelope = _json_object(raw, "ENVELOPE_INVALID_JSON", ENVELOPE)
    if (
        envelope.get("schema") != ENVELOPE_SCHEMA
        or envelope.get("purpose") != ENVELOPE_PURPOSE
    ):
        raise CliError(
            "ENVELOPE_FORMAT_INVALID", "Unexpected signature envelope schema or purpose"
        )
    manifest_digest = _sha256(manifest)
    if envelope.get("manifest_sha256") != manifest_digest:
        raise CliError(
            "ENVELOPE_MANIFEST_SHA256_MISMATCH", "Envelope manifest digest differs", 1
        )

    signatures = envelope.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        raise CliError(
            "ENVELOPE_SIGNATURES_MISSING", "Envelope must contain signatures"
        )

    by_algorithm: dict[str, dict[str, str]] = {}
    for entry in signatures:
        if not isinstance(entry, dict) or any(
            not isinstance(entry.get(field), str) or not entry[field]
            for field in ("alg", "key_id", "sig_b64")
        ):
            raise CliError("ENVELOPE_SIGNATURE_INVALID", "Invalid signature entry")
        algorithm = entry["alg"].lower()
        if algorithm in by_algorithm:
            raise CliError(
                "ENVELOPE_DUPLICATE_ALG", f"Duplicate envelope algorithm {algorithm!r}"
            )
        by_algorithm[algorithm] = entry

    ed25519 = by_algorithm.get("ed25519")
    if ed25519 is None:
        raise CliError(
            "ENVELOPE_MISSING_ED25519_SIGNATURE", "Envelope lacks an Ed25519 signature"
        )
    key_id = "ed25519:" + _sha256(pem.strip())[:16]
    if ed25519["key_id"] != key_id:
        raise CliError(
            "ED25519_KEY_ID_MISMATCH",
            "Envelope key ID differs from the supplied PEM",
            1,
        )
    try:
        signature = base64.b64decode(ed25519["sig_b64"], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise CliError(
            "ED25519_SIGNATURE_ENCODING_INVALID", "Expected base64 signature bytes"
        ) from exc

    payload = {
        "alg": "ed25519",
        "key_id": key_id,
        "manifest_sha256": manifest_digest,
        "purpose": ENVELOPE_PURPOSE,
        "schema": ENVELOPE_SCHEMA,
    }
    return SIGNATURE_DOMAIN + _canonical_json(payload), signature


def _verify_signature(
    root_fd: int, manifest: bytes, pubkey: Path, allow_legacy: bool
) -> None:
    try:
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
    except ImportError as exc:
        raise CliError(
            "CRYPTOGRAPHY_REQUIRED",
            "Install quorumproof-verify[cryptography] to use --pubkey",
        ) from exc

    try:
        with pubkey.open("rb") as stream:
            pem = stream.read(65537)
        if len(pem) > 65536:
            raise ValueError("PEM exceeds 65536 bytes")
        key = load_pem_public_key(pem)
    except (OSError, ValueError, UnsupportedAlgorithm) as exc:
        raise CliError(
            "PUBKEY_INVALID", "Supply a readable Ed25519 public key PEM"
        ) from exc
    if not isinstance(key, Ed25519PublicKey):
        raise CliError(
            "PUBKEY_ALGORITHM_MISMATCH", "Expected an Ed25519 public key PEM"
        )

    try:
        envelope = _read_at(root_fd, ENVELOPE, 512 * 1024)
    except FileNotFoundError as exc:
        if not allow_legacy:
            raise CliError(
                "LEGACY_SIG_DISALLOWED_BY_POLICY", f"Missing {ENVELOPE}"
            ) from exc
        payload = manifest
        signature = _required_file(root_fd, LEGACY_SIGNATURE, 128)
    else:
        payload, signature = _envelope_signature(envelope, manifest, pem)

    if len(signature) != 64:
        raise CliError(
            "ED25519_SIGNATURE_LENGTH_INVALID", "Ed25519 signatures contain 64 bytes"
        )
    try:
        key.verify(signature, payload)
    except InvalidSignature as exc:
        raise CliError(
            "ED25519_SIGNATURE_INVALID", "Ed25519 signature does not match", 1
        ) from exc


def _bundle(args: argparse.Namespace) -> int:
    if args.allow_legacy_sig and args.pubkey is None:
        raise CliError("ARGUMENTS_INVALID", "--allow-legacy-sig requires --pubkey")
    if os.open not in os.supports_dir_fd or not hasattr(os, "O_NOFOLLOW"):
        raise CliError(
            "BUNDLE_PLATFORM_UNSUPPORTED",
            "Bundle verification requires POSIX descriptor-relative reads",
        )

    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        root_fd = os.open(args.directory, flags)
    except (OSError, ValueError) as exc:
        raise CliError(
            "UNSAFE_BUNDLE_ROOT", "Supply a readable bundle directory"
        ) from exc

    try:
        manifest = _required_file(root_fd, MANIFEST, 4 * 1024 * 1024)
        entries = _parse_manifest(manifest)
        evidence = b""
        for name, expected in entries.items():
            data = _required_file(root_fd, name, 64 * 1024 * 1024)
            if _sha256(data) != expected:
                raise CliError("DIGEST_MISMATCH", f"SHA-256 mismatch for {name!r}", 1)
            if name == EVIDENCE:
                evidence = data
        verdict = _verify_chain(evidence)
        if args.pubkey is not None:
            _verify_signature(root_fd, manifest, args.pubkey, args.allow_legacy_sig)
    finally:
        os.close(root_fd)

    signed = args.pubkey is not None
    # Reserve PASS_READY_FOR_RELEASE strictly for Ed25519 signature-verified bundles;
    # unsigned hash-chain checks report INTEGRITY_OK_UNSIGNED so forged manifests cannot pass as release-ready.
    effective_verdict = (
        verdict
        if signed or verdict != "PASS_READY_FOR_RELEASE"
        else "INTEGRITY_OK_UNSIGNED"
    )
    result = {
        "files_verified": len(entries),
        "signature_verified": signed,
        "verdict": effective_verdict,
        "bundle_verdict": verdict,
    }
    signature = "Ed25519 signature verified" if signed else "unsigned SHA-256 integrity only"
    message = (
        f"Verified {len(entries)} files ({signature}). Verdict {effective_verdict}."
    )
    return _report(args, result, 0, message)


def _decimal(text: str, label: str) -> Decimal:
    text = text.strip()
    if len(text) > 1024 or not DECIMAL_TEXT.fullmatch(text):
        raise CliError(
            "DECIMAL_INVALID",
            f"{label} must be a fixed-point decimal of up to 1024 characters",
        )
    return Decimal(text)


def _compare_rounding(amount_text: str, rate_text: str) -> dict[str, str]:
    amount = _decimal(amount_text, "Amount")
    rate = _decimal(rate_text, "Rate")
    # Size the context for the full product and for padding to two decimal places.
    precision = len(amount.as_tuple().digits) + len(rate.as_tuple().digits) + 2
    with localcontext(Context(prec=precision)):
        exact = amount * rate
        dotnet = exact.quantize(CENT, rounding=ROUND_HALF_EVEN)
        sql_server = exact.quantize(CENT, rounding=ROUND_HALF_UP)
        drift = sql_server - dotnet
    exact_text = format(exact, "f")
    if "." in exact_text:
        exact_text = exact_text.rstrip("0").rstrip(".")
    return {
        "amount": format(amount, "f"),
        "rate": format(rate, "f"),
        "exact": exact_text if exact else "0",
        "dotnet": format(dotnet if dotnet else Decimal(0), ".2f"),
        "sql_server": format(sql_server if sql_server else Decimal(0), ".2f"),
        "drift": format(drift if drift else Decimal(0), ".2f"),
    }


def _csv_rounding(path: Path) -> list[dict[str, object]]:
    rows: list[dict[str, object]] = []
    try:
        with path.open(encoding="utf-8-sig", newline="") as stream:
            reader = csv.reader(stream, strict=True)
            headers = [name.strip() for name in next(reader, [])]
            if (
                len(headers) != len(set(headers))
                or "" in headers
                or not {"amount", "rate"}.issubset(headers)
            ):
                raise CliError(
                    "CSV_HEADER_INVALID",
                    "CSV requires unique headers including amount and rate",
                )
            amount_index = headers.index("amount")
            rate_index = headers.index("rate")
            for fields in reader:
                if not fields:
                    continue
                if len(fields) != len(headers):
                    raise CliError(
                        "CSV_ROW_INVALID",
                        f"Wrong column count at CSV line {reader.line_num}",
                    )
                try:
                    comparison = _compare_rounding(
                        fields[amount_index], fields[rate_index]
                    )
                except CliError as exc:
                    raise CliError(
                        exc.code, f"CSV line {reader.line_num}: {exc}"
                    ) from exc
                rows.append({"line": reader.line_num, **comparison})
    except (OSError, UnicodeError, csv.Error) as exc:
        raise CliError("CSV_INVALID", f"Cannot read UTF-8 CSV: {exc}") from exc
    if not rows:
        raise CliError("CSV_EMPTY", "CSV requires at least one data row")
    return rows


def _rounding(args: argparse.Namespace) -> int:
    if args.csv is not None:
        if args.amount is not None or args.rate is not None:
            raise CliError(
                "ARGUMENTS_INVALID", "--csv cannot be combined with --amount or --rate"
            )
        rows = _csv_rounding(args.csv)
        drift_count = sum(row["drift"] != "0.00" for row in rows)
        if not args.json:
            for row in rows:
                print(f"Line {row['line']}  {_rounding_line(row)}")
        result = {"rows_checked": len(rows), "drift_count": drift_count, "rows": rows}
        message = f"{drift_count} of {len(rows)} rows show drift."
        return _report(args, result, int(drift_count > 0), message)
    if args.amount is None or args.rate is None:
        raise CliError(
            "ARGUMENTS_INVALID", "Supply --amount and --rate together or use --csv"
        )
    comparison = _compare_rounding(args.amount, args.rate)
    return _report(
        args, comparison, int(comparison["drift"] != "0.00"), _rounding_line(comparison)
    )


def _parser() -> argparse.ArgumentParser:
    parser = ArgumentParser(
        description="Verify QuorumProof bundles and compare rounding offline",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--json", action="store_true", help="Write one JSON object to stdout"
    )
    commands = parser.add_subparsers(dest="command", required=True)
    bundle = commands.add_parser(
        "bundle", help="Verify a bundle directory", allow_abbrev=False
    )
    bundle.add_argument("directory", type=Path)
    bundle.add_argument(
        "--strict",
        action="store_true",
        help="Return exit 3 for every bundle verification failure",
    )
    bundle.add_argument(
        "--pubkey",
        type=Path,
        metavar="PEM",
        help="Verify with a trusted Ed25519 public key",
    )
    bundle.add_argument(
        "--allow-legacy-sig",
        action="store_true",
        help="Accept a raw signature for a bundle without an envelope",
    )
    rounding = commands.add_parser(
        "rounding", help="Compare .NET and SQL Server cent rounding", allow_abbrev=False
    )
    rounding.add_argument("--amount")
    rounding.add_argument(
        "--rate", help="Fractional multiplier, for example 0.0575 for 5.75%%"
    )
    rounding.add_argument(
        "--csv",
        type=Path,
        metavar="FILE",
        help="UTF-8 CSV with amount and rate columns",
    )
    for command in (bundle, rounding):
        command.add_argument(
            "--json",
            action="store_true",
            default=argparse.SUPPRESS,
            help="Write one JSON object to stdout",
        )
    return parser


def _rounding_line(row: Mapping[str, object]) -> str:
    return f".NET {row['dotnet']}  SQL Server {row['sql_server']}  drift {row['drift']}  exact {row['exact']}"


def _report(
    args: argparse.Namespace, result: Mapping[str, object], exit_code: int, message: str
) -> int:
    if args.json:
        print(
            json.dumps(
                {
                    "command": args.command,
                    "exit_code": exit_code,
                    "status": "drift" if exit_code else "pass",
                    **result,
                }
            )
        )
    else:
        print(message)
    return exit_code


def main(argv: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if argv is None else argv
    args = None
    try:
        args = _parser().parse_args(arguments)
        if args.command == "bundle":
            return _bundle(args)
        return _rounding(args)
    except CliError as exc:
        strict = args is not None and args.command == "bundle" and args.strict
        exit_code = 3 if strict else exc.exit_code
        json_output = args.json if args is not None else "--json" in arguments
        if json_output:
            print(
                json.dumps(
                    {
                        "command": args.command if args is not None else None,
                        "exit_code": exit_code,
                        "status": "tamper" if exc.exit_code == 1 else "invalid",
                        "error": exc.code,
                        "message": str(exc),
                    }
                )
            )
        else:
            print(f"{exc.code}: {exc}", file=sys.stderr)
        return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
