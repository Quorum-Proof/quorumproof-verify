import base64
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from quorumproof_verify.cli import main


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def write_manifest(directory: Path) -> None:
    files = ("evidence_bundle.json", "RELEASE-SIGNOFF.md", "invoices/output.csv")
    manifest = "".join(
        f"{digest((directory / name).read_bytes())}  {name}\n" for name in files
    )
    (directory / "MANIFEST.sha256").write_text(manifest, encoding="utf-8")


@pytest.fixture
def bundle(tmp_path: Path) -> Path:
    previous = "0" * 64
    checks = []
    for index, cents in enumerate((6382, 1250), start=1):
        payload = {
            "check_id": f"CHK-{index:02}",
            "category": "tax",
            "invoice_or_order": f"facturé-{index}",
            "passed": True,
            "expected_cents": cents,
            "actual_cents": cents,
            "delta_cents": 0,
            "prev_hash": previous,
        }
        previous = digest(
            json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        )
        checks.append(dict(payload, entry_hash=previous, detail="invoice total"))
    evidence = {
        "checks": checks,
        "chain_head_sha256": previous,
        "summary": {"total_checks": 2, "passed": 2, "failed": 0},
        "verdict": "PASS_READY_FOR_RELEASE",
    }
    (tmp_path / "evidence_bundle.json").write_text(
        json.dumps(evidence, ensure_ascii=False), encoding="utf-8"
    )
    (tmp_path / "RELEASE-SIGNOFF.md").write_text(
        "# Release signoff\n", encoding="utf-8"
    )
    (tmp_path / "invoices").mkdir()
    (tmp_path / "invoices/output.csv").write_text("tax\n63.82\n", encoding="utf-8")
    write_manifest(tmp_path)
    return tmp_path


def invoke(
    capsys: pytest.CaptureFixture[str], *args: str
) -> tuple[int, dict[str, Any]]:
    exit_code = main([*args, "--json"])
    captured = capsys.readouterr()
    assert captured.err == ""
    report = json.loads(captured.out)
    assert report["exit_code"] == exit_code
    return exit_code, report


def test_bundle_passes(bundle: Path, capsys: pytest.CaptureFixture[str]) -> None:
    code, report = invoke(capsys, "bundle", str(bundle), "--strict")
    assert code == 0
    assert report["status"] == "pass"
    assert report["files_verified"] == 3
    assert report["signature_verified"] is False
    assert report["verdict"] == "INTEGRITY_OK_UNSIGNED"
    assert report["bundle_verdict"] == "PASS_READY_FOR_RELEASE"


@pytest.mark.parametrize(("flags", "exit_code"), [((), 1), (("--strict",), 3)])
def test_one_cent_tamper(
    bundle: Path,
    capsys: pytest.CaptureFixture[str],
    flags: tuple[str, ...],
    exit_code: int,
) -> None:
    (bundle / "invoices/output.csv").write_text("tax\n63.83\n", encoding="utf-8")
    code, report = invoke(capsys, "bundle", str(bundle), *flags)
    assert code == exit_code
    assert report["error"] == "DIGEST_MISMATCH"
    assert report["status"] == "tamper"


@pytest.mark.parametrize("flags", [(), ("--strict",)])
def test_bad_manifest_utf8(
    bundle: Path, capsys: pytest.CaptureFixture[str], flags: tuple[str, ...]
) -> None:
    (bundle / "MANIFEST.sha256").write_bytes(b"\xff\n")
    code, report = invoke(capsys, "bundle", str(bundle), *flags)
    assert code == 3
    assert report["error"] == "MANIFEST_UTF8_INVALID"


def test_missing_listed_file(bundle: Path, capsys: pytest.CaptureFixture[str]) -> None:
    (bundle / "RELEASE-SIGNOFF.md").unlink()
    code, report = invoke(capsys, "bundle", str(bundle), "--strict")
    assert code == 3
    assert report["error"] == "BUNDLE_FILE_MISSING"


@pytest.mark.parametrize(("flags", "exit_code"), [((), 1), (("--strict",), 3)])
def test_chain_checked_after_rehashing_manifest(
    bundle: Path,
    capsys: pytest.CaptureFixture[str],
    flags: tuple[str, ...],
    exit_code: int,
) -> None:
    path = bundle / "evidence_bundle.json"
    evidence = json.loads(path.read_text(encoding="utf-8"))
    evidence["checks"][1]["prev_hash"] = "0" * 64
    path.write_text(json.dumps(evidence), encoding="utf-8")
    write_manifest(bundle)
    code, report = invoke(capsys, "bundle", str(bundle), *flags)
    assert code == exit_code
    assert report["error"] == "CHAIN_BREAK"


def test_hold_bundle_can_have_valid_integrity(
    bundle: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = bundle / "evidence_bundle.json"
    evidence = json.loads(path.read_text(encoding="utf-8"))
    last = evidence["checks"][-1]
    last.update(passed=False, actual_cents=1251, delta_cents=1)
    payload = {
        key: value for key, value in last.items() if key not in {"detail", "entry_hash"}
    }
    last["entry_hash"] = digest(
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    evidence.update(
        chain_head_sha256=last["entry_hash"],
        summary={"total_checks": 2, "passed": 1, "failed": 1},
        verdict="HOLD_REGRESSION_DETECTED",
    )
    path.write_text(json.dumps(evidence), encoding="utf-8")
    write_manifest(bundle)
    code, report = invoke(capsys, "bundle", str(bundle))
    assert code == 0
    assert report["verdict"] == "HOLD_REGRESSION_DETECTED"


@pytest.mark.parametrize(
    ("filename", "error"),
    [
        ("../outside", "UNSAFE_MANIFEST_PATH"),
        ("evidence_bundle.json", "DUPLICATE_MANIFEST_ENTRY"),
    ],
)
def test_rejects_unsafe_manifest_entries(
    bundle: Path, capsys: pytest.CaptureFixture[str], filename: str, error: str
) -> None:
    with (bundle / "MANIFEST.sha256").open("a", encoding="utf-8") as manifest:
        manifest.write(f"{'0' * 64}  {filename}\n")
    code, report = invoke(capsys, "bundle", str(bundle))
    assert code == 3
    assert report["error"] == error


@pytest.mark.parametrize("name", ["invoices", "invoices/output.csv"])
def test_rejects_symlinks(
    bundle: Path, capsys: pytest.CaptureFixture[str], name: str
) -> None:
    path = bundle / name
    original = bundle / "original"
    path.rename(original)
    path.symlink_to(original, target_is_directory=original.is_dir())
    code, report = invoke(capsys, "bundle", str(bundle))
    assert code == 3
    assert report["error"] == "BUNDLE_FILE_UNREADABLE"


def test_ed25519_envelope_and_legacy_policy(
    bundle: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    key = Ed25519PrivateKey.generate()
    pem = key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    public_key = bundle / "trusted.pem"
    public_key.write_bytes(pem)
    manifest = (bundle / "MANIFEST.sha256").read_bytes()
    (bundle / "MANIFEST.sha256.sig").write_bytes(key.sign(manifest))
    args = ("bundle", str(bundle), "--pubkey", str(public_key))

    code, report = invoke(capsys, *args)
    assert code == 3
    assert report["error"] == "LEGACY_SIG_DISALLOWED_BY_POLICY"
    code, report = invoke(capsys, *args, "--allow-legacy-sig")
    assert code == 0
    assert report["signature_verified"] is True

    key_id = "ed25519:" + digest(pem.strip())[:16]
    payload = {
        "alg": "ed25519",
        "key_id": key_id,
        "manifest_sha256": digest(manifest),
        "purpose": "quorumproof.manifest.v2",
        "schema": "quorumproof.sig-envelope/2",
    }
    canonical = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode(
        "utf-8"
    )
    signature = key.sign(b"QUORUMPROOF-MANIFEST-V2\x00" + canonical)
    envelope = {
        name: payload[name] for name in ("schema", "purpose", "manifest_sha256")
    }
    entry = {
        "alg": "ed25519",
        "key_id": key_id,
        "sig_b64": base64.b64encode(signature).decode("ascii"),
    }
    path = bundle / "MANIFEST.sig.json"
    path.write_text(json.dumps(dict(envelope, signatures=[entry])), encoding="utf-8")
    code, report = invoke(capsys, *args, "--strict")
    assert code == 0
    assert report["signature_verified"] is True

    tampered = bytes([signature[0] ^ 1]) + signature[1:]
    entry["sig_b64"] = base64.b64encode(tampered).decode("ascii")
    path.write_text(json.dumps(dict(envelope, signatures=[entry])), encoding="utf-8")
    code, report = invoke(capsys, *args, "--allow-legacy-sig")
    assert code == 1
    assert report["error"] == "ED25519_SIGNATURE_INVALID"


@pytest.mark.parametrize(
    ("amount", "exact", "dotnet", "sql_server", "drift"),
    [
        ("1110.00", "63.825", "63.82", "63.83", "0.01"),
        ("-1110.00", "-63.825", "-63.82", "-63.83", "-0.01"),
        (
            "2000000000000000000000000000001110.00",
            "115000000000000000000000000000063.825",
            "115000000000000000000000000000063.82",
            "115000000000000000000000000000063.83",
            "0.01",
        ),
    ],
)
def test_exact_rounding(
    capsys: pytest.CaptureFixture[str],
    amount: str,
    exact: str,
    dotnet: str,
    sql_server: str,
    drift: str,
) -> None:
    code, report = invoke(capsys, "rounding", "--amount", amount, "--rate", "0.0575")
    assert code == 1
    assert report["status"] == "drift"
    assert (
        report["exact"],
        report["dotnet"],
        report["sql_server"],
        report["drift"],
    ) == (exact, dotnet, sql_server, drift)


def test_csv_sweeps_for_drift(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    path = tmp_path / "invoices.csv"
    path.write_text(
        "invoice_id,amount,rate\nA,1110.00,0.0575\nB,100.00,0.0575\nC,-1110.00,0.0575\n",
        encoding="utf-8",
    )
    code, report = invoke(capsys, "rounding", "--csv", str(path))
    assert code == 1
    assert report["rows_checked"] == 3
    assert report["drift_count"] == 2
    assert [(row["line"], row["drift"]) for row in report["rows"]] == [
        (2, "0.01"),
        (3, "0.00"),
        (4, "-0.01"),
    ]


def test_clean_csv_batch(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = tmp_path / "invoices.csv"
    path.write_text("amount,rate\n100.00,0.0575\n1.015,1\n", encoding="utf-8-sig")
    code, report = invoke(capsys, "rounding", "--csv", str(path))
    assert code == 0
    assert report["status"] == "pass"
    assert report["rows_checked"] == 2
    assert report["drift_count"] == 0
    assert report["rows"][1]["dotnet"] == report["rows"][1]["sql_server"] == "1.02"


def test_invalid_rounding_inputs(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, report = invoke(capsys, "rounding", "--amount", "NaN", "--rate", "1")
    assert code == 3
    assert report["error"] == "DECIMAL_INVALID"
    path = tmp_path / "invoices.csv"
    path.write_text("amount,rate\n1110.00,0.0575\n100.00\n", encoding="utf-8")
    code, report = invoke(capsys, "rounding", "--csv", str(path))
    assert code == 3
    assert report["error"] == "CSV_ROW_INVALID"


def test_json_argument_errors_use_exit_three(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, report = invoke(capsys, "bundle")
    assert code == 3
    assert report["error"] == "ARGUMENTS_INVALID"
