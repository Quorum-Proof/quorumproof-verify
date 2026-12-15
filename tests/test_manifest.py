import json
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)
from quorumproof_verify import crypto
from quorumproof_verify.cli import main


def invoke(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, dict]:
    exit_code = main([*args, "--json"])
    captured = capsys.readouterr()
    assert captured.err == ""
    report = json.loads(captured.out)
    assert report["exit_code"] == exit_code
    return exit_code, report


@pytest.fixture
def release_dir(tmp_path: Path) -> Path:
    folder = tmp_path / "release-artifacts"
    (folder / "nested").mkdir(parents=True)
    (folder / "app.tar.gz").write_bytes(b"binary-tar-payload\x00\x01")
    (folder / "notes.txt").write_text("release notes v0.1.0\n", encoding="utf-8")
    (folder / "nested" / "checksums-note.txt").write_text("ok\n", encoding="utf-8")
    return folder


def _write_ed25519_keypair(tmp_path: Path) -> tuple[Path, Path]:
    priv = Ed25519PrivateKey.generate()
    priv_path = tmp_path / "signer.pem"
    pub_path = tmp_path / "signer.pub.pem"
    priv_path.write_bytes(
        priv.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    )
    pub_path.write_bytes(
        priv.public_key().public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        )
    )
    return priv_path, pub_path


def test_manifest_create_and_verify_unsigned(
    release_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, created = invoke(capsys, "manifest", "create", str(release_dir))
    assert code == 0
    assert created["command"] == "manifest create"
    assert created["files_hashed"] == 3
    assert created["signed"] is False
    manifest_file = release_dir / "MANIFEST.sha256"
    assert manifest_file.is_file()
    lines = manifest_file.read_text(encoding="utf-8").splitlines()
    assert [line.split()[1] for line in lines] == [
        "app.tar.gz",
        "nested/checksums-note.txt",
        "notes.txt",
    ]

    vcode, verified = invoke(capsys, "manifest", "verify", str(release_dir))
    assert vcode == 0
    assert verified["command"] == "manifest verify"
    assert verified["files_verified"] == 3
    assert verified["extra_files_count"] == 0
    assert verified["signature_verified"] is False
    assert verified["verdict"] == "SHA256_INTEGRITY_OK_UNSIGNED"


def test_manifest_detects_one_byte_tamper_and_missing_file(
    release_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    invoke(capsys, "manifest", "create", str(release_dir))
    (release_dir / "app.tar.gz").write_bytes(b"binary-tar-payload\x00\x02")
    code, report = invoke(capsys, "manifest", "verify", str(release_dir))
    assert code == 1
    assert report["status"] == "tamper"
    assert report["error"] == "DIGEST_MISMATCH"

    (release_dir / "app.tar.gz").unlink()
    mcode, mreport = invoke(capsys, "manifest", "verify", str(release_dir))
    assert mcode == 3
    assert mreport["error"] == "BUNDLE_FILE_MISSING"


def test_manifest_extra_files_strict_and_exclude(
    release_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    (release_dir / "debug.log").write_text("ignore me\n", encoding="utf-8")
    code, created = invoke(
        capsys, "manifest", "create", str(release_dir), "--exclude", "*.log"
    )
    assert code == 0
    assert created["files_hashed"] == 3

    # By default verify reports extra files without failing unless --fail-on-extra or --strict is given.
    vcode, ok_report = invoke(capsys, "manifest", "verify", str(release_dir))
    assert vcode == 0
    assert ok_report["extra_files"] == ["debug.log"]

    fcode, fail_report = invoke(
        capsys, "manifest", "verify", str(release_dir), "--fail-on-extra"
    )
    assert fcode == 1
    assert fail_report["error"] == "MANIFEST_EXTRA_FILES"

    scode, strict_report = invoke(
        capsys, "manifest", "verify", str(release_dir), "--strict"
    )
    assert scode == 3
    assert strict_report["error"] == "MANIFEST_EXTRA_FILES"

    ecode, excl_report = invoke(
        capsys,
        "manifest",
        "verify",
        str(release_dir),
        "--strict",
        "--exclude",
        "*.log",
    )
    assert ecode == 0
    assert excl_report["extra_files_count"] == 0


def test_manifest_sign_and_verify_ed25519(
    release_dir: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    priv_path, pub_path = _write_ed25519_keypair(tmp_path)
    code, created = invoke(
        capsys, "manifest", "create", str(release_dir), "--sign-key", str(priv_path)
    )
    assert code == 0
    assert created["signed"] is True
    assert (release_dir / "MANIFEST.sig.json").is_file()

    vcode, verified = invoke(
        capsys, "manifest", "verify", str(release_dir), "--pubkey", str(pub_path)
    )
    assert vcode == 0
    assert verified["signature_verified"] is True
    assert verified["verdict"] == "ED25519_VERIFIED"

    # Distinct public key against envelope must fail verification
    other_dir = tmp_path / "other"
    other_dir.mkdir()
    _, other_pub_path = _write_ed25519_keypair(other_dir)
    bcode, breport = invoke(
        capsys,
        "manifest",
        "verify",
        str(release_dir),
        "--pubkey",
        str(other_pub_path),
    )
    assert bcode == 1
    assert breport["error"] in {"ED25519_KEY_ID_MISMATCH", "ED25519_SIGNATURE_INVALID"}


def test_manifest_custom_output_path_and_exclude_symlinks_and_non_ed25519(
    release_dir: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out_manifest = tmp_path / "external" / "release.sha256"
    code, created = invoke(
        capsys,
        "manifest",
        "create",
        str(release_dir),
        "--output",
        str(out_manifest),
    )
    assert code == 0
    assert out_manifest.is_file()

    vcode, verified = invoke(
        capsys,
        "manifest",
        "verify",
        str(release_dir),
        "--manifest",
        str(out_manifest),
        "--strict",
    )
    assert vcode == 0
    assert verified["files_verified"] == 3

    # Symlinks inside folder must be rejected
    (release_dir / "evil-link").symlink_to(tmp_path)
    scode, sreport = invoke(capsys, "manifest", "create", str(release_dir))
    assert scode == 3
    assert sreport["error"] == "MANIFEST_SYMLINK_REJECTED"
    (release_dir / "evil-link").unlink()

    # RSA private key rejected
    rsa = generate_private_key(public_exponent=65537, key_size=2048)
    rsa_path = tmp_path / "rsa.pem"
    rsa_path.write_bytes(
        rsa.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    )
    rcode, rreport = invoke(
        capsys, "manifest", "create", str(release_dir), "--sign-key", str(rsa_path)
    )
    assert rcode == 3
    assert rreport["error"] == "PRIVKEY_ALGORITHM_MISMATCH"


def test_manifest_create_empty_dir_and_missing_cryptography_error(
    tmp_path: Path, release_dir: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    empty = tmp_path / "empty"
    empty.mkdir()
    ecode, ereport = invoke(capsys, "manifest", "create", str(empty))
    assert ecode == 3
    assert ereport["error"] == "MANIFEST_EMPTY"

    priv_path, _ = _write_ed25519_keypair(tmp_path)
    real_import = __import__

    def fake_import(name: str, *args, **kwargs):  # type: ignore[no-untyped-def]
        if name.startswith("cryptography"):
            raise ImportError("mock missing cryptography")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr("builtins.__import__", fake_import)
    with pytest.raises(crypto.CliError) as exc_info:
        crypto.build_signature_envelope(b"deadbeef  a.txt\n", priv_path)
    assert exc_info.value.code == "CRYPTOGRAPHY_REQUIRED"


def test_cli_entrypoint_subprocess_manifest_roundtrip(release_dir: Path) -> None:
    exe = Path(sys.executable).parent / "quorumproof-verify"
    cmd_prefix = [str(exe)] if exe.exists() else [sys.executable, "-m", "quorumproof_verify.cli"]

    c_res = subprocess.run(
        [*cmd_prefix, "manifest", "create", str(release_dir), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert c_res.returncode == 0, c_res.stderr
    assert json.loads(c_res.stdout)["files_hashed"] == 3

    v_res = subprocess.run(
        [*cmd_prefix, "manifest", "verify", str(release_dir), "--strict"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert v_res.returncode == 0, v_res.stderr
    assert "SHA256_INTEGRITY_OK_UNSIGNED" in v_res.stdout
