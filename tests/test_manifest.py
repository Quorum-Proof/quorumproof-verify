import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

try:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key
    from cryptography.hazmat.primitives.serialization import (
        Encoding,
        NoEncryption,
        PrivateFormat,
        PublicFormat,
    )

    HAS_CRYPTOGRAPHY = True
except ModuleNotFoundError as exc:
    if exc.name != "cryptography":
        raise
    HAS_CRYPTOGRAPHY = False

from quorumproof_verify import crypto
from quorumproof_verify.cli import main


def invoke(capsys: pytest.CaptureFixture[str], *args: str) -> tuple[int, dict]:
    exit_code = main([*args, "--json"])
    captured = capsys.readouterr()
    assert captured.err == ""
    report = json.loads(captured.out)
    assert report["exit_code"] == exit_code
    return exit_code, report


def _release_dir_fixture(tmp_path: Path) -> Path:
    folder = tmp_path / "release-artifacts"
    (folder / "nested").mkdir(parents=True)
    (folder / "app.tar.gz").write_bytes(b"binary-tar-payload\x00\x01")
    (folder / "notes.txt").write_text("release notes v0.1.0\n", encoding="utf-8")
    (folder / "nested" / "checksums-note.txt").write_text("ok\n", encoding="utf-8")
    return folder


release_dir = pytest.fixture(_release_dir_fixture)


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
    if not HAS_CRYPTOGRAPHY:
        pytest.skip("optional cryptography extra not installed")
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

    # RSA private key rejected (when optional cryptography extra is installed)
    if HAS_CRYPTOGRAPHY:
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

    priv_path = tmp_path / "dummy_signer.pem"
    priv_path.write_text("placeholder\n", encoding="utf-8")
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


def test_manifest_spaces_nested_strict_symlink_envelope_collision_and_perms(
    release_dir: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    spaced = release_dir / "release notes 2026.txt"
    spaced.write_text("spaced filename ok\n", encoding="utf-8")

    out_manifest = tmp_path / "out.sha256"
    out_env = tmp_path / "out.sig.json"

    if HAS_CRYPTOGRAPHY:
        priv_path, pub_path = _write_ed25519_keypair(tmp_path)
        ccode, creport = invoke(
            capsys,
            "manifest",
            "create",
            str(release_dir),
            "--output",
            str(out_manifest),
            "--sign-key",
            str(priv_path),
            "--envelope",
            str(out_env),
        )
        assert ccode == 0
        assert creport["files_hashed"] == 4

        vcode, vreport = invoke(
            capsys,
            "manifest",
            "verify",
            str(release_dir),
            "--manifest",
            str(out_manifest),
            "--pubkey",
            str(pub_path),
            "--envelope",
            str(out_env),
            "--strict",
        )
        assert vcode == 0
        assert vreport["files_verified"] == 4
        assert vreport["signature_verified"] is True
    else:
        priv_path = tmp_path / "signer.pem"
        priv_path.write_text("placeholder\n", encoding="utf-8")
        ccode, creport = invoke(
            capsys,
            "manifest",
            "create",
            str(release_dir),
            "--output",
            str(out_manifest),
        )
        assert ccode == 0
        assert creport["files_hashed"] == 4

        vcode, vreport = invoke(
            capsys,
            "manifest",
            "verify",
            str(release_dir),
            "--manifest",
            str(out_manifest),
            "--strict",
        )
        assert vcode == 0
        assert vreport["files_verified"] == 4

    # Output collisions (output==envelope and output==sign-key) must be rejected cleanly
    col1, col1_rep = invoke(
        capsys,
        "manifest",
        "create",
        str(release_dir),
        "--output",
        str(out_manifest),
        "--sign-key",
        str(priv_path),
        "--envelope",
        str(out_manifest),
    )
    assert col1 == 3
    assert col1_rep["error"] == "ARGUMENTS_INVALID"

    col2, col2_rep = invoke(
        capsys,
        "manifest",
        "create",
        str(release_dir),
        "--output",
        str(priv_path),
        "--sign-key",
        str(priv_path),
    )
    assert col2 == 3
    assert col2_rep["error"] == "ARGUMENTS_INVALID"

    # Nested MANIFEST.sha256 inside subdir MUST trigger extra-file detection under --strict
    (release_dir / "nested" / "MANIFEST.sha256").write_text("sneaky\n", encoding="utf-8")
    ncode, nreport = invoke(
        capsys,
        "manifest",
        "verify",
        str(release_dir),
        "--manifest",
        str(out_manifest),
        "--strict",
    )
    assert ncode == 3
    assert nreport["error"] == "MANIFEST_EXTRA_FILES"
    (release_dir / "nested" / "MANIFEST.sha256").unlink()

    # In-directory symlinked MANIFEST.sha256 must NOT follow the symlink
    (release_dir / "MANIFEST.sha256").symlink_to(out_manifest)
    lcode, lreport = invoke(capsys, "manifest", "verify", str(release_dir))
    assert lcode == 3
    assert lreport["error"] == "BUNDLE_FILE_UNREADABLE"
    (release_dir / "MANIFEST.sha256").unlink()

    # Unreadable subdirectory returns clean CliError JSON (exit 3) instead of traceback
    if os.name != "nt":  # chmod cannot lock a Windows folder
        locked_dir = release_dir / "locked"
        locked_dir.mkdir()
        locked_dir.chmod(0o000)
        try:
            pcode, preport = invoke(capsys, "manifest", "create", str(release_dir))
            assert pcode == 3
            assert preport["error"] == "MANIFEST_DIR_UNREADABLE"
        finally:
            locked_dir.chmod(0o755)
            locked_dir.rmdir()

    # Case-insensitive key collision on macOS/Windows and nonexistent/.. path traversal must fail cleanly
    if sys.platform in ("darwin", "win32"):
        upper_out = priv_path.with_name(priv_path.name.upper())
        c3, c3_rep = invoke(
            capsys,
            "manifest",
            "create",
            str(release_dir),
            "--output",
            str(upper_out),
            "--sign-key",
            str(priv_path),
        )
        assert c3 == 3
        assert c3_rep["error"] == "ARGUMENTS_INVALID"

    (release_dir / "MANIFEST.sha256").write_text(out_manifest.read_text(encoding="utf-8"), encoding="utf-8")
    dotdot_manifest = release_dir / "nonexistent" / ".." / "MANIFEST.sha256"
    if os.name != "nt":  # Windows resolves "nonexistent\\.." without looking at the disk
        dcode, dreport = invoke(
            capsys, "manifest", "verify", str(release_dir), "--manifest", str(dotdot_manifest)
        )
        assert dcode == 3
        assert dreport["error"] == "BUNDLE_FILE_MISSING"
    (release_dir / "MANIFEST.sha256").unlink()

    # Unsafe leading tilde filename rejected on create so verification never diverges
    tilde_file = release_dir / "~notes.txt"
    tilde_file.write_text("temp\n", encoding="utf-8")
    tcode, treport = invoke(capsys, "manifest", "create", str(release_dir))
    assert tcode == 3
    assert treport["error"] == "UNSAFE_MANIFEST_PATH"
    tilde_file.unlink()

    # Nonexistent parent case-insensitive (including Unicode NFD+casefold) collision guard
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr("quorumproof_verify.cli._dir_is_case_insensitive", lambda _d: True)
        for out_name, env_name in (
            ("Sums", "sums"),
            ("tests", "te\u017fts"),
            ("CAF\xc9", "cafe\u0301"),
            ("\u1fb3\u0301", "\u1fb4"),
        ):
            c4, c4_rep = invoke(
                capsys,
                "manifest",
                "create",
                str(release_dir),
                "--output",
                str(tmp_path / "missing_parent" / out_name),
                "--sign-key",
                str(priv_path),
                "--envelope",
                str(tmp_path / "MISSING_PARENT" / env_name),
            )
            assert c4 == 3
            assert c4_rep["error"] == "ARGUMENTS_INVALID"

    # Directory named MANIFEST.sig.json containing unmanifested files MUST fail --strict
    trap_dir = release_dir / "MANIFEST.sig.json"
    trap_dir.mkdir()
    (trap_dir / "notes.txt").write_text("hidden\n", encoding="utf-8")
    dtrap_code, dtrap_rep = invoke(
        capsys,
        "manifest",
        "verify",
        str(release_dir),
        "--manifest",
        str(out_manifest),
        "--strict",
    )
    assert dtrap_code == 3
    assert dtrap_rep["error"] == "MANIFEST_EXTRA_FILES"
    (trap_dir / "notes.txt").unlink()
    trap_dir.rmdir()

    # Output target under a regular file parent must return CliError JSON (exit 3), not OSError
    bad_parent_target = out_manifest / "nested.sha256"
    wcode, wreport = invoke(
        capsys, "manifest", "create", str(release_dir), "--output", str(bad_parent_target)
    )
    assert wcode == 3
    assert wreport["error"] == "MANIFEST_WRITE_FAILED"

    # Unicode line/C1/surrogate separators in filenames rejected on both create and parse_manifest
    for bad_name in ("release\u2028notes.txt", "notes\x85xyz.txt", "notes\udcff.txt"):
        assert crypto.is_unsafe_manifest_path(bad_name)
    for bad_sep_file in ("release\u2028notes.txt", "notes\x85xyz.txt"):
        p = release_dir / bad_sep_file
        p.write_text("x\n", encoding="utf-8")
        ucode, ureport = invoke(capsys, "manifest", "create", str(release_dir))
        p.unlink()
        assert ucode == 3
        assert ureport["error"] == "UNSAFE_MANIFEST_PATH"
        with pytest.raises(crypto.CliError) as exc_info:
            crypto.parse_manifest(("a" * 64 + f"  {bad_sep_file}\n").encode("utf-8"))
        assert exc_info.value.code == "UNSAFE_MANIFEST_PATH"

    # Valid normalized '..' paths over existing directories (e.g. ../release/custom.sha256) must exclude self on regenerate/verify
    dotdot_dir = release_dir / ".." / release_dir.name
    dotdot_custom = dotdot_dir / "custom_rel.sha256"
    rc1, rep1 = invoke(
        capsys, "manifest", "create", str(dotdot_dir), "--output", str(dotdot_custom)
    )
    assert rc1 == 0
    assert rep1["files_hashed"] == 4
    rc2, rep2 = invoke(
        capsys, "manifest", "create", str(dotdot_dir), "--output", str(dotdot_custom)
    )
    assert rc2 == 0
    assert rep2["files_hashed"] == 4
    rv, vrep = invoke(
        capsys,
        "manifest",
        "verify",
        str(dotdot_dir),
        "--manifest",
        str(dotdot_custom),
        "--strict",
    )
    assert rv == 0
    assert vrep["files_verified"] == 4
    dotdot_custom.unlink()

    # Missing-parent '..' traversal on create output must fail cleanly instead of creating bogus parent dirs
    missing_dotdot = release_dir / "no_such_parent" / ".." / "bad_out.sha256"
    mcode, mrep = invoke(
        capsys, "manifest", "create", str(release_dir), "--output", str(missing_dotdot)
    )
    if os.name == "nt":  # Windows resolves "no_such_parent\\.." without looking at the disk
        assert mcode == 0
        (release_dir / "bad_out.sha256").unlink()
    else:
        assert mcode == 3
        assert mrep["error"] == "MANIFEST_WRITE_FAILED"
    assert not (release_dir / "no_such_parent").exists()

    # Case-insensitive alias of manifest filename must not fail --strict on macOS (Windows wants the exact name)
    if sys.platform == "darwin":
        (release_dir / "custom_alias.sha256").write_text(
            out_manifest.read_text(encoding="utf-8"), encoding="utf-8"
        )
        acode, arep = invoke(
            capsys,
            "manifest",
            "verify",
            str(release_dir),
            "--manifest",
            str(release_dir / "CUSTOM_ALIAS.SHA256"),
            "--strict",
        )
        (release_dir / "custom_alias.sha256").unlink()
        assert acode == 0
        assert arep["files_verified"] == 4

    # Default-named envelope case-alias must also work with --strict when --envelope is omitted
    if sys.platform in ("darwin", "win32"):
        (release_dir / "manifest.sig.json").write_text("{}", encoding="utf-8")
        (release_dir / "MANIFEST.sha256").write_text(
            out_manifest.read_text(encoding="utf-8"), encoding="utf-8"
        )
        ec_alias, rep_alias = invoke(capsys, "manifest", "verify", str(release_dir), "--strict")
        (release_dir / "manifest.sig.json").unlink()
        (release_dir / "MANIFEST.sha256").unlink()
        assert ec_alias == 0
        assert rep_alias["files_verified"] == 4

    # Hardlink to MANIFEST.sha256 under another name must still be caught by --strict
    local_manifest = release_dir / "MANIFEST.sha256"
    local_manifest.write_text(out_manifest.read_text(encoding="utf-8"), encoding="utf-8")
    hardlink_extra = release_dir / "hardlink_extra.txt"
    hardlink_extra.hardlink_to(local_manifest)
    hcode, hrep = invoke(capsys, "manifest", "verify", str(release_dir), "--strict")
    hardlink_extra.unlink()
    local_manifest.unlink()
    assert hcode == 3
    assert hrep["error"] == "MANIFEST_EXTRA_FILES"

    # Simulated case-sensitive filesystem where both MANIFEST.sha256 and manifest.sha256 share an inode MUST fail --strict
    fake_st = crypto.os.lstat(out_manifest)
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(crypto, "_list_names", lambda _fd: ["MANIFEST.sha256", "manifest.sha256"])
        mp.setattr(crypto, "_lstat_name", lambda _fd, _name: fake_st)
        found, _ = crypto.walk_regular_files(
            99,
            extra_skip_relpaths=["MANIFEST.sha256"],
            skip_folded_inodes=[("manifest.sha256", (fake_st.st_dev, fake_st.st_ino))],
        )
        assert found == ["manifest.sha256"]

    # Symlink + '..' traversal to default envelope destination must trigger collision guard
    sym_parent = tmp_path / "sym_parent"
    sub_dir = tmp_path / "sub_dir"
    sub_dir.mkdir()
    sym_parent.symlink_to(sub_dir)
    sym_output = sym_parent / ".." / release_dir.name / "MANIFEST.sig.json"
    sc_code, sc_rep = invoke(
        capsys,
        "manifest",
        "create",
        str(release_dir),
        "--output",
        str(sym_output),
        "--sign-key",
        str(priv_path),
    )
    assert sc_code == 3
    assert sc_rep["error"] == "ARGUMENTS_INVALID"

    # Symlink + '..' traversal write must succeed cleanly via resolved real parent
    sym_write_out = sym_parent / ".." / "sub_dir" / "written_via_sym.sha256"
    sw_code, sw_rep = invoke(
        capsys, "manifest", "create", str(release_dir), "--output", str(sym_write_out)
    )
    assert sw_code == 0
    assert (sub_dir / "written_via_sym.sha256").is_file()
    (sub_dir / "written_via_sym.sha256").unlink()

    # Tab and mixed space+tab (including '  \t') delimited legacy manifest lines must still parse cleanly
    tab_entries = crypto.parse_manifest(
        (
            "a" * 64 + "  \tevidence_bundle.json\n"
            + "b" * 64 + " \tRELEASE-SIGNOFF.md\n"
            + "c" * 64 + "\tnotes.txt\n"
        ).encode("utf-8"),
        required=(crypto.EVIDENCE, crypto.SIGNOFF),
    )
    assert list(tab_entries) == [crypto.EVIDENCE, crypto.SIGNOFF, "notes.txt"]


HIDDEN_PLACES = [
    ".git/hooks/post-checkout",
    ".hg/hgrc",
    ".svn/entries",
    "__pycache__/load.cpython-312.pyc",
    ".pytest_cache/README.md",
    ".DS_Store",
]


@pytest.mark.parametrize("rel", HIDDEN_PLACES)
@pytest.mark.parametrize("flag", ["--strict", "--fail-on-extra"])
def test_strict_verify_refuses_unlisted_files_in_places_create_leaves_out(
    release_dir: Path, capsys: pytest.CaptureFixture[str], rel: str, flag: str
) -> None:
    assert invoke(capsys, "manifest", "create", str(release_dir))[0] == 0
    assert invoke(capsys, "manifest", "verify", str(release_dir), flag)[0] == 0

    planted = release_dir / rel
    planted.parent.mkdir(parents=True, exist_ok=True)
    planted.write_bytes(b"not listed anywhere")

    exit_code, report = invoke(capsys, "manifest", "verify", str(release_dir), flag)
    assert exit_code != 0
    assert report["error"] == "MANIFEST_EXTRA_FILES"
    assert rel in report["message"]
    assert "--exclude" in report["message"]

    top = rel.split("/")[0]
    exit_code, report = invoke(capsys, "manifest", "verify", str(release_dir), flag, "--exclude", top)
    assert exit_code == 0
    assert report["extra_files"] == []


def test_plain_verify_and_create_name_what_they_left_out(
    release_dir: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    left_out = [".DS_Store", ".git", ".hg", ".pytest_cache", ".svn", "__pycache__"]
    for rel in (*HIDDEN_PLACES, "nested/__pycache__/b.pyc", "nested/.DS_Store"):
        (release_dir / rel).parent.mkdir(parents=True, exist_ok=True)
        (release_dir / rel).write_bytes(b"x")

    exit_code, report = invoke(capsys, "manifest", "create", str(release_dir))
    assert exit_code == 0
    assert report["skipped_by_default"] == left_out
    listed = crypto.parse_manifest((release_dir / "MANIFEST.sha256").read_bytes())
    assert not set(HIDDEN_PLACES) & set(listed)
    assert {"nested/__pycache__/b.pyc", "nested/.DS_Store"} <= set(listed)

    exit_code, report = invoke(capsys, "manifest", "verify", str(release_dir))
    assert exit_code == 0
    assert report["skipped_by_default"] == left_out
    assert report["extra_files_count"] == 0

    exit_code, report = invoke(capsys, "manifest", "verify", str(release_dir), "--exclude", ".git")
    assert exit_code == 0
    assert report["skipped_by_default"] == [name for name in left_out if name != ".git"]


def test_left_out_names_are_the_ones_the_walk_met(
    release_dir: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    list_names = crypto._list_names

    def list_then_change(dir_fd: int) -> list[str]:
        names = list_names(dir_fd)
        if "__pycache__" in names:
            (release_dir / "__pycache__").rmdir()
            (release_dir / ".git").mkdir()
        return names

    for command in ("create", "verify"):
        (release_dir / "__pycache__").mkdir()
        with monkeypatch.context() as patch:
            patch.setattr(crypto, "_list_names", list_then_change)
            exit_code, report = invoke(capsys, "manifest", command, str(release_dir))
        assert exit_code == 0
        assert report["skipped_by_default"] == ["__pycache__"]
        (release_dir / ".git").rmdir()


@pytest.mark.skipif(not HAS_CRYPTOGRAPHY, reason="requires cryptography")
def test_strict_signed_verify_refuses_a_planted_hook(
    release_dir: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    private_key, public_key = _write_ed25519_keypair(tmp_path)
    assert invoke(capsys, "manifest", "create", str(release_dir), "--sign-key", str(private_key))[0] == 0
    hook = release_dir / ".git" / "hooks" / "post-checkout"
    hook.parent.mkdir(parents=True)
    hook.write_text("#!/bin/sh\n", encoding="utf-8")

    exit_code, report = invoke(
        capsys, "manifest", "verify", str(release_dir), "--pubkey", str(public_key), "--strict"
    )
    assert exit_code != 0
    assert report["error"] == "MANIFEST_EXTRA_FILES"
