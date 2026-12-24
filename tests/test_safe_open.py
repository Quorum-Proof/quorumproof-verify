"""Opening bundle files safely: what every platform must do, then the Windows-only attacks.

The Windows tests build real junctions, symlinks and odd names on disk. They run on the Windows CI
job. Junctions need no administrator rights; symlinks do, unless Developer Mode is on.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

from quorumproof_verify import crypto
from test_verifier_parity_regressions import _build_signed_bundle, _digest, _invoke

windows_only = pytest.mark.skipif(os.name != "nt", reason="Windows file system behavior")

CSV = b"item,total\r\ntax,63.82\r\n\x1aafter the DOS end-of-file mark\r\n"
NAME = "invoices/output.csv"


@pytest.fixture
def signed(tmp_path: Path) -> tuple[Path, Path]:
    return _build_signed_bundle(tmp_path, extra_files={NAME: CSV})


def _check(capsys: pytest.CaptureFixture[str], bundle: Path, key: Path | None = None):
    trust = ("--pubkey", str(key)) if key else ()
    return _invoke(capsys, "bundle", str(bundle), *trust)


def _list_also(bundle: Path, name: str, data: bytes) -> None:
    with (bundle / "MANIFEST.sha256").open("ab") as manifest:
        manifest.write(f"{_digest(data)}  {name}\n".encode())


def _raw(path: Path) -> str:
    """Reach a file whose name the ordinary Windows path rules would change."""
    return "\\\\?\\" + str(path)


def _junction(link: Path, target: Path) -> None:
    subprocess.run(
        ["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True
    )


# Every platform


def test_a_signed_report_passes_and_a_one_cent_edit_fails(signed, capsys) -> None:
    bundle, key = signed
    code, report = _check(capsys, bundle, key)
    assert (code, report["verdict"], report["files_verified"]) == (0, "PASS_READY_FOR_RELEASE", 3)
    (bundle / NAME).write_bytes(CSV.replace(b"63.82", b"63.83"))
    code, report = _check(capsys, bundle, key)
    assert (code, report["error"]) == (1, "DIGEST_MISMATCH")


def test_converted_line_ends_are_a_change(signed, capsys) -> None:
    bundle, key = signed
    (bundle / NAME).write_bytes(CSV.replace(b"\r\n", b"\n"))
    assert _check(capsys, bundle, key)[1]["error"] == "DIGEST_MISMATCH"
    (bundle / NAME).write_bytes(CSV)
    manifest = bundle / "MANIFEST.sha256"
    manifest.write_bytes(manifest.read_bytes().replace(b"\n", b"\r\n"))
    assert _check(capsys, bundle)[1]["verdict"] == "INTEGRITY_OK_UNSIGNED"
    assert _check(capsys, bundle, key)[1]["error"] == "ENVELOPE_MANIFEST_SHA256_MISMATCH"


def test_a_public_key_saved_with_crlf_is_the_same_key(signed, tmp_path, capsys) -> None:
    bundle, key = signed
    key.write_bytes(key.read_bytes().replace(b"\n", b"\r\n"))
    assert _check(capsys, bundle, key)[0] == 0
    _, other = _build_signed_bundle(tmp_path / "other")
    other.write_bytes(other.read_bytes().replace(b"\n", b"\r\n"))
    assert _check(capsys, bundle, other)[1]["error"] == "ED25519_KEY_ID_MISMATCH"


def test_names_in_other_alphabets(tmp_path, capsys) -> None:
    names = {"счета/отчёт за март.csv": CSV, "請求書/売上 📒.csv": b"1", "facturé.txt": b"2"}
    bundle, key = _build_signed_bundle(tmp_path, extra_files=names)
    code, report = _check(capsys, bundle, key)
    assert (code, report["files_verified"]) == (0, 5)
    code, report = _invoke(capsys, "manifest", "verify", str(bundle), "--strict")
    assert (code, report["files_verified"]) == (0, 5)


def test_a_platform_without_safe_opens_checks_nothing(signed, capsys, monkeypatch) -> None:
    bundle, key = signed
    monkeypatch.setattr(crypto, "_winopen", None)
    monkeypatch.setattr(os, "supports_dir_fd", set())
    for command in (("bundle",), ("manifest", "verify"), ("manifest", "create")):
        code, report = _invoke(capsys, *command, str(bundle))
        assert (code, report["error"]) == (3, "BUNDLE_PLATFORM_UNSUPPORTED")


# Windows


@windows_only
@pytest.mark.parametrize("kind", ["junction", "directory symlink", "file symlink"])
def test_a_link_out_of_the_bundle_is_refused(signed, tmp_path, capsys, kind) -> None:
    bundle, key = signed
    outside = tmp_path / "outside"
    (bundle / "invoices").rename(outside)  # same bytes, so only the link can fail the check
    if kind == "junction":
        _junction(bundle / "invoices", outside)
    else:
        try:
            if kind == "directory symlink":
                (bundle / "invoices").symlink_to(outside, target_is_directory=True)
            else:
                (bundle / "invoices").mkdir()
                (bundle / NAME).symlink_to(outside / "output.csv")
        except OSError as exc:
            pytest.skip(f"this session may not create symlinks: {exc}")
    assert (bundle / NAME).read_bytes() == CSV
    code, report = _check(capsys, bundle, key)
    assert (code, report["error"]) == (3, "BUNDLE_FILE_UNREADABLE")
    assert "junction" in report["message"]
    code, report = _invoke(capsys, "manifest", "create", str(bundle))
    assert (code, report["error"]) == (3, "MANIFEST_SYMLINK_REJECTED")


@windows_only
def test_a_junction_as_the_bundle_itself_is_refused(signed, tmp_path, capsys) -> None:
    _junction(tmp_path / "link", signed[0])
    code, report = _check(capsys, tmp_path / "link")
    assert (code, report["error"]) == (3, "UNSAFE_BUNDLE_ROOT")


@windows_only
@pytest.mark.parametrize("moment", ["before the folder is open", "after the folder is open"])
def test_a_folder_swapped_during_the_check(signed, tmp_path, capsys, monkeypatch, moment) -> None:
    """A swap is either refused or has no effect. The planted file is never what gets read."""
    bundle, key = signed
    planted = tmp_path / "planted"
    planted.mkdir()
    (planted / "output.csv").write_bytes(b"planted")
    trigger = "invoices" if moment.startswith("before") else "output.csv"
    real = crypto._winopen.open_at
    swapped = []

    def open_at(parent_fd, name, *, directory):
        if name == trigger and not swapped:
            swapped.append(name)
            (bundle / "invoices").rename(tmp_path / "moved")
            _junction(bundle / "invoices", planted)
        return real(parent_fd, name, directory=directory)

    monkeypatch.setattr(crypto._winopen, "open_at", open_at)
    code, report = _check(capsys, bundle, key)
    assert swapped
    if moment.startswith("before"):
        assert (code, report["error"]) == (3, "BUNDLE_FILE_UNREADABLE")
    else:
        assert (code, report["verdict"]) == (0, "PASS_READY_FOR_RELEASE")


@windows_only
@pytest.mark.parametrize(
    ("listed", "on_disk"),
    [
        ("notes.txt:hidden", "notes.txt:hidden"),
        ("NUL", "NUL"),
        ("aux.csv", "aux.csv"),
        ("COM1", "COM1"),
        ("notes.txt.", "notes.txt."),
        ("notes.txt ", "notes.txt "),
        ("NOTES.txt", "notes.txt"),
    ],
)
def test_names_windows_reads_differently_are_refused(signed, capsys, listed, on_disk) -> None:
    bundle, _ = signed
    with open(_raw(bundle / on_disk), "wb") as handle:
        handle.write(CSV)
    _list_also(bundle, listed, CSV)
    try:
        code, report = _check(capsys, bundle)
    finally:
        os.unlink(_raw(bundle / on_disk.partition(":")[0]))
    assert (code, report["error"]) == (3, "BUNDLE_FILE_UNREADABLE")


@windows_only
def test_two_listed_names_for_one_file_are_refused(signed, capsys) -> None:
    bundle, _ = signed
    _list_also(bundle, "invoices/OUTPUT.csv", CSV)
    code, report = _check(capsys, bundle)
    assert (code, report["error"]) == (3, "BUNDLE_FILE_UNREADABLE")
    assert "output.csv" in report["message"]


@windows_only
def test_a_short_8_3_name_is_refused(signed, capsys) -> None:
    import ctypes

    bundle, _ = signed
    buffer = ctypes.create_unicode_buffer(32768)
    path = bundle / "a long file name.csv"
    path.write_bytes(CSV)
    ctypes.windll.kernel32.GetShortPathNameW(str(path), buffer, len(buffer))
    short = Path(buffer.value).name
    if "~" not in short:
        pytest.skip("this volume has no 8.3 names")
    _list_also(bundle, short, CSV)
    assert _check(capsys, bundle)[1]["error"] == "BUNDLE_FILE_UNREADABLE"


@windows_only
def test_paths_beyond_260_characters(signed, tmp_path, capsys) -> None:
    bundle, key = signed
    deep = tmp_path / ("d" * 100) / ("e" * 100) / ("f" * 100)
    os.makedirs(_raw(deep))
    os.rename(bundle, _raw(deep / "bundle"))
    code, report = _check(capsys, deep / "bundle", key)
    assert (code, report["verdict"]) == (0, "PASS_READY_FOR_RELEASE")


@windows_only
@pytest.mark.parametrize("key", ["NUL", "trusted-ed25519.pub.pem:hidden"])
def test_a_key_must_be_an_ordinary_file(signed, tmp_path, capsys, key) -> None:
    code, report = _check(capsys, signed[0], tmp_path / key)
    assert (code, report["error"]) == (3, "PUBKEY_INVALID")


@windows_only
def test_redirected_output_can_name_any_folder(tmp_path) -> None:
    folder = tmp_path / "請求書"
    folder.mkdir()
    (folder / "a.txt").write_bytes(b"1")
    source = Path(crypto.__file__).parents[1]
    done = subprocess.run(
        [sys.executable, "-m", "quorumproof_verify.cli", "manifest", "create", str(folder)],
        env={**os.environ, "PYTHONIOENCODING": "cp1252", "PYTHONPATH": str(source)},
        capture_output=True,
    )
    assert (done.returncode, done.stderr) == (0, b"")
    assert (folder / "MANIFEST.sha256").is_file()
