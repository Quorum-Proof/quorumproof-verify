"""The offline image installs only the reviewed builder and runtime wheels."""
import hashlib
import importlib.util
from pathlib import Path
import re
import shlex
import sys

import pytest


ROOT = Path(__file__).resolve().parents[1]
DOCKER = ROOT / "deploy/docker-mcp"


def _check_builder(text, lock):
    spec = importlib.util.spec_from_file_location("install_checks", ROOT / "scripts/validate_mcp_manifests.py")
    assert spec is not None and spec.loader is not None
    validator = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = validator
    spec.loader.exec_module(validator)
    runs = []
    builder = False
    for instruction, argument in validator.parse_dockerfile_instructions(text):
        if instruction == "FROM":
            builder = argument.split()[-2:] == ["AS", "builder"]
        if instruction == "RUN" and builder:
            lexer = shlex.shlex(argument, posix=True, punctuation_chars=True)
            lexer.whitespace_split = True
            runs.append(list(lexer))

    # Match the executable prefix of the same chained RUN, including its
    # operators. A comment, echo of a command, or unrelated stage cannot count.
    pip = ["python", "-I", "-m", "pip", "--isolated"]
    install = [*pip, "install", "--no-cache-dir", "--no-compile"]
    expected = [
        "echo", f"{hashlib.sha256(lock).hexdigest()}  requirements.lock", "|", "sha256sum", "-c", "-", "&&",
        *install, "--only-binary=:all:", "--require-hashes", "-r", "requirements.lock", "&&",
        *install, "--no-index", "--no-deps", "--no-build-isolation", ".", "&&", *pip, "check", "&&",
    ]
    assert len(runs) == 2
    assert runs[0] == ["python3", "-m", "venv", "/opt/venv"]
    assert runs[1][:len(expected)] == expected


@pytest.mark.parametrize("replace", ["# ", "RUN true # "])
def test_inactive_install_is_rejected(replace):
    text = (DOCKER / "Dockerfile").read_text(encoding="utf-8")
    changed, count = re.subn(
        r"(?m)^RUN echo .*(?:\n    && .*)+",
        lambda match: replace + match[0].replace("\n", "\n# "),
        text,
    )
    assert count == 1
    with pytest.raises(AssertionError):
        _check_builder(changed, (DOCKER / "requirements.lock").read_bytes())


def test_lock_and_install_are_bound_to_the_image():
    lock = (DOCKER / "requirements.lock").read_bytes()
    _check_builder((DOCKER / "Dockerfile").read_bytes().decode("utf-8"), lock)
    entries = {}
    for line in lock.decode("ascii").replace("\\\n", "").splitlines():
        if not line or line.startswith("#"):
            continue
        requirement, *hashes = line.split()
        assert re.fullmatch(r"[a-z]+==[0-9]+(?:[.][0-9]+)+", requirement)
        name = requirement.split("==")[0]
        assert name not in entries
        assert hashes and all(re.fullmatch(r"--hash=sha256:[0-9a-f]{64}", h) for h in hashes)
        entries[name] = hashes
    assert set(entries) == {"setuptools", "packaging", "wheel", "cryptography", "cffi", "pycparser"}
