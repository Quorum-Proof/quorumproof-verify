"""The offline image installs only the reviewed builder and runtime wheels."""
import hashlib
from pathlib import Path
import re


def test_lock_and_install_are_bound_to_the_image():
    root = Path(__file__).resolve().parents[1] / "deploy/docker-mcp"
    lock = (root / "requirements.lock").read_bytes()
    builder = (root / "Dockerfile").read_text(encoding="utf-8").split(" AS runtime")[0]
    assert f"echo '{hashlib.sha256(lock).hexdigest()}  requirements.lock' | sha256sum -c -" in builder
    assert builder.index("sha256sum -c -") < builder.index("--require-hashes") < builder.index("--no-build-isolation")
    assert "--only-binary=:all: --require-hashes -r requirements.lock" in builder
    assert "--no-index --no-deps --no-build-isolation ." in builder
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
