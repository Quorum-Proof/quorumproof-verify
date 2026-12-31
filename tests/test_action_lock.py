"""Exercise the dependency lock contract without contacting a package index."""
import importlib.util
import re
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]


def test_action_wheel_lock_has_all_reviewed_pins_and_no_unhashed_inputs():
    directory = ROOT / ".github/action"
    source = (directory / "requirements.in").read_text(encoding="ascii")
    lines = (directory / "requirements.lock").read_text(encoding="ascii").replace("\\\n", "").splitlines()
    requirements = [line for line in source.splitlines() if line and not line.startswith("#")]
    expected = [line.replace('"', "'").replace("python_version", "python_full_version") for line in requirements]
    pins = []
    for line in lines:
        segments = line.split("--hash=")
        pins.append(segments[0].strip())
        assert len(segments) > 1
        assert all(re.fullmatch(r"sha256:[0-9a-f]{64}", value.strip()) for value in segments[1:])
        assert re.fullmatch(r"[a-z0-9-]+==\d+(?:\.\d+)+(?: ; python_full_version (?:<|>=) '3\.11')?", pins[-1])
    assert sorted(pins) == sorted(expected)
    assert {pin.split("==")[0] for pin in pins} == {
        "cryptography", "cffi", "pycparser", "typing-extensions", "setuptools", "wheel", "packaging",
    }


def test_refresh_excludes_recent_releases():
    from datetime import datetime, timedelta, timezone
    path = ROOT / "scripts/lock_action_dependencies.py"
    spec = importlib.util.spec_from_file_location("lock_dependencies", path)
    assert spec and spec.loader
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    with patch.object(helper.subprocess, "run") as invoke:
        helper.main()
    args = invoke.call_args.args[0]
    cutoff = datetime.strptime(args[args.index("--exclude-newer") + 1], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    assert timedelta(days=7) <= datetime.now(timezone.utc) - cutoff < timedelta(days=9)
    assert {"--only-binary=:all:", "--generate-hashes", "--universal"} <= set(args)
