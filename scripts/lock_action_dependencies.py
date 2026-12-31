"""Rebuild the Action's wheel lock with at least seven days of cooling time."""

import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    cutoff = (datetime.now(timezone.utc) - timedelta(days=7)).strftime("%Y-%m-%d")
    subprocess.run(
        [
            "uv", "pip", "compile", "--no-config", "--universal", "--generate-hashes",
            "--only-binary=:all:", "--python-version", "3.10", "--no-annotate",
            "--no-header", "--exclude-newer", cutoff + "T00:00:00Z",
            "--index-url", "https://pypi.org/simple",
            ".github/action/requirements.in", "-o", ".github/action/requirements.lock",
        ],
        check=True, cwd=ROOT, stdout=subprocess.DEVNULL,
    )


if __name__ == "__main__":
    main()
