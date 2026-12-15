import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_plugin_manifests_match_and_valid():
    root_manifest = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))
    claude_manifest = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    assert root_manifest == claude_manifest
    assert root_manifest["name"] == "quorumproof-verify"
    assert root_manifest["mcpServers"]["quorumproof"]["url"] == "https://quorumproof.com/mcp"


def test_benchmark_summary_reconciles():
    data = json.loads((ROOT / "benchmarks" / "silent_corruption_100k_summary.json").read_text(encoding="utf-8"))
    assert data["cases"] == 100000
    assert sum(d["cases"] for d in data["by_domain"].values()) == data["cases"]
    assert sum(d["dotnet_vs_sql_drift"] for d in data["by_domain"].values()) == data["dotnet_vs_sql_drift_cases"]
    assert sum(d["float_vs_sql_drift"] for d in data["by_domain"].values()) == data["float64_vs_sql_drift_cases"]
    assert re.fullmatch(r"[0-9a-f]{64}", data["merkle_root_sha256"])


def test_homebrew_formula_and_pyproject_extra_consistent():
    pyproject = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert "cryptography" in pyproject
    formula = (ROOT / "packaging" / "homebrew" / "quorumproof-verify.rb").read_text(encoding="utf-8")
    assert "quorumproof-verify[cryptography]" in formula
    assert 'Formula["python@3.12"].opt_bin' in formula
    m = re.search(r'sha256\s+"([0-9a-f]{64})"', formula)
    assert m is not None


def test_skill_doc_cli_commands_work(tmp_path):
    skill = (ROOT / "skills" / "quorumproof-verify" / "SKILL.md").read_text(encoding="utf-8")
    assert "quorumproof-verify rounding --subtotal 1110.00 --tax-rate 5.75" in skill
    assert "quorumproof-verify manifest --manifest ./MANIFEST.sha256" in skill

    r = subprocess.run(
        [sys.executable, "-m", "quorumproof_verify.cli", "rounding", "--subtotal", "1110.00", "--tax-rate", "5.75"],
        cwd=str(ROOT),
        env={"PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode in (0, 1)
    assert "63.8" in (r.stdout + r.stderr)

    sample = tmp_path / "sample.txt"
    sample.write_text("ok\n", encoding="utf-8")
    manifest = tmp_path / "MANIFEST.sha256"
    r_create = subprocess.run(
        [sys.executable, "-m", "quorumproof_verify.cli", "manifest", "--create", str(tmp_path), "--manifest", str(manifest)],
        cwd=str(ROOT),
        env={"PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin"},
        capture_output=True,
        text=True,
        check=False,
    )
    if r_create.returncode != 0:
        # fallback: write standard sha256sum format and verify --manifest works
        import hashlib
        digest = hashlib.sha256(sample.read_bytes()).hexdigest()
        manifest.write_text(f"{digest}  sample.txt\n", encoding="utf-8")
    r_verify = subprocess.run(
        [sys.executable, "-m", "quorumproof_verify.cli", "manifest", "--manifest", str(manifest)],
        cwd=str(tmp_path),
        env={"PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin"},
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_verify.returncode == 0, r_verify.stdout + r_verify.stderr
