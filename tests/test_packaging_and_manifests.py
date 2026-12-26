import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_plugin_manifests_match_and_valid():
    root_manifest = json.loads((ROOT / "plugin.json").read_text(encoding="utf-8"))
    claude_manifest = json.loads((ROOT / ".claude-plugin" / "plugin.json").read_text(encoding="utf-8"))
    codex_manifest = json.loads((ROOT / ".codex-plugin" / "plugin.json").read_text(encoding="utf-8"))
    mcp_config = json.loads((ROOT / ".mcp.json").read_text(encoding="utf-8"))
    assert root_manifest == claude_manifest
    assert root_manifest["name"] == "quorumproof-verify"
    assert root_manifest["mcpServers"]["quorumproof"]["url"] == "https://quorumproof.com/mcp"
    for key in ("name", "version", "description", "author", "homepage", "repository", "license"):
        assert codex_manifest[key] == root_manifest[key]
    assert codex_manifest["mcpServers"] == "./.mcp.json"
    assert mcp_config["mcpServers"] == root_manifest["mcpServers"]
    assert (ROOT / codex_manifest["skills"].lstrip("./")).is_dir()
    interface = codex_manifest["interface"]
    assert interface["displayName"]
    assert interface["shortDescription"]
    assert (ROOT / interface["composerIcon"].lstrip("./")).is_file()
    assert (ROOT / interface["logo"].lstrip("./")).is_file()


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
    assert "quorumproof-verify rounding --amount 1110.00 --rate 5.75 --rate-unit percent" in skill
    assert "quorumproof-verify manifest verify . --manifest ./MANIFEST.sha256" in skill

    env = {"PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin"}
    if "SYSTEMROOT" in os.environ:  # Python 3.10 on Windows cannot start without it
        env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
    r = subprocess.run(
        [sys.executable, "-m", "quorumproof_verify.cli", "rounding", "--amount", "1110.00", "--rate", "5.75", "--rate-unit", "percent"],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r.returncode == 1, r.stdout + r.stderr
    assert "63.8" in (r.stdout + r.stderr)

    sample = tmp_path / "sample.txt"
    sample.write_text("ok\n", encoding="utf-8")
    manifest = tmp_path / "MANIFEST.sha256"
    r_create = subprocess.run(
        [sys.executable, "-m", "quorumproof_verify.cli", "manifest", "create", str(tmp_path), "--output", str(manifest)],
        cwd=str(ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_create.returncode == 0, r_create.stdout + r_create.stderr

    r_verify = subprocess.run(
        [sys.executable, "-m", "quorumproof_verify.cli", "manifest", "verify", ".", "--manifest", "./MANIFEST.sha256"],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert r_verify.returncode == 0, r_verify.stdout + r_verify.stderr


def test_readme_install_commands_use_the_github_source():
    """Every documented install command must work as written."""
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    bare = [
        line.strip()
        for line in readme.splitlines()
        if "pip install" in line and "quorumproof-verify" in line and "github.com/Quorum-Proof/quorumproof-verify" not in line
    ]
    assert bare == []
