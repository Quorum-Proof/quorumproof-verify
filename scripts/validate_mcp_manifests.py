#!/usr/bin/env python3
"""Pure-stdlib validator for Official MCP Registry and Docker MCP Catalog manifests."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

REVERSE_DNS_RE = re.compile(r"^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+/[a-zA-Z0-9._-]+$")
SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
PINNED_ACTION_RE = re.compile(r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$")


def _load_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def validate_official_server_json(path: Path, expect_packages: bool = True) -> None:
    doc = _load_json(path)
    assert isinstance(doc, dict), f"{path}: root must be object"
    assert doc.get("$schema") == "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json", (
        f"{path}: unexpected $schema {doc.get('$schema')!r}"
    )
    name = doc.get("name", "")
    assert isinstance(name, str) and REVERSE_DNS_RE.fullmatch(name), f"{path}: invalid reverse-DNS name {name!r}"
    desc = doc.get("description", "")
    assert isinstance(desc, str) and 10 <= len(desc) <= 100, (
        f"{path}: description must be 10..100 chars (got {len(desc)})"
    )
    version = doc.get("version", "")
    assert isinstance(version, str) and SEMVER_RE.fullmatch(version), f"{path}: invalid semver {version!r}"

    repo = doc.get("repository")
    assert isinstance(repo, dict) and str(repo.get("url", "")).startswith("https://github.com/"), (
        f"{path}: missing valid github repository.url"
    )
    assert repo.get("source") == "github", f"{path}: repository.source must be 'github'"

    meta_pub = doc.get("_meta", {}).get("io.modelcontextprotocol.registry/publisher-provided", {})
    assert meta_pub.get("mcpName") == name, f"{path}: _meta publisher mcpName must match name"

    if expect_packages:
        packages = doc.get("packages")
        assert isinstance(packages, list) and len(packages) >= 2, f"{path}: expected pypi + oci packages"
        reg_types = {pkg.get("registryType") for pkg in packages}
        assert {"pypi", "oci"}.issubset(reg_types), f"{path}: packages must include pypi and oci"
        for pkg in packages:
            assert isinstance(pkg.get("identifier"), str) and pkg["identifier"], f"{path}: package identifier missing"
            transport = pkg.get("transport", {})
            assert transport.get("type") in {"stdio", "streamable-http", "sse"}, f"{path}: invalid package transport"

    remotes = doc.get("remotes", [])
    assert isinstance(remotes, list) and len(remotes) >= 1, f"{path}: expected at least one remote endpoint"
    for remote in remotes:
        assert remote.get("type") in {"streamable-http", "sse"}, f"{path}: invalid remote type"
        assert str(remote.get("url", "")).startswith("https://"), f"{path}: remote url must be https"


def validate_oidc_workflow(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    required_fragments = [
        "id-token: write",
        "contents: read",
        "mcp-publisher login github-oidc",
        "mcp-publisher validate server.json",
        "mcp-publisher publish server.json",
        "cosign verify-blob",
        "bug #1468",
    ]
    for frag in required_fragments:
        assert frag in text, f"{path}: missing required OIDC/security fragment {frag!r}"
    for ref in re.findall(r"uses:\s*(\S+)", text):
        assert PINNED_ACTION_RE.fullmatch(ref), f"{path}: unpinned GitHub Action reference {ref!r}"
    assert "GITHUB_TOKEN" not in text and "NPM_TOKEN" not in text, f"{path}: unexpected static token reference"


def validate_docker_mcp_catalog(repo_root: Path) -> None:
    docker_dir = repo_root / "deploy" / "docker-mcp"
    server_yaml = docker_dir / "server.yaml"
    tools_json = docker_dir / "tools.json"
    dockerfile = docker_dir / "Dockerfile"

    yaml_text = server_yaml.read_text(encoding="utf-8")
    for token in (
        "name: quorumproof-verify",
        "image: mcp/quorumproof-verify",
        "type: server",
        "\nabout:\n",
        "\nsource:\n",
        "dockerfile: deploy/docker-mcp/Dockerfile",
        "\nrun:\n",
        "disableNetwork: true",
        "\nconfig:\n",
    ):
        assert token in yaml_text, f"{server_yaml}: missing {token!r}"
    commit_match = re.search(r"commit:\s*([0-9a-f]{40})", yaml_text)
    assert commit_match and COMMIT_SHA_RE.fullmatch(commit_match.group(1)), f"{server_yaml}: missing 40-char commit SHA"

    df_text = dockerfile.read_text(encoding="utf-8")
    for token in ("AS builder", "AS runtime", "@sha256:", "USER 65532:65532", "PYTHONDONTWRITEBYTECODE=1", "ENTRYPOINT"):
        assert token in df_text, f"{dockerfile}: missing hardening directive {token!r}"

    tools = _load_json(tools_json)
    assert isinstance(tools, list) and len(tools) >= 3, f"{tools_json}: expected tool list"

    src_dir = str(repo_root / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from quorumproof_verify.mcp_server import TOOLS

    expected_names = [t["name"] for t in TOOLS]
    actual_names = [t["name"] for t in tools]
    assert actual_names == expected_names, f"tools.json names {actual_names} != mcp_server.TOOLS {expected_names}"
    for item in tools:
        assert isinstance(item.get("description"), str) and item["description"]
        assert isinstance(item.get("arguments"), list)
        for arg in item["arguments"]:
            assert {"name", "type", "desc"}.issubset(arg.keys())


def validate_repo(repo_root: Path) -> None:
    validate_official_server_json(repo_root / "server.json", expect_packages=True)
    alt_server = repo_root / "deploy" / "official-mcp-registry" / "server.com-quorumproof.json"
    if alt_server.exists():
        validate_official_server_json(alt_server, expect_packages=False)
    validate_oidc_workflow(repo_root / ".github" / "workflows" / "publish-mcp-registry.yml")
    validate_docker_mcp_catalog(repo_root)
    readme = (repo_root / "README.md").read_text(encoding="utf-8")
    assert "mcp-name: io.github.Quorum-Proof/quorumproof-verify" in readme, (
        "README.md must contain PyPI Official MCP Registry linkage marker"
    )


def main() -> int:
    repo_root = Path(__file__).resolve().parents[1]
    validate_repo(repo_root)
    print("ALL OFFICIAL MCP REGISTRY AND DOCKER MCP MANIFEST CHECKS PASSED (exit 0)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
