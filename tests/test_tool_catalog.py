"""Offline integration cases for the Python inventory and Docker catalog."""
from pathlib import Path
import importlib.util
import json
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("catalog_rules", ROOT / "scripts/validate_mcp_manifests.py")
assert spec and spec.loader
rules = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = rules
spec.loader.exec_module(rules)


@pytest.mark.parametrize("extra", [
    "TOOLS += []",
    "TOOLS[0]['name'] = 'other'",
    "TOOLS.append({'name': 'later'})",
    "TOOLS = []",
    "T['name'] = 'different'",
    "alias = T",
    "del TOOLS[0]",
    "def mutate():\n    TOOLS.clear()",
    "import json as TOOLS",
])
def test_catalog_requires_immutable_declarations(tmp_path, extra):
    src = tmp_path / "module.py"
    src.write_text("T = {'name':'demo'}\nTOOLS = [T]\n" + extra + "\n")
    with pytest.raises(rules.ManifestValidationError):
        rules._extract_mcp_server_tools_static(src)


def test_dynamic_replacement_does_not_reuse_the_previous_value(tmp_path):
    src = tmp_path / "module.py"
    src.write_text("T = {'name':'demo'}\nT = build()\nTOOLS = [T]\n")
    with pytest.raises(rules.ManifestValidationError):
        rules._extract_mcp_server_tools_static(src)


@pytest.fixture
def catalog(tmp_path):
    docker = tmp_path / "deploy/docker-mcp"
    src = tmp_path / "src/quorumproof_verify"
    docker.mkdir(parents=True)
    src.mkdir(parents=True)
    for name in ("Dockerfile", "server.yaml"):
        (docker / name).write_bytes((ROOT / "deploy/docker-mcp" / name).read_bytes())

    def write(schema, args, description="Tool"):
        names = ["a", "b", "c"]
        tools = [{"name": n, "description": description, "arguments": args} for n in names]
        decls = [{"name": n, "inputSchema": schema} for n in names]
        (docker / "tools.json").write_text(json.dumps(tools))
        (src / "mcp_server.py").write_text("TOOLS = " + repr(decls) + "\n")
        rules.validate_docker_mcp_catalog(tmp_path)
    return write


ARG = {"name": "limit", "desc": "Row count", "type": "integer"}


@pytest.mark.parametrize("schema", [
    None, [], {}, {"type":"array","properties":{}}, {"type":"object","properties":None},
    {"type":"object","properties":[]}, {"type":"object","additionalProperties":False},
    {"type":"object","properties":{"limit":{}}},
    {"type":"object","properties":{"limit":{"type":"string"}}},
])
def test_bad_or_inconsistent_argument_types(catalog, schema):
    with pytest.raises(rules.ManifestValidationError):
        catalog(schema, [ARG])


def test_valid_numeric_and_closed_empty_schemas(catalog):
    catalog({"type":"object","properties":{"limit":{"type":"integer"}}}, [ARG])
    catalog({"type":"object","additionalProperties":False}, [])
    with pytest.raises(rules.ManifestValidationError):
        catalog({"type":"object","properties":{}}, [], "  ")


def test_registry_marker_must_be_complete_and_unique():
    marker = "mcp-name: io.github.Quorum-Proof/quorumproof-verify"
    rules._check_readme_marker(marker)
    for text in (marker + "-dev", marker + "/alt", marker + "\n" + marker, "other-" + marker):
        with pytest.raises(rules.ManifestValidationError):
            rules._check_readme_marker(text)


def test_local_verifier_only_advertises_stdio_packages():
    data = json.loads((ROOT / "server.json").read_text())
    assert "remotes" not in data
    assert data["packages"] and all(p["transport"]["type"] == "stdio" for p in data["packages"])
