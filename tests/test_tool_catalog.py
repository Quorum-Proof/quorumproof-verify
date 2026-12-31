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


HANDLER = '\ndef handle_message(msg):\n    method = msg.get("method")\n    req_id = msg.get("id")\n    if method == "tools/list":\n        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}\n'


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
    src.write_text("T = {'name':'demo'}\nTOOLS = [T]\n" + extra + HANDLER)
    with pytest.raises(rules.ManifestValidationError):
        rules._extract_mcp_server_tools_static(src)


def test_dynamic_replacement_does_not_reuse_the_previous_value(tmp_path):
    src = tmp_path / "module.py"
    src.write_text("T = {'name':'demo'}\nT = build()\nTOOLS = [T]\n")
    with pytest.raises(rules.ManifestValidationError):
        rules._extract_mcp_server_tools_static(src)


@pytest.fixture
def catalog(tmp_path, monkeypatch):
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
        (src / "mcp_server.py").write_text("TOOLS = " + repr(decls) + HANDLER)
        commit = rules.validate_docker_server_yaml(docker / "server.yaml")
        monkeypatch.setitem(rules._REVIEWED_TOOL_SCHEMAS, commit, rules._schema_digest(decls))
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


@pytest.mark.parametrize("handler", [
    "",
    HANDLER.replace("handle_message(msg)", "handle_message(msg, TOOLS)"),
    HANDLER.replace("handle_message(msg)", "different(msg)"),
    HANDLER.replace('"tools": TOOLS', '"tools": []'),
    HANDLER + HANDLER,
    HANDLER.replace('    if method ==', '    if method == "tools/list":\n        return {}\n    if method =='),
])
def test_requires_unambiguous_module_catalog_response(tmp_path, handler):
    module = tmp_path / "server.py"
    module.write_text("TOOLS = [{'name': 'fixture'}]\n" + handler, encoding="utf-8")
    with pytest.raises(rules.ManifestValidationError):
        rules._extract_mcp_server_tools_static(module)


def test_catalog_binding_checks_reviewed_schema_even_when_directory_agrees(catalog, tmp_path):
    catalog({"type": "object", "properties": {"limit": {"type": "integer"}}}, [ARG])
    # Both local files agree with one another, but no longer match the reviewed revision.
    for path in ("src/quorumproof_verify/mcp_server.py", "deploy/docker-mcp/tools.json"):
        p = tmp_path / path
        p.write_text(p.read_text().replace("integer", "string"))
    with pytest.raises(rules.ManifestValidationError, match="reviewed source.commit"):
        rules.validate_docker_mcp_catalog(tmp_path)


@pytest.mark.parametrize("old,new", [
    ("    value: ${{ steps.verify.outputs.verdict }}", "    value: ''"),
    ("    value: ${{ steps.verify.outputs.verdict }}", "    value: ${{ steps.install.outputs.verdict }}"),
    ("    value: ${{ steps.verify.outputs.verdict }}", "    value: ${{ steps.verify.outputs.exit_code }}"),
    ("    value: ${{ steps.verify.outputs.verdict }}", ""),
    ("      id: verify", "      id: other"),
    ("      id: install", "      id: verify"),
])
def test_action_outputs_have_a_real_source(tmp_path, old, new):
    original = (ROOT / "action.yml").read_text(encoding="utf-8")
    assert original.count(old) == 1
    p = tmp_path / "action.yml"
    p.write_text(original.replace(old, new), encoding="utf-8")
    with pytest.raises(rules.ManifestValidationError, match="output|verify step"):
        rules.validate_action_yml(p)
