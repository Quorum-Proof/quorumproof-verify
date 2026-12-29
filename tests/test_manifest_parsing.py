"""Offline regressions for registry documents and release conditions."""
from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
PATH = ROOT / "scripts/validate_mcp_manifests.py"
spec = importlib.util.spec_from_file_location("_manifest_parser", PATH)
assert spec is not None and spec.loader is not None
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)
ERROR = mod.ManifestValidationError


def test_quotes_start_at_yaml_value_boundaries_only():
    doc = mod.parse_yaml_safe(
        "steps: [Sam's build, Pat's build, 'it''s #1', \"ready, now\",] # note\n"
        "Sam's plan: {first: Pat's plan, second: [yes, no],} # done\n"
        "name: Sam's build # description\n"
        "quoted: {\"key\":\"#literal, ]\", next: 'A,B'}\n"
    )
    assert doc == {
        "steps": ["Sam's build", "Pat's build", "it's #1", "ready, now"],
        "Sam's plan": {"first": "Pat's plan", "second": ["yes", "no"]},
        "name": "Sam's build",
        "quoted": {"key": "#literal, ]", "next": "A,B"},
    }


@pytest.mark.parametrize("value", [
    "[,a]", "[a,,b]", "[a,  ,]", "[,]", "{,a: 1}", "{a: 1,, b: 2}", "{a: 1, ,}", "{,}",
    "'open", '"open', "'", '"', "'incorrect'quote'", "'end' trailing", '"end" trailing', r'"bad\q"',
])
def test_malformed_flow_and_quoted_yaml_values(value):
    with pytest.raises(ERROR):
        mod.parse_yaml_safe("entry: " + value)


@pytest.mark.parametrize("style, end, expected", [
    ("|+", "", "x"), ("|+", "\n", "x\n"), ("|+", "\n\n", "x\n\n"),
    ("|", "", "x"), ("|", "\n", "x\n"), ("|", "\n\n", "x\n"),
    ("|-", "", "x"), ("|-", "\n", "x"), ("|-", "\n\n", "x"),
    ("|+", "\r\n\r\n", "x\n\n"),
])
def test_literal_chomping_keeps_only_physical_line_breaks(style, end, expected):
    assert mod.parse_yaml_safe(f"value: {style}\n  x{end}") == {"value": expected}


def test_literal_chomping_before_sibling_and_empty_blocks():
    assert mod.parse_yaml_safe("a: |+\n  x\n\nb: |\n  y") == {"a": "x\n\n", "b": "y"}
    assert mod.parse_yaml_safe("a: |+\n") == {"a": ""}
    assert mod.parse_yaml_safe("a: |+\n\n") == {"a": "\n"}


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
def test_json_constants_are_rejected(tmp_path, constant):
    doc = tmp_path / "server.json"
    doc.write_text('{"metrics": [' + constant + "]}", encoding="utf-8")
    with pytest.raises(ERROR, match="Invalid JSON constant"):
        mod._load_json(doc)


TAG = "startsWith(github.ref, 'refs/tags/v')"
GATE = TAG + " && (github.event_name == 'push' || (github.event_name == 'workflow_dispatch' && inputs.dry_run == 'false'))"


def test_gate_accepts_both_intended_triggers_for_all_supported_versions():
    mod._validate_publish_if_expression(GATE, PATH)
    for excluded in ("v2.8.4", "v1.2.3-rc.1"):
        with pytest.raises(ERROR, match="blocks valid trigger"):
            mod._validate_publish_if_expression(f"{GATE} && github.ref_name != '{excluded}'", PATH)
    with pytest.raises(ERROR, match="blocks valid trigger"):
        mod._validate_publish_if_expression(GATE + " && github.ref_name == 'v0.1.0'", PATH)


def test_negated_comparisons_require_parentheses():
    for comparison in ("!github.event_name == 'push'", "!'push' != github.event_name"):
        with pytest.raises(ERROR, match="parenthesize"):
            mod._parse_gha_publish_expr(comparison, PATH)
    expr = mod._parse_gha_publish_expr("!(github.event_name == 'push')", PATH)
    assert mod._eval_gha_publish_ast(expr, {"github.event_name": "workflow_dispatch"})
    assert not mod._eval_gha_publish_ast(expr, {"github.event_name": "push"})


def test_boolean_dispatch_comparisons_use_only_event_strings():
    with pytest.raises(ERROR, match="choice input"):
        mod._validate_publish_if_expression(GATE, PATH, dry_run_type="boolean")
    event_gate = GATE.replace("inputs.dry_run", "github.event.inputs.dry_run")
    mod._validate_publish_if_expression(event_gate, PATH, dry_run_type="boolean")


def _remote_doc():
    doc = json.loads((ROOT / "server.json").read_bytes())
    doc["name"] = "io.example/hosted"
    doc["_meta"]["io.modelcontextprotocol.registry/publisher-provided"]["mcpName"] = doc["name"]
    doc["remotes"] = [{"type": "streamable-http", "url": "https://example.com/mcp"}]
    return doc


@pytest.mark.parametrize("kind", [[], {}])
@pytest.mark.parametrize("section", ["packages", "remotes"])
def test_transport_types_must_be_strings(tmp_path, kind, section):
    doc = _remote_doc()
    target = doc["packages"][0]["transport"] if section == "packages" else doc["remotes"][0]
    target["type"] = kind
    path = tmp_path / "server.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(ERROR, match="invalid package transport|invalid remote type"):
        mod.validate_official_server_json(path)


@pytest.mark.parametrize("url", [
    "https://", "https:///mcp", "https://:443", "https://?q=x", "https://host:",
    "https://host:0", "https://host:65536", "https://host:abc", "https://[::1",
    "https://[::1]other", "https://bad..example", "https://not valid", "http://example.com",
])
def test_remote_requires_https_host_and_usable_port(tmp_path, url):
    doc = _remote_doc()
    doc["remotes"][0]["url"] = url
    path = tmp_path / "server.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(ERROR, match="remote url"):
        mod.validate_official_server_json(path)


def test_hosted_endpoints_do_not_belong_on_offline_manifest(tmp_path):
    path = tmp_path / "server.json"
    doc = _remote_doc()
    doc["remotes"].append({"type": "sse", "url": "https://[::1]:8443/mcp"})
    path.write_text(json.dumps(doc), encoding="utf-8")
    mod.validate_official_server_json(path)
    offline = json.loads((ROOT / "server.json").read_bytes())
    mod.validate_official_server_json(ROOT / "server.json")
    offline["remotes"] = doc["remotes"]
    path.write_text(json.dumps(offline), encoding="utf-8")
    with pytest.raises(ERROR, match="offline verifier"):
        mod.validate_official_server_json(path)
