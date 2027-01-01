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


@pytest.mark.parametrize("yaml_text", [
    'items: [\n  "first line\n  # second line"\n]\n',
    'items: ["first line\n  # second line"]\n',
    "items: [\n  'first line\n  # second line'\n]\n",
    "items: ['it''s\n  # second line']\n",
    'items: [\n  "escaped\\"\n  # second line"\n]\n',
    'items: [\n  "line-cont\\\n  # second line"\n]\n',
    'items: [\n  "first line\n  second line"\n]\n',
    'step: {\n  run: "echo ok\n  # hidden"\n}\n',
])
def test_multiline_quoted_flow_scalars_are_rejected(yaml_text):
    with pytest.raises(ERROR, match="multiline or unterminated quoted"):
        mod.parse_yaml_safe(yaml_text)


def test_multiline_flow_preserves_quoted_hashes():
    doc = mod.parse_yaml_safe(
        'items: [\n'
        '  "first # literal", # trailing comment\n'
        "  'second # literal', # trailing comment\n"
        "  Sam's build, # apostrophe in plain scalar\n"
        "  {run: 'echo #1'},\n"
        '] # closing comment\n'
    )
    assert doc == {
        "items": [
            "first # literal",
            "second # literal",
            "Sam's build",
            {"run": "echo #1"},
        ]
    }


@pytest.mark.parametrize("count", [30, 300, 3000])
def test_multiline_flow_scans_each_physical_line_once(monkeypatch, count):
    scan = mod._scan_flow_line
    scanned = []

    def observe(line, stack, *, line_no):
        scanned.append((line_no, len(line)))
        return scan(line, stack, line_no=line_no)

    monkeypatch.setattr(mod, "_scan_flow_line", observe)
    lines = ["items: ["] + [f'  "entry-{i}", # line {i}' for i in range(count)] + ["]"]
    parsed = mod.parse_yaml_safe("\n".join(lines) + "\n")
    assert parsed == {"items": [f"entry-{i}" for i in range(count)]}
    assert scanned == [(1, 1)] + [(idx, len(line)) for idx, line in enumerate(lines[1:], 2)]


@pytest.mark.parametrize("text", [
    "{? name: first, name: second}", "{?\tname: first}", "{?: first}",
    "steps: [{? name: first, name: second}]",
])
def test_explicit_flow_keys_are_unsupported(text):
    with pytest.raises(ERROR, match="explicit.*key"):
        mod.parse_yaml_safe(text)


@pytest.mark.parametrize("text", [
    "name: Release: weekly", "name: Release:\tweekly", "name: Release:",
    "desc: {name: Release: weekly}", "- name: Release: weekly",
    "name: @example", "name: %tag", "name: ,value", "name: >broken",
    "name: |broken", "name: ? example", "name: - example",
])
def test_invalid_plain_scalar_syntax_rejected(text):
    with pytest.raises(ERROR):
        mod.parse_yaml_safe(text)


def test_safe_plain_and_quoted_scalars_preserve_punctuation():
    assert mod.parse_yaml_safe(
        'key: {"? name": "Release: weekly", ?name: https://example.com:8443/weekly}\n'
        "opts: [-q, :one, ?two, 'a: b', '@example']\n"
    ) == {
        "key": {"? name": "Release: weekly", "?name": "https://example.com:8443/weekly"},
        "opts": ["-q", ":one", "?two", "a: b", "@example"],
    }


def test_first_key_accepts_indentationless_sequences_without_consuming_siblings():
    text = (
        "- args:\n"
        "  # first group\n"
        "  - value\n"
        "  - nested:\n"
        "    - on\n"
        "    - off\n"
        "    name: child\n"
        "  env:\n"
        "  - another\n"
        "  name: parent\n"
        "- args:\n"
        "  name: empty\n"
    )
    assert mod.parse_yaml_safe(text) == [
        {"args": ["value", {"nested": ["on", "off"], "name": "child"}], "env": ["another"], "name": "parent"},
        {"args": None, "name": "empty"},
    ]


def test_yaml_core_scalar_spellings():
    values = mod.parse_yaml_safe("[true, True, TRUE, false, False, FALSE, null, Null, NULL, ~, TrUe, FALse, nUlL]")
    assert values == [True, True, True, False, False, False, None, None, None, None, "TrUe", "FALse", "nUlL"]


@pytest.mark.parametrize("kind", ["streamable-http", "sse"])
@pytest.mark.parametrize("fields", [{}, {"url": []}, {"url": 5}, {"url": None}, {"url": "https://"}, {"url": "http://host"}])
def test_package_network_transport_requires_usable_url(tmp_path, kind, fields):
    doc = _remote_doc()
    doc["packages"][0]["transport"] = {"type": kind, **fields}
    path = tmp_path / "server.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(ERROR, match="package transport url"):
        mod.validate_official_server_json(path, expect_packages=False)


def test_network_transport_urls_and_local_stdio(tmp_path):
    doc = _remote_doc()
    for pkg, kind in zip(doc["packages"], ("streamable-http", "sse"), strict=True):
        pkg["transport"] = {"type": kind, "url": "https://example.com:8443/mcp"}
    path = tmp_path / "server.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    mod.validate_official_server_json(path)
    mod.validate_official_server_json(ROOT / "server.json")


def test_collect_uses_only_from_jobs_and_steps():
    steps = [
        {"uses": "  actions/checkout@main  ", "with": {"uses": ["ordinary", "input"]}},
        {"run": "echo ok", "env": {"uses": "not-a-reference"}},
    ]
    jobs = {
        "uses": {"uses": "org/repo/.github/workflows/build.yml@main", "with": {"uses": False}},
        "task": {"env": {"uses": None}, "steps": steps},
    }
    assert mod._collect_uses_refs(jobs) == ["org/repo/.github/workflows/build.yml@main", "actions/checkout@main"]
    assert mod._collect_uses_refs(steps) == ["actions/checkout@main"]


@pytest.mark.parametrize("node", [{"job": {"uses": None}}, [{"uses": []}], {"job": {"steps": [{"uses": " "}]}}])
def test_reject_malformed_direct_action_references(node):
    with pytest.raises(ERROR, match="uses value"):
        mod._collect_uses_refs(node)


def test_deep_json_reports_path_in_validation_error(tmp_path, monkeypatch):
    path = tmp_path / "deep.json"
    path.write_text("[[0]]", encoding="utf-8")

    # The C decoder's nesting threshold varies by Python version and platform.
    def depth_exceeded(text, **kwargs):
        assert text == "[[0]]"
        raise RecursionError("decoder nesting limit")

    monkeypatch.setattr(mod.json, "loads", depth_exceeded)
    with pytest.raises(ERROR, match="invalid JSON") as exc:
        mod._load_json(path)
    assert str(path) in str(exc.value)
    assert isinstance(exc.value.__cause__, RecursionError)


@pytest.mark.parametrize("bad_flow", [
    "[run: echo ok]",
    "[first, run: echo ok]",
    '["run": "echo ok"]',
    '["run":"echo ok"]',
    "['run':'echo ok']",
    "[key:]",
    "[: value]",
    "[? key]",
    "[[run: echo ok]]",
    "[{a: 1}: 2]",
    "[[1]: 2]",
    "[Sam's: plan]",
    "{steps: [run: echo ok]}",
])
def test_implicit_mapping_entries_in_flow_sequences_are_rejected(bad_flow):
    with pytest.raises(ERROR, match="implicit mapping entry"):
        mod.parse_yaml_safe(f"entry: {bad_flow}\n")


def test_flow_sequences_still_accept_explicit_mappings_and_non_mapping_colons():
    doc = mod.parse_yaml_safe(
        'items: [{run: "echo ok"}, "run: echo ok", \'a: b\', '
        "https://example.com, ghcr.io/org/img:1.0.0, a:1]\n"
    )
    assert doc == {
        "items": [
            {"run": "echo ok"},
            "run: echo ok",
            "a: b",
            "https://example.com",
            "ghcr.io/org/img:1.0.0",
            "a:1",
        ]
    }


@pytest.mark.parametrize("yaml_text, expected", [
    ("a: |\n  x\n    \n  y\n", {"a": "x\n  \ny\n"}),
    ("a: |\n  x\n  \t\n  y\n", {"a": "x\n\t\ny\n"}),
    ("a: |\n  x\n    \n", {"a": "x\n  \n"}),
    ("a: |-\n  x\n    \n", {"a": "x\n  "}),
    ("a: |+\n  x\n    \n\n", {"a": "x\n  \n\n"}),
    ("a: |\n  x\n  \n", {"a": "x\n"}),
    ("a: |+\n  x\n  \n", {"a": "x\n\n"}),
    ("a: |\n    x\n  \n    y\n", {"a": "x\n\ny\n"}),
    ("a: |2\n    \n  x\n", {"a": "  \nx\n"}),
    ("a: |\n  \t\n  x\n", {"a": "\t\nx\n"}),
    ("a: |\n  \n    x\n", {"a": "\nx\n"}),
    ("steps:\n  - run: |\n      echo a\n        \n      echo b\n    if: true\n",
     {"steps": [{"run": "echo a\n  \necho b\n", "if": True}]}),
])
def test_literal_block_scalars_preserve_whitespace_beyond_block_indent(yaml_text, expected):
    assert mod.parse_yaml_safe(yaml_text) == expected


@pytest.mark.parametrize("bad_yaml", [
    "a: |\n    \n  x\n",
    "a: |\n    x\n  \t\n    y\n",
])
def test_literal_block_scalars_reject_overindented_leading_empty_and_dedented_tabs(bad_yaml):
    with pytest.raises(ERROR):
        mod.parse_yaml_safe(bad_yaml)


def test_offline_manifest_always_requires_valid_packages(tmp_path):
    path = tmp_path / "server.json"
    offline = json.loads((ROOT / "server.json").read_bytes())
    path.write_text(json.dumps(offline), encoding="utf-8")
    mod.validate_official_server_json(path, expect_packages=False)

    offline_no_pkgs = json.loads((ROOT / "server.json").read_bytes())
    offline_no_pkgs.pop("packages")
    path.write_text(json.dumps(offline_no_pkgs), encoding="utf-8")
    with pytest.raises(ERROR, match="expected pypi \\+ oci packages"):
        mod.validate_official_server_json(path, expect_packages=False)

    offline_one_pkg = json.loads((ROOT / "server.json").read_bytes())
    offline_one_pkg["packages"] = [offline_one_pkg["packages"][0]]
    path.write_text(json.dumps(offline_one_pkg), encoding="utf-8")
    with pytest.raises(ERROR, match="expected pypi \\+ oci packages"):
        mod.validate_official_server_json(path, expect_packages=False)


def test_optional_packages_are_validated_when_expect_packages_is_false(tmp_path):
    path = tmp_path / "server.json"

    hosted_no_pkgs = _remote_doc()
    hosted_no_pkgs.pop("packages")
    path.write_text(json.dumps(hosted_no_pkgs), encoding="utf-8")
    mod.validate_official_server_json(path, expect_packages=False)

    hosted_one_valid = _remote_doc()
    hosted_one_valid["packages"] = [hosted_one_valid["packages"][0]]
    path.write_text(json.dumps(hosted_one_valid), encoding="utf-8")
    mod.validate_official_server_json(path, expect_packages=False)

    bad_packages_cases = [
        None,
        "not-a-list",
        [],
        [{"registryType": "npm", "identifier": "pkg", "transport": {"type": "stdio"}}],
        [{"registryType": "pypi", "identifier": "bad name", "version": "0.1.0", "transport": {"type": "stdio"}}],
        [{"registryType": "pypi", "identifier": "valid-pkg", "version": "9.9.9", "transport": {"type": "stdio"}}],
        [{"registryType": "oci", "identifier": "ghcr.io/org/img:latest", "transport": {"type": "stdio"}}],
        [{"registryType": "pypi", "identifier": "valid-pkg", "version": "0.1.0", "transport": {"type": "invalid"}}],
    ]
    for bad_pkgs in bad_packages_cases:
        doc = _remote_doc()
        doc["packages"] = bad_pkgs
        path.write_text(json.dumps(doc), encoding="utf-8")
        with pytest.raises(ERROR):
            mod.validate_official_server_json(path, expect_packages=False)


@pytest.mark.parametrize("repo_url", [
    "https://github.com",
    "https://github.com/",
    "https://github.com/Quorum-Proof",
    "https://github.com/Quorum-Proof/",
    "https://github.com//quorumproof-verify",
    "https://github.com/Quorum-Proof//quorumproof-verify",
    "https://github.com/Quorum-Proof/quorumproof-verify//",
    "https://github.com/Quorum-Proof/quorumproof-verify/tree/main",
    "https://github.com/Quorum-Proof/quorumproof-verify?tab=readme",
    "https://github.com/Quorum-Proof/quorumproof-verify#readme",
    "https://github.com/Quorum-Proof/.",
    "https://github.com/Quorum-Proof/..",
    "https://github.com/Quorum-Proof/.git",
    "https://github.com/-bad-owner/repo",
    "https://github.com/bad-owner-/repo",
    "https://github.com/bad--owner/repo",
    "https://github.com/bad.owner/repo",
    "https://github.com/Quorum-Proof/bad repo",
    "https://user@github.com/Quorum-Proof/quorumproof-verify",
    "https://github.com:443/Quorum-Proof/quorumproof-verify",
    "https://github.com.evil.example/Quorum-Proof/quorumproof-verify",
    "http://github.com/Quorum-Proof/quorumproof-verify",
])
def test_repository_url_requires_valid_github_owner_and_repo(tmp_path, repo_url):
    doc = _remote_doc()
    doc["repository"]["url"] = repo_url
    path = tmp_path / "server.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(ERROR, match="repository\\.url"):
        mod.validate_official_server_json(path)


@pytest.mark.parametrize("repo_url", [
    "https://github.com/Quorum-Proof/quorumproof-verify",
    "https://github.com/Quorum-Proof/quorumproof-verify/",
    "https://github.com/a/my.repo_1-2",
])
def test_repository_url_accepts_valid_github_owner_and_repo(tmp_path, repo_url):
    doc = _remote_doc()
    doc["repository"]["url"] = repo_url
    path = tmp_path / "server.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    mod.validate_official_server_json(path)


@pytest.mark.parametrize("identifier", [
    "",
    "   ",
    "quorumproof verify",
    " quorumproof-verify",
    "quorumproof-verify ",
    "quorumproof-verify\n",
    "-quorumproof",
    "quorumproof-",
    ".quorumproof",
    "quorumproof.",
    "_quorumproof",
    "quorumproof_",
    "quorumproof/verify",
    "quorumproof==0.1.0",
    "quorumproof[cryptography]",
    "quorumproof@1.0",
    "quorumpr\u00f6\u00f6f",
])
def test_pypi_package_identifier_must_match_distribution_name_syntax(tmp_path, identifier):
    doc = _remote_doc()
    doc["packages"][0]["identifier"] = identifier
    path = tmp_path / "server.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(ERROR, match="package identifier"):
        mod.validate_official_server_json(path)


@pytest.mark.parametrize("identifier", ["quorumproof-verify", "a", "Foo_Bar.Baz-1"])
def test_pypi_package_identifier_accepts_valid_distribution_names(tmp_path, identifier):
    doc = _remote_doc()
    doc["packages"][0]["identifier"] = identifier
    path = tmp_path / "server.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    mod.validate_official_server_json(path)
