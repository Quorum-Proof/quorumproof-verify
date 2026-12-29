"""Offline policy fixtures. No workflow, action, or shell text is executed."""

import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/publish-mcp-registry.yml"


@pytest.fixture(scope="module")
def validator():
    spec = importlib.util.spec_from_file_location("workflow_validator", ROOT / "scripts/validate_mcp_manifests.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    try:
        spec.loader.exec_module(module)
        yield module
    finally:
        sys.modules.pop(spec.name)


def reject(validator, tmp_path, text, reason=None):
    target = tmp_path / "workflow.yml"
    assert text != WORKFLOW.read_text(encoding="utf-8")
    target.write_text(text, encoding="utf-8")
    with pytest.raises(validator.ManifestValidationError, match=reason):
        validator.validate_oidc_workflow(target)


def test_reviewed_release_has_both_digest_checks_and_no_overrides(validator):
    validator.validate_oidc_workflow(WORKFLOW)
    doc = validator.parse_yaml_safe(WORKFLOW.read_text(encoding="utf-8"))
    publish = doc["jobs"]["publish"]["steps"]
    for step in (publish[-3], publish[-1]):
        assert step["env"]["VALIDATED_DIGEST"] == "${{ needs.validate.outputs.manifest_digest }}"
        script = step["run"].strip().splitlines()
        assert script[-2].endswith("validated-manifest/server.json | sha256sum -c -")
        assert script[-1].startswith("./mcp-publisher ")


@pytest.mark.parametrize("prefix, indent", [
    ("permissions:\n", ""),
    ("  validate:\n", "    "),
    ("  publish:\n", "    "),
])
def test_inherited_workflow_settings_must_be_reviewed(validator, tmp_path, prefix, indent):
    text = WORKFLOW.read_text(encoding="utf-8")
    mark = text.index(prefix)
    insert_at = mark + len(prefix) if indent else mark
    defaults = f"{indent}defaults:\n{indent}  run:\n{indent}    working-directory: fixture\n"
    reject(validator, tmp_path, text[:insert_at] + defaults + text[insert_at:], "working-directory")
    if indent:
        pos = text.index("    env:\n", mark) + len("    env:\n")
        extra = "      PATH: fixture\n"
    else:
        pos, extra = mark, "env:\n  PATH: fixture\n"
    reject(validator, tmp_path, text[:pos] + extra + text[pos:], "environment")


@pytest.mark.parametrize("option", ["working-directory: fixture", "env:\n          BASH_ENV: fixture"])
@pytest.mark.parametrize("job", ["validate", "publish"])
def test_verification_step_must_use_workspace_and_reviewed_environment(validator, tmp_path, option, job):
    text = WORKFLOW.read_text(encoding="utf-8")
    start = text.index(f"  {job}:\n")
    pos = text.index("        run: |", text.index("      - name: Download and verify mcp-publisher", start))
    reject(validator, tmp_path, text[:pos] + f"        {option}\n" + text[pos:], "working-directory|environment")


@pytest.mark.parametrize("operator", ["&&", "||", "|"])
def test_unfinished_shell_lists_are_not_unconditional(validator, operator):
    with pytest.raises(validator.ManifestValidationError, match="multiline shell operator"):
        validator._parse_shell_statements(
            f"true {operator}\npython3 -I scripts/validate_mcp_manifests.py\n", "fixture"
        )


@pytest.mark.parametrize("declaration", ["prepare() {", "prepare ()", "function prepare {"])
def test_named_shell_functions_are_unsupported(validator, declaration):
    with pytest.raises(validator.ManifestValidationError, match="shell function"):
        validator._parse_shell_statements(
            f"{declaration}\npython3 -I scripts/validate_mcp_manifests.py\n}}", "fixture"
        )


def test_continuations_preserve_only_explicit_argument_separators(validator):
    command = "python3 -I scripts/validate_mcp_manifests.py"
    continuation = chr(92) + "\n"
    for text in (command.replace("python3", "pyt" + continuation + "hon3"),
                 command.replace(" -I", " " + continuation + "-I")):
        statements, executable = validator._parse_shell_statements(text, "fixture")
        assert executable == command
        assert validator._is_local_validator_cmd(statements[0])
    statements, _ = validator._parse_shell_statements(command.replace(" -I", continuation + "-I"), "fixture")
    assert not validator._is_local_validator_cmd(statements[0])


@pytest.mark.parametrize("destination", ["server.json", "validated-manifest/server.json", "./validated-manifest/server.json"])
def test_directory_qualified_manifest_writes_are_recognized(validator, destination):
    assert validator._step_mutates_server_json({"run": f"printf data > '{destination}'"})


@pytest.mark.parametrize("value", ["", "on: null\n", "on: {}\n"])
def test_missing_workflow_trigger_is_rejected(validator, tmp_path, value):
    text = WORKFLOW.read_text(encoding="utf-8")
    reject(validator, tmp_path, text[:text.index("\non:\n")] + "\n" + value + text[text.index("\npermissions:"):],
           "triggers must be a mapping")


@pytest.mark.parametrize("input_name", ["run-id", "repository", "github-token", "artifact-ids", "pattern", "merge-multiple"])
def test_download_requires_current_run_and_single_named_manifest(validator, tmp_path, input_name):
    text = WORKFLOW.read_text(encoding="utf-8")
    marker = "          path: validated-manifest\n"
    reject(validator, tmp_path, text.replace(marker, marker + f"          {input_name}: fixture\n", 1),
           "current run")


@pytest.mark.parametrize("start,end", [
    ("      - name: Download and verify mcp-publisher", "      - name: Validate server.json with mcp-publisher"),
    ("      - name: Validate server.json with mcp-publisher", "      - name: Upload validated server.json"),
])
def test_each_invocation_requires_its_own_prerequisites(validator, tmp_path, start, end):
    text = WORKFLOW.read_text(encoding="utf-8")
    first = text.index("      - name: Install Cosign")
    duplicate = text[text.index(start):text.index(end)]
    reject(validator, tmp_path, text[:first] + duplicate + text[first:], "after install|after extraction")


def test_even_pinned_steps_must_be_reviewed_in_their_expected_place(validator, tmp_path):
    text = WORKFLOW.read_text(encoding="utf-8")
    setup = text[text.index("      - name: Set up Python"):text.index("      - name: Sync server.json")]
    pos = text.index("      - name: Upload validated server.json")
    reject(validator, tmp_path, text[:pos] + setup + text[pos:], "setup-python")
    reject(validator, tmp_path, text.replace("persist-credentials: false", "persist-credentials: true", 1),
           "checkout")
    reject(validator, tmp_path, text.replace("          if-no-files-found: error",
            "          if-no-files-found: error\n          overwrite: true", 1), "upload-artifact inputs")
