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
    for step, operation in ((publish[-3], "validate"), (publish[-1], "publish")):
        assert step["env"]["VALIDATED_DIGEST"] == "${{ needs.validate.outputs.manifest_digest }}"
        script = step["run"].strip().splitlines()
        command = f"./mcp-publisher {operation} validated-manifest/server.json"
        assert script.count(command) == 1
        index = script.index(command)
        assert index > 0 and script[index - 1].endswith("validated-manifest/server.json | sha256sum -c -")
        if operation == "validate":
            assert index == len(script) - 1
        else:
            assert 'before="$(read_version)"' in script[:index]
            assert 'after="$(read_version)"' in [line.strip() for line in script[index + 1:]]


@pytest.mark.parametrize("replacement", [
    "cancel-in-progress: true", "cancel-in-progress: 0",
    "cancel-in-progress: false\n      additional: value",
])
def test_publish_serializes_workflow_runs_for_same_ref(validator, tmp_path, replacement):
    text = WORKFLOW.read_text(encoding="utf-8")
    reject(validator, tmp_path, text.replace("cancel-in-progress: false", replacement, 1), "publish concurrency")
    reject(validator, tmp_path, text.replace("qp-mcp-publish-${{ github.ref }}", "all-releases", 1),
           "publish concurrency")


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


@pytest.mark.parametrize("prefix", [
    "true &&", "true ||", "true |", "prepare() {", "prepare ()", "function prepare {",
    "printf data > server.json", "printf data > 'validated-manifest/server.json'",
    "printf data > './validated-manifest/server.json'", 'name=server.json; printf data > "$name"',
])
def test_validation_rejects_unreviewed_shell_text(validator, tmp_path, prefix):
    text = WORKFLOW.read_text(encoding="utf-8")
    marker = "          python3 -I scripts/validate_mcp_manifests.py"
    reject(validator, tmp_path, text.replace(marker, "          " + prefix + "\n" + marker, 1),
           "local manifest validation")


def test_only_reviewed_argument_boundaries_are_accepted(validator, tmp_path):
    text = WORKFLOW.read_text(encoding="utf-8")
    command = "python3 -I scripts/validate_mcp_manifests.py"
    # The YAML parser discards block indentation. Even semantically equivalent
    # rewrites of approved Bash code require a new review.
    continuation = chr(92) + "\n          "
    for alternate in (command.replace("python3", "pyt" + continuation + "hon3"),
                      command.replace(" -I", " " + continuation + "-I"),
                      command.replace(" -I", continuation + "-I")):
        reject(validator, tmp_path, text.replace(command, alternate, 1), "local manifest validation")


@pytest.mark.parametrize("replacement", [
    "true;# cosign verify-blob", "cat <<END\n          END\n          cosign verify-blob",
    '(echo "${x}")\n          cosign verify-blob', 'echo "line\n          two"\n          cosign verify-blob',
    'set -- -e\n          cosign verify-blob', 'builtin set +e\n          cosign verify-blob',
    'tar xf "${archive}"\n          cosign verify-blob',
    'tar xzf "${archive}"\n          cosign verify-blob',
    'true; MCP_PUBLISHER_VERSION=v0.0.1\n          cosign verify-blob',
    'touch mcp-publisher\n          cosign verify-blob',
])
@pytest.mark.parametrize("job", ["validate", "publish"])
def test_verification_uses_complete_reviewed_program(validator, tmp_path, replacement, job):
    text = WORKFLOW.read_text(encoding="utf-8")
    start = text.index(f"  {job}:\n")
    reject(validator, tmp_path, text[:start] + text[start:].replace("cosign verify-blob", replacement, 1),
           "cosign verification and extraction")


@pytest.mark.parametrize("operand", ["'${archive}'", '" ${archive}"', '"${archive} "'])
def test_each_archive_operand_requires_exact_expansion(validator, tmp_path, operand):
    text = WORKFLOW.read_text(encoding="utf-8")
    token = '"${archive}"'
    for start in ("printf '%s  %s", "--certificate-oidc-issuer", "tar -xzf"):
        i = text.index(token, text.index(start))
        reject(validator, tmp_path, text[:i] + operand + text[i+len(token):], "cosign verification")


@pytest.mark.parametrize("extra", ["container: python", "services: {}", "runs-on: self-hosted"])
@pytest.mark.parametrize("name", ["validate", "release-check", "publish"])
def test_hosted_job_contract(validator, tmp_path, extra, name):
    text = WORKFLOW.read_text(encoding="utf-8")
    i = text.index("    runs-on: ubuntu-latest", text.index(f"  {name}:\n"))
    insert = "    " + extra + "\n"
    if extra.startswith("runs-on"):
        text = text[:i] + text[i+len("    runs-on: ubuntu-latest\n"):]
    reject(validator, tmp_path, text[:i] + insert + text[i:], "hosted runner")


def test_release_trigger_and_each_required_setup_step(validator, tmp_path):
    text = WORKFLOW.read_text(encoding="utf-8")
    reject(validator, tmp_path, text.replace("  push:\n", "  push:\n    branches-ignore: [main]\n"), "on.push")
    for start in ("Checkout repository", "Set up Python"):
        left = text.index("      - name: " + start)
        right = text.index("      - name:", left + 1)
        reject(validator, tmp_path, text[:left] + text[right:], "must be unconditional|distinct ordered steps")
    start = text.index("        run: |", text.index("      - name: Download and verify mcp-publisher"))
    end = text.index("      - name:", start)
    reject(validator, tmp_path, text[:start] + text[end:], "nonempty run script")


def test_condition_cannot_exclude_a_version_or_infer_status_from_literal(validator):
    gate = "startsWith(github.ref, 'refs/tags/v') && (github.event_name == 'push' || " \
           "(github.event_name == 'workflow_dispatch' && inputs.dry_run == 'false'))"
    validator._validate_publish_if_expression(gate, WORKFLOW)
    validator._validate_publish_if_expression("success() && (" + gate + ")", WORKFLOW)
    for extra in ("github.ref != 'refs/tags/v38.4.5'", "github.ref_name != 'v9.5.3'",
                  "!startsWith(github.ref_name, 'v100')", "github.ref_name != 'success('"):
        with pytest.raises(validator.ManifestValidationError, match="unsupported predicate"):
            validator._validate_publish_if_expression(gate + " && " + extra, WORKFLOW)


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
           "download-artifact inputs")


@pytest.mark.parametrize("start,end", [
    ("      - name: Download and verify mcp-publisher", "      - name: Validate server.json with mcp-publisher"),
    ("      - name: Validate server.json with mcp-publisher", "      - name: Upload validated server.json"),
])
def test_each_invocation_requires_its_own_prerequisites(validator, tmp_path, start, end):
    text = WORKFLOW.read_text(encoding="utf-8")
    first = text.index("      - name: Install Cosign")
    duplicate = text[text.index(start):text.index(end)]
    reject(validator, tmp_path, text[:first] + duplicate + text[first:], "distinct ordered steps")


def test_even_pinned_steps_must_be_reviewed_in_their_expected_place(validator, tmp_path):
    text = WORKFLOW.read_text(encoding="utf-8")
    setup = text[text.index("      - name: Set up Python"):text.index("      - name: Sync server.json")]
    pos = text.index("      - name: Upload validated server.json")
    reject(validator, tmp_path, text[:pos] + setup + text[pos:], "distinct ordered steps")
    reject(validator, tmp_path, text.replace("persist-credentials: false", "persist-credentials: true", 1),
           "checkout")
    reject(validator, tmp_path, text.replace("          if-no-files-found: error",
            "          if-no-files-found: error\n          overwrite: true", 1), "upload-artifact inputs")


def test_digest_survives_both_validators(validator, tmp_path):
    text = WORKFLOW.read_text(encoding="utf-8")
    steps = validator.parse_yaml_safe(text)["jobs"]["validate"]["steps"]
    local, publisher = steps[3], steps[6]
    assert publisher["env"] == {"LOCAL_DIGEST": "${{ steps.local_manifest.outputs.digest }}"}
    assert local["id"] == "local_manifest" and publisher["id"] == "validated"
    assert local["run"].index("digest=") < local["run"].index("python3 -I") < local["run"].index("sha256sum -c -")
    pre, check, post = publisher["run"].split("sha256sum -c -")
    assert "LOCAL_DIGEST" in pre and "LOCAL_DIGEST" in post
    assert check.strip().startswith("./mcp-publisher validate server.json")
    assert publisher["run"].count('printf \'%s  %s\\n\' "$LOCAL_DIGEST" server.json') == 2
    for old, new in (("steps.local_manifest.outputs.digest", "steps.other.outputs.digest"),
                     ("sha256sum -c -", "true"), ("./mcp-publisher validate server.json",
                      "./mcp-publisher validate server.json\n          echo other > server.json")):
        reject(validator, tmp_path, text.replace(old, new, 1))


def test_release_gate_models_actions_case_insensitive_tag_prefix(validator, monkeypatch):
    gate = "startsWith(github.ref, 'refs/tags/v') && github.event_name == 'push' || " \
           "startsWith(github.ref, 'refs/tags/v') && github.event_name == 'workflow_dispatch' && inputs.dry_run == 'false'"
    evaluate = validator._eval_gha_publish_ast
    observed = {}

    def observe(node, env):
        result = evaluate(node, env)
        if node[0] == "OR":
            observed[env["github.ref"], env["github.event_name"], env["inputs.dry_run"]] = result
        return result

    monkeypatch.setattr(validator, "_eval_gha_publish_ast", observe)
    validator._validate_publish_if_expression(gate, WORKFLOW)
    for ref in ("refs/tags/v1", "refs/tags/V1", "refs/TaGs/V1"):
        assert observed[ref, "push", ""]
        assert observed[ref, "workflow_dispatch", "false"]
        assert not observed[ref, "workflow_dispatch", "true"]
    assert not observed["refs/heads/V1", "push", ""]


@pytest.mark.parametrize("bad", ["[not, text]", "{label: text}", "null", "false"])
@pytest.mark.parametrize("marker, reason", [
    ("name: Publish to Official MCP Registry", "workflow name"),
    ("        description: ", "dry_run description"),
    ("      - name: Checkout repository", "validate step"),
    ("      - name: Run local manifest validation", "validate step"),
    ("      - name: Require a protected release tag", "release-check step"),
    ("      - name: Download validated server.json", "publish step"),
    ("      - name: Authenticate via GitHub", "publish step"),
])
def test_release_metadata_requires_strings(validator, tmp_path, bad, marker, reason):
    text = WORKFLOW.read_text(encoding="utf-8")
    start = text.index(": ", text.index(marker)) + 2
    end = text.index("\n", start)
    reject(validator, tmp_path, text[:start] + bad + text[end:], reason)


def test_dispatch_description_can_be_omitted(validator, tmp_path):
    text = WORKFLOW.read_text(encoding="utf-8")
    description = next(line for line in text.splitlines(keepends=True) if line.startswith("        description:"))
    target = tmp_path / "workflow.yml"
    target.write_text(text.replace(description, "", 1), encoding="utf-8")
    validator.validate_oidc_workflow(target)
