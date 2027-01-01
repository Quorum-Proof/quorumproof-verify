"""Validate Official MCP Registry, Docker MCP Catalog, and Vanta schema manifests."""

from __future__ import annotations

import copy
import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
VALIDATOR_PATH = ROOT / "scripts" / "validate_mcp_manifests.py"
WORKFLOW_PATH = ROOT / ".github" / "workflows" / "publish-mcp-registry.yml"
SERVER_JSON_PATH = ROOT / "server.json"
DOCKER_DIR = ROOT / "deploy" / "docker-mcp"


def _load_validator():
    spec = importlib.util.spec_from_file_location("validate_mcp_manifests", VALIDATOR_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_mcp_and_docker_manifests_valid() -> None:
    mod = _load_validator()
    mod.validate_repo(ROOT)


def test_validator_rejects_invalid_inputs_with_and_without_python_optimization(tmp_path: Path) -> None:
    # Regression test (Finding 18): checks MUST fail even under `python3 -O` (no asserts).
    bad_server = tmp_path / "bad_server.json"
    bad_server.write_text(json.dumps({"name": "invalid"}), encoding="utf-8")

    code = (
        "import importlib.util, pathlib, sys; "
        "p = pathlib.Path(sys.argv[1]); "
        "spec = importlib.util.spec_from_file_location('v', p); "
        "m = importlib.util.module_from_spec(spec); "
        "sys.modules['v'] = m; spec.loader.exec_module(m); "
        "m.validate_official_server_json(pathlib.Path(sys.argv[2]))"
    )
    for opt_flags in ([], ["-O"], ["-OO"]):
        proc = subprocess.run(
            [sys.executable, "-I", *opt_flags, "-c", code, str(VALIDATOR_PATH), str(bad_server)],
            cwd=str(tmp_path),
            env={k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "TEMP", "TMP") if k in os.environ},
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode != 0, f"Expected nonzero exit with flags {opt_flags}, got 0"
        assert "ManifestValidationError" in proc.stderr


def test_yaml_parser_single_stdlib_parser_block_scalars_and_document_boundaries(tmp_path: Path) -> None:
    mod = _load_validator()

    # 1. Single deterministic stdlib parser: hostile checkout-local `yaml.py` is never imported.
    shadow_dir = tmp_path / "shadow"
    shadow_dir.mkdir()
    (shadow_dir / "yaml.py").write_text("raise RuntimeError('SHADOWED_YAML_IMPORTED')\n", encoding="utf-8")
    env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT", "TEMP", "TMP") if k in os.environ}
    env["PYTHONPATH"] = str(shadow_dir)
    probe = (
        "import importlib.util, pathlib, sys; "
        "spec = importlib.util.spec_from_file_location('v', pathlib.Path(sys.argv[1])); "
        "m = importlib.util.module_from_spec(spec); sys.modules['v'] = m; spec.loader.exec_module(m); "
        "doc = m.parse_yaml_safe('a: 1\\nb: [2, 3]\\n'); "
        "assert doc == {'a': 1, 'b': [2, 3]}; "
        "assert 'yaml' not in sys.modules"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe, str(VALIDATOR_PATH)],
        cwd=str(shadow_dir),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr

    # 2. Block scalar as first key in sequence mapping preserves sibling if, shell, and permissions.
    seq_multiline = """
steps:
  - run: |
      set -euo pipefail
      echo "line 1"
      echo "line 2"
    if: false
    shell: bash
    permissions:
      contents: write
  - name: second
    run: echo ok
"""
    parsed = mod.parse_yaml_safe(seq_multiline)
    assert len(parsed["steps"]) == 2
    first = parsed["steps"][0]
    assert first["run"] == 'set -euo pipefail\necho "line 1"\necho "line 2"\n'
    assert first["if"] is False
    assert first["shell"] == "bash"
    assert first["permissions"] == {"contents": "write"}

    # 3. Single document with optional leading `---` and trailing `...` succeeds.
    assert mod.parse_yaml_safe("---\na: 1\nb: true\n...\n") == {"a": 1, "b": True}

    # 4. Reject multiple documents, trailing content, duplicate keys, tabs, and unsupported syntax.
    for bad_yaml, match in (
        ("a: 1\n---\nb: 2\n", "trailing YAML content or additional document"),
        ("---\n---\na: 1\n", "Multiple YAML documents"),
        ("---\na: 1\n...\nb: 2\n", "trailing YAML content"),
        ("  a: 1\nb: 2\n", "trailing YAML content"),
        ("- one\ntrailing: 2\n", "trailing YAML content"),
        ("a: 1\na: 2\n", "Duplicate YAML mapping key"),
        ('contents: read\n"contents": write\n', "Duplicate YAML mapping key"),
        ("steps:\n  - run: echo 1\n    run: echo 2\n", "Duplicate YAML mapping key"),
        ("step: {uses: a, uses: b}\n", "Duplicate YAML flow mapping key"),
        ("a:\n\tb: 1\n", "Tab indentation"),
        ("a: &anchor 1\nb: *anchor\n", "Unsupported YAML anchor/alias/tag"),
        ("<<: {a: 1}\n", "Unsupported YAML merge key"),
    ):
        with pytest.raises(mod.ManifestValidationError, match=match):
            mod.parse_yaml_safe(bad_yaml)


def test_oidc_workflow_validator_catches_comments_flow_uses_and_oidc_leaks(tmp_path: Path) -> None:
    # Structural YAML parsing rejects comments, workflow-wide OIDC, genuine flow-style
    # unpinned actions, broad regexes, and step ordering violations.
    mod = _load_validator()
    good_text = WORKFLOW_PATH.read_text(encoding="utf-8")

    # 1. Workflow-wide id-token: write rejected
    wf_wide_oidc = tmp_path / "wf_wide_oidc.yml"
    wf_wide_oidc.write_text(
        good_text.replace("permissions:\n  contents: read", "permissions:\n  contents: read\n  id-token: write", 1),
        encoding="utf-8",
    )
    with pytest.raises(mod.ManifestValidationError, match="workflow-wide id-token"):
        mod.validate_oidc_workflow(wf_wide_oidc)

    # 2. Commented-out cosign verify-blob rejected
    wf_comment_cosign = tmp_path / "wf_comment_cosign.yml"
    wf_comment_cosign.write_text(
        good_text.replace("cosign verify-blob \\", "# cosign verify-blob \\"),
        encoding="utf-8",
    )
    with pytest.raises(mod.ManifestValidationError, match="cosign"):
        mod.validate_oidc_workflow(wf_comment_cosign)

    # 3. Genuine brace-delimited flow-style mapping step: pinned passes, unpinned fails.
    block_step = (
        "      - name: Install Cosign for publisher binary verification\n"
        "        uses: sigstore/cosign-installer@6f9f17788090df1f26f669e9d70d6ae9567deba6 # v4.1.2"
    )
    assert block_step in good_text

    flow_pinned = (
        '      - {name: "Install Cosign for publisher binary verification", '
        'uses: "sigstore/cosign-installer@6f9f17788090df1f26f669e9d70d6ae9567deba6"}'
    )
    wf_flow_pinned = tmp_path / "wf_flow_pinned.yml"
    wf_flow_pinned.write_text(good_text.replace(block_step, flow_pinned, 1), encoding="utf-8")
    mod.validate_oidc_workflow(wf_flow_pinned)

    flow_compact_json = (
        '      - {"name":"Install Cosign for publisher binary verification",'
        '"uses":"sigstore/cosign-installer@6f9f17788090df1f26f669e9d70d6ae9567deba6"}'
    )
    wf_flow_compact = tmp_path / "wf_flow_compact.yml"
    wf_flow_compact.write_text(good_text.replace(block_step, flow_compact_json, 1), encoding="utf-8")
    mod.validate_oidc_workflow(wf_flow_compact)

    flow_unpinned = (
        '      - {name: "Install Cosign for publisher binary verification", '
        'uses: "sigstore/cosign-installer@v4"}'
    )
    wf_flow_uses = tmp_path / "wf_flow_uses.yml"
    wf_flow_uses.write_text(good_text.replace(block_step, flow_unpinned, 1), encoding="utf-8")
    with pytest.raises(mod.ManifestValidationError, match="unpinned GitHub Action"):
        mod.validate_oidc_workflow(wf_flow_uses)

    # 4. Broad --certificate-identity-regexp rejected
    wf_broad_cert = tmp_path / "wf_broad_cert.yml"
    wf_broad_cert.write_text(
        good_text.replace(
            '--certificate-identity "https://github.com/modelcontextprotocol/registry/.github/workflows/release.yml@refs/tags/${MCP_PUBLISHER_VERSION}"',
            '--certificate-identity-regexp "https://github.com/modelcontextprotocol/registry/.github/workflows/.*"',
        ),
        encoding="utf-8",
    )
    with pytest.raises(mod.ManifestValidationError, match="cosign verification and extraction"):
        mod.validate_oidc_workflow(wf_broad_cert)


def test_oidc_workflow_publish_if_expression_enforces_logical_gating(tmp_path: Path) -> None:
    mod = _load_validator()
    good_text = WORKFLOW_PATH.read_text(encoding="utf-8")
    orig_if = (
        "    if: ${{ startsWith(github.ref, 'refs/tags/v') && "
        "(github.event_name == 'push' || (github.event_name == 'workflow_dispatch' && inputs.dry_run == 'false')) }}"
    )
    assert orig_if in good_text

    # Equivalent valid expression (without wrapper and reordered) passes.
    valid_alt = (
        "    if: (github.event_name == 'push' || ('false' == inputs.dry_run && github.event_name == 'workflow_dispatch')) "
        "&& startsWith(github.ref, 'refs/tags/v')"
    )
    wf_ok = tmp_path / "wf_if_ok.yml"
    wf_ok.write_text(good_text.replace(orig_if, valid_alt, 1), encoding="utf-8")
    mod.validate_oidc_workflow(wf_ok)

    bad_conditions = [
        # Substring-spoofed OR bypasses: all old substrings present, logically unsafe.
        "    if: ${{ startsWith(github.ref, 'refs/tags/v') || github.event_name == 'push' || inputs.dry_run == 'false' }}",
        "    if: ${{ always() || (startsWith(github.ref, 'refs/tags/v') && github.event_name == 'push' && inputs.dry_run == 'false') }}",
        # Missing workflow_dispatch restriction on dry_run == 'false' permits pull_request.
        "    if: ${{ startsWith(github.ref, 'refs/tags/v') && (github.event_name == 'push' || inputs.dry_run == 'false') }}",
        # Missing dry_run == 'false' permits dry-run workflow_dispatch.
        "    if: ${{ startsWith(github.ref, 'refs/tags/v') && (github.event_name == 'push' || github.event_name == 'workflow_dispatch') }}",
        # Negative check `!= 'true'` permits empty dry_run.
        "    if: ${{ startsWith(github.ref, 'refs/tags/v') && (github.event_name == 'push' || (github.event_name == 'workflow_dispatch' && inputs.dry_run != 'true')) }}",
        # Surrounding text makes a GitHub Actions `if:` unconditionally truthy.
        "    if: x ${{ startsWith(github.ref, 'refs/tags/v') && (github.event_name == 'push' || (github.event_name == 'workflow_dispatch' && inputs.dry_run == 'false')) }}",
        # Missing v-tag prefix allows arbitrary refs.
        "    if: ${{ github.event_name == 'push' || (github.event_name == 'workflow_dispatch' && inputs.dry_run == 'false') }}",
    ]
    for idx, bad_if in enumerate(bad_conditions):
        wf_bad = tmp_path / f"wf_if_bad_{idx}.yml"
        wf_bad.write_text(good_text.replace(orig_if, bad_if, 1), encoding="utf-8")
        with pytest.raises(mod.ManifestValidationError):
            mod.validate_oidc_workflow(wf_bad)


def test_oidc_workflow_job_permissions_and_publish_action_allowlist(tmp_path: Path) -> None:
    mod = _load_validator()
    good_text = WORKFLOW_PATH.read_text(encoding="utf-8")
    val_perm_block = "  validate:\n    runs-on: ubuntu-latest\n    timeout-minutes: 15\n    permissions:\n      contents: read"
    assert val_perm_block in good_text

    # Inherited read-only permissions (omitting job-level permissions on validate) is allowed.
    wf_inherit = tmp_path / "wf_inherit.yml"
    wf_inherit.write_text(
        good_text.replace(
            val_perm_block,
            "  validate:\n    runs-on: ubuntu-latest\n    timeout-minutes: 15",
            1,
        ),
        encoding="utf-8",
    )
    mod.validate_oidc_workflow(wf_inherit)

    # Non-publishing job requesting write permissions or unexpected scopes must be rejected.
    for suffix, perms_yaml, match in (
        ("contents_write", "      contents: write", "read-only"),
        ("packages_write", "      contents: read\n      packages: write", "disallowed permission scopes"),
        ("actions_read", "      contents: read\n      actions: read", "disallowed permission scopes"),
        ("write_all", "write-all", "read-only mapping"),
        ("read_all", "read-all", "read-only mapping"),
    ):
        wf_perm = tmp_path / f"wf_perm_{suffix}.yml"
        replacement = (
            f"  validate:\n    runs-on: ubuntu-latest\n    timeout-minutes: 15\n    permissions: {perms_yaml}"
            if "\n" not in perms_yaml and ":" not in perms_yaml
            else f"  validate:\n    runs-on: ubuntu-latest\n    timeout-minutes: 15\n    permissions:\n{perms_yaml}"
        )
        wf_perm.write_text(good_text.replace(val_perm_block, replacement, 1), encoding="utf-8")
        with pytest.raises(mod.ManifestValidationError, match=match):
            mod.validate_oidc_workflow(wf_perm)

    # Privileged publish job: arbitrary SHA-pinned action repo, unreviewed SHA, and non-canonical case rejected.
    pub_dl = "uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2"
    assert pub_dl in good_text

    wf_extra_action = tmp_path / "wf_extra_action.yml"
    wf_extra_action.write_text(
        good_text.replace(
            pub_dl,
            pub_dl + "\n      - name: Untrusted action\n        uses: evil/exfil-oidc@0123456789abcdef0123456789abcdef01234567",
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(mod.ManifestValidationError, match="not in the approved OIDC publish allowlist"):
        mod.validate_oidc_workflow(wf_extra_action)

    wf_unreviewed_sha = tmp_path / "wf_unreviewed_sha.yml"
    wf_unreviewed_sha.write_text(
        good_text.replace(
            pub_dl,
            "uses: actions/download-artifact@0123456789abcdef0123456789abcdef01234567",
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(mod.ManifestValidationError, match="reviewed commit SHA"):
        mod.validate_oidc_workflow(wf_unreviewed_sha)

    wf_noncanonical = tmp_path / "wf_noncanonical.yml"
    wf_noncanonical.write_text(
        good_text.replace(
            pub_dl,
            "uses: Actions/Download-Artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333",
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(mod.ManifestValidationError, match="approved OIDC publish allowlist"):
        mod.validate_oidc_workflow(wf_noncanonical)


def test_oidc_workflow_pinned_identity_step_policy_and_artifact_binding(tmp_path: Path) -> None:
    mod = _load_validator()
    good_text = WORKFLOW_PATH.read_text(encoding="utf-8")

    # 1. Exact upstream owner/repo identity enforced in BOTH validate and publish jobs.
    good_id = (
        '--certificate-identity "https://github.com/modelcontextprotocol/registry/'
        '.github/workflows/release.yml@refs/tags/${MCP_PUBLISHER_VERSION}"'
    )
    spoofed_id = (
        '--certificate-identity "https://github.com/attacker-org/registry/'
        '.github/workflows/release.yml@refs/tags/${MCP_PUBLISHER_VERSION}"'
    )
    assert good_text.count(good_id) == 2

    # Spoof only in validate (1st occurrence)
    wf_spoof_val = tmp_path / "wf_spoof_val.yml"
    wf_spoof_val.write_text(good_text.replace(good_id, spoofed_id, 1), encoding="utf-8")
    with pytest.raises(mod.ManifestValidationError, match="cosign verification and extraction"):
        mod.validate_oidc_workflow(wf_spoof_val)

    # Spoof only in publish (2nd occurrence)
    parts = good_text.rsplit(good_id, 1)
    wf_spoof_pub = tmp_path / "wf_spoof_pub.yml"
    wf_spoof_pub.write_text(spoofed_id.join(parts), encoding="utf-8")
    with pytest.raises(mod.ManifestValidationError, match="cosign verification and extraction"):
        mod.validate_oidc_workflow(wf_spoof_pub)

    # 2. Mismatched archive between cosign and tar (or archive reassignment) rejected.
    wf_mismatch_tar = tmp_path / "wf_mismatch_tar.yml"
    wf_mismatch_tar.write_text(
        good_text.replace('tar -xzf "${archive}" mcp-publisher', 'tar -xzf "other.tar.gz" mcp-publisher', 1),
        encoding="utf-8",
    )
    with pytest.raises(mod.ManifestValidationError, match="cosign verification and extraction"):
        mod.validate_oidc_workflow(wf_mismatch_tar)

    wf_reassign_archive = tmp_path / "wf_reassign_archive.yml"
    wf_reassign_archive.write_text(
        good_text.replace(
            'tar -xzf "${archive}" mcp-publisher',
            'archive="evil.tar.gz"\n          tar -xzf "${archive}" mcp-publisher',
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(mod.ManifestValidationError, match="cosign verification and extraction"):
        mod.validate_oidc_workflow(wf_reassign_archive)

    # 3. Failure suppression (`|| true`), conditional step skipping, and `continue-on-error: true` rejected.
    wf_or_true = tmp_path / "wf_or_true.yml"
    wf_or_true.write_text(
        good_text.replace(
            '--certificate-oidc-issuer "https://token.actions.githubusercontent.com" \\\n            "${archive}"',
            '--certificate-oidc-issuer "https://token.actions.githubusercontent.com" \\\n            "${archive}" || true',
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(mod.ManifestValidationError, match="cosign verification and extraction"):
        mod.validate_oidc_workflow(wf_or_true)

    wf_skip_validate = tmp_path / "wf_skip_validate.yml"
    wf_skip_validate.write_text(
        good_text.replace(
            "      - name: Run local manifest validation\n        id: local_manifest\n        run: |",
            "      - name: Run local manifest validation\n        id: local_manifest\n        if: false\n        run: |",
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(mod.ManifestValidationError, match="must be unconditional"):
        mod.validate_oidc_workflow(wf_skip_validate)

    # Multiline `run: |` as first key of a step followed by `if: false` MUST be caught (not swallowed!).
    wf_first_key_if = tmp_path / "wf_first_key_if.yml"
    wf_first_key_if.write_text(
        good_text.replace(
            good_text[good_text.index("      - name: Re-validate artifact manifest"):
                      good_text.index("      - name: Authenticate via GitHub Actions")].rstrip(),
            "      - run: |\n"
            "          set -euo pipefail\n"
            "          ./mcp-publisher validate validated-manifest/server.json\n"
            "        if: false",
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(mod.ManifestValidationError, match="must be unconditional"):
        mod.validate_oidc_workflow(wf_first_key_if)

    wf_coe = tmp_path / "wf_coe.yml"
    wf_coe.write_text(
        good_text.replace(
            "      - name: Validate server.json with mcp-publisher\n        id: validated",
            "      - name: Validate server.json with mcp-publisher\n        id: validated\n        continue-on-error: true",
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(mod.ManifestValidationError, match="continue-on-error"):
        mod.validate_oidc_workflow(wf_coe)

    # 4. Artifact name/path binding between validate upload and publish download/publish.
    wf_bad_upload_path = tmp_path / "wf_bad_upload_path.yml"
    wf_bad_upload_path.write_text(
        good_text.replace("path: server.json", "path: untrusted.json", 1),
        encoding="utf-8",
    )
    with pytest.raises(mod.ManifestValidationError, match="upload-artifact inputs"):
        mod.validate_oidc_workflow(wf_bad_upload_path)

    wf_bad_artifact_name = tmp_path / "wf_bad_artifact_name.yml"
    wf_bad_artifact_name.write_text(
        good_text.replace("name: validated-server-json", "name: other-artifact", 1),
        encoding="utf-8",
    )
    with pytest.raises(mod.ManifestValidationError, match="upload-artifact inputs"):
        mod.validate_oidc_workflow(wf_bad_artifact_name)

    wf_bad_pub_target = tmp_path / "wf_bad_pub_target.yml"
    wf_bad_pub_target.write_text(
        good_text.replace(
            "./mcp-publisher publish validated-manifest/server.json",
            "./mcp-publisher publish server.json",
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(mod.ManifestValidationError, match="publication differs"):
        mod.validate_oidc_workflow(wf_bad_pub_target)

    # 5. Rewriting server.json AFTER local manifest validation must fail.
    wf_late_sync = tmp_path / "wf_late_sync.yml"
    local_step = good_text[good_text.index("      - name: Run local manifest validation"):
                           good_text.index("      - name: Install Cosign")]
    sync_marker = "      - name: Sync server.json version from Git tag\n"
    assert local_step in good_text and sync_marker in good_text
    reordered = good_text.replace(local_step, "", 1).replace(sync_marker, local_step + sync_marker, 1)
    wf_late_sync.write_text(reordered, encoding="utf-8")
    with pytest.raises(mod.ManifestValidationError, match="unconditional"):
        mod.validate_oidc_workflow(wf_late_sync)

    # 6. Wrong OIDC issuer, disabling errexit (`set +e`), tar before cosign, and combining publish steps rejected.
    wf_bad_issuer = tmp_path / "wf_bad_issuer.yml"
    wf_bad_issuer.write_text(
        good_text.replace(
            '--certificate-oidc-issuer "https://token.actions.githubusercontent.com"',
            '--certificate-oidc-issuer "https://issuer.attacker.example"',
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(mod.ManifestValidationError, match="cosign verification and extraction"):
        mod.validate_oidc_workflow(wf_bad_issuer)

    wf_set_plus_e = tmp_path / "wf_set_plus_e.yml"
    wf_set_plus_e.write_text(
        good_text.replace("./mcp-publisher validate server.json", "set +e\n          ./mcp-publisher validate server.json", 1),
        encoding="utf-8",
    )
    with pytest.raises(mod.ManifestValidationError, match="publisher validation differs"):
        mod.validate_oidc_workflow(wf_set_plus_e)

    wf_tar_first = tmp_path / "wf_tar_first.yml"
    wf_tar_first.write_text(
        good_text.replace(
            'printf \'%s  %s\\n\' "${expected_sha256}" "${archive}" | sha256sum -c -',
            'tar -xzf "${archive}" mcp-publisher\n          printf \'%s  %s\\n\' "${expected_sha256}" "${archive}" | sha256sum -c -',
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(mod.ManifestValidationError, match="cosign verification and extraction"):
        mod.validate_oidc_workflow(wf_tar_first)

    wf_combined_pub = tmp_path / "wf_combined_pub.yml"
    wf_combined_pub.write_text(
        good_text.replace(
            good_text[good_text.index("      - name: Authenticate via GitHub Actions OIDC"):],
            "      - name: Combined login and publish\n"
            "        run: |\n"
            "          set -euo pipefail\n"
            "          ./mcp-publisher login github-oidc\n"
            "          ./mcp-publisher publish validated-manifest/server.json",
            1,
        ),
        encoding="utf-8",
    )
    with pytest.raises(mod.ManifestValidationError, match="distinct ordered steps"):
        mod.validate_oidc_workflow(wf_combined_pub)


def test_release_manifest_validation_handles_version_rewrites_and_oci_forms(tmp_path: Path) -> None:
    mod = _load_validator()
    base_doc = json.loads(SERVER_JSON_PATH.read_text(encoding="utf-8"))

    # Valid rewritten release manifests (semver, prerelease, registry port, IPv6, digest-pinned).
    for idx, (ver, oci_id) in enumerate(
        [
            ("1.2.3", "ghcr.io/quorum-proof/quorumproof-verify:1.2.3"),
            ("1.2.3-rc.1", "registry.example:5000/team/image:1.2.3-rc.1"),
            ("2.0.0", "[::1]:5000/team/image:2.0.0"),
            ("2.0.0", "ghcr.io/quorum-proof/quorumproof-verify@sha256:" + ("a" * 64)),
            ("2.0.0", "ghcr.io/quorum-proof/quorumproof-verify:2.0.0@sha256:" + ("b" * 64)),
        ]
    ):
        doc = copy.deepcopy(base_doc)
        doc["version"] = ver
        for pkg in doc["packages"]:
            if pkg["registryType"] == "pypi":
                pkg["version"] = ver
            elif pkg["registryType"] == "oci":
                pkg["identifier"] = oci_id
        p = tmp_path / f"server_ok_{idx}.json"
        p.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        mod.validate_official_server_json(p, expect_packages=True)

    # Mismatched PyPI version rejected.
    bad_pypi = copy.deepcopy(base_doc)
    bad_pypi["version"] = "1.2.3"
    bad_pypi["packages"][1]["identifier"] = "ghcr.io/quorum-proof/quorumproof-verify:1.2.3"
    p_pypi = tmp_path / "bad_pypi.json"
    p_pypi.write_text(json.dumps(bad_pypi), encoding="utf-8")
    with pytest.raises(mod.ManifestValidationError, match="pypi package version"):
        mod.validate_official_server_json(p_pypi, expect_packages=True)

    # Mismatched, untagged, stripped-port, and corrupted-digest OCI refs rejected.
    for idx, (oci_id, match) in enumerate(
        [
            ("ghcr.io/quorum-proof/quorumproof-verify:9.9.9", "oci package tag"),
            ("ghcr.io/quorum-proof/quorumproof-verify:latest", "oci package tag"),
            ("registry.example:5000/team/image", "explicit version tag or @sha256 digest"),
            ("registry.example:0.1.0", "missing repository path"),
            ("ghcr.io/quorum-proof/quorumproof-verify@sha256:0.1.0", "invalid OCI sha256 digest"),
        ]
    ):
        doc = copy.deepcopy(base_doc)
        doc["packages"][1]["identifier"] = oci_id
        p = tmp_path / f"server_bad_oci_{idx}.json"
        p.write_text(json.dumps(doc), encoding="utf-8")
        with pytest.raises(mod.ManifestValidationError, match=match):
            mod.validate_official_server_json(p, expect_packages=True)

    # Duplicate JSON keys rejected.
    dup_path = tmp_path / "dup_server.json"
    dup_path.write_text('{"version": "0.1.0", "version": "9.9.9"}', encoding="utf-8")
    with pytest.raises(mod.ManifestValidationError, match="Duplicate JSON object key"):
        mod.validate_official_server_json(dup_path, expect_packages=True)


def test_docker_catalog_validator_uses_static_ast_without_executing_or_caching_checkout(tmp_path: Path) -> None:
    mod = _load_validator()
    good_yaml = (DOCKER_DIR / "server.yaml").read_text(encoding="utf-8")
    good_df = (DOCKER_DIR / "Dockerfile").read_text(encoding="utf-8")

    handler = '\ndef handle_message(msg):\n    method = msg.get("method")\n    req_id = msg.get("id")\n    if method == "tools/list":\n        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}\n'

    def _make_synthetic_repo(name: str, tool_names: list[str]) -> Path:
        repo = tmp_path / name
        (repo / "deploy" / "docker-mcp").mkdir(parents=True)
        (repo / "src" / "quorumproof_verify").mkdir(parents=True)
        (repo / "deploy" / "docker-mcp" / "server.yaml").write_text(good_yaml, encoding="utf-8")
        (repo / "deploy" / "docker-mcp" / "Dockerfile").write_text(good_df, encoding="utf-8")

        tools_json = [
            {
                "name": tn,
                "description": f"Synthetic tool {tn}",
                "arguments": [{"name": "arg1", "type": "string", "desc": "Test argument"}],
            }
            for tn in tool_names
        ]
        (repo / "deploy" / "docker-mcp" / "tools.json").write_text(
            json.dumps(tools_json, indent=2), encoding="utf-8"
        )
        # Include hostile top-level raise to prove validator NEVER imports/executes checkout code.
        mcp_tools = [
            {
                "name": tn,
                "description": f"Synthetic tool {tn}",
                "annotations": "ANNOT_PLACEHOLDER",
                "inputSchema": {"type": "object", "properties": {"arg1": {"type": "string"}}},
            }
            for tn in tool_names
        ]
        mcp_source = (
            f"from pathlib import Path\nPath({str(repo / 'execution-marker')!r}).touch()\n"
            "raise RuntimeError('CHECKOUT_CODE_MUST_NOT_EXECUTE')\n\n"
            "READ_ONLY_ANNOTATIONS = {'readOnlyHint': True}\n"
            "TOOLS = "
            + repr(mcp_tools).replace("'ANNOT_PLACEHOLDER'", "READ_ONLY_ANNOTATIONS")
            + "\n"
        )
        (repo / "src" / "quorumproof_verify" / "mcp_server.py").write_text(mcp_source + handler, encoding="utf-8")
        return repo

    repo_a = _make_synthetic_repo("repo_a", ["tool_a1", "tool_a2", "tool_a3"])
    repo_b = _make_synthetic_repo("repo_b", ["tool_b1", "tool_b2", "tool_b3"])

    orig_sys_path = list(sys.path)
    for fixture in (repo_a, repo_b):
        # These two intentionally different catalogs have independent synthetic
        # approvals. Keep the real, pinned-revision check in the validator.
        source = fixture / "src/quorumproof_verify/mcp_server.py"
        commit = mod.validate_docker_server_yaml(fixture / "deploy/docker-mcp/server.yaml")
        mod._REVIEWED_TOOL_SCHEMAS[commit] = mod._schema_digest(mod._extract_mcp_server_tools_static(source))
        mod.validate_docker_mcp_catalog(fixture)
    assert not (repo_a / "execution-marker").exists()
    assert not (repo_b / "execution-marker").exists()
    assert sys.path == orig_sys_path

    # Prove repo_b is not using stale tools from repo_a: swap tools.json and expect mismatch.
    (repo_b / "deploy" / "docker-mcp" / "tools.json").write_text(
        (repo_a / "deploy" / "docker-mcp" / "tools.json").read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    with pytest.raises(mod.ManifestValidationError, match="tools.json names"):
        mod.validate_docker_mcp_catalog(repo_b)

    # Non-declarative dynamic TOOLS definition must fail closed.
    (repo_a / "src" / "quorumproof_verify" / "mcp_server.py").write_text(
        "TOOLS = build_tools()\n", encoding="utf-8"
    )
    with pytest.raises(mod.ManifestValidationError, match="unsupported non-declarative AST node"):
        mod.validate_docker_mcp_catalog(repo_a)


def test_docker_catalog_validator_catches_comments_overlong_commit_and_unpinned_stages(tmp_path: Path) -> None:
    # Regression tests for server.yaml + Dockerfile hardening (heredocs, Unicode separators, ENV, ENTRYPOINT).
    mod = _load_validator()
    good_yaml = (DOCKER_DIR / "server.yaml").read_text(encoding="utf-8")
    good_df = (DOCKER_DIR / "Dockerfile").read_text(encoding="utf-8")

    # 1. Commented disableNetwork rejected
    bad_net = tmp_path / "bad_net.yaml"
    bad_net.write_text(good_yaml.replace("disableNetwork: true", "# disableNetwork: true\n  user: root"), encoding="utf-8")
    with pytest.raises(mod.ManifestValidationError, match="disableNetwork"):
        mod.validate_docker_server_yaml(bad_net)

    # 2. 41-char commit rejected (no prefix match bypass)
    bad_commit = tmp_path / "bad_commit.yaml"
    overlong, count = re.subn(r"(?m)^([ \t]*commit:[ \t]*[0-9a-f]{40})([ \t]*)$", r"\g<1>a\2", good_yaml)
    assert count == 1
    bad_commit.write_text(overlong, encoding="utf-8")
    with pytest.raises(mod.ManifestValidationError, match="40-char"):
        mod.validate_docker_server_yaml(bad_commit)

    # 3. Unconditional volume with optional empty-default param rejected
    bad_vol = tmp_path / "bad_vol.yaml"
    bad_vol.write_text(
        good_yaml.replace(
            "run:\n  disableNetwork: true",
            'run:\n  disableNetwork: true\n  volumes:\n    - "{{quorumproof-verify.evidence_dir}}:/workspace/evidence:ro"',
        )
        + '\n  parameters:\n    type: object\n    properties:\n      evidence_dir:\n        type: string\n        default: ""\n',
        encoding="utf-8",
    )
    with pytest.raises(mod.ManifestValidationError, match="required"):
        mod.validate_docker_server_yaml(bad_vol)

    # 4. Dockerfile with unpinned second FROM stage rejected
    bad_df_stage = tmp_path / "Dockerfile.unpinned"
    bad_df_stage.write_text(good_df.replace("FROM ${PYTHON_BASE} AS runtime", "FROM python:3.12-slim AS runtime"), encoding="utf-8")
    with pytest.raises(mod.ManifestValidationError, match="@sha256"):
        mod.validate_dockerfile_hardening(bad_df_stage)

    # 5. Dockerfile overriding USER back to root after USER 65532:65532 rejected
    bad_df_user = tmp_path / "Dockerfile.root"
    bad_df_user.write_text(good_df + "\nUSER 0:0\n", encoding="utf-8")
    with pytest.raises(mod.ManifestValidationError, match="65532:65532"):
        mod.validate_dockerfile_hardening(bad_df_user)

    # 6. Dockerfile with commented USER 65532:65532 rejected
    bad_df_comment_user = tmp_path / "Dockerfile.commentuser"
    bad_df_comment_user.write_text(good_df.replace("USER 65532:65532", "# USER 65532:65532"), encoding="utf-8")
    with pytest.raises(mod.ManifestValidationError, match="65532:65532"):
        mod.validate_dockerfile_hardening(bad_df_comment_user)

    # 7. Dockerfile heredoc bodies must NOT be parsed as active instructions.
    bad_df_heredoc = tmp_path / "Dockerfile.heredoc_spoof"
    bad_df_heredoc.write_text(
        good_df.replace(
            "USER 65532:65532",
            "RUN <<EOF\nUSER 65532:65532\nEOF",
        ),
        encoding="utf-8",
    )
    with pytest.raises(mod.ManifestValidationError, match="65532:65532"):
        mod.validate_dockerfile_hardening(bad_df_heredoc)

    # Legitimate Dockerfile with heredoc AND real hardening instructions passes.
    good_df_heredoc = tmp_path / "Dockerfile.heredoc_valid"
    good_df_heredoc.write_text(
        good_df.replace(
            "WORKDIR /workspace",
            "RUN <<-EOF\n\tUSER 0:0\n\tEOF\nWORKDIR /workspace",
        ),
        encoding="utf-8",
    )
    mod.validate_dockerfile_hardening(good_df_heredoc)

    # 8. Unicode line separators (U+2028, U+2029, U+0085) must NOT create instruction boundaries.
    for sep_name, sep_char in (("ls", "\u2028"), ("ps", "\u2029"), ("nel", "\u0085")):
        bad_df_uni = tmp_path / f"Dockerfile.unicode_{sep_name}"
        bad_df_uni.write_text(
            good_df.replace("USER 65532:65532", f"# hidden{sep_char}USER 65532:65532"),
            encoding="utf-8",
        )
        with pytest.raises(mod.ManifestValidationError, match="65532:65532"):
            mod.validate_dockerfile_hardening(bad_df_uni)

    # 9. Legacy space-separated ENV syntax overrides earlier key=value ENV assignments.
    bad_df_env_space = tmp_path / "Dockerfile.env_space_override"
    bad_df_env_space.write_text(good_df + "\nENV PYTHONDONTWRITEBYTECODE 0\n", encoding="utf-8")
    with pytest.raises(mod.ManifestValidationError, match="PYTHONDONTWRITEBYTECODE=1"):
        mod.validate_dockerfile_hardening(bad_df_env_space)

    good_df_env_space = tmp_path / "Dockerfile.env_space_valid"
    good_df_env_space.write_text(
        good_df.replace("    PYTHONDONTWRITEBYTECODE=1 \\\n", "") + "\nENV PYTHONDONTWRITEBYTECODE 1\n",
        encoding="utf-8",
    )
    mod.validate_dockerfile_hardening(good_df_env_space)

    # 10. ENTRYPOINT must parse exec-form and reject empty arrays / blank commands / invalid JSON.
    for suffix, bad_ep in (
        ("empty_array", "ENTRYPOINT []"),
        ("blank_cmd", 'ENTRYPOINT [""]'),
        ("space_cmd", 'ENTRYPOINT ["   "]'),
        ("non_str", "ENTRYPOINT [123]"),
        ("malformed", 'ENTRYPOINT ["/opt/venv/bin/python"'),
    ):
        bad_df_ep = tmp_path / f"Dockerfile.ep_{suffix}"
        bad_df_ep.write_text(
            good_df.replace(
                'ENTRYPOINT ["/opt/venv/bin/python", "-m", "quorumproof_verify.cli", "mcp"]',
                bad_ep,
            ),
            encoding="utf-8",
        )
        with pytest.raises(mod.ManifestValidationError, match="ENTRYPOINT"):
            mod.validate_dockerfile_hardening(bad_df_ep)

    # Trailing empty ENTRYPOINT [] resets earlier valid ENTRYPOINT and must be rejected.
    bad_df_ep_reset = tmp_path / "Dockerfile.ep_reset"
    bad_df_ep_reset.write_text(good_df + "\nENTRYPOINT []\n", encoding="utf-8")
    with pytest.raises(mod.ManifestValidationError, match="ENTRYPOINT"):
        mod.validate_dockerfile_hardening(bad_df_ep_reset)


def test_vanta_custom_resource_schema_valid() -> None:
    schema_path = ROOT / "integrations" / "vanta-private" / "custom_resource_schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    assert schema["integrationType"] == "private"
    props = schema["customPropertiesSchema"]
    for key in (
        "verdict",
        "releaseApproved",
        "signatureVerified",
        "bundleManifestSha256",
        "chainHeadSha256",
        "failedRecordIds",
        "llmCallsInVerdictPath",
        "pcaobAs2201Compliant",
        "sox404ItgcCompliant",
        "soc2Cc81Compliant",
    ):
        assert key in props


def test_strict_release_gate_inputs(tmp_path: Path) -> None:
    mod = _load_validator()
    assert mod.parse_yaml_safe("---\n...\n") is None
    original = WORKFLOW_PATH.read_bytes().decode()
    path = tmp_path / "release.yml"
    for old, new in [
        ("type: choice", "type: boolean"),
        ("name: Publish", "name: >\n  Publish"),
        ("name: Publish", "name:\rPublish"),
        ("python3 -I scripts/", "true && python3 -I scripts/"),
        ("./mcp-publisher validate server.json", "/other/mcp-publisher validate server.json"),
        ("mcp-publisher validate server.json", "mcp-publisher validate server.json\n          true"),
        ('cd "$work"', 'cd "$RUNNER_TEMP"'),
        ("TAG_CREATED", "OTHER_FIELD"),
    ]:
        assert old in original
        path.write_bytes(original.replace(old, new, 1).encode())
        with pytest.raises(mod.ManifestValidationError):
            mod.validate_oidc_workflow(path)
