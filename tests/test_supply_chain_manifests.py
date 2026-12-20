"""Validate Official MCP Registry, Docker MCP Catalog, and Vanta schema manifests."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load_validator():
    spec = importlib.util.spec_from_file_location(
        "validate_mcp_manifests", ROOT / "scripts" / "validate_mcp_manifests.py"
    )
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
            [sys.executable, *opt_flags, "-c", code, str(ROOT / "scripts" / "validate_mcp_manifests.py"), str(bad_server)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode != 0, f"Expected nonzero exit with flags {opt_flags}, got 0"
        assert "ManifestValidationError" in proc.stderr


def test_oidc_workflow_validator_catches_comments_flow_uses_and_oidc_leaks(tmp_path: Path) -> None:
    # Regression test (Findings 1, 2, 19): structural YAML parsing rejects comments,
    # workflow-wide OIDC, flow-style unpinned actions, broad regexes, and step ordering violations.
    mod = _load_validator()
    good_text = (ROOT / ".github" / "workflows" / "publish-mcp-registry.yml").read_text(encoding="utf-8")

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

    # 3. Flow-style unpinned action reference caught by YAML parser
    wf_flow_uses = tmp_path / "wf_flow_uses.yml"
    wf_flow_uses.write_text(
        good_text.replace(
            "uses: sigstore/cosign-installer@6f9f17788090df1f26f669e9d70d6ae9567deba6 # v4.1.2",
            "\"uses\": \"sigstore/cosign-installer@v4\"",
            1,
        ),
        encoding="utf-8",
    )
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
    with pytest.raises(mod.ManifestValidationError, match="certificate-identity-regexp"):
        mod.validate_oidc_workflow(wf_broad_cert)


def test_docker_catalog_validator_catches_comments_overlong_commit_and_unpinned_stages(tmp_path: Path) -> None:
    # Regression test (Findings 4 & 20)
    mod = _load_validator()
    good_yaml = (ROOT / "deploy" / "docker-mcp" / "server.yaml").read_text(encoding="utf-8")
    good_df = (ROOT / "deploy" / "docker-mcp" / "Dockerfile").read_text(encoding="utf-8")

    # 1. Commented disableNetwork rejected
    bad_net = tmp_path / "bad_net.yaml"
    bad_net.write_text(good_yaml.replace("disableNetwork: true", "# disableNetwork: true\n  user: root"), encoding="utf-8")
    with pytest.raises(mod.ManifestValidationError, match="disableNetwork"):
        mod.validate_docker_server_yaml(bad_net)

    # 2. 41-char commit rejected (no prefix match bypass)
    bad_commit = tmp_path / "bad_commit.yaml"
    bad_commit.write_text(
        good_yaml.replace("commit: b72209bbf934eb25308000aa7ee25ca2d9f0ba11", "commit: b72209bbf934eb25308000aa7ee25ca2d9f0ba11a"),
        encoding="utf-8",
    )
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
