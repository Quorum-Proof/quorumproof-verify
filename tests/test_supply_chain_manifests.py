"""Validate Official MCP Registry, Docker MCP Catalog, and Vanta schema manifests."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_mcp_and_docker_manifests_valid() -> None:
    spec = importlib.util.spec_from_file_location(
        "validate_mcp_manifests", ROOT / "scripts" / "validate_mcp_manifests.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    mod.validate_repo(ROOT)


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
