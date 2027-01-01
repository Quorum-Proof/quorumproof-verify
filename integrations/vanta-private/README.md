# Vanta Private Integration `.qpb` Evidence Adapter

Sync offline-verified QuorumProof `.qpb` archives and evidence bundle directories directly into Vanta Custom Resources for continuous PCAOB AS 2201, SOX 404 ITGC, and SOC 2 CC8.1 Custom Tests.

## Why a Vanta Private Integration (Not a Public Listing)?

Vanta's developer platform restricts Custom Resources and Custom Tests to **Private Integrations**. Public Vanta integrations cannot register Custom Resource schemas or push Custom Resource records. Running this zero-dependency Python adapter as a customer Private Integration solves that platform constraint immediately with zero marketplace review delay and zero customer credentials shared with QuorumProof.

## Security and Fail-Closed Guarantees

1. **Offline Cryptographic Check First:** Runs `quorumproof-verify bundle --strict --json --pubkey <pem>` locally before constructing any Vanta payload.
2. **Fail-Closed Tamper Rejection:** Any `DIGEST_MISMATCH`, `CHECK_HASH_MISMATCH`, `ED25519_SIGNATURE_INVALID`, symlink, or zip-slip archive exits `3` and never transmits to Vanta.
3. **Authentic HOLD Preservation:** A valid signed `HOLD_REGRESSION_DETECTED` bundle syncs cleanly with `releaseApproved: false`, `driftChecks > 0`, and `failedRecordIds` populated so Vanta Custom Tests flag the change as non-compliant until fixed.
4. **Zero Third-Party HTTP Dependencies:** Uses Python standard library `urllib.request` only (`client_credentials` OAuth against `https://api.vanta.com/oauth/token` and `PUT https://api.vanta.com/v1/resources/custom-resources/{id}`).

## Quickstart

### 1. Dry-Run Locally (Zero Network Calls, Zero Credentials)

```bash
PYTHONPATH=src python3 integrations/vanta-private/vanta_qpb_adapter.py \
  --bundle tests/fixtures/action/pass_bundle \
  --pubkey tests/fixtures/action/demo-pub.pem \
  --dry-run
```

By default, `releaseRef` and `environment` are derived directly from the verified bundle's authenticated evidence anchors (`release_ref` / validated `source_snapshot_sha256` / `chain_head_sha256` and explicit `environment` / `target_environment` before falling back to `execution_mode`). To bind an external change ticket, Git commit SHA, or deployment environment name, supply a trusted `--release-map <release-map.json>` pinning the bundle's `manifest_sha256` or `chain_head_sha256` alongside `--release-ref` and `--environment`.

### 2. Live Sync via Vanta Private Integration

Create a private integration in the Vanta Developer Console and register the [custom resource schema](custom_resource_schema.json). Configure both recommended tests using **every clause** of each `recommendedVantaCustomTests` entry’s `passCondition` and its complete `scope`. The tests check signed release evidence for PCAOB AS 2201, SOX 404 ITGC and SOC 2 CC8.1. The bundle does not certify framework compliance.

- Require `verdict == 'PASS_READY_FOR_RELEASE'`, `releaseApproved == true` and `signatureVerified == true`.
- Require `totalChecks > 0`, `matchedChecks == totalChecks`, `driftChecks == 0` and `failedRecordIds == []`.
- Require `netDeltaCents == 0`, `absDeltaCents == 0` and `llmCallsInVerdictPath == 0`.
- Bind the nonempty `environment` and `releaseRef` to `expectedProductionEnvironment` and `expectedReleaseRef` from independently trusted deployment metadata. Fail the test whenever either binding is missing, empty or mismatched, including when both sides are empty.

Configure `VANTA_CLIENT_ID`, `VANTA_CLIENT_SECRET` and `VANTA_CUSTOM_RESOURCE_ID` through the deployment’s protected environment. A live submission requires a verified signature. HTTP 202 returns `pending` and exit code 5. Confirm completion in Vanta before recording a sync or retrying the submission.

```bash
python3 integrations/vanta-private/vanta_qpb_adapter.py \
  --bundle ./release-evidence \
  --pubkey ./trusted-ed25519.pem \
  --release-map ./trusted-release-map.json \
  --release-ref "${GITHUB_SHA}" \
  --environment production-release-gate \
  --live
```

## Run Unit Tests

```bash
pytest -v tests/test_vanta_adapter.py
```
