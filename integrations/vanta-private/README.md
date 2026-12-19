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
  --release-ref rel-2026-12-19 \
  --dry-run
```

### 2. Live Sync via Vanta Private Integration

Create a Private Integration in Vanta Developer Console, register the schema in `custom_resource_schema.json`, create Custom Tests mapped to `PCAOB AS 2201 / SOX 404 ITGC` and `SOC 2 CC8.1`, and export your credentials as environment variables:

```bash
export VANTA_CLIENT_ID="..."
export VANTA_CLIENT_SECRET="..."
export VANTA_CUSTOM_RESOURCE_ID="..."

python3 integrations/vanta-private/vanta_qpb_adapter.py \
  --bundle ./release-evidence \
  --pubkey ./trusted-ed25519.pem \
  --release-ref "${GITHUB_SHA}" \
  --live
```

## Run Unit Tests

```bash
pytest -v tests/test_vanta_adapter.py
```
