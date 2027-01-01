# quorumproof-verify

[![Quorum-Proof/quorumproof-verify MCP server](https://glama.ai/mcp/servers/Quorum-Proof/quorumproof-verify/badges/score.svg)](https://glama.ai/mcp/servers/Quorum-Proof/quorumproof-verify)

[![Indexed on TensorBlock MCP Index](https://mcp-index.tensorblock.co/v1/servers/quorumproof-com-docs-390865ea/badge.svg)](https://www.tensorblock.co/mcp/servers/quorumproof-com-docs-390865ea)

[![Listed in ToolIndex](https://toolindex.org/badges/toolindex.svg)](https://toolindex.org/)

Offline, local CLI tools with zero network calls and zero account requirements:

1. **`.NET` (`MidpointRounding.ToEven`) vs SQL Server (`ROUND()`) batch tie-out** for CSV, TSV, JSON, or stdin.
2. **Release artifact `MANIFEST.sha256` generator and offline verifier** for arbitrary folders, using reads that never follow a link (`dir_fd` + `O_NOFOLLOW`, or the Windows equivalent).
3. **QuorumProof evidence bundle verifier** checking `MANIFEST.sha256` file digests, hash-chain continuity, summary parity, and optional Ed25519 signature envelopes.

Core rounding and SHA-256 manifest commands use the Python 3.10+ standard library only (zero required runtime dependencies). Optional Ed25519 manifest signing (`--sign-key`) and verification (`--pubkey`) use the `cryptography` extra.

## Installation

Install from GitHub:

```bash
# Core CLI (stdlib-only Python >= 3.10: rounding tie-out + SHA-256 manifest + unsigned bundle verification)
pip install "git+https://github.com/Quorum-Proof/quorumproof-verify.git"

# Optional Ed25519 signing and signature verification support
pip install "quorumproof-verify[cryptography] @ git+https://github.com/Quorum-Proof/quorumproof-verify.git"
```

On Windows, with Python from [python.org](https://www.python.org/downloads/windows/) and without Git, run this in PowerShell:

```powershell
py -m pip install "quorumproof-verify[cryptography] @ https://github.com/Quorum-Proof/quorumproof-verify/archive/refs/heads/main.zip"
py -m quorumproof_verify.cli bundle .\evidence_bundle --pubkey .\quorumproof-bundle-signing-key.pem --strict
```

## 1. `.NET` vs SQL Server Rounding Batch Tie-Out

`.NET` defaults to banker's rounding (`MidpointRounding.ToEven`, `63.825 -> 63.82`), whereas SQL Server `ROUND(..., 2)` rounds midpoints away from zero (`63.825 -> 63.83`). Use exact decimal arithmetic (never IEEE-754 floats) to audit invoice, payroll, or tax batches in CI:

```bash
# Single pair check (exits 1 when drift != 0.00)
quorumproof-verify rounding --amount 1110.00 --rate 0.0575 --json

# Batch CSV with custom column names, percentage tax rates, and row IDs
quorumproof-verify rounding \
  --csv invoices.csv \
  --id-col invoice_id \
  --amount-col subtotal \
  --rate-col tax_pct \
  --rate-unit percent \
  --only-drift \
  --json

# Read TSV or JSON from stdin
cat batch.tsv | quorumproof-verify rounding --input - --format tsv --json

# Report drift without failing the pipeline step
quorumproof-verify rounding --json-input orders.json --id-col order_id --no-fail-on-drift --json
```

Batch `--json` output includes `rows_checked`, `matching_count`, `drift_count`, `total_exact`, `total_dotnet`, `total_sql_server`, `total_drift` (signed net drift), `abs_total_drift` (sum of `abs(drift)` so offsetting `+0.01` / `-0.01` rows are never hidden), `rows`, and `drift_rows`.

## 2. Offline Release Folder `MANIFEST.sha256` Create & Verify

Hash every regular file in any build or release directory and verify it offline in CI or customer environments:

```bash
# Generate MANIFEST.sha256 in ./dist-release (stdlib-only)
quorumproof-verify manifest create ./dist-release --exclude "*.tmp" --json

# Verify offline and fail if unmanifested files were added
quorumproof-verify manifest verify ./dist-release --exclude "*.tmp" --strict --json
```

`manifest create` leaves out `.git`, `.hg`, `.svn`, `__pycache__`, `.pytest_cache` and `.DS_Store` in the root and says so. With `--strict` or `--fail-on-extra`, `manifest verify` refuses every file that the manifest does not list, there too. Allow such a folder on purpose with `--exclude .git`.

With the optional `[cryptography]` extra installed, you can sign `MANIFEST.sha256` into `MANIFEST.sig.json` with an unencrypted Ed25519 private key PEM and verify with the trusted public key:

```bash
quorumproof-verify manifest create ./dist-release --sign-key release-ed25519.pem --json
quorumproof-verify manifest verify ./dist-release --pubkey release-ed25519.pub.pem --strict --json
```

## 3. QuorumProof Evidence Bundle Verification

```bash
# Offline SHA-256 and hash-chain verification (reports INTEGRITY_OK_UNSIGNED when unsigned)
quorumproof-verify bundle ./evidence-dir --json

# Signed integrity verification (exits 0 when crypto/chain integrity holds). The JSON verdict PASS_READY_FOR_RELEASE is about the evidence.
# It does not allow a release: release_authorized stays false until --release-policy can verify the tripwire anchor.
quorumproof-verify bundle ./evidence-dir --pubkey trusted-ed25519.pub.pem --strict --json

# Dual classical + Category-5 FIPS-205 SLH-DSA witness verification (no OpenSSL needed: the check is part of this package)
quorumproof-verify bundle ./evidence-dir \
  --pubkey trusted-ed25519.pub.pem \
  --slh-dsa-pubkey trusted-slh-dsa.pub.pem \
  --require-slh-dsa \
  --strict --json

# Release policy gate (fails closed with exit 3 until tripwire anchor verification is supported)
quorumproof-verify bundle ./evidence-dir --pubkey trusted-ed25519.pub.pem --release-policy --strict --json
```

## 4. Offline Local MCP Stdio Server

Run a local, zero-egress Model Context Protocol (MCP) server over stdio with zero third-party dependencies:

```bash
quorumproof-verify mcp
# or via Docker:
docker build -t quorumproof-verify-mcp .
docker run -i --rm quorumproof-verify-mcp
```

Exposed offline tools (all marked `readOnlyHint: true`, `openWorldHint: false`):
- `compare_rounding`: Exact decimal comparison of `.NET` (`MidpointRounding.ToEven`) vs SQL Server (`ROUND()`) for single pairs or batches.
- `verify_manifest_directory`: Link-safe offline `MANIFEST.sha256` verification on Linux, macOS and Windows.
- `verify_evidence_bundle`: Full offline evidence bundle verification (`MANIFEST.sha256`, SHA-256 check chain, integer cent deltas, verdict parity, and optional Ed25519 signature via trusted PEM key).
- `reconcile_multiset_rows`: Exact multiset (`GROUP BY` / `EXCEPT ALL`) comparison detecting swapped duplicate rows.

Hardened non-root Docker MCP Catalog container (`UID 65532`, `--network=none --read-only`):

```bash
docker build -f deploy/docker-mcp/Dockerfile -t quorumproof-verify-mcp .
docker run -i --rm --network=none --read-only --cap-drop=ALL \
  --security-opt=no-new-privileges:true --user 65532:65532 \
  -v "$(pwd)/evidence:/workspace/evidence:ro" \
  quorumproof-verify-mcp
```

The image builder accepts only the CPython 3.12 Linux wheels recorded in `deploy/docker-mcp/requirements.lock` for amd64 and arm64. When updating dependencies, review the wheel hashes and the lock digest in the Dockerfile. Build and test that commit before pinning its Git ID in `server.yaml` and its Dockerfile digest in `_DOCKER_REVIEWED_SOURCE`.

### Official MCP Registry Metadata

- Registry namespace: `io.github.Quorum-Proof/quorumproof-verify` (`server.json`, published via GitHub Actions OIDC in `.github/workflows/publish-mcp-registry.yml`)
- PyPI ownership linkage marker: `mcp-name: io.github.Quorum-Proof/quorumproof-verify`
- DNS-verified Streamable HTTP namespace: `com.quorumproof/quorumproof-mcp` (`deploy/official-mcp-registry/server.com-quorumproof.json`)

Release checks compare each complete workflow script against its reviewed SHA-256 in `scripts/validate_mcp_manifests.py`. When an intentional script change is reviewed, update its entry in `_RELEASE_SCRIPTS` using the parsed YAML `run` string encoded as UTF-8, including its final newline. The local validator and publisher must both accept the same manifest bytes before upload.

## 5. GitHub Action (PCAOB AS 2201 / SOX 404 ITGC Release Gate)

Run offline SHA-256 and Ed25519 evidence bundle verification in CI (Linux, macOS, and Windows runners) and attach a Markdown verification ledger to `$GITHUB_STEP_SUMMARY`.

**Network note:** Verification itself (`scripts/run_verify.py`) makes zero network calls. By default (`skip-install: 'false'`), the action runs `actions/setup-python` and `pip install` inside a fresh isolated virtual environment, which may require network access. A trusted local `package-source` changes the verifier package only. The installer first checks the hashes of the pinned build and signature dependencies, then installs the verifier with dependency resolution and build isolation disabled. A custom package source must be trusted. The installer ignores inherited pip settings. For disconnected use, preinstall both packages and set `skip-install` as shown below.

To update the Action’s wheel set, review the exact versions in [requirements.in](.github/action/requirements.in), then run [the lock generator](scripts/lock_action_dependencies.py) with Python and uv. It excludes uploads from the last seven days. Review and commit the generated [requirements.lock](.github/action/requirements.lock) alongside the inputs.

Provision the trusted signer public key independently in a read-only runner location. Keep it outside the pull request checkout and the evidence bundle.

Standard CI usage:

```yaml
# Pin to the reviewed 40-character immutable release commit SHA alongside its version label:
- uses: Quorum-Proof/quorumproof-verify@b72209bbf934eb25308000aa7ee25ca2d9f0ba11 # v1
  with:
    bundle-dir: ./release-evidence
    pubkey: /opt/trusted/release-signer-ed25519.pem
    fail-on-hold: 'true'
```

Disconnected / air-gapped runner usage (zero network access during the job):

Preinstall `quorumproof-verify` and `cryptography` into the runner environment visible to isolated `python3 -I` (or `python -I` on Windows) during runner image build (for example from a local wheelhouse or `python3 -I -m pip install "quorumproof-verify[cryptography] @ git+https://github.com/Quorum-Proof/quorumproof-verify.git@b72209bbf934eb25308000aa7ee25ca2d9f0ba11"`), then set `skip-install: 'true'`:

```yaml
- uses: Quorum-Proof/quorumproof-verify@b72209bbf934eb25308000aa7ee25ca2d9f0ba11 # v1
  with:
    bundle-dir: ./release-evidence
    pubkey: /opt/trusted/release-signer-ed25519.pem
    fail-on-hold: 'true'
    skip-install: 'true'
```

Pin `uses:` to a reviewed 40-character release commit SHA (with the release version such as `# v1` as a comment) rather than a mutable tag alone.

Outputs: `verdict`, `bundle_sha256`, `chain_head_sha256`, `matched_count`, `drift_count`, `signature_verified`, `action_exit_code`, `verifier_exit_code`, and `exit_code`. By default (`allow-unsigned: 'false'`), a trusted `pubkey` and verified Ed25519 signature are required to pass; unsigned bundles fail closed with exit code `3` unless `allow-unsigned: 'true'` is explicitly set for integrity-only checks (`INTEGRITY_OK_UNSIGNED`). When `fail-on-hold` is `'true'`, an authentic signed `HOLD_REGRESSION_DETECTED` bundle reports `verifier_exit_code=0` and blocks the release step with `action_exit_code=2` (`exit_code=2`); any tamper or invalid signature fails closed with exit code `3`.

Use the final step result together with the outputs. If a write or close fails, the action fails and attempts to append a correction without truncating shared files. The Markdown summary shows omitted row counts when it reaches its 1 MiB budget. The verifier still checks every row.

## 6. Vanta Private Integration `.qpb` Evidence Adapter

Sync offline-verified `.qpb` archives or bundle directories into Vanta Custom Resources (`PCAOB-AS-2201`, `SOX-404-ITGC`, `SOC2-CC8.1`) via Vanta Private Integration `client_credentials` OAuth. See [integrations/vanta-private/README.md](integrations/vanta-private/README.md).

### Connecting from Codex CLI & Claude Code

This repository also ships `.codex-plugin/plugin.json`, `.claude-plugin/plugin.json`, and `.mcp.json`.

Connect the local zero-egress stdio server:

```bash
# Codex CLI (local offline stdio)
codex mcp add quorumproof-local -- quorumproof-verify mcp

# Claude Code (local offline stdio)
claude mcp add quorumproof-local -- quorumproof-verify mcp
```

Only the local stdio server verifies files on your machine. Keep file paths and evidence local. For public information, use the separate read-only Streamable HTTP endpoint (`com.quorumproof/quorumproof-mcp`):

```bash
# Codex CLI (public Streamable HTTP)
codex mcp add quorumproof --url https://quorumproof.com/mcp

# Claude Code (public Streamable HTTP)
claude mcp add --transport http quorumproof https://quorumproof.com/mcp
```

### Glama MCP Server Listing

View [Quorum-Proof/quorumproof-verify on Glama](https://glama.ai/mcp/servers/Quorum-Proof/quorumproof-verify) to:

- browse the server's tools and check its quality score
- inspect the [hosted Streamable HTTP connector](https://glama.ai/mcp/connectors/com.quorumproof/quorumproof-mcp)
- test the server online using [MCP Inspector](https://glama.ai/mcp/inspector)

[![Quorum-Proof/quorumproof-verify MCP server](https://glama.ai/mcp/servers/Quorum-Proof/quorumproof-verify/badges/score.svg)](https://glama.ai/mcp/servers/Quorum-Proof/quorumproof-verify)

## Rehearse a restore offline

The `reconcile_multiset_rows` tool compares two extracts. When you supply a nonempty `keys` list, every row must contain every selected field. A missing field returns `ARGUMENTS_INVALID`. An explicit JSON `null` remains a value.

Run the [SQLite example](examples/restore_projection.py) from a source checkout with Python 3.10 or later.

```sh
PYTHONPATH=src python examples/restore_projection.py
```

The example backs up two synthetic invoices into a second in-memory database. Reversing the row order passes. Dropping the nullable fee column from the export returns `ARGUMENTS_INVALID` even though the row counts agree. Replacing a null fee with zero reports `drift`. Rolling back that change restores parity. The command exits nonzero if any result differs.

This checks the supplied rows. Empty extracts cannot establish which columns exist in the database.

## Exit Codes

- `0`: Verification passed, or rounding input has zero drift (or `--no-fail-on-drift` was set).
- `1`: Rounding drift detected (`rounding`), hash/digest/signature mismatch, chain tamper, or unmanifested extra file (`--fail-on-extra`).
- `3`: Invalid CLI arguments, malformed UTF-8/JSON/CSV input, missing files, symlinks/unsafe paths, missing `[cryptography]` extra when `--sign-key`/`--pubkey` is passed, or any failure under `--strict`.

## Requirements & Platform Notes

- Python `>= 3.10`.
- Directory verification (`bundle` and `manifest`) works on Linux, macOS, BSD and Windows. It opens every folder and file relative to its open parent and never follows a link. A platform that cannot do that gets `BUNDLE_PLATFORM_UNSUPPORTED`. `rounding` works on any Python 3.10+ platform.
- On Windows the check also refuses junctions and mounted folders, names that differ from the disk in upper or lower case, 8.3 short names, alternate data streams (`file:stream`), device names such as `NUL`, and names that end in a dot or a space. Paths longer than 260 characters work without a system setting. Extra streams on a listed file, such as the mark Windows puts on downloads, are not part of its digest.

## License

MIT. See [LICENSE](LICENSE).
