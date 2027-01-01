# Changelog

All notable changes to `quorumproof-verify` will be documented in this file.

## [Unreleased]

## [0.2.0] - 2026-12-31

The code on `main` called itself 0.1.0 until this release. The notes below say where a gap was only in those `main` builds and not in the tagged 0.1.0.

### Upgrade notes
- `bundle` refuses some bundles that 0.1.0 accepted. They are listed under Security.
- `manifest verify --strict` inside a Git checkout, or next to `__pycache__`, fails until you allow the folder with `--exclude`. This matters if you installed from `main` between December 14 and December 30, 2026.

### Added
- `manifest create` and `manifest verify` write and check `MANIFEST.sha256` for any folder. They never follow a link. `--sign-key`, `--pubkey` and `--envelope` add Ed25519 signatures with the `cryptography` extra. Both commands report `skipped_by_default`, the root entries that were left out without being asked.
- `rounding` reads CSV, TSV, JSON and stdin (`--input`, `--tsv`, `--json-input`, `--format`), takes column names and percent rates (`--amount-col`, `--rate-col`, `--id-col`, `--rate-unit`), and adds `--only-drift` and `--no-fail-on-drift`. The JSON report adds totals, including `total_drift` and `abs_total_drift`.
- `quorumproof-verify mcp` runs an offline MCP server over stdio with `compare_rounding`, `verify_manifest_directory` and `reconcile_multiset_rows`. A Dockerfile runs it as a user without root rights.
- `bundle` checks Category 5 SLH-DSA signatures (FIPS 205) with `--slh-dsa-pubkey` and `--require-slh-dsa`. The check is part of this package and needs no OpenSSL.
- `bundle --release-policy` always fails for now, because this package cannot check the tripwire anchor yet.
- `bundle`, `manifest` and the MCP tool `verify_manifest_directory` work on Windows. They refuse symlinks, junctions and mounted folders, and require the exact name on disk. In 0.1.0, `bundle` on Windows always gave `BUNDLE_PLATFORM_UNSUPPORTED`.
- `--version` prints the version.

### Fixed
- A public key file saved with CRLF line ends keeps its key ID. Before, Git for Windows could turn a good report into `ED25519_KEY_ID_MISMATCH`.

### Security
- `bundle` refuses these signed bundles. Release 0.1.0 accepted every one of them, also with `--strict`:
  - cent values that do not fit in a signed 64-bit integer
  - a signature envelope with an unknown algorithm, or with the algorithm name in capitals
  - a `bundle_schema` other than `quorumproof.bundle/1`
  - an `llm_calls_in_verdict_path` that is not the integer 0
  - a `finance_recon` bundle whose canonical verdict is missing, has another digest or disagrees with the evidence
  - a compliance evidence bundle, which this command does not check
  - numbers in the evidence that are not finite, such as `1e999`
- `manifest verify --strict` and `--fail-on-extra`, and the MCP tool with `fail_on_extra`, also count files in `.git`, `.hg`, `.svn`, `__pycache__`, `.pytest_cache` and a root `.DS_Store`. Before, a file added there after signing passed without a word. Builds from `main` between December 14 and December 30, 2026 have this gap. The tagged 0.1.0 has no `manifest` command.
- The MCP server refuses a request that is not UTF-8 or that repeats a name in an object. In earlier `main` builds, `reconcile_multiset_rows` could call two different rows equal.
- `main` builds between December 18 and December 22, 2026 checked SLH-DSA with the OpenSSL at one of five fixed paths and trusted its exit code. Somebody who could write to one of those folders could make every SLH-DSA signature pass. No release contained that code.

## [0.1.0] - 2026-11-30

### Added
- Offline `quorumproof-verify bundle` verification for `MANIFEST.sha256`, `evidence_bundle.json`, hash-chain parity, and `MANIFEST.sig.json` envelopes, with optional Ed25519 signatures through `quorumproof-verify[cryptography]`.
- `quorumproof-verify rounding` for one amount and rate or a CSV file with `amount` and `rate` columns.
