# Changelog

All notable changes to `quorumproof-verify` will be documented in this file.

## [Unreleased]

### Added
- `manifest create` and `manifest verify` report `skipped_by_default`, the root entries that were left out without being asked, and name them in the message.
- `bundle`, `manifest` and the MCP tool `verify_manifest_directory` work on Windows. `_winopen.py` opens every path component relative to the handle of its parent, refuses symlinks, junctions and mounted folders, and requires the exact name on disk. Before, Windows always got `BUNDLE_PLATFORM_UNSUPPORTED`.

### Fixed
- A public key file saved with CRLF line ends keeps its key ID. Before, Git for Windows could turn a good report into `ED25519_KEY_ID_MISMATCH`.

### Security
- `manifest verify --strict` and `--fail-on-extra`, and the MCP tool with `fail_on_extra`, also count files in `.git`, `.hg`, `.svn`, `__pycache__`, `.pytest_cache` and a root `.DS_Store`. Before, a file added there after signing passed without a word. Release 0.1.0 has this gap. Allow such a folder on purpose with `--exclude`.
- The MCP server refuses a request that is not UTF-8 or that repeats a name in an object. Before, `reconcile_multiset_rows` could call two different rows equal, because the bytes were replaced or only the last value was kept.
- SLH-DSA signatures are verified by this package itself (`slh_dsa.py`, FIPS 205, standard library only). Before, it asked the OpenSSL at one of five fixed paths and trusted its exit code. Somebody who could write to one of those folders could put a link to any program that always succeeds there, and every signature passed. No release contained that code.

### Changed
- SLH-DSA verification works on every machine, also without OpenSSL 3.5. The error `SLH_DSA_VERIFICATION_UNAVAILABLE` is gone.

## [0.1.0] - 2026-12-14

### Added
- Standalone `quorumproof-verify manifest create` and `quorumproof-verify manifest verify` commands for generating and verifying `MANIFEST.sha256` across arbitrary release artifact folders using POSIX descriptor-relative reads (`dir_fd`, `O_NOFOLLOW`) and stdlib-only Python 3.10+.
- Optional Ed25519 manifest signing (`--sign-key`, `--envelope`) and verification (`--pubkey`) via `quorumproof-verify[cryptography]`.
- Standalone `quorumproof-verify rounding` batch tie-out across CSV, TSV, JSON (preserving exact decimal text), and stdin (`--input - --format ...`) with `--amount-col`, `--rate-col`, `--id-col`, `--rate-unit percent|fraction`, `--only-drift`, `--no-fail-on-drift`, net `total_drift`, and unsigned `abs_total_drift`.
- Top-level `--version` flag and `quorumproof_verify.__version__`.
- Offline `quorumproof-verify bundle` verification for `MANIFEST.sha256`, `evidence_bundle.json`, hash-chain parity, and `MANIFEST.sig.json` envelopes.
