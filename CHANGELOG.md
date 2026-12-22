# Changelog

All notable changes to `quorumproof-verify` will be documented in this file.

## [Unreleased]

### Security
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
