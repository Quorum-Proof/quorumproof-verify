# Contributing to quorumproof-verify

Thank you for your interest in improving `quorumproof-verify`.

## Obtaining the Software

Install from GitHub (Python 3.10+):

```bash
# Core CLI (stdlib-only Python >= 3.10)
pip install "git+https://github.com/Quorum-Proof/quorumproof-verify.git"

# With optional Ed25519 signing and verification support
pip install "quorumproof-verify[cryptography] @ git+https://github.com/Quorum-Proof/quorumproof-verify.git"
```

Tagged releases and release notes are published on [GitHub Releases](https://github.com/Quorum-Proof/quorumproof-verify/releases) and documented in [CHANGELOG.md](CHANGELOG.md).

## Reporting Bugs and Requesting Enhancements

- **Bugs and feature requests:** Open a public issue in the [GitHub Issue Tracker](https://github.com/Quorum-Proof/quorumproof-verify/issues) with your OS, Python version, exact command, and minimal reproduction steps.
- **General questions and design discussions:** Use [GitHub Discussions](https://github.com/Quorum-Proof/quorumproof-verify/discussions).
- **Security vulnerabilities:** Do not open a public issue. Follow [SECURITY.md](SECURITY.md) and submit privately via [GitHub Security Advisories](https://github.com/Quorum-Proof/quorumproof-verify/security/advisories/new) or email `security@quorumproof.com`.

## Contribution Process

All changes are submitted via GitHub pull requests against `main`:

1. Fork the repository and create a short-lived feature branch from `main`.
2. Make focused, minimal changes with clear commit messages.
3. Add or update automated tests under `tests/` covering the new behavior or bug fix.
4. Run the local test and static-analysis checks listed below before opening your pull request.
5. Open a pull request against `main` describing what changed, why, and how it was verified.

Do not force-push shared branches or commit secrets, private keys, tokens, or customer data.

## Requirements and Coding Standards

Acceptable contributions must preserve the core invariants of `quorumproof-verify`:

- **Python compatibility:** Support Python `>= 3.10` across Linux, macOS, and Windows.
- **Zero required runtime dependencies:** Keep `dependencies = []` in `pyproject.toml`. Core rounding, SHA-256 manifest, SLH-DSA verification, and MCP stdio functionality must run on the Python standard library alone. Ed25519 support stays under the optional `cryptography` extra.
- **Offline and deterministic:** Every verification and tie-out path must make zero network calls and zero LLM calls. Use exact `Decimal` arithmetic (never binary floats) for financial comparisons.
- **Safe file handling:** Directory and manifest reads must remain link-safe (`dir_fd` + `O_NOFOLLOW` on POSIX, `NtOpenFile` relative handles on Windows) and fail closed on unsafe paths.
- **Tests required for new functionality:** New features, CLI flags, security checks, and bug fixes must include automated regression tests in `tests/`.
- **Clean static analysis and warnings:** Code under `src/` must pass Python bytecode warning checks (`-W error`), Ruff bug/security checks, and Bandit SAST with zero findings.
- **Release notes:** User-visible changes, upgrade impacts, and security fixes are summarized in [CHANGELOG.md](CHANGELOG.md) before each Semantic Versioning release tag (`vX.Y.Z`).

## Local Verification Commands

```bash
# Install editable package with optional cryptography extra and pytest
python -m pip install -e ".[cryptography]" pytest

# Run the full automated test suite with Python warnings enabled
python -Wd -m pytest -v

# Check bytecode compilation with warnings as errors
python -W error -m compileall -q src tests

# Run Ruff (syntax, bugbear, and security checks) and Bandit SAST
ruff check --select E9,F63,F7,F82,B,S src
bandit -r src -q

# Verify CLI entrypoint
python -m quorumproof_verify.cli --help
```

## Licensing

By contributing to `quorumproof-verify`, you agree that your contributions will be licensed under the [MIT License](LICENSE).
