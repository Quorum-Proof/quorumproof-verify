# AGENTS.md

Repository guidelines for coding agents contributing to **quorumproof-verify** (zero-dependency offline SHA-256 / `MANIFEST.sha256` verifier and .NET vs SQL Server rounding tie-out CLI).

## 1. Core Invariants
- Keep the core package zero-dependency Python 3.10+ stdlib (`dependencies = []` in `pyproject.toml`; Ed25519 support stays under the optional `cryptography` extra).
- Every verification path must stay deterministic and offline (zero network calls, zero LLM calls in verdict paths).
- Never commit secrets, tokens, private keys, or customer PII.

## 2. Verification Commands
```bash
pytest -q
PYTHONPATH=src python3 -m quorumproof_verify.cli --help
```

## 3. Pull Requests, Automatic Merges & Review Defaults
- Never push directly to `main` or force-push shared branches; ship changes on short-lived feature branches via pull request.
- **Merges are automatic:** Once CI (`pytest` across supported Python versions) and independent code review pass with no unresolved bugs, PRs merge automatically through the merge queue (pinning the exact verified head commit) without stopping for manual approval.
- **Batch API review default:** When running Anthropic Batch API reviews, default to `claude-fable-5-2` at `high` effort unless explicitly overridden.
