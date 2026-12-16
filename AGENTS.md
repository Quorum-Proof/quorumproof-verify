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

## 3. Pull Requests, Full-Approval Automatic Merges & Review Defaults (Dec 15, 2026)
- Never push directly to `main` or force-push shared branches; ship changes on short-lived feature branches via pull request.
- **Full-approval automatic merges via `quorum-automerge`:** This repo merges automatically through Quorum's standalone `quorum-automerge` engine (`~/.local/bin/quorum-automerge`, LaunchAgent `com.quorumproof.automerge`; source and the Quorum fleet allowlist live in `Quorum-Proof/quorumproof` `tools/quorum_automerge/`, `repos.json`) with `standing_owner_approval: true` and trusted Dependabot (`app/dependabot`, `dependabot[bot]`). Once fail-closed hygiene (`gitleaks` + clean-room), protected-path checks, exact merge-tree tests (`pytest -q`), and required CI (`test (3.12)` and the full `pytest` matrix) pass with no `CHANGES_REQUESTED` review or `qam:hold` label, `quorum-automerge` squash-merges automatically and writes a hash-chained receipt (`tested_tree == landed_tree`). Zero SHA pin files, zero force-pushes, zero waiting on manual approval clicks. Forks, untrusted authors, and protected deletions still park fail-closed. Never stop with a PR "ready for Dillon" or ask for merge approval.
- **Batch API review default:** When running Anthropic Batch API reviews, default to `claude-fable-5-2` at `high` effort unless explicitly overridden.
