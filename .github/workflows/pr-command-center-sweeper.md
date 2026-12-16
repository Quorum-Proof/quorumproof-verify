---
on:
  schedule: daily
  workflow_dispatch:
permissions:
  contents: read
  issues: read
  pull-requests: read
  copilot-requests: write
network: defaults
safe-outputs:
  create-issue:
    max: 1
---

# Stale PR & Verification Command Center Sweeper

Keep the repository's open pull request queue clean, verified, and visible without auto-merging unreviewed changes.

## Instructions

1. Review all open pull requests and check their review status, draft status, CI checks, and days since last update.
2. Identify any PR that has failing checks, merge conflicts, or has been idle for more than 7 days.
3. If no PRs need attention, stop with no output.
4. Otherwise, check if a current open sweeper summary issue already exists; if not, create one concise status issue via `create-issue` listing each PR needing attention, its exact blocker, and the recommended next action.
