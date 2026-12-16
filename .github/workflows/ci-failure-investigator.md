---
on:
  workflow_run:
    workflows: ["CI"]
    types: [completed]
    branches:
      - main
  workflow_dispatch:
permissions:
  contents: read
  actions: read
  issues: read
  pull-requests: read
  copilot-requests: write
network: defaults
safe-outputs:
  create-issue:
    max: 1
---

# CI Failure Root-Cause Investigator

Investigate failed `CI` workflow runs and produce a concrete, evidence-backed root-cause diagnosis.

## Instructions

1. Verify whether the triggering `CI` workflow run concluded with `failure` (or inspect the latest failed `CI` run when invoked via `workflow_dispatch`). If the run succeeded, stop immediately with no action.
2. Identify the exact failing job, Python version, failing test name, and error traceback.
3. Cross-reference the failing lines in `src/` and `tests/` and identify the exact commit or PR that introduced the regression.
4. Check existing open issues so you never open a duplicate for the same failing test and commit.
5. File one crisp diagnosis issue via `create-issue` containing: failing test, root cause with `file:line` evidence, and the smallest safe fix. Never push directly to default branches.
