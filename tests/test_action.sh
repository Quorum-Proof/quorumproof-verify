#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
FIXTURES_DIR="${REPO_ROOT}/tests/fixtures/action"
PYTHON_BIN="${PYTHON_BIN:-$(command -v python3)}"

export PYTHONPATH="${REPO_ROOT}/src${PYTHONPATH:+:${PYTHONPATH}}"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "=== 0. Validate action.yml structure, SHA pinning, and EVERY run step ==="
"${PYTHON_BIN}" - "${REPO_ROOT}" <<'PY'
import importlib.util, pathlib, sys
root = pathlib.Path(sys.argv[1])
spec = importlib.util.spec_from_file_location("validate_mcp_manifests", root / "scripts" / "validate_mcp_manifests.py")
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)
mod.validate_action_yml(root / "action.yml")
print("action.yml structure, SHA-pin, and all-run-steps check: PASS")
PY

echo "=== 1. Test PASS signed bundle (expect exit 0, PASS_READY_FOR_RELEASE, signature_verified=true) ==="
OUT_PASS="${TMP_DIR}/pass.out"
SUM_PASS="${TMP_DIR}/pass.summary.md"
: > "${OUT_PASS}"
: > "${SUM_PASS}"

GITHUB_OUTPUT="${OUT_PASS}" GITHUB_STEP_SUMMARY="${SUM_PASS}" \
  QP_BUNDLE_DIR="${FIXTURES_DIR}/pass_bundle" \
  QP_PUBKEY="${FIXTURES_DIR}/demo-pub.pem" \
  QP_FAIL_ON_HOLD="true" \
  "${PYTHON_BIN}" "${REPO_ROOT}/scripts/run_verify.py"

grep -qx 'verdict=PASS_READY_FOR_RELEASE' "${OUT_PASS}"
grep -qx 'signature_verified=true' "${OUT_PASS}"
grep -qx 'matched_count=8' "${OUT_PASS}"
grep -qx 'drift_count=0' "${OUT_PASS}"
grep -qx 'action_exit_code=0' "${OUT_PASS}"
grep -qx 'verifier_exit_code=0' "${OUT_PASS}"
grep -qx 'exit_code=0' "${OUT_PASS}"
grep -Eq '^bundle_sha256=[0-9a-f]{64}$' "${OUT_PASS}"
grep -q 'PASS_READY_FOR_RELEASE' "${SUM_PASS}"
grep -q 'PCAOB AS 2201' "${SUM_PASS}"
echo "PASS signed bundle check: OK"

echo "=== 2a. Test HOLD signed bundle with fail-on-hold=false (expect exit 0, authentic HOLD) ==="
OUT_HOLD="${TMP_DIR}/hold.out"
SUM_HOLD="${TMP_DIR}/hold.summary.md"
: > "${OUT_HOLD}"
: > "${SUM_HOLD}"

GITHUB_OUTPUT="${OUT_HOLD}" GITHUB_STEP_SUMMARY="${SUM_HOLD}" \
  QP_BUNDLE_DIR="${FIXTURES_DIR}/hold_bundle" \
  QP_PUBKEY="${FIXTURES_DIR}/demo-pub.pem" \
  QP_FAIL_ON_HOLD="false" \
  "${PYTHON_BIN}" "${REPO_ROOT}/scripts/run_verify.py"

grep -qx 'verdict=HOLD_REGRESSION_DETECTED' "${OUT_HOLD}"
grep -qx 'signature_verified=true' "${OUT_HOLD}"
grep -qx 'matched_count=5' "${OUT_HOLD}"
grep -qx 'drift_count=3' "${OUT_HOLD}"
grep -qx 'action_exit_code=0' "${OUT_HOLD}"
grep -qx 'verifier_exit_code=0' "${OUT_HOLD}"
grep -qx 'exit_code=0' "${OUT_HOLD}"
grep -q 'SO-5103' "${SUM_HOLD}"
echo "HOLD authenticated (fail-on-hold=false): OK"

echo "=== 2b. Test HOLD signed bundle with fail-on-hold=true (expect exit 2 block and consistent outputs) ==="
OUT_HOLD_BLOCK="${TMP_DIR}/hold_block.out"
: > "${OUT_HOLD_BLOCK}"
set +e
GITHUB_OUTPUT="${OUT_HOLD_BLOCK}" GITHUB_STEP_SUMMARY="${TMP_DIR}/hold_block.md" \
  QP_BUNDLE_DIR="${FIXTURES_DIR}/hold_bundle" \
  QP_PUBKEY="${FIXTURES_DIR}/demo-pub.pem" \
  QP_FAIL_ON_HOLD="true" \
  "${PYTHON_BIN}" "${REPO_ROOT}/scripts/run_verify.py"
HOLD_RC=$?
set -e
if [[ "${HOLD_RC}" -ne 2 ]]; then
  echo "Expected exit 2 for HOLD with fail-on-hold=true, got ${HOLD_RC}" >&2
  exit 1
fi
grep -qx 'action_exit_code=2' "${OUT_HOLD_BLOCK}"
grep -qx 'verifier_exit_code=0' "${OUT_HOLD_BLOCK}"
grep -qx 'exit_code=2' "${OUT_HOLD_BLOCK}"
echo "HOLD release gate block (fail-on-hold=true, exit 2): OK"

echo "=== 2c. Test invalid boolean QP_FAIL_ON_HOLD fails closed with exit 3 ==="
set +e
QP_BUNDLE_DIR="${FIXTURES_DIR}/hold_bundle" \
  QP_PUBKEY="${FIXTURES_DIR}/demo-pub.pem" \
  QP_FAIL_ON_HOLD="treu" \
  "${PYTHON_BIN}" "${REPO_ROOT}/scripts/run_verify.py" >/dev/null
BAD_BOOL_RC=$?
set -e
if [[ "${BAD_BOOL_RC}" -ne 3 ]]; then
  echo "Expected exit 3 for invalid QP_FAIL_ON_HOLD, got ${BAD_BOOL_RC}" >&2
  exit 1
fi
echo "Invalid boolean QP_FAIL_ON_HOLD fail-closed (exit 3): OK"

echo "=== 3a. Test TAMPERED bundle (manifest mismatch, expect fail-closed exit 3) ==="
OUT_TAMPER="${TMP_DIR}/tamper.out"
SUM_TAMPER="${TMP_DIR}/tamper.summary.md"
: > "${OUT_TAMPER}"
: > "${SUM_TAMPER}"

set +e
GITHUB_OUTPUT="${OUT_TAMPER}" GITHUB_STEP_SUMMARY="${SUM_TAMPER}" \
  QP_BUNDLE_DIR="${FIXTURES_DIR}/tampered_bundle" \
  QP_PUBKEY="${FIXTURES_DIR}/demo-pub.pem" \
  QP_FAIL_ON_HOLD="false" \
  "${PYTHON_BIN}" "${REPO_ROOT}/scripts/run_verify.py"
TAMPER_RC=$?
set -e
if [[ "${TAMPER_RC}" -ne 3 ]]; then
  echo "Expected exit 3 for tampered bundle, got ${TAMPER_RC}" >&2
  exit 1
fi
grep -qx 'verdict=TAMPER_OR_INVALID' "${OUT_TAMPER}"
grep -qx 'signature_verified=false' "${OUT_TAMPER}"
grep -qx 'action_exit_code=3' "${OUT_TAMPER}"
grep -qx 'verifier_exit_code=3' "${OUT_TAMPER}"
grep -qx 'exit_code=3' "${OUT_TAMPER}"
grep -q 'DIGEST_MISMATCH' "${SUM_TAMPER}"
echo "TAMPERED bundle fail-closed (DIGEST_MISMATCH, exit 3): OK"

echo "=== 3b. Test TAMPERED bundle with rewritten MANIFEST.sha256 (expect CHECK_HASH_MISMATCH, exit 3) ==="
REWRITTEN_DIR="${TMP_DIR}/tampered_rewritten_manifest"
cp -R "${FIXTURES_DIR}/tampered_bundle" "${REWRITTEN_DIR}"
"${PYTHON_BIN}" - "${REWRITTEN_DIR}" <<'PY'
import hashlib, pathlib, sys
root = pathlib.Path(sys.argv[1])
lines = []
for fname in ("evidence_bundle.json", "RELEASE-SIGNOFF.md"):
    digest = hashlib.sha256((root / fname).read_bytes()).hexdigest()
    lines.append(f"{digest}  {fname}")
(root / "MANIFEST.sha256").write_text("\n".join(lines) + "\n", encoding="utf-8")
PY

OUT_CHAIN="${TMP_DIR}/chain.out"
SUM_CHAIN="${TMP_DIR}/chain.summary.md"
set +e
GITHUB_OUTPUT="${OUT_CHAIN}" GITHUB_STEP_SUMMARY="${SUM_CHAIN}" \
  QP_BUNDLE_DIR="${REWRITTEN_DIR}" \
  QP_PUBKEY="${FIXTURES_DIR}/demo-pub.pem" \
  QP_FAIL_ON_HOLD="false" \
  "${PYTHON_BIN}" "${REPO_ROOT}/scripts/run_verify.py"
CHAIN_RC=$?
set -e
if [[ "${CHAIN_RC}" -ne 3 ]]; then
  echo "Expected exit 3 for rewritten-manifest tamper, got ${CHAIN_RC}" >&2
  exit 1
fi
grep -q 'CHECK_HASH_MISMATCH' "${SUM_CHAIN}"
echo "Rewritten-manifest tamper fail-closed (CHECK_HASH_MISMATCH, exit 3): OK"

echo "=== 4. Test unsigned PASS bundle (expect INTEGRITY_OK_UNSIGNED, never PASS_READY_FOR_RELEASE) ==="
OUT_UNSIGNED="${TMP_DIR}/unsigned.out"
GITHUB_OUTPUT="${OUT_UNSIGNED}" GITHUB_STEP_SUMMARY="${TMP_DIR}/unsigned.md" \
  QP_BUNDLE_DIR="${FIXTURES_DIR}/pass_bundle" \
  QP_PUBKEY="" \
  QP_FAIL_ON_HOLD="true" \
  "${PYTHON_BIN}" "${REPO_ROOT}/scripts/run_verify.py"
grep -qx 'verdict=INTEGRITY_OK_UNSIGNED' "${OUT_UNSIGNED}"
grep -qx 'signature_verified=false' "${OUT_UNSIGNED}"
echo "Unsigned downgrade check (INTEGRITY_OK_UNSIGNED): OK"

echo "ALL GITHUB ACTION TESTS PASSED (exit 0)"
