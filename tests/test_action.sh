#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
FIXTURES_DIR="${REPO_ROOT}/tests/fixtures/action"
PYTHON_BIN="${PYTHON_BIN:-$(command -v python3)}"

export PYTHONPATH="${REPO_ROOT}/src"
unset QP_BUNDLE_DIR QP_PUBKEY QP_ALLOW_LEGACY_SIG QP_ALLOW_UNSIGNED QP_FAIL_ON_HOLD

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

# Only materialize ordinary files into new, private fixture directories.
copy_fixture() {
  "${PYTHON_BIN}" -I - "$@" <<'COPY'
import os, pathlib, stat, sys
src, target = map(pathlib.Path, sys.argv[1:3])
exclude = set(sys.argv[3:])
if not stat.S_ISDIR(src.lstat().st_mode):
    raise ValueError("fixture root must be a real directory")
target.mkdir(mode=0o700, exist_ok=False)
fd = os.open(src, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
try:
    for name in os.listdir(fd):
        if not stat.S_ISREG(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode):
            raise ValueError("fixture entries must be regular files")
        if name not in exclude:
            raw = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            with os.fdopen(raw, "rb") as reader:
                if not stat.S_ISREG(os.fstat(reader.fileno()).st_mode):
                    raise ValueError("fixture changed during copy")
                with (target / name).open("xb") as out:
                    out.write(reader.read())
finally:
    os.close(fd)
COPY
}

# Neither a linked root nor a linked entry may be copied into a mutation test.
mkdir "${TMP_DIR}/fake"
printf 'unchanged' > "${TMP_DIR}/outside"
ln -s "${TMP_DIR}/fake" "${TMP_DIR}/linked-root"
for src in linked-root fake; do
  if [[ "${src}" == fake ]]; then
    ln -s "${TMP_DIR}/outside" "${TMP_DIR}/fake/MANIFEST.sha256"
  fi
  if copy_fixture "${TMP_DIR}/${src}" "${TMP_DIR}/copy-${src}" MANIFEST.sha256 2>/dev/null; then
    echo "Expected linked fixture to be rejected" >&2
    exit 1
  fi
done
test "$(cat "${TMP_DIR}/outside")" = unchanged

assert_output_record() {
  "$PYTHON_BIN" -I - "$@" <<'CHECK'
import pathlib, re, sys

path, key, expected, mode = sys.argv[1:]
text = pathlib.Path(path).read_bytes().decode("utf-8")
required = {
    "bundle_sha256", "chain_head_sha256", "matched_count", "drift_count",
    "signature_verified", "action_exit_code", "verifier_exit_code", "exit_code", "verdict",
}
if not text.endswith("\n") or "\r" in text:
    raise SystemExit("Output must consist of complete LF-delimited records")
records = {}
for line in text[:-1].split("\n"):
    name, separator, value = line.partition("=")
    if not separator or name not in required or name in records:
        raise SystemExit("Malformed, multiline, unknown or duplicate action output")
    records[name] = value
if records.keys() != required or next(reversed(records)) != "verdict":
    raise SystemExit("Incomplete action outputs or premature verdict")
if mode == "regex":
    matches = re.fullmatch(expected, records[key]) is not None
else:
    matches = records[key] == expected
if not matches:
    raise SystemExit(f"Unexpected action output for {key}")
CHECK
}

assert_single_output() {
  assert_output_record "$@" exact
}

assert_single_output_regex() {
  assert_output_record "$@" regex
}

echo "=== 0. Validate action.yml structure, SHA pinning, and EVERY run step ==="
"${PYTHON_BIN}" -I - "${REPO_ROOT}" <<'PY'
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

assert_single_output "${OUT_PASS}" "verdict" "PASS_READY_FOR_RELEASE"
assert_single_output "${OUT_PASS}" "signature_verified" "true"
assert_single_output "${OUT_PASS}" "matched_count" "8"
assert_single_output "${OUT_PASS}" "drift_count" "0"
assert_single_output "${OUT_PASS}" "action_exit_code" "0"
assert_single_output "${OUT_PASS}" "verifier_exit_code" "0"
assert_single_output "${OUT_PASS}" "exit_code" "0"
assert_single_output_regex "${OUT_PASS}" "bundle_sha256" "[0-9a-f]{64}"
assert_single_output "${OUT_PASS}" "chain_head_sha256" "31415f56ec184a43c51a41a1a48053672eddab1a142d4e86e32fd9b0f3c702db"

# Start from the complete successful output. Both helpers must reject an
# extra assignment even when it is for a different output field.
for duplicate in 'verdict=PASS_READY_FOR_RELEASE' 'verdict<<END\nPASS_READY_FOR_RELEASE\nEND'; do
  conflict="$TMP_DIR/duplicate.out"
  { printf '%b\n' "$duplicate"; cat "$OUT_PASS"; } > "$conflict"
  if assert_single_output "$conflict" verdict PASS_READY_FOR_RELEASE 2>/dev/null ||
     assert_single_output_regex "$conflict" bundle_sha256 '[0-9a-f]{64}' 2>/dev/null; then
    echo "Expected duplicate or multiline output rejection" >&2
    exit 1
  fi
done

grep -Fq 'PASS_READY_FOR_RELEASE' "${SUM_PASS}"
grep -Fq 'PCAOB AS 2201' "${SUM_PASS}"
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

assert_single_output "${OUT_HOLD}" "chain_head_sha256" "02126fda31096bf3f2760749719af408d04d7d7fb148524a9e85868f3f57fb76"
assert_single_output "${OUT_HOLD}" "verdict" "HOLD_REGRESSION_DETECTED"
assert_single_output "${OUT_HOLD}" "signature_verified" "true"
assert_single_output "${OUT_HOLD}" "matched_count" "5"
assert_single_output "${OUT_HOLD}" "drift_count" "3"
assert_single_output "${OUT_HOLD}" "action_exit_code" "0"
assert_single_output "${OUT_HOLD}" "verifier_exit_code" "0"
assert_single_output "${OUT_HOLD}" "exit_code" "0"
grep -Fq 'SO-5103' "${SUM_HOLD}"
echo "HOLD authenticated (fail-on-hold=false): OK"

echo "=== 2b. Test HOLD signed bundle with fail-on-hold=true (expect exit 2 block and consistent outputs) ==="
OUT_HOLD_BLOCK="${TMP_DIR}/hold_block.out"
SUM_HOLD_BLOCK="${TMP_DIR}/hold_block.md"
: > "${OUT_HOLD_BLOCK}"
: > "${SUM_HOLD_BLOCK}"
set +e
GITHUB_OUTPUT="${OUT_HOLD_BLOCK}" GITHUB_STEP_SUMMARY="${SUM_HOLD_BLOCK}" \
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
assert_single_output "${OUT_HOLD_BLOCK}" "verdict" "HOLD_REGRESSION_DETECTED"
assert_single_output "${OUT_HOLD_BLOCK}" "signature_verified" "true"
assert_single_output "${OUT_HOLD_BLOCK}" "action_exit_code" "2"
assert_single_output "${OUT_HOLD_BLOCK}" "verifier_exit_code" "0"
assert_single_output "${OUT_HOLD_BLOCK}" "exit_code" "2"
echo "HOLD release gate block (fail-on-hold=true, exit 2): OK"

echo "=== 2c. Test invalid boolean QP_FAIL_ON_HOLD fails closed with exit 3 ==="
OUT_BAD_BOOL="${TMP_DIR}/bad_bool.out"
SUM_BAD_BOOL="${TMP_DIR}/bad_bool.summary.md"
JSON_BAD_BOOL="${TMP_DIR}/bad_bool.json"
: > "${OUT_BAD_BOOL}"
: > "${SUM_BAD_BOOL}"
set +e
GITHUB_OUTPUT="${OUT_BAD_BOOL}" GITHUB_STEP_SUMMARY="${SUM_BAD_BOOL}" \
  QP_BUNDLE_DIR="${FIXTURES_DIR}/hold_bundle" \
  QP_PUBKEY="${FIXTURES_DIR}/demo-pub.pem" \
  QP_FAIL_ON_HOLD="treu" \
  "${PYTHON_BIN}" "${REPO_ROOT}/scripts/run_verify.py" > "${JSON_BAD_BOOL}"
BAD_BOOL_RC=$?
set -e
if [[ "${BAD_BOOL_RC}" -ne 3 ]]; then
  echo "Expected exit 3 for invalid QP_FAIL_ON_HOLD, got ${BAD_BOOL_RC}" >&2
  exit 1
fi
assert_single_output "${OUT_BAD_BOOL}" "verdict" "TAMPER_OR_INVALID"
assert_single_output "${OUT_BAD_BOOL}" "signature_verified" "false"
assert_single_output "${OUT_BAD_BOOL}" "action_exit_code" "3"
assert_single_output "${OUT_BAD_BOOL}" "verifier_exit_code" "3"
assert_single_output "${OUT_BAD_BOOL}" "exit_code" "3"
grep -Fq 'INVALID_BOOLEAN_INPUT' "${SUM_BAD_BOOL}"
grep -Fq 'QP_FAIL_ON_HOLD' "${SUM_BAD_BOOL}"
grep -Fq '"error": "INVALID_BOOLEAN_INPUT"' "${JSON_BAD_BOOL}"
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
assert_single_output "${OUT_TAMPER}" "verdict" "TAMPER_OR_INVALID"
assert_single_output "${OUT_TAMPER}" "signature_verified" "false"
assert_single_output "${OUT_TAMPER}" "action_exit_code" "3"
assert_single_output "${OUT_TAMPER}" "verifier_exit_code" "3"
assert_single_output "${OUT_TAMPER}" "exit_code" "3"
grep -Fq 'DIGEST_MISMATCH' "${SUM_TAMPER}"
echo "TAMPERED bundle fail-closed (DIGEST_MISMATCH, exit 3): OK"

echo "=== 3b. Test TAMPERED bundle with rewritten MANIFEST.sha256 (expect CHECK_HASH_MISMATCH, exit 3) ==="
REWRITTEN_DIR="${TMP_DIR}/tampered_rewritten_manifest"
copy_fixture "${FIXTURES_DIR}/tampered_bundle" "${REWRITTEN_DIR}" MANIFEST.sha256
"${PYTHON_BIN}" -I - "${REWRITTEN_DIR}" <<'PY'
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
: > "${OUT_CHAIN}"
: > "${SUM_CHAIN}"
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
assert_single_output "${OUT_CHAIN}" "verdict" "TAMPER_OR_INVALID"
assert_single_output "${OUT_CHAIN}" "signature_verified" "false"
assert_single_output "${OUT_CHAIN}" "action_exit_code" "3"
assert_single_output "${OUT_CHAIN}" "verifier_exit_code" "3"
assert_single_output "${OUT_CHAIN}" "exit_code" "3"
grep -Fq 'CHECK_HASH_MISMATCH' "${SUM_CHAIN}"
echo "Rewritten-manifest tamper fail-closed (CHECK_HASH_MISMATCH, exit 3): OK"

echo "Checking signed PASS against an unrelated public key"
"${PYTHON_BIN}" -I - "${TMP_DIR}/other-public.pem" <<'KEY'
import pathlib, sys
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
public = Ed25519PrivateKey.generate().public_key()
pathlib.Path(sys.argv[1]).write_bytes(public.public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
KEY
for unsigned in false true; do
  wrong_out="${TMP_DIR}/wrong-${unsigned}.out"
  wrong_sum="${TMP_DIR}/wrong-${unsigned}.md"
  rc=0
  GITHUB_OUTPUT="${wrong_out}" GITHUB_STEP_SUMMARY="${wrong_sum}" \
    QP_BUNDLE_DIR="${FIXTURES_DIR}/pass_bundle" QP_PUBKEY="${TMP_DIR}/other-public.pem" \
    QP_ALLOW_UNSIGNED="${unsigned}" "${PYTHON_BIN}" "${REPO_ROOT}/scripts/run_verify.py" || rc=$?
  test "${rc}" -eq 3
  assert_single_output "${wrong_out}" verdict TAMPER_OR_INVALID
  assert_single_output "${wrong_out}" signature_verified false
  assert_single_output "${wrong_out}" exit_code 3
  grep -Fq ED25519_KEY_ID_MISMATCH "${wrong_sum}"
done

echo "=== 4a. Test missing-key PASS bundle fails closed under default release gate (exit 3) ==="
OUT_UNSIGNED_DEFAULT="${TMP_DIR}/unsigned_default.out"
SUM_UNSIGNED_DEFAULT="${TMP_DIR}/unsigned_default.md"
: > "${OUT_UNSIGNED_DEFAULT}"
: > "${SUM_UNSIGNED_DEFAULT}"
set +e
GITHUB_OUTPUT="${OUT_UNSIGNED_DEFAULT}" GITHUB_STEP_SUMMARY="${SUM_UNSIGNED_DEFAULT}" \
  QP_BUNDLE_DIR="${FIXTURES_DIR}/pass_bundle" \
  QP_PUBKEY="" \
  QP_FAIL_ON_HOLD="true" \
  "${PYTHON_BIN}" "${REPO_ROOT}/scripts/run_verify.py"
UNSIGNED_DEFAULT_RC=$?
set -e
if [[ "${UNSIGNED_DEFAULT_RC}" -ne 3 ]]; then
  echo "Expected exit 3 for unsigned default release gate, got ${UNSIGNED_DEFAULT_RC}" >&2
  exit 1
fi
assert_single_output "${OUT_UNSIGNED_DEFAULT}" "verdict" "INTEGRITY_OK_UNSIGNED"
assert_single_output "${OUT_UNSIGNED_DEFAULT}" "signature_verified" "false"
assert_single_output "${OUT_UNSIGNED_DEFAULT}" "action_exit_code" "3"
assert_single_output "${OUT_UNSIGNED_DEFAULT}" "verifier_exit_code" "0"
assert_single_output "${OUT_UNSIGNED_DEFAULT}" "exit_code" "3"
grep -Fq 'SIGNATURE_REQUIRED' "${SUM_UNSIGNED_DEFAULT}"
echo "Missing-key default gate fail-closed (SIGNATURE_REQUIRED, exit 3): OK"

echo "=== 4b. Test missing-key PASS bundle with explicit QP_ALLOW_UNSIGNED=true (exit 0, INTEGRITY_OK_UNSIGNED) ==="
OUT_UNSIGNED="${TMP_DIR}/unsigned.out"
SUM_UNSIGNED="${TMP_DIR}/unsigned.md"
: > "${OUT_UNSIGNED}"
: > "${SUM_UNSIGNED}"
GITHUB_OUTPUT="${OUT_UNSIGNED}" GITHUB_STEP_SUMMARY="${SUM_UNSIGNED}" \
  QP_BUNDLE_DIR="${FIXTURES_DIR}/pass_bundle" \
  QP_PUBKEY="" \
  QP_FAIL_ON_HOLD="true" \
  QP_ALLOW_UNSIGNED="true" \
  "${PYTHON_BIN}" "${REPO_ROOT}/scripts/run_verify.py"
assert_single_output "${OUT_UNSIGNED}" "verdict" "INTEGRITY_OK_UNSIGNED"
assert_single_output "${OUT_UNSIGNED}" "signature_verified" "false"
assert_single_output "${OUT_UNSIGNED}" "action_exit_code" "0"
assert_single_output "${OUT_UNSIGNED}" "verifier_exit_code" "0"
assert_single_output "${OUT_UNSIGNED}" "exit_code" "0"
echo "Missing-key explicit opt-in downgrade check (INTEGRITY_OK_UNSIGNED): OK"

echo "4c. Exercise default, explicit opt-in and required signature policies on an unsigned fixture."
UNSIGNED_FIXTURE="${TMP_DIR}/unsigned_no_sig_bundle"
copy_fixture "${FIXTURES_DIR}/pass_bundle" "${UNSIGNED_FIXTURE}" MANIFEST.sig.json MANIFEST.sha256.sig

OUT_NOSIG_DEFAULT="${TMP_DIR}/nosig_default.out"
SUM_NOSIG_DEFAULT="${TMP_DIR}/nosig_default.md"
: > "${OUT_NOSIG_DEFAULT}"
: > "${SUM_NOSIG_DEFAULT}"
set +e
GITHUB_OUTPUT="${OUT_NOSIG_DEFAULT}" GITHUB_STEP_SUMMARY="${SUM_NOSIG_DEFAULT}" \
  QP_BUNDLE_DIR="${UNSIGNED_FIXTURE}" \
  QP_PUBKEY="" \
  QP_FAIL_ON_HOLD="true" \
  "${PYTHON_BIN}" "${REPO_ROOT}/scripts/run_verify.py"
NOSIG_DEFAULT_RC=$?
set -e
if [[ "${NOSIG_DEFAULT_RC}" -ne 3 ]]; then
  echo "Expected exit 3 for unsigned fixture under default policy, got ${NOSIG_DEFAULT_RC}" >&2
  exit 1
fi
assert_single_output "${OUT_NOSIG_DEFAULT}" "verdict" "INTEGRITY_OK_UNSIGNED"
assert_single_output "${OUT_NOSIG_DEFAULT}" "signature_verified" "false"
assert_single_output "${OUT_NOSIG_DEFAULT}" "action_exit_code" "3"
assert_single_output "${OUT_NOSIG_DEFAULT}" "verifier_exit_code" "0"
assert_single_output "${OUT_NOSIG_DEFAULT}" "exit_code" "3"
grep -Fq 'SIGNATURE_REQUIRED' "${SUM_NOSIG_DEFAULT}"

OUT_NOSIG_OPTIN="${TMP_DIR}/nosig_optin.out"
SUM_NOSIG_OPTIN="${TMP_DIR}/nosig_optin.md"
: > "${OUT_NOSIG_OPTIN}"
: > "${SUM_NOSIG_OPTIN}"
GITHUB_OUTPUT="${OUT_NOSIG_OPTIN}" GITHUB_STEP_SUMMARY="${SUM_NOSIG_OPTIN}" \
  QP_BUNDLE_DIR="${UNSIGNED_FIXTURE}" \
  QP_PUBKEY="" \
  QP_FAIL_ON_HOLD="true" \
  QP_ALLOW_UNSIGNED="true" \
  "${PYTHON_BIN}" "${REPO_ROOT}/scripts/run_verify.py"
assert_single_output "${OUT_NOSIG_OPTIN}" "verdict" "INTEGRITY_OK_UNSIGNED"
assert_single_output "${OUT_NOSIG_OPTIN}" "signature_verified" "false"
assert_single_output "${OUT_NOSIG_OPTIN}" "action_exit_code" "0"
assert_single_output "${OUT_NOSIG_OPTIN}" "verifier_exit_code" "0"
assert_single_output "${OUT_NOSIG_OPTIN}" "exit_code" "0"

OUT_NOSIG_WITH_KEY="${TMP_DIR}/nosig_with_key.out"
SUM_NOSIG_WITH_KEY="${TMP_DIR}/nosig_with_key.md"
: > "${OUT_NOSIG_WITH_KEY}"
: > "${SUM_NOSIG_WITH_KEY}"
set +e
GITHUB_OUTPUT="${OUT_NOSIG_WITH_KEY}" GITHUB_STEP_SUMMARY="${SUM_NOSIG_WITH_KEY}" \
  QP_BUNDLE_DIR="${UNSIGNED_FIXTURE}" \
  QP_PUBKEY="${FIXTURES_DIR}/demo-pub.pem" \
  QP_ALLOW_UNSIGNED="true" \
  QP_FAIL_ON_HOLD="true" \
  "${PYTHON_BIN}" "${REPO_ROOT}/scripts/run_verify.py"
NOSIG_WITH_KEY_RC=$?
set -e
if [[ "${NOSIG_WITH_KEY_RC}" -ne 3 ]]; then
  echo "Expected exit 3 when trusted pubkey is supplied for unsigned bundle, got ${NOSIG_WITH_KEY_RC}" >&2
  exit 1
fi
assert_single_output "${OUT_NOSIG_WITH_KEY}" "verdict" "TAMPER_OR_INVALID"
assert_single_output "${OUT_NOSIG_WITH_KEY}" "signature_verified" "false"
assert_single_output "${OUT_NOSIG_WITH_KEY}" "action_exit_code" "3"
assert_single_output "${OUT_NOSIG_WITH_KEY}" "verifier_exit_code" "3"
assert_single_output "${OUT_NOSIG_WITH_KEY}" "exit_code" "3"
grep -Fq 'LEGACY_SIG_DISALLOWED_BY_POLICY' "${SUM_NOSIG_WITH_KEY}"
echo "Truly unsigned bundle checks (default blocked, opt-in downgraded, key supplied rejected): OK"

echo "ALL GITHUB ACTION TESTS PASSED (exit 0)"
