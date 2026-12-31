"""Offline regression tests for release/CI workflows, composite action, and README docs."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path
from typing import Any, ClassVar

ROOT = Path(__file__).resolve().parents[1]
PINNED_ACTION_RE = re.compile(r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$")
# The install fixtures are POSIX scripts, including the stand-in python.exe.
# Native Windows uses the real action-self-test job on windows-latest.
BASH_BIN = shutil.which("bash") if os.name == "posix" else None


def _load_validator():
    spec = importlib.util.spec_from_file_location(
        "qp_release_validate_mcp_manifests",
        ROOT / "scripts" / "validate_mcp_manifests.py",
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _find_step(steps: list[dict[str, Any]], *, name: str | None = None, step_id: str | None = None) -> tuple[int, dict[str, Any]]:
    for idx, step in enumerate(steps):
        if not isinstance(step, dict):
            continue
        if name is not None and step.get("name") == name:
            return idx, step
        if step_id is not None and step.get("id") == step_id:
            return idx, step
    raise AssertionError(f"Step not found (name={name!r}, id={step_id!r})")


def _make_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _sync_body(script: str) -> str:
    marker = "<<'PY'\n"
    if script.count(marker) != 1:
        raise AssertionError("Expected one Python heredoc")
    body = script.split(marker, 1)[1]
    end = re.search(r"(?m)^PY$", body)
    if end is None:
        raise AssertionError("Missing Python heredoc terminator")
    return body[:end.start()]


def _check_hold_assertions(script: str) -> None:
    lines = [line.strip() for line in script.split("\n") if line.strip() and not line.lstrip().startswith("#")]
    if not lines or lines[0] != "set -euo pipefail":
        raise AssertionError("Expected strict shell checks")
    # Require a straight-line series of shell tests, never a conditional, a
    # here-document, a suppressed exit, or commands hidden behind an early exit.
    if any(not re.fullmatch(r'test "\$\{[A-Z_]+\}" = "[A-Za-z0-9_]+"', line) for line in lines[1:]):
        raise AssertionError("Expected direct output assertions")
    expected = {
        "HOLD_BLOCK_OUTCOME": "failure", "HOLD_BLOCK_ACTION_RC": "2",
        "HOLD_BLOCK_VERIFIER_RC": "0", "HOLD_BLOCK_EXIT_RC": "2",
    }
    for var, value in expected.items():
        command = f'test "${{{var}}}" = "{value}"'
        if lines.count(command) != 1:
            raise AssertionError(f"Missing active assertion for {var}")


class TestPublishMcpRegistryWorkflow(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.validator = _load_validator()
        cls.workflow_path = ROOT / ".github" / "workflows" / "publish-mcp-registry.yml"
        cls.workflow = cls.validator.parse_yaml_safe(cls.workflow_path.read_text(encoding="utf-8"))
        cls.val_steps = cls.workflow["jobs"]["validate"]["steps"]
        cls.pub_steps = cls.workflow["jobs"]["publish"]["steps"]
        _, sync_step = _find_step(cls.val_steps, name="Sync server.json version from Git tag")
        cls.sync_script = sync_step["run"]

    def _run_sync_step(
        self,
        *,
        git_ref: str,
        pyproject_version: str,
        oci_identifier: str | None = "ghcr.io/quorum-proof/quorumproof-verify:0.1.0",
        include_oci: bool = True,
    ) -> tuple[subprocess.CompletedProcess[str], dict[str, Any], str]:
        if sys.version_info < (3, 11):
            self.skipTest("publish-mcp-registry.yml runs on Python 3.12 with stdlib tomllib")

        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            # Execute the exact Python body on all platforms. The CI job
            # also exercises its enclosing shell on the release runner.
            script = _sync_body(self.sync_script)
            pyproject_text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
            patched_pyproject = re.sub(
                r'(?m)^version = "[^"]+"$',
                f'version = "{pyproject_version}"',
                pyproject_text,
                count=1,
            )
            (work / "pyproject.toml").write_text(patched_pyproject, encoding="utf-8")

            server_doc = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
            if include_oci:
                for pkg in server_doc["packages"]:
                    if pkg.get("registryType") == "oci":
                        pkg["identifier"] = oci_identifier
            else:
                server_doc["packages"] = [
                    pkg for pkg in server_doc["packages"] if pkg.get("registryType") != "oci"
                ]
            orig_server_text = json.dumps(server_doc, indent=2) + "\n"
            server_path = work / "server.json"
            server_path.write_text(orig_server_text, encoding="utf-8")

            original_bytes = server_path.read_bytes()
            env = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP") if k in os.environ}
            env["GITHUB_REF"] = git_ref
            proc = subprocess.run(
                [sys.executable, "-I", "-", git_ref],
                input=script,
                cwd=str(work),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            if proc.returncode != 0:
                self.assertEqual(server_path.read_bytes(), original_bytes)
            after_text = server_path.read_text(encoding="utf-8")
            after_doc = json.loads(after_text)
            if proc.returncode == 0 and include_oci:
                # Re-run the repository's manifest validator on the final generated server.json.
                self.validator.validate_official_server_json(server_path, expect_packages=True)
            return proc, after_doc, orig_server_text

    def test_workflow_permissions_pinning_and_final_manifest_validation_order(self) -> None:
        self.validator.validate_oidc_workflow(self.workflow_path)

        self.assertEqual(self.workflow["permissions"], {"contents": "read"})
        self.assertEqual(self.workflow["jobs"]["validate"]["permissions"], {"contents": "read"})
        self.assertEqual(
            self.workflow["jobs"]["publish"]["permissions"],
            {"contents": "read", "id-token": "write"},
        )

        sync_idx, sync_step = _find_step(self.val_steps, name="Sync server.json version from Git tag")
        local_val_idx, local_val_step = _find_step(self.val_steps, name="Run local manifest validation")
        pub_val_idx, pub_val_step = _find_step(self.val_steps, name="Validate server.json with mcp-publisher")
        upload_idx, upload_step = _find_step(self.val_steps, name="Upload validated server.json artifact")
        _, download_step = _find_step(self.pub_steps, name="Download validated server.json artifact")

        self.assertLess(sync_idx, local_val_idx, "Sync must run before scripts/validate_mcp_manifests.py")
        self.assertLess(local_val_idx, upload_idx, "Local validator must run before artifact upload")
        self.assertLess(sync_idx, pub_val_idx, "Sync must run before mcp-publisher validate")
        self.assertLess(pub_val_idx, upload_idx, "mcp-publisher validate must run before artifact upload")

        # Both validators and upload must be unconditional and fail-closed.
        self.assertEqual(sync_step.get("if"), "startsWith(github.ref, 'refs/tags/v')")
        for step in (local_val_step, pub_val_step, upload_step, download_step):
            self.assertNotIn("if", step)
        for step in (sync_step, local_val_step, pub_val_step, upload_step, download_step):
            self.assertIs(step.get("continue-on-error", False), False)

        self.assertEqual(self.workflow["jobs"]["publish"]["concurrency"], {
            "group": "qp-mcp-publish-${{ github.ref }}", "cancel-in-progress": False,
        })
        self.assertEqual(local_val_step["run"].splitlines(), [
            "set -euo pipefail",
            'digest="$(sha256sum server.json | cut -c1-64)"',
            "python3 -I scripts/validate_mcp_manifests.py",
            """printf '%s  %s\\n' "$digest" server.json | sha256sum -c -""",
            """printf 'digest=%s\\n' "$digest" >> "$GITHUB_OUTPUT" """.rstrip(),
        ])
        self.assertEqual(pub_val_step["run"].splitlines(), [
            "set -euo pipefail",
            '[[ "$LOCAL_DIGEST" =~ ^[0-9a-f]{64}$ ]] || exit 1',
            """printf '%s  %s\\n' "$LOCAL_DIGEST" server.json | sha256sum -c -""",
            "./mcp-publisher validate server.json",
            """printf '%s  %s\\n' "$LOCAL_DIGEST" server.json | sha256sum -c -""",
            """printf 'digest=%s\\n' "$LOCAL_DIGEST" >> "$GITHUB_OUTPUT" """.rstrip(),
        ])
        self.assertEqual(upload_step["with"]["name"], "validated-server-json")
        self.assertEqual(upload_step["with"]["path"], "server.json")
        self.assertEqual(upload_step["with"]["if-no-files-found"], "error")
        self.assertEqual(download_step["with"]["name"], "validated-server-json")
        self.assertEqual(download_step["with"]["path"], "validated-manifest")

    def test_sync_heredoc_only_ends_on_exact_delimiter(self):
        source = "<<" + "'PY'\nPYTHON_VERSION = 3\nPY_version = 7\n"
        self.assertEqual(_sync_body(source + "PY\n"), "PYTHON_VERSION = 3\nPY_version = 7\n")
        with self.assertRaises(AssertionError):
            _sync_body(source + "PY # not the delimiter\n")

    registry_manifest: ClassVar[dict[str, str]] = {"name": "io.github.Quorum-Proof/quorumproof-verify", "version": "1.2.3"}

    def _exercise_gate(self, script, answers, *, publish=False, digest=None, registry=None, publisher_exit=0):
        """Use only fixtures for GitHub and publication. No system CLI is on PATH."""
        jq, sha = shutil.which("jq"), shutil.which("sha256sum")
        if not (BASH_BIN and jq and sha):
            self.skipTest("Release runner fixture needs Bash, jq and sha256sum")
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            tools = work / "commands"
            tools.mkdir()
            (tools / "jq").symlink_to(jq)
            (tools / "sha256sum").symlink_to(sha)
            version = "refs/tags/v1.2.3"
            (work / "validated-manifest").mkdir()
            data = json.dumps(self.registry_manifest).encode()
            if registry is None:
                registry = [(404, {"status": 404}), (200, {"server": self.registry_manifest})]
            (work / "lookups").write_text("0")
            for i, (status, body) in enumerate(registry):
                (work / f"lookup{i}").write_text(f"{json.dumps(body)}\n{status}" if status else "")
            (work / "validated-manifest/server.json").write_bytes(data)
            for i, (endpoint, response) in enumerate(answers):
                (work / f"endpoint{i}").write_text(f"repos/owner/repo/{endpoint}")
                (work / f"response{i}").write_text(json.dumps(response))
            (work / "calls").write_text("0")
            (work / "events").write_text("", encoding="utf-8")
            _make_executable(work / "mcp-publisher", """#!/bin/bash
[[ "$#" == 2 && "$1" == publish && "$2" == validated-manifest/server.json ]] || exit 91
printf done > published
printf 'publish\\n' >> events
exit "$PUBLISHER_EXIT"

""")
            # Shell builtins avoid exposing real gh, sleep or publisher binaries.
            harness = """
curl() {
  local n
  n="$(<lookups)"
  printf 'lookup\\n' >> events
  [[ "$1" == --disable && "$2" == --silent && "$3" == --show-error ]] || return 94
  [[ "$4" == --proto && "$5" == '=https' && "$6" == --connect-timeout && "$7" == 5 ]] || return 95
  [[ "$8" == --max-time && "$9" == 15 && -f "lookup$n" ]] || return 96
  [[ "${!#}" == 'https://registry.modelcontextprotocol.io/v0.1/servers/io.github.Quorum-Proof%2Fquorumproof-verify/versions/1.2.3' ]] || return 97
  printf '%s' "$((n+1))" > lookups
  [[ -s "lookup$n" ]] || return 98
  printf '%s' "$(<"lookup$n")"
}
gh() {
  local n
  n="$(<calls)"
  [[ "$#" == 2 && "$1" == api && -f "endpoint$n" && "$2" == "$(<"endpoint$n")" ]] || return 92
  printf '%s' "$((n+1))" > calls
  printf 'api\\n' >> events
  printf '%s' "$(<"response$n")"
}
sleep() {
  [[ "$#" == 1 ]] || return 93
  printf 'sleep:%s\\n' "$1" >> events
}
"""
            result = subprocess.run(
                [BASH_BIN, "-c", harness + script], cwd=work, capture_output=True,
                text=True, timeout=15, check=False,
                env={
                    "PUBLISHER_EXIT": str(publisher_exit),
                    "PATH": str(tools), "GITHUB_REPOSITORY": "owner/repo", "GITHUB_SHA": "1" * 40,
                    "GITHUB_REF": version, "GITHUB_EVENT_NAME": "push", "TAG_CREATED": "true",
                    "TAG_DELETED": "false", "TAG_PROTECTED": "true", "DRY_RUN": "false",
                    "VALIDATED_DIGEST": hashlib.sha256(data).hexdigest() if digest is None else digest,
                },
            )
            self.assertEqual((work / "published").exists(), publish, result.stderr)
            events = (work / "events").read_text(encoding="utf-8").splitlines()
            return result.returncode, int((work / "calls").read_text()), events

    def test_ci_gate_waits_for_exact_success_and_rejects_terminal_failures(self):
        guard = self.workflow["jobs"]["release-check"]
        self.assertGreater(guard["timeout-minutes"], 20)
        script = guard["steps"][0]["run"]
        endpoint = "actions/workflows/ci.yml/runs?event=push&branch=main&head_sha=" + "1" * 40 + "&per_page=1"

        def answer(status, conclusion=None, commit="1" * 40):
            return endpoint, {"workflow_runs": [{
                "head_sha": commit, "status": status, "conclusion": conclusion,
                "event": "push", "head_branch": "main",
            }]}

        good = answer("completed", "success")
        empty = (endpoint, {"workflow_runs": []})
        expected_poll_events = ["api", "sleep:15", "api", "sleep:15", "api", "sleep:15", "api"]
        self.assertEqual(
            self._exercise_gate(script, [empty, answer("queued"), answer("in_progress"), good]),
            (0, 4, expected_poll_events),
        )
        # Removing the polling delay must be observable in the recorded event stream.
        no_sleep_script = script.replace("sleep 15", ":")
        self.assertNotEqual(no_sleep_script, script)
        self.assertEqual(
            self._exercise_gate(no_sleep_script, [empty, answer("queued"), answer("in_progress"), good])[2],
            ["api", "api", "api", "api"],
        )
        for bad in [answer("completed", "failure"), answer("completed", "cancelled"),
                    answer("completed", "success", "2" * 40), (endpoint, {})]:
            with self.subTest(bad=bad):
                rc, calls, events = self._exercise_gate(script, [bad, good])
                self.assertNotEqual(rc, 0)
                self.assertEqual(calls, 1)
                self.assertEqual(events, ["api"])
        rc, calls, events = self._exercise_gate(script, [empty] * 81 + [good])
        self.assertNotEqual(rc, 0)
        self.assertEqual(calls, 81)
        self.assertEqual(events, (["api", "sleep:15"] * 80) + ["api"])

    def test_publish_requires_a_live_matching_tag_and_unchanged_digest(self):
        script = self.pub_steps[-1]["run"]
        commit = {"type": "commit", "sha": "1" * 40}
        tag = {"type": "tag", "sha": "2" * 40}
        def lookup(obj):
            return "git/ref/tags/v1.2.3", {"ref": "refs/tags/v1.2.3", "object": obj}
        annotated = "git/tags/" + tag["sha"], {"sha": tag["sha"], "object": commit}
        for responses in ([lookup(commit)], [lookup(tag), annotated]):
            self.assertEqual(
                self._exercise_gate(script, responses, publish=True),
                (0, len(responses), ["lookup"] + ["api"] * len(responses) + ["publish", "lookup"]),
            )
        for responses in ([], [lookup(tag)], [lookup(dict(commit, sha="3" * 40))], [lookup(dict(commit, type="tree"))]):
            self.assertNotEqual(self._exercise_gate(script, responses)[0], 0)
        for bad_digest in ("4" * 64, ""):
            with self.subTest(digest=bad_digest):
                rc, _calls, _events = self._exercise_gate(
                    script, [lookup(commit)], digest=bad_digest, publish=False
                )
                self.assertNotEqual(rc, 0)

    def test_tag_retries_compare_the_exact_registry_manifest(self):
        script = self.pub_steps[-1]["run"]
        tag = [("git/ref/tags/v1.2.3", {
            "ref": "refs/tags/v1.2.3", "object": {"type": "commit", "sha": "1" * 40},
        })]
        published = {"server": self.registry_manifest, "_meta": {"ignored": "registry metadata"}}
        present = (200, published)
        missing = (404, {"status": 404})
        conflict = (200, {"server": dict(self.registry_manifest, description="different")})
        self.assertEqual(
            self._exercise_gate(script, tag, registry=[present]),
            (0, 1, ["lookup", "api"]),
        )
        for refusal in (conflict, (200, {}), (404, {}), (503, {}), (301, {}), (0, {})):
            with self.subTest(refusal=refusal):
                rc, calls, events = self._exercise_gate(script, tag, registry=[refusal])
                self.assertNotEqual(rc, 0)
                self.assertEqual((calls, events), (0, ["lookup"]))
        rc, calls, events = self._exercise_gate(
            script, tag, registry=[missing, missing, present], publish=True,
        )
        self.assertEqual((rc, calls), (0, 1))
        self.assertEqual(events, ["lookup", "api", "publish", "lookup", "sleep:3", "lookup"])
        rc, _, events = self._exercise_gate(script, tag, registry=[missing] * 4, publish=True)
        self.assertNotEqual(rc, 0)
        self.assertEqual(events, ["lookup", "api", "publish", "lookup", "sleep:3",
                                  "lookup", "sleep:6", "lookup"])
        rc, _, events = self._exercise_gate(script, tag, registry=[missing, conflict], publish=True)
        self.assertNotEqual(rc, 0)
        self.assertEqual(events, ["lookup", "api", "publish", "lookup"])
        rc, _, events = self._exercise_gate(
            script, tag, registry=[missing, present], publish=True, publisher_exit=1,
        )
        self.assertNotEqual(rc, 0)
        self.assertEqual(events, ["lookup", "api", "publish"])

    def test_sync_rejects_symlinked_server_json_and_writes_atomically(self) -> None:
        if sys.version_info < (3, 11):
            self.skipTest("publish-mcp-registry.yml runs on Python 3.12 with stdlib tomllib")
        if os.name != "posix":
            self.skipTest("Symlink and atomic inode checks require POSIX")

        script = _sync_body(self.sync_script)
        base_pyproject = re.sub(
            r'(?m)^version = "[^"]+"$',
            'version = "1.2.3"',
            (ROOT / "pyproject.toml").read_text(encoding="utf-8"),
            count=1,
        )
        base_server = (ROOT / "server.json").read_text(encoding="utf-8")
        env = {k: os.environ[k] for k in ("SYSTEMROOT", "WINDIR", "TEMP", "TMP") if k in os.environ}
        env["GITHUB_REF"] = "refs/tags/v1.2.3"

        def _invoke(work: Path) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [sys.executable, "-I", "-", "refs/tags/v1.2.3"],
                input=script,
                cwd=str(work),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )

        # 1. Checked-in symlink to a writable JSON file outside the checkout must fail closed.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside = root / "outside"
            outside.mkdir()
            target = outside / "target.json"
            target.write_text(base_server, encoding="utf-8")
            target_bytes = target.read_bytes()

            work = root / "checkout"
            work.mkdir()
            (work / "pyproject.toml").write_text(base_pyproject, encoding="utf-8")
            (work / "server.json").symlink_to(target)

            proc = _invoke(work)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("regular file", proc.stderr)
            self.assertEqual(target.read_bytes(), target_bytes)
            self.assertTrue((work / "server.json").is_symlink())
            self.assertEqual(list(work.glob(".server.json.*.tmp")), [])

        # 2. Dangling symlink and directory at server.json must fail closed.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            work = root / "checkout"
            work.mkdir()
            (work / "pyproject.toml").write_text(base_pyproject, encoding="utf-8")
            missing_target = root / "must-not-be-created.json"
            (work / "server.json").symlink_to(missing_target)
            proc = _invoke(work)
            self.assertNotEqual(proc.returncode, 0)
            self.assertFalse(missing_target.exists())

            (work / "server.json").unlink()
            (work / "server.json").mkdir()
            proc_dir = _invoke(work)
            self.assertNotEqual(proc_dir.returncode, 0)
            self.assertIn("regular file", proc_dir.stderr)

        # 3. Symlinked pyproject.toml must also fail closed without mutating server.json.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            outside_py = root / "outside.toml"
            outside_py.write_text(base_pyproject, encoding="utf-8")
            work = root / "checkout"
            work.mkdir()
            (work / "pyproject.toml").symlink_to(outside_py)
            (work / "server.json").write_text(base_server, encoding="utf-8")
            orig_bytes = (work / "server.json").read_bytes()
            proc = _invoke(work)
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("regular file", proc.stderr)
            self.assertEqual((work / "server.json").read_bytes(), orig_bytes)

        # 4. Regular server.json is atomically replaced in place (new inode, mode preserved, no leftover tmp).
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            (work / "pyproject.toml").write_text(base_pyproject, encoding="utf-8")
            server_path = work / "server.json"
            server_path.write_text(base_server, encoding="utf-8")
            server_path.chmod(0o640)
            before_stat = server_path.lstat()

            proc = _invoke(work)
            self.assertEqual(proc.returncode, 0, proc.stderr)
            after_stat = server_path.lstat()
            self.assertTrue(stat.S_ISREG(after_stat.st_mode))
            self.assertNotEqual(after_stat.st_ino, before_stat.st_ino)
            self.assertEqual(stat.S_IMODE(after_stat.st_mode), 0o640)
            self.assertEqual(list(work.glob(".server.json.*.tmp")), [])
            updated_doc = json.loads(server_path.read_text(encoding="utf-8"))
            self.assertEqual(updated_doc["version"], "1.2.3")
            self.validator.validate_official_server_json(server_path, expect_packages=True)

    def test_sync_accepts_matching_tag_and_rejects_mismatched_or_invalid_tags(self) -> None:
        proc, doc, _ = self._run_sync_step(
            git_ref="refs/tags/v0.1.0",
            pyproject_version="0.1.0",
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(doc["version"], "0.1.0")
        self.assertEqual(doc["packages"][0]["version"], "0.1.0")
        self.assertEqual(doc["packages"][1]["identifier"], "ghcr.io/quorum-proof/quorumproof-verify:0.1.0")

        proc_rc, doc_rc, _ = self._run_sync_step(
            git_ref="refs/tags/v1.2.3-rc.1",
            pyproject_version="1.2.3-rc.1",
        )
        self.assertEqual(proc_rc.returncode, 0, proc_rc.stderr)
        self.assertEqual(doc_rc["version"], "1.2.3-rc.1")
        self.assertEqual(doc_rc["packages"][0]["version"], "1.2.3-rc.1")
        self.assertEqual(doc_rc["packages"][1]["identifier"], "ghcr.io/quorum-proof/quorumproof-verify:1.2.3-rc.1")

        # Tag version mismatch against pyproject.toml must fail closed without mutating server.json.
        proc_mismatch, doc_mismatch, orig_text = self._run_sync_step(
            git_ref="refs/tags/v9.9.9",
            pyproject_version="0.1.0",
        )
        self.assertNotEqual(proc_mismatch.returncode, 0)
        self.assertIn("does not match pyproject.toml", proc_mismatch.stderr)
        self.assertEqual(json.dumps(doc_mismatch, indent=2) + "\n", orig_text)

        # Invalid refs / non-SemVer tags must fail closed.
        for bad_ref in (
            "refs/tags/v",
            "refs/tags/v1.2",
            "refs/tags/v01.0.0",
            "refs/tags/v1.2.3/extra",
            "refs/tags/1.2.3",
            "refs/heads/main",
        ):
            proc_bad, doc_bad, orig_bad = self._run_sync_step(
                git_ref=bad_ref,
                pyproject_version=bad_ref.removeprefix("refs/tags/v") if bad_ref.startswith("refs/tags/v") else "1.2.3",
            )
            self.assertNotEqual(proc_bad.returncode, 0, f"Expected failure for ref {bad_ref!r}")
            if bad_ref in ("refs/tags/v1.2", "refs/tags/v01.0.0"):
                self.assertIn("not valid SemVer", proc_bad.stderr)
            self.assertEqual(json.dumps(doc_bad, indent=2) + "\n", orig_bad)

        # Build metadata '+' is valid SemVer but invalid as an OCI tag.
        proc_plus, doc_plus, orig_plus = self._run_sync_step(
            git_ref="refs/tags/v1.2.3+build.7",
            pyproject_version="1.2.3+build.7",
        )
        self.assertNotEqual(proc_plus.returncode, 0)
        self.assertIn("not a valid OCI tag", proc_plus.stderr)
        self.assertEqual(json.dumps(doc_plus, indent=2) + "\n", orig_plus)

    def test_oci_reference_parsing_preserves_ports_tags_untagged_and_rejects_digests_and_malformed(self) -> None:
        valid_cases = [
            (
                "ghcr.io/quorum-proof/quorumproof-verify:0.1.0",
                "ghcr.io/quorum-proof/quorumproof-verify:1.2.3",
            ),
            (
                "registry.example:5000/team/image:0.1.0",
                "registry.example:5000/team/image:1.2.3",
            ),
            (
                "registry.example:5000/team/image",
                "registry.example:5000/team/image:1.2.3",
            ),
            (
                "localhost:5000/team/image",
                "localhost:5000/team/image:1.2.3",
            ),
            (
                "ghcr.io/quorum-proof/quorumproof-verify",
                "ghcr.io/quorum-proof/quorumproof-verify:1.2.3",
            ),
            (
                "[::1]:5000/team/image:0.1.0",
                "[::1]:5000/team/image:1.2.3",
            ),
            (
                "[::1]:5000/team/image",
                "[::1]:5000/team/image:1.2.3",
            ),
            (
                "127.0.0.1:5000/team/sub_pkg.1/my--image",
                "127.0.0.1:5000/team/sub_pkg.1/my--image:1.2.3",
            ),
        ]
        for raw_id, expected_id in valid_cases:
            with self.subTest(oci_identifier=raw_id):
                proc, doc, _ = self._run_sync_step(
                    git_ref="refs/tags/v1.2.3",
                    pyproject_version="1.2.3",
                    oci_identifier=raw_id,
                )
                self.assertEqual(proc.returncode, 0, f"{raw_id!r} failed: {proc.stderr}")
                oci_pkg = next(p for p in doc["packages"] if p.get("registryType") == "oci")
                self.assertEqual(oci_pkg["identifier"], expected_id)

        digest = "a" * 64
        rejected_cases = [
            # Digest-qualified references must be rejected (never corrupted to @sha256:1.2.3).
            f"ghcr.io/quorum-proof/quorumproof-verify@sha256:{digest}",
            f"registry.example:5000/team/image@sha256:{digest}",
            f"ghcr.io/quorum-proof/quorumproof-verify:0.1.0@sha256:{digest}",
            f"registry.example:5000/team/image:0.1.0@sha256:{digest}",
            # Malformed references.
            "",
            "   ",
            "ghcr.io/quorum-proof/quorumproof-verify:",
            "registry.example:5000/team/image:",
            "[1:2:3]/team/image",
            "registry.example:abc/team/image",
            "registry.example:0/team/image",
            "registry.example:05000/team/image",
            "registry.example:99999/team/image",
            "registry.example:5000:6000/team/image",
            "registry.example:5000/bad:seg/image",
            "ghcr.io/quorum-proof/quorumproof-verify:0.1.0:extra",
            "ghcr.io/Quorum-Proof/quorumproof-verify:0.1.0",
            "ghcr.io//team/image:0.1.0",
            "ghcr.io/team/image@sha256:not-a-valid-digest",
        ]
        for bad_id in rejected_cases:
            with self.subTest(rejected_oci_identifier=bad_id):
                proc, doc, orig_text = self._run_sync_step(
                    git_ref="refs/tags/v1.2.3",
                    pyproject_version="1.2.3",
                    oci_identifier=bad_id,
                )
                self.assertNotEqual(proc.returncode, 0, f"Expected failure for {bad_id!r}")
                if "@sha256:" in bad_id and not bad_id.endswith("not-a-valid-digest"):
                    self.assertIn("does not support digest-qualified OCI references", proc.stderr)
                self.assertEqual(json.dumps(doc, indent=2) + "\n", orig_text)



def _expected_install_args(action_root: str, package: str) -> list[str]:
    """Two independent commands, recorded in their actual execution order."""
    opts = ["-I", "-m", "pip", "install", "--isolated", "--disable-pip-version-check", "--no-input", "--quiet"]
    return [
        *opts, "--only-binary=:all:", "--require-hashes", "-r",
        f"{action_root}/.github/action/requirements.lock",
        *opts, "--no-deps", "--no-build-isolation", package,
    ]


class TestCompositeActionAndCiWorkflow(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.validator = _load_validator()
        cls.action_path = ROOT / "action.yml"
        cls.action = cls.validator.parse_yaml_safe(cls.action_path.read_text(encoding="utf-8"))
        cls.ci_path = ROOT / ".github" / "workflows" / "ci.yml"
        cls.ci = cls.validator.parse_yaml_safe(cls.ci_path.read_text(encoding="utf-8"))

    def test_action_yml_valid_and_honest_about_offline_vs_install(self) -> None:
        self.validator.validate_action_yml(self.action_path)
        desc = self.action["description"].lower()
        self.assertIn("skip-install", desc)
        self.assertIn("network", desc)
        self.assertNotIn("completely offline", desc)
        self.assertIn("skip-install", self.action["inputs"])
        skip_desc = self.action["inputs"]["skip-install"]["description"]
        self.assertIn("python3 -I", skip_desc)
        self.assertIn("Windows", skip_desc)
        self.assertIn("allow-unsigned", self.action["inputs"])
        self.assertEqual(self.action["inputs"]["allow-unsigned"]["default"], "false")
        _, verify_step = _find_step(self.action["runs"]["steps"], step_id="verify")
        self.assertEqual(verify_step["env"].get("QP_ALLOW_UNSIGNED"), "${{ inputs.allow-unsigned }}")

    def test_action_package_source_reaches_pip_as_one_resolved_argument(self) -> None:
        if BASH_BIN is None:
            self.skipTest("Shell fixture requires Bash on POSIX")
        _, install = _find_step(self.action["runs"]["steps"], step_id="install")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            work = root / "workspace with spaces"
            (work / "local package").mkdir(parents=True)
            (work / "subdir").mkdir()
            (work / "demo").mkdir()
            (work / "shadow").symlink_to(work / "demo", target_is_directory=True)
            (work / "dist").mkdir()
            (work / "dist" / "wheel.whl").touch()
            runner_temp = root / "temp"
            runner_temp.mkdir()
            fake_bin = root / "bin"
            fake_bin.mkdir()
            # Run the real installation script. Stand in solely for venv and pip,
            # capturing the actual NUL-delimited argument vector, pip env isolation,
            # post-install check, and working directory without network I/O.
            for name in ("python", "python3"):
                _make_executable(
                    fake_bin / name,
                    r'''#!/usr/bin/env bash
set -euo pipefail
[[ "$1" == -I && "$2" == -m && "$3" == venv ]] || exit 11
dst="$4/bin/python"
if [[ "$RUNNER_OS" == Windows ]]; then dst="$4/Scripts/python.exe"; fi
mkdir -p "$(dirname "$dst")"
cat > "$dst" <<'PYTHON'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == -I && "${2:-}" == -m && "${3:-}" == pip ]]; then
  printf '%s\0' "$PWD" "${PIP_CONFIG_FILE:-}" "${PIP_TARGET:-}" "${PIP_USER:-}" "${PIP_PREFIX:-}" "${VIRTUAL_ENV:-}" > "$CAPTURE_META"
  printf '%s\0' "$@" >> "$CAPTURE_PIP"
elif [[ "${1:-}" == -I && "${2:-}" == -c ]]; then
  printf '%s\0' "$@" > "$CAPTURE_CHECK"
else
  exit 12
fi
PYTHON
chmod +x "$dst"
''',
                )
            capture_meta = root / "received-meta"
            capture_pip = root / "received-pip"
            capture_check = root / "received-check"
            env = {
                "PATH": f"{fake_bin}:/usr/bin:/bin",
                "RUNNER_TEMP": str(runner_temp),
                "GITHUB_ACTION_PATH": str(root / "installed-action"),
                "GITHUB_OUTPUT": str(root / "gh-output"),
                "CAPTURE_META": str(capture_meta),
                "CAPTURE_PIP": str(capture_pip),
                "CAPTURE_CHECK": str(capture_check),
                "PIP_TARGET": str(root / "hostile-target"),
                "PIP_USER": "1",
                "PIP_PREFIX": str(root / "hostile-prefix"),
                "PIP_CONFIG_FILE": str(root / "hostile-pip.conf"),
                "VIRTUAL_ENV": str(root / "hostile-venv"),
            }
            cases = [
                ("Linux", "./subdir", f"{work}/./subdir"),
                ("Linux", "./local package", f"{work}/./local package"),
                ("Linux", "./local package[cryptography]", f"{work}/./local package[cryptography]"),
                ("Linux", ".[cryptography]", f"{work}/.[cryptography]"),
                ("Linux", "dist/wheel.whl", f"{work}/dist/wheel.whl"),
                ("Linux", "dist/wheel.whl[extras]", f"{work}/dist/wheel.whl[extras]"),
                ("Linux", "demo.whl[foo,bar]", f"{work}/demo.whl[foo,bar]"),
                ("Windows", r"dist\wheel.whl[extras]", f"{work}/dist/wheel.whl[extras]"),
                ("Windows", r".\subdir[extras]", f"{work}/./subdir[extras]"),
            ]
            for absolute in (
                r"C:\build dir\demo.whl", r"D:\dist\demo.whl[extra]", "E:/tool[crypto]",
                r"\\build\artifacts\demo.whl", "//build/artifacts/demo.whl", "/opt/pkg.whl[extra]",
            ):
                cases.append(("Windows", absolute, absolute))
            for spec in (
                "demo", "demo[crypto]", "shadow", "shadow[crypto]", "demo[crypto]>=1.2", "pkg @ file:///wheels/pkg.whl",
                "git+https://example.invalid/org/pkg.git@v1", "https://example.invalid/wheel.whl",
                "pkg[crypto] @ https://example.invalid/demo.whl", "file:./local.whl",
            ):
                cases.append(("Linux", spec, spec))
            for runner, source, expected in cases:
                with self.subTest(runner=runner, source=source):
                    for p in (capture_meta, capture_pip, capture_check):
                        p.write_bytes(b"")
                    proc = subprocess.run(
                        [BASH_BIN, "-c", install["run"]], cwd=work,
                        env={**env, "RUNNER_OS": runner, "QP_PACKAGE_SOURCE": source},
                        capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    raw_meta = capture_meta.read_bytes()
                    self.assertTrue(raw_meta.endswith(b"\0"))
                    meta = [x.decode("utf-8") for x in raw_meta[:-1].split(b"\0")]
                    self.assertEqual(
                        meta,
                        [str(runner_temp), "nul" if runner == "Windows" else "/dev/null", "", "", "", ""],
                    )
                    raw_pip = capture_pip.read_bytes()
                    self.assertTrue(raw_pip.endswith(b"\0"))
                    pip_argv = [x.decode("utf-8") for x in raw_pip[:-1].split(b"\0")]
                    self.assertEqual(
                        pip_argv,
                        _expected_install_args(env["GITHUB_ACTION_PATH"], expected),
                    )
                    raw_check = capture_check.read_bytes()
                    self.assertTrue(raw_check.endswith(b"\0"))
                    check_argv = [x.decode("utf-8") for x in raw_check[:-1].split(b"\0")]
                    self.assertEqual(len(check_argv), 4)
                    self.assertEqual(check_argv[:2], ["-I", "-c"])
                    self.assertEqual(Path(check_argv[3]).parent, runner_temp)

            # Leading-dash package-source values must be rejected before invoking pip.
            capture_pip.write_bytes(b"")
            bad_proc = subprocess.run(
                [BASH_BIN, "-c", install["run"]], cwd=work,
                env={**env, "RUNNER_OS": "Linux", "QP_PACKAGE_SOURCE": "--target=/tmp/outside"},
                capture_output=True, text=True, check=False,
            )
            self.assertNotEqual(bad_proc.returncode, 0)
            self.assertEqual(capture_pip.read_bytes(), b"")

    def test_action_install_step_resolves_windows_and_posix_venv_interpreters(self) -> None:
        if BASH_BIN is None:
            self.skipTest("POSIX shell fixture requires a POSIX host with Bash")
        _, install_step = _find_step(self.action["runs"]["steps"], step_id="install")
        install_script = install_step["run"]

        variants = [
            ("Windows", "python", "python3", "Scripts/python.exe", "nul"),
            ("Linux", "python3", "python", "bin/python", "/dev/null"),
        ]
        for runner_os, expected_py, forbidden_py, rel_venv_py, expected_null_dev in variants:
            with self.subTest(runner_os=runner_os), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                fake_bin = root / "bin"
                fake_bin.mkdir()
                pip_log = root / "pip.nul"
                env_log = root / "env.nul"
                check_log = root / "check.nul"
                gh_out = root / "gh.out"
                gh_out.write_text("", encoding="utf-8")
                action_dir = root / "action_src"
                action_dir.mkdir()
                runner_temp = root / "temp"
                runner_temp.mkdir()

                _make_executable(
                    fake_bin / forbidden_py,
                    f'#!/usr/bin/env bash\necho "UNEXPECTED {forbidden_py} ON {runner_os}" >&2\nexit 99\n',
                )
                _make_executable(
                    fake_bin / expected_py,
                    f"""#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == "-I" && "$2" == "-m" && "$3" == "venv" ]]; then
  venv_dir="$4"
  venv_py="${{venv_dir}}/{rel_venv_py}"
  mkdir -p "$(dirname "${{venv_py}}")"
  cat > "${{venv_py}}" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${{1:-}}" == "-I" && "${{2:-}}" == "-m" && "${{3:-}}" == "pip" ]]; then
  printf '%s\\0' "$@" >> "$CAPTURE_PIP"
  printf '%s\\0' "${{PIP_CONFIG_FILE:-}}" "${{PIP_TARGET:-}}" "${{PIP_USER:-}}" "${{PIP_PREFIX:-}}" "${{VIRTUAL_ENV:-}}" > "$CAPTURE_ENV"
elif [[ "${{1:-}}" == "-I" && "${{2:-}}" == "-c" ]]; then
  printf '%s\\0' "$@" > "$CAPTURE_CHECK"
else
  echo "Unexpected venv python args: $*" >&2
  exit 97
fi
EOF
  chmod +x "${{venv_py}}"
  exit 0
fi
echo "Unexpected {expected_py} args: $*" >&2
exit 98
""",
                )
                env = {
                    "PATH": f"{fake_bin}{os.pathsep}/usr/bin{os.pathsep}/bin",
                    "RUNNER_OS": runner_os,
                    "RUNNER_TEMP": str(runner_temp),
                    "GITHUB_ACTION_PATH": str(action_dir),
                    "CAPTURE_PIP": str(pip_log),
                    "CAPTURE_ENV": str(env_log),
                    "CAPTURE_CHECK": str(check_log),
                    "GITHUB_OUTPUT": str(gh_out),
                    "QP_PACKAGE_SOURCE": "",
                    "PIP_TARGET": str(root / "redirected-target"),
                    "PIP_CONFIG_FILE": str(root / "evil-pip.conf"),
                    "PIP_USER": "1",
                    "PIP_PREFIX": str(root / "redirected-prefix"),
                    "VIRTUAL_ENV": str(root / "outer-venv"),
                }
                proc = subprocess.run(
                    [BASH_BIN, "-c", install_script],
                    cwd=str(root),
                    env=env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                out_lines = gh_out.read_text(encoding="utf-8").splitlines()
                self.assertEqual(len(out_lines), 1)
                self.assertTrue(out_lines[0].startswith("python_bin="))
                self.assertTrue(out_lines[0].endswith("/" + rel_venv_py), out_lines[0])
                raw_pip = pip_log.read_bytes()
                self.assertTrue(raw_pip.endswith(b"\0"))
                pip_argv = [arg.decode("utf-8") for arg in raw_pip[:-1].split(b"\0")]
                self.assertEqual(
                    pip_argv,
                    _expected_install_args(env["GITHUB_ACTION_PATH"], str(action_dir)),
                )
                raw_env = env_log.read_bytes()
                self.assertTrue(raw_env.endswith(b"\0"))
                pip_env = [val.decode("utf-8") for val in raw_env[:-1].split(b"\0")]
                self.assertEqual(pip_env, [expected_null_dev, "", "", "", ""])
                raw_check = check_log.read_bytes()
                self.assertTrue(raw_check.endswith(b"\0"))
                check_argv = [arg.decode("utf-8") for arg in raw_check[:-1].split(b"\0")]
                self.assertEqual(len(check_argv), 4)
                self.assertEqual(check_argv[:2], ["-I", "-c"])
                emitted_py = out_lines[0].split("=", 1)[1]
                self.assertEqual(check_argv[3], str(Path(emitted_py).parents[1]))

    def test_action_install_with_local_dir_and_wheel_verifies_signed_bundle_in_isolated_venv(self) -> None:
        if BASH_BIN is None:
            self.skipTest("POSIX shell fixture requires a POSIX host with Bash")
        crypto_spec = importlib.util.find_spec("cryptography")
        if crypto_spec is None or not crypto_spec.origin:
            self.skipTest("Local cryptography package required for offline signed verification fixture")

        # Keep action.yml's independent cryptography requirement aligned with pyproject.toml.
        pyproject_text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn('cryptography = ["cryptography>=41"]', pyproject_text)

        _, install_step = _find_step(self.action["runs"]["steps"], step_id="install")
        _, verify_step = _find_step(self.action["runs"]["steps"], step_id="verify")
        crypto_site_packages = Path(crypto_spec.origin).resolve().parent.parent

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            work = root / "workspace"
            work.mkdir()
            runner_temp = root / "temp"
            runner_temp.mkdir()
            fake_bin = root / "bin"
            fake_bin.mkdir()
            outside_target = root / "outside_target"
            outside_target.mkdir()
            bad_pip_conf = root / "bad_pip.conf"
            bad_pip_conf.write_text(f"[global]\ntarget = {outside_target}\n", encoding="utf-8")

            # Prepare a plain local package directory (no extras) and a plain .whl archive.
            local_pkg = work / "local_pkg"
            shutil.copytree(ROOT / "src" / "quorumproof_verify", local_pkg / "src" / "quorumproof_verify")
            (work / "dist").mkdir()
            wheel_path = work / "dist" / "quorumproof_verify-0.1.0-py3-none-any.whl"
            with zipfile.ZipFile(wheel_path, "w") as zf:
                src_root = ROOT / "src" / "quorumproof_verify"
                for item in sorted(src_root.rglob("*")):
                    if item.is_file() and "__pycache__" not in item.parts:
                        zf.write(item, f"quorumproof_verify/{item.relative_to(src_root).as_posix()}")

            # Synthetic offline pip engine using only stdlib + preinstalled local cryptography copy.
            fake_pip_py = root / "fake pip $fixture.py"
            fake_pip_py.write_text(
                """import os, pathlib, shutil, sys, zipfile

venv_dir = pathlib.Path(sys.argv[1]).resolve()
crypto_sp = pathlib.Path(sys.argv[2]).resolve()
args = sys.argv[3:]
assert args[:4] == ["-I", "-m", "pip", "install"], f"unexpected pip args: {args!r}"

isolated = "--isolated" in args
reqs = [a for a in args[4:] if not a.startswith("-")]
mode = os.environ.get("FAKE_PIP_MODE", "normal")

site_packages = next((venv_dir / "lib").glob("python*/site-packages"))
# Simulate PIP_TARGET redirecting install outside the venv if isolation was not enforced.
if (not isolated and os.environ.get("PIP_TARGET")) or mode == "redirect_outside":
    dest = pathlib.Path(os.environ.get("FAKE_OUTSIDE_DEST", ""))
else:
    dest = site_packages
if os.environ.get("PIP_CONFIG_FILE") != "/dev/null":
    raise SystemExit(f"Expected PIP_CONFIG_FILE=/dev/null, got {os.environ.get('PIP_CONFIG_FILE')!r}")

if "--require-hashes" in args:
    assert "--only-binary=:all:" in args
    lock = pathlib.Path(args[args.index("-r") + 1])
    assert lock == pathlib.Path(os.environ["GITHUB_ACTION_PATH"]) / ".github/action/requirements.lock"
    assert any(line.startswith("cryptography==") for line in lock.read_text().splitlines())
    if mode != "omit_cryptography":
        for entry in crypto_sp.iterdir():
            if not entry.name.lower().startswith(("cryptography", "cffi", "pycparser", "_cffi_backend")):
                continue
            target = dest / entry.name
            if entry.is_dir():
                shutil.copytree(entry, target, dirs_exist_ok=True)
            elif entry.is_file():
                shutil.copy2(entry, target)
    sys.exit(0)

assert "--no-deps" in args and "--no-build-isolation" in args
pkg_spec, = reqs
spec_path = pathlib.Path(pkg_spec.split("[", 1)[0])
if mode == "symlink_outside":
    outside_pkg = pathlib.Path(os.environ["FAKE_OUTSIDE_DEST"]) / "quorumproof_verify"
    if outside_pkg.exists():
        shutil.rmtree(outside_pkg)
    shutil.copytree(spec_path / "src" / "quorumproof_verify", outside_pkg)
    (site_packages / "quorumproof_verify").symlink_to(outside_pkg, target_is_directory=True)
elif spec_path.is_dir():
    shutil.copytree(spec_path / "src" / "quorumproof_verify", dest / "quorumproof_verify")
elif spec_path.is_file() and spec_path.suffix == ".whl":
    with zipfile.ZipFile(spec_path, "r") as zf:
        zf.extractall(dest)
else:
    raise SystemExit(f"Unsupported synthetic package source: {pkg_spec!r}")

""",
                encoding="utf-8",
            )

            _make_executable(
                fake_bin / "python3",
                """#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "-I" && "${2:-}" == "-m" && "${3:-}" == "venv" ]]; then
  venv_dir="$4"
  "$FIXTURE_PYTHON" -I -m venv --without-pip "${venv_dir}"
  mv "${venv_dir}/bin/python" "${venv_dir}/bin/python.real"
  cat > "${venv_dir}/bin/python" <<'WRAPPER'
#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" == "-I" && "${2:-}" == "-m" && "${3:-}" == "pip" ]]; then
  exec "$FIXTURE_PYTHON" -I "$FIXTURE_PIP" "${0%/bin/python}" "$FIXTURE_CRYPTO" "$@"
fi
exec "${0}.real" "$@"
WRAPPER
  chmod +x "${venv_dir}/bin/python"
  exit 0
fi
exec "$FIXTURE_PYTHON" "$@"
""",
            )

            base_env = {
                "PATH": f"{fake_bin}{os.pathsep}/usr/bin{os.pathsep}/bin",
                "RUNNER_OS": "Linux",
                "RUNNER_TEMP": str(runner_temp),
                "GITHUB_ACTION_PATH": str(ROOT),
                "PIP_TARGET": str(outside_target),
                "PIP_CONFIG_FILE": str(bad_pip_conf),
                "PIP_USER": "1",
                "PIP_PREFIX": str(outside_target),
                "VIRTUAL_ENV": str(outside_target),
                "FAKE_OUTSIDE_DEST": str(outside_target),
                "FIXTURE_PYTHON": sys.executable,
                "FIXTURE_PIP": str(fake_pip_py),
                "FIXTURE_CRYPTO": str(crypto_site_packages),
            }

            # 1. Both a plain local directory and a plain wheel install cryptography independently
            #    inside the isolated venv and pass signed Ed25519 verification end-to-end.
            for label, pkg_source in (
                ("local_directory", "./local_pkg"),
                ("wheel", "dist/quorumproof_verify-0.1.0-py3-none-any.whl"),
            ):
                with self.subTest(source=label):
                    gh_out = root / f"{label}.out"
                    gh_out.write_text("", encoding="utf-8")
                    install_proc = subprocess.run(
                        [BASH_BIN, "-c", install_step["run"]],
                        cwd=work,
                        env={**base_env, "GITHUB_OUTPUT": str(gh_out), "QP_PACKAGE_SOURCE": pkg_source},
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(install_proc.returncode, 0, install_proc.stderr)
                    out_lines = gh_out.read_text(encoding="utf-8").splitlines()
                    self.assertEqual(len(out_lines), 1)
                    python_bin = out_lines[0].split("=", 1)[1]

                    verify_out = root / f"{label}.verify.out"
                    verify_sum = root / f"{label}.verify.md"
                    verify_out.write_text("", encoding="utf-8")
                    verify_sum.write_text("", encoding="utf-8")
                    verify_proc = subprocess.run(
                        [BASH_BIN, "-c", verify_step["run"]],
                        cwd=ROOT,
                        env={
                            "PATH": base_env["PATH"],
                            "RUNNER_OS": "Linux",
                            "RUNNER_TEMP": str(runner_temp),
                            "GITHUB_ACTION_PATH": str(ROOT),
                            "GITHUB_OUTPUT": str(verify_out),
                            "GITHUB_STEP_SUMMARY": str(verify_sum),
                            "QP_BUNDLE_DIR": "tests/fixtures/action/pass_bundle",
                            "QP_PUBKEY": "tests/fixtures/action/demo-pub.pem",
                            "QP_ALLOW_LEGACY_SIG": "false",
                            "QP_ALLOW_UNSIGNED": "false",
                            "QP_FAIL_ON_HOLD": "true",
                            "QP_PYTHON_BIN": python_bin,
                        },
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(verify_proc.returncode, 0, verify_proc.stderr)
                    outputs = dict(
                        line.split("=", 1) for line in verify_out.read_text(encoding="utf-8").splitlines() if "=" in line
                    )
                    self.assertEqual(outputs["verdict"], "PASS_READY_FOR_RELEASE")
                    self.assertEqual(outputs["signature_verified"], "true")
                    self.assertEqual(outputs["action_exit_code"], "0")

            # 2. Post-install check fails closed if installation lands outside the venv or omits cryptography.
            for failure_mode in ("redirect_outside", "symlink_outside", "omit_cryptography"):
                with self.subTest(failure_mode=failure_mode):
                    fail_out = root / f"{failure_mode}.out"
                    fail_out.write_text("", encoding="utf-8")
                    outside_case = root / f"outside_{failure_mode}"
                    outside_case.mkdir()
                    proc = subprocess.run(
                        [BASH_BIN, "-c", install_step["run"]],
                        cwd=work,
                        env={
                            **base_env,
                            "GITHUB_OUTPUT": str(fail_out),
                            "QP_PACKAGE_SOURCE": "./local_pkg",
                            "FAKE_PIP_MODE": failure_mode,
                            "FAKE_OUTSIDE_DEST": str(outside_case),
                        },
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertNotEqual(proc.returncode, 0)
                    self.assertEqual(fail_out.read_text(encoding="utf-8"), "")

    def test_action_verify_step_windows_skip_install_and_no_crlf_pollution(self) -> None:
        if BASH_BIN is None:
            self.skipTest("POSIX shell fixture requires a POSIX host with Bash")
        _, verify_step = _find_step(self.action["runs"]["steps"], step_id="verify")
        verify_script = verify_step["run"]

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            action_dir = root / "action_src"
            (action_dir / "scripts").mkdir(parents=True)
            runner_temp = root / "temp"
            runner_temp.mkdir()
            workspace = root / "workspace"
            bundle_rel = workspace / "bundle"
            bundle_rel.mkdir(parents=True)
            pubkey_rel = workspace / "key.pem"
            pubkey_rel.write_text("dummy\n", encoding="utf-8")
            capture_path = root / "captured.json"
            crlf_marker = root / "emitted-crlf"

            _make_executable(
                fake_bin / "python3",
                '#!/usr/bin/env bash\necho "UNEXPECTED python3 ON WINDOWS SKIP-INSTALL" >&2\nexit 99\n',
            )
            _make_executable(
                fake_bin / "python",
                """#!/usr/bin/env bash
if [[ "$2" == "-c" ]]; then
  "$FIXTURE_PYTHON" "$@" || exit $?
  printf '\\r\\n' || exit $?
  printf '1' >> "$CRLF_MARKER"
else
  exec "$FIXTURE_PYTHON" "$@"
fi
""",
            )
            (action_dir / "scripts" / "run_verify.py").write_text(
                f"""import json, os, pathlib
pathlib.Path({str(capture_path)!r}).write_text(
    json.dumps({{
        "bundle_dir": os.environ.get("QP_BUNDLE_DIR"),
        "pubkey": os.environ.get("QP_PUBKEY"),
        "cwd": os.getcwd(),
    }}),
    encoding="utf-8",
)
""",
                encoding="utf-8",
            )
            env = {
                "PATH": f"{fake_bin}{os.pathsep}/usr/bin{os.pathsep}/bin",
                "RUNNER_OS": "Windows",
                "RUNNER_TEMP": str(runner_temp),
                "GITHUB_ACTION_PATH": str(action_dir),
                "CRLF_MARKER": str(crlf_marker),
                "FIXTURE_PYTHON": sys.executable,
                "QP_BUNDLE_DIR": "bundle",
                "QP_PUBKEY": "key.pem",
                "QP_ALLOW_LEGACY_SIG": "false",
                "QP_FAIL_ON_HOLD": "true",
                "QP_PYTHON_BIN": "",
            }
            proc = subprocess.run(
                [BASH_BIN, "-c", verify_script],
                cwd=str(workspace),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(crlf_marker.read_bytes(), b"1")
            captured = json.loads(capture_path.read_text(encoding="utf-8"))
            self.assertEqual(captured["bundle_dir"], str(bundle_rel.resolve()))
            self.assertEqual(captured["pubkey"], str(pubkey_rel.resolve()))
            self.assertNotIn("\r", captured["bundle_dir"])
            self.assertNotIn("\r", captured["pubkey"])
            self.assertEqual(Path(captured["cwd"]).resolve(), runner_temp.resolve())
            self.assertEqual(list(runner_temp.glob("qp-paths.*")), [])

            # Tilde paths must remain unprefixed by workspace CWD so run_verify.py handles expanduser().
            env_tilde = dict(env)
            env_tilde["QP_BUNDLE_DIR"] = "~/bundle"
            env_tilde["QP_PUBKEY"] = "~/key.pem"
            proc_tilde = subprocess.run(
                [BASH_BIN, "-c", verify_script],
                cwd=str(workspace),
                env=env_tilde,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_tilde.returncode, 0, proc_tilde.stderr)
            self.assertEqual(crlf_marker.read_bytes(), b"11")
            captured_tilde = json.loads(capture_path.read_text(encoding="utf-8"))
            self.assertEqual(captured_tilde["bundle_dir"], "~/bundle")
            self.assertEqual(captured_tilde["pubkey"], "~/key.pem")

            # Valid POSIX filenames containing trailing/embedded CR or LF must be preserved verbatim.
            posix_env = {
                **env,
                "RUNNER_OS": "Linux",
                "QP_PYTHON_BIN": sys.executable,
            }
            for suffix in ("\n", "\r", "\r\n"):
                with self.subTest(suffix=suffix):
                    b_name = f"bundle{suffix}"
                    k_name = f"key{suffix}"
                    (workspace / b_name).mkdir()
                    (workspace / k_name).write_text("dummy\n", encoding="utf-8")
                    proc_special = subprocess.run(
                        [BASH_BIN, "-c", verify_script],
                        cwd=str(workspace),
                        env={**posix_env, "QP_BUNDLE_DIR": b_name, "QP_PUBKEY": k_name},
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(proc_special.returncode, 0, proc_special.stderr)
                    captured_special = json.loads(capture_path.read_text(encoding="utf-8"))
                    expected_bundle = os.path.join(str(workspace.resolve()), b_name)
                    expected_key = os.path.join(str(workspace.resolve()), k_name)
                    self.assertEqual(captured_special["bundle_dir"], expected_bundle)
                    self.assertEqual(captured_special["pubkey"], expected_key)
                    self.assertTrue(Path(captured_special["bundle_dir"]).is_dir())
                    self.assertTrue(Path(captured_special["pubkey"]).is_file())
                    self.assertEqual(list(runner_temp.glob("qp-paths.*")), [])

            proc_tilde_crlf = subprocess.run(
                [BASH_BIN, "-c", verify_script],
                cwd=str(workspace),
                env={**posix_env, "QP_BUNDLE_DIR": "~/bundle\n", "QP_PUBKEY": "~/key\r"},
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_tilde_crlf.returncode, 0, proc_tilde_crlf.stderr)
            captured_tc = json.loads(capture_path.read_text(encoding="utf-8"))
            self.assertEqual(captured_tc["bundle_dir"], "~/bundle\n")
            self.assertEqual(captured_tc["pubkey"], "~/key\r")

    def test_ci_yml_permissions_pinning_windows_self_test_and_hold_blocking(self) -> None:
        self.assertEqual(self.ci.get("permissions"), {"contents": "read"})
        for job in self.ci["jobs"].values():
            self.assertEqual(job.get("permissions", self.ci["permissions"]), {"contents": "read"})

        # All external actions in ci.yml must remain 40-char SHA pinned.
        uses_refs = self.validator._collect_uses_refs(self.ci["jobs"])
        external_refs = [ref for ref in uses_refs if not ref.startswith("./")]
        self.assertTrue(external_refs)
        for ref in external_refs:
            self.assertRegex(ref, PINNED_ACTION_RE, f"Unpinned CI action reference: {ref!r}")

        # Preserve required test matrix (including 3.12) and windows pytest matrix.
        self.assertIn("3.12", self.ci["jobs"]["test"]["strategy"]["matrix"]["python-version"])
        self.assertEqual(self.ci["jobs"]["windows"]["runs-on"], "windows-latest")

        # Composite action self-test runs on both Ubuntu and Windows.
        self_test = self.ci["jobs"]["action-self-test"]
        self.assertEqual(self_test["runs-on"], "${{ matrix.os }}")
        os_matrix = self_test["strategy"]["matrix"]["os"]
        self.assertIn("ubuntu-latest", os_matrix)
        self.assertIn("windows-latest", os_matrix)

        steps = self_test["steps"]
        _, hold_allow = _find_step(steps, step_id="verify-hold")
        self.assertEqual(hold_allow["with"]["fail-on-hold"], "false")

        block_index, hold_block = _find_step(steps, step_id="verify-hold-block")
        self.assertEqual(hold_block["with"]["fail-on-hold"], "true")
        self.assertEqual(hold_block["with"]["bundle-dir"], "tests/fixtures/action/hold_bundle")
        self.assertIs(hold_block.get("continue-on-error"), True)

        assert_index, assert_step = _find_step(steps, name="Assert composite action outputs")
        self.assertGreater(assert_index, block_index)
        self.assertNotIn("if", assert_step)
        self.assertIs(assert_step.get("continue-on-error", False), False)
        self.assertEqual(assert_step.get("shell"), "bash")
        assert_env = assert_step["env"]
        self.assertEqual(assert_env["HOLD_BLOCK_OUTCOME"], "${{ steps.verify-hold-block.outcome }}")
        self.assertEqual(assert_env["HOLD_BLOCK_ACTION_RC"], "${{ steps.verify-hold-block.outputs.action_exit_code }}")
        self.assertEqual(assert_env["HOLD_BLOCK_VERIFIER_RC"], "${{ steps.verify-hold-block.outputs.verifier_exit_code }}")
        assert_run = assert_step["run"]
        self.assertEqual(assert_env["HOLD_BLOCK_EXIT_RC"], "${{ steps.verify-hold-block.outputs.exit_code }}")
        _check_hold_assertions(assert_run)
        for var in ("OUTCOME", "ACTION_RC", "VERIFIER_RC", "EXIT_RC"):
            command = next(line for line in assert_run.splitlines() if "HOLD_BLOCK_" + var in line)
            for changed in ("# " + command, command + " || true", "if false; then\n" + command + "\nfi"):
                with self.subTest(command=changed), self.assertRaises(AssertionError):
                    _check_hold_assertions(assert_run.replace(command, changed))

        _, skip_step = _find_step(steps, step_id="verify-skip-install")
        self.assertEqual(skip_step["with"]["skip-install"], "true")
        self.assertEqual(skip_step["env"]["QP_TEST_FORBID_INSTALL"], "1")
        self.assertEqual(skip_step["with"]["package-source"], "./__skip_install_must_never_be_installed__.whl")
        self.assertFalse((ROOT / skip_step["with"]["package-source"]).exists())

        # Pre-install step must also run under bash for cross-platform matrix compatibility.
        _, preinstall_step = _find_step(steps, name="Pre-install for skip-install verification")
        self.assertEqual(preinstall_step.get("shell"), "bash")


class TestReadmeActionOfflineDocs(unittest.TestCase):
    def test_readme_distinguishes_offline_verification_from_install_and_documents_skip_install(self) -> None:
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("mcp-name: io.github.Quorum-Proof/quorumproof-verify", readme)
        self.assertIn("skip-install: 'true'", readme)
        self.assertIn("python3 -I", readme)
        self.assertIn("cryptography", readme)
        self.assertIn("actions/setup-python", readme)
        self.assertIn("Network note:", readme)
        # Keep compatibility with test_packaging_and_manifests.py install-source invariant.
        bare = [
            line.strip()
            for line in readme.splitlines()
            if "pip install" in line
            and "quorumproof-verify" in line
            and "github.com/Quorum-Proof/quorumproof-verify" not in line
        ]
        self.assertEqual(bare, [])


if __name__ == "__main__":
    unittest.main()
