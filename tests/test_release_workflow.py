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
from pathlib import Path
from typing import Any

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

        self.assertIn("python3 -I scripts/validate_mcp_manifests.py", local_val_step["run"])
        self.assertIn("./mcp-publisher validate server.json", pub_val_step["run"])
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

    def _exercise_gate(self, script, answers, *, publish=False, digest=None):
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
            data = b"{}"
            (work / "validated-manifest/server.json").write_bytes(data)
            for i, (endpoint, response) in enumerate(answers):
                (work / f"endpoint{i}").write_text(f"repos/owner/repo/{endpoint}")
                (work / f"response{i}").write_text(json.dumps(response))
            (work / "calls").write_text("0")
            _make_executable(work / "mcp-publisher", """#!/bin/bash
[[ "$#" == 2 && "$1" == publish && "$2" == validated-manifest/server.json ]] || exit 91
printf done > published
""")
            # Shell builtins avoid exposing real gh, sleep or publisher binaries.
            harness = """
gh() {
  local n
  n="$(<calls)"
  [[ "$#" == 2 && "$1" == api && -f "endpoint$n" && "$2" == "$(<"endpoint$n")" ]] || return 92
  printf '%s' "$((n+1))" > calls
  printf '%s' "$(<"response$n")"
}
sleep() { [[ "$#" == 1 && "$1" == 15 ]]; }
"""
            result = subprocess.run(
                [BASH_BIN, "-c", harness + script], cwd=work, capture_output=True,
                text=True, timeout=15, check=False,
                env={
                    "PATH": str(tools), "GITHUB_REPOSITORY": "owner/repo", "GITHUB_SHA": "1" * 40,
                    "GITHUB_REF": version, "GITHUB_EVENT_NAME": "push", "TAG_CREATED": "true",
                    "TAG_DELETED": "false", "TAG_PROTECTED": "true", "DRY_RUN": "false",
                    "VALIDATED_DIGEST": digest or hashlib.sha256(data).hexdigest(),
                },
            )
            self.assertEqual((work / "published").exists(), publish, result.stderr)
            return result.returncode, int((work / "calls").read_text())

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
        self.assertEqual(self._exercise_gate(script, [empty, answer("queued"), answer("in_progress"), good]), (0, 4))
        for bad in [answer("completed", "failure"), answer("completed", "cancelled"),
                    answer("completed", "success", "2" * 40), (endpoint, {})]:
            with self.subTest(bad=bad):
                rc, calls = self._exercise_gate(script, [bad, good])
                self.assertNotEqual(rc, 0)
                self.assertEqual(calls, 1)
        rc, calls = self._exercise_gate(script, [empty] * 81 + [good])
        self.assertNotEqual(rc, 0)
        self.assertEqual(calls, 81)

    def test_publish_requires_a_live_matching_tag_and_unchanged_digest(self):
        script = self.pub_steps[-1]["run"]
        commit = {"type": "commit", "sha": "1" * 40}
        tag = {"type": "tag", "sha": "2" * 40}
        def lookup(obj):
            return "git/ref/tags/v1.2.3", {"ref": "refs/tags/v1.2.3", "object": obj}
        annotated = "git/tags/" + tag["sha"], {"sha": tag["sha"], "object": commit}
        for responses in ([lookup(commit)], [lookup(tag), annotated]):
            self.assertEqual(self._exercise_gate(script, responses, publish=True), (0, len(responses)))
        for responses in ([], [lookup(tag)], [lookup(dict(commit, sha="3" * 40))], [lookup(dict(commit, type="tree"))]):
            self.assertNotEqual(self._exercise_gate(script, responses)[0], 0)
        self.assertNotEqual(self._exercise_gate(script, [lookup(commit)], digest="4" * 64)[0], 0)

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
                self.assertEqual(json.dumps(doc, indent=2) + "\n", orig_text)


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
            # capturing the actual argument and working directory without network I/O.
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
[[ "$#" == 8 && "$1" == -I && "$2" == -m && "$3" == pip && "$4" == install ]] || exit 12
printf '%s\n%s' "$PWD" "$8" > "$CAPTURE"
PYTHON
chmod +x "$dst"
''',
                )
            capture = root / "received"
            env = {
                "PATH": f"{fake_bin}:/usr/bin:/bin",
                "RUNNER_TEMP": str(runner_temp),
                "GITHUB_ACTION_PATH": str(root / "installed-action"),
                "GITHUB_OUTPUT": str(root / "gh-output"),
                "CAPTURE": str(capture),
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
                    capture.write_text("", encoding="utf-8")
                    proc = subprocess.run(
                        [BASH_BIN, "-c", install["run"]], cwd=work,
                        env={**env, "RUNNER_OS": runner, "QP_PACKAGE_SOURCE": source},
                        capture_output=True, text=True, check=False,
                    )
                    self.assertEqual(proc.returncode, 0, proc.stderr)
                    self.assertEqual(capture.read_text(encoding="utf-8"), f"{runner_temp}\n{expected}")

    def test_action_install_step_resolves_windows_and_posix_venv_interpreters(self) -> None:
        if BASH_BIN is None:
            self.skipTest("POSIX shell fixture requires a POSIX host with Bash")
        _, install_step = _find_step(self.action["runs"]["steps"], step_id="install")
        install_script = install_step["run"]

        # 1. Windows runner: invokes `python -I -m venv`, uses Scripts/python.exe for pip and python_bin output.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            pip_log = root / "win_pip.log"
            gh_out = root / "win.out"
            gh_out.write_text("", encoding="utf-8")
            action_dir = root / "action_src"
            action_dir.mkdir()
            runner_temp = root / "temp"
            runner_temp.mkdir()

            _make_executable(
                fake_bin / "python3",
                '#!/usr/bin/env bash\necho "UNEXPECTED python3 ON WINDOWS" >&2\nexit 99\n',
            )
            _make_executable(
                fake_bin / "python",
                f"""#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == "-I" && "$2" == "-m" && "$3" == "venv" ]]; then
  venv_dir="$4"
  mkdir -p "${{venv_dir}}/Scripts"
  cat > "${{venv_dir}}/Scripts/python.exe" <<'EOF'
#!/usr/bin/env bash
printf '%s\\n' "$*" > "{pip_log}"
EOF
  chmod +x "${{venv_dir}}/Scripts/python.exe"
  exit 0
fi
echo "Unexpected python args: $*" >&2
exit 98
""",
            )
            env = {
                "PATH": f"{fake_bin}{os.pathsep}/usr/bin{os.pathsep}/bin",
                "RUNNER_OS": "Windows",
                "RUNNER_TEMP": str(runner_temp),
                "GITHUB_ACTION_PATH": str(action_dir),
                "GITHUB_OUTPUT": str(gh_out),
                "QP_PACKAGE_SOURCE": "",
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
            self.assertTrue(out_lines[0].endswith("/Scripts/python.exe"), out_lines[0])
            pip_args = pip_log.read_text(encoding="utf-8").strip()
            self.assertIn("-I -m pip install", pip_args)
            self.assertIn(f"{action_dir}[cryptography]", pip_args)

        # 2. Linux runner: invokes `python3 -I -m venv`, uses bin/python for pip and python_bin output.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_bin = root / "bin"
            fake_bin.mkdir()
            pip_log = root / "posix_pip.log"
            gh_out = root / "posix.out"
            gh_out.write_text("", encoding="utf-8")
            action_dir = root / "action_src"
            action_dir.mkdir()
            runner_temp = root / "temp"
            runner_temp.mkdir()

            _make_executable(
                fake_bin / "python",
                '#!/usr/bin/env bash\necho "UNEXPECTED python ON LINUX" >&2\nexit 99\n',
            )
            _make_executable(
                fake_bin / "python3",
                f"""#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == "-I" && "$2" == "-m" && "$3" == "venv" ]]; then
  venv_dir="$4"
  mkdir -p "${{venv_dir}}/bin"
  cat > "${{venv_dir}}/bin/python" <<'EOF'
#!/usr/bin/env bash
printf '%s\\n' "$*" > "{pip_log}"
EOF
  chmod +x "${{venv_dir}}/bin/python"
  exit 0
fi
echo "Unexpected python3 args: $*" >&2
exit 98
""",
            )
            env = {
                "PATH": f"{fake_bin}{os.pathsep}/usr/bin{os.pathsep}/bin",
                "RUNNER_OS": "Linux",
                "RUNNER_TEMP": str(runner_temp),
                "GITHUB_ACTION_PATH": str(action_dir),
                "GITHUB_OUTPUT": str(gh_out),
                "QP_PACKAGE_SOURCE": "",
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
            self.assertTrue(out_lines[0].endswith("/bin/python"), out_lines[0])
            pip_args = pip_log.read_text(encoding="utf-8").strip()
            self.assertIn("-I -m pip install", pip_args)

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
            bundle_rel = root / "workspace" / "bundle"
            bundle_rel.mkdir(parents=True)
            pubkey_rel = root / "workspace" / "key.pem"
            pubkey_rel.write_text("dummy\n", encoding="utf-8")
            capture_path = root / "captured.json"
            crlf_marker = root / "emitted-crlf"

            _make_executable(
                fake_bin / "python3",
                '#!/usr/bin/env bash\necho "UNEXPECTED python3 ON WINDOWS SKIP-INSTALL" >&2\nexit 99\n',
            )
            _make_executable(
                fake_bin / "python",
                f"""#!/usr/bin/env bash
if [[ "$2" == "-c" ]]; then
  "{sys.executable}" "$@" || exit $?
  printf '\\r\\n' || exit $?
  printf '1' >> "$CRLF_MARKER"
else
  exec "{sys.executable}" "$@"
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
                "QP_BUNDLE_DIR": "bundle",
                "QP_PUBKEY": "key.pem",
                "QP_ALLOW_LEGACY_SIG": "false",
                "QP_FAIL_ON_HOLD": "true",
                "QP_PYTHON_BIN": "",
            }
            proc = subprocess.run(
                [BASH_BIN, "-c", verify_script],
                cwd=str(root / "workspace"),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            self.assertEqual(crlf_marker.read_bytes(), b"11")
            captured = json.loads(capture_path.read_text(encoding="utf-8"))
            self.assertEqual(captured["bundle_dir"], str(bundle_rel.resolve()))
            self.assertEqual(captured["pubkey"], str(pubkey_rel.resolve()))
            self.assertNotIn("\r", captured["bundle_dir"])
            self.assertNotIn("\r", captured["pubkey"])
            self.assertEqual(Path(captured["cwd"]).resolve(), runner_temp.resolve())

            # Tilde paths must remain unprefixed by workspace CWD so run_verify.py handles expanduser().
            env_tilde = dict(env)
            env_tilde["QP_BUNDLE_DIR"] = "~/bundle"
            env_tilde["QP_PUBKEY"] = "~/key.pem"
            proc_tilde = subprocess.run(
                [BASH_BIN, "-c", verify_script],
                cwd=str(root / "workspace"),
                env=env_tilde,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_tilde.returncode, 0, proc_tilde.stderr)
            self.assertEqual(crlf_marker.read_bytes(), b"1111")
            captured_tilde = json.loads(capture_path.read_text(encoding="utf-8"))
            self.assertEqual(captured_tilde["bundle_dir"], "~/bundle")
            self.assertEqual(captured_tilde["pubkey"], "~/key.pem")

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
