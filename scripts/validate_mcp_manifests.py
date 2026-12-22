#!/usr/bin/env python3
"""Pure-stdlib validator for Official MCP Registry, Docker MCP Catalog, and GitHub Action manifests."""

from __future__ import annotations

import json
import re
import shlex
import sys
from pathlib import Path
from typing import Any, Mapping

REVERSE_DNS_RE = re.compile(r"^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+/[a-zA-Z0-9._-]+$")
SEMVER_RE = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
PINNED_ACTION_RE = re.compile(r"^[\w.-]+/[\w.-]+@[0-9a-f]{40}$")
IMAGE_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
UNSAFE_INPUT_INTERP_RE = re.compile(r"\$\{\{\s*(?:inputs|github\.event)\.")
VOLUME_TEMPLATE_RE = re.compile(r"\{\{\s*([^}|]+)")


class ManifestValidationError(ValueError):
    """Raised when any manifest, workflow, Dockerfile, or action check fails."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ManifestValidationError(message)


def _strip_yaml_comment(line: str) -> str:
    """Strip unquoted YAML comments (`#...` preceded by start-of-line or whitespace)."""
    in_single = False
    in_double = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and line[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        elif in_double:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == "#" and (i == 0 or line[i - 1].isspace()):
                return line[:i].rstrip()
        i += 1
    return line.rstrip()


def _split_top_level(text: str, sep: str) -> list[str]:
    parts: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_single:
            buf.append(ch)
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    buf.append(text[i + 1])
                    i += 2
                    continue
                in_single = False
        elif in_double:
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
                buf.append(ch)
            elif ch == '"':
                in_double = True
                buf.append(ch)
            elif ch in "[{":
                depth += 1
                buf.append(ch)
            elif ch in "]}":
                depth -= 1
                if depth < 0:
                    raise ManifestValidationError(f"Unbalanced closing bracket in YAML flow: {text!r}")
                buf.append(ch)
            elif ch == sep and depth == 0:
                parts.append("".join(buf))
                buf = []
            else:
                buf.append(ch)
        i += 1
    if in_single or in_double or depth != 0:
        raise ManifestValidationError(f"Unterminated YAML quote or flow structure: {text!r}")
    parts.append("".join(buf))
    return parts


def _find_mapping_colon(text: str) -> int:
    """Find the first top-level YAML key/value colon outside quotes and flow brackets."""
    in_single = False
    in_double = False
    depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_single:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_single = False
        elif in_double:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch in "[{":
                depth += 1
            elif ch in "]}":
                depth -= 1
            elif ch == ":" and depth == 0:
                if i + 1 == n or text[i + 1].isspace():
                    return i
        i += 1
    return -1


def _parse_yaml_scalar(raw: str) -> Any:
    s = raw.strip()
    if not s:
        return None
    if s[0] == "[" and s[-1] == "]":
        inner = s[1:-1].strip()
        if not inner:
            return []
        return [_parse_yaml_scalar(item) for item in _split_top_level(inner, ",") if item.strip()]
    if s[0] == "{" and s[-1] == "}":
        inner = s[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for item in _split_top_level(inner, ","):
            if not item.strip():
                continue
            idx = _find_mapping_colon(item)
            if idx < 0:
                raise ManifestValidationError(f"Invalid YAML flow mapping entry: {item!r}")
            k = _parse_yaml_scalar(item[:idx])
            v = _parse_yaml_scalar(item[idx + 1 :])
            out[str(k)] = v
        return out
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1].replace("''", "'")
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        try:
            return json.loads(s)
        except ValueError as exc:
            raise ManifestValidationError(f"Invalid double-quoted YAML scalar: {s!r}") from exc
    lower = s.lower()
    if lower == "true":
        return True
    if lower == "false":
        return False
    if lower in ("null", "~"):
        return None
    if re.fullmatch(r"-?[0-9]+", s):
        return int(s)
    return s


def _parse_yaml_stdlib(text: str) -> Any:
    """Safe, zero-dependency YAML subset parser for workflows, actions, and Docker catalogs."""
    raw_lines = text.splitlines()

    def _next_meaningful(idx: int) -> int:
        n = len(raw_lines)
        while idx < n:
            stripped = _strip_yaml_comment(raw_lines[idx])
            if stripped.strip() and stripped.strip() not in ("---", "..."):
                return idx
            idx += 1
        return n

    def _consume_block_scalar(start_idx: int, parent_indent: int, header: str) -> tuple[str, int]:
        style = header[0]
        chomp = header[1:] if len(header) > 1 else ""
        n = len(raw_lines)
        block_lines: list[str] = []
        block_indent: int | None = None
        i = start_idx
        while i < n:
            raw = raw_lines[i]
            if not raw.strip():
                block_lines.append("")
                i += 1
                continue
            indent = len(raw) - len(raw.lstrip(" "))
            if indent <= parent_indent:
                break
            if block_indent is None:
                block_indent = indent
            block_lines.append(raw[block_indent:] if len(raw) >= block_indent else raw.lstrip(" "))
            i += 1
        while block_lines and block_lines[-1] == "" and chomp != "+":
            block_lines.pop()
        if style == "|":
            content = "\n".join(block_lines)
        else:
            content = " ".join(ln.strip() for ln in block_lines)
        if chomp != "-" and block_lines:
            content += "\n"
        return content, i

    def _parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        idx = _next_meaningful(idx)
        n = len(raw_lines)
        if idx >= n:
            return None, idx
        line = _strip_yaml_comment(raw_lines[idx])
        indent = len(line) - len(line.lstrip(" "))
        if indent < min_indent:
            return None, idx
        content = line[indent:]
        if content == "-" or content.startswith("- "):
            return _parse_sequence(idx, indent)
        if _find_mapping_colon(content) >= 0:
            return _parse_mapping(idx, indent)
        return _parse_yaml_scalar(content), idx + 1

    def _parse_sequence(idx: int, seq_indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        n = len(raw_lines)
        while True:
            idx = _next_meaningful(idx)
            if idx >= n:
                break
            line = _strip_yaml_comment(raw_lines[idx])
            indent = len(line) - len(line.lstrip(" "))
            if indent < seq_indent:
                break
            if indent > seq_indent:
                raise ManifestValidationError(f"Unexpected YAML sequence indentation at line {idx + 1}")
            content = line[indent:]
            if not (content == "-" or content.startswith("- ")):
                break
            rest = content[1:].lstrip(" ")
            if not rest:
                val, idx = _parse_block(idx + 1, seq_indent + 1)
                items.append(val)
                continue
            item_indent = indent + (len(content) - len(rest))
            colon_idx = _find_mapping_colon(rest)
            if colon_idx >= 0 and not rest.startswith(("{", "[")):
                key = str(_parse_yaml_scalar(rest[:colon_idx]))
                val_str = rest[colon_idx + 1 :].strip()
                item_map: dict[str, Any] = {}
                if val_str in ("|", "|-", "|+", ">", ">-", ">+"):
                    val, idx = _consume_block_scalar(idx + 1, seq_indent, val_str)
                elif val_str:
                    val = _parse_yaml_scalar(val_str)
                    idx += 1
                else:
                    val, idx = _parse_block(idx + 1, item_indent + 1)
                item_map[key] = val
                next_idx = _next_meaningful(idx)
                if next_idx < n:
                    next_line = _strip_yaml_comment(raw_lines[next_idx])
                    next_indent = len(next_line) - len(next_line.lstrip(" "))
                    if next_indent >= item_indent:
                        more, idx = _parse_mapping(next_idx, next_indent)
                        item_map.update(more)
                items.append(item_map)
            else:
                if rest in ("|", "|-", "|+", ">", ">-", ">+"):
                    val, idx = _consume_block_scalar(idx + 1, seq_indent, rest)
                else:
                    val = _parse_yaml_scalar(rest)
                    idx += 1
                items.append(val)
        return items, idx

    def _parse_mapping(idx: int, map_indent: int) -> tuple[dict[str, Any], int]:
        mapping: dict[str, Any] = {}
        n = len(raw_lines)
        while True:
            idx = _next_meaningful(idx)
            if idx >= n:
                break
            line = _strip_yaml_comment(raw_lines[idx])
            indent = len(line) - len(line.lstrip(" "))
            if indent < map_indent:
                break
            if indent > map_indent:
                raise ManifestValidationError(f"Unexpected YAML mapping indentation at line {idx + 1}")
            content = line[indent:]
            if content == "-" or content.startswith("- "):
                break
            colon_idx = _find_mapping_colon(content)
            if colon_idx < 0:
                raise ManifestValidationError(f"Expected YAML mapping entry at line {idx + 1}: {content!r}")
            key = str(_parse_yaml_scalar(content[:colon_idx]))
            val_str = content[colon_idx + 1 :].strip()
            if val_str in ("|", "|-", "|+", ">", ">-", ">+"):
                val, idx = _consume_block_scalar(idx + 1, map_indent, val_str)
            elif val_str:
                val = _parse_yaml_scalar(val_str)
                idx += 1
            else:
                next_idx = _next_meaningful(idx + 1)
                if next_idx < n:
                    next_line = _strip_yaml_comment(raw_lines[next_idx])
                    next_indent = len(next_line) - len(next_line.lstrip(" "))
                    next_content = next_line[next_indent:]
                    if next_indent > map_indent or (
                        next_indent == map_indent
                        and (next_content == "-" or next_content.startswith("- "))
                    ):
                        val, idx = _parse_block(next_idx, next_indent)
                    else:
                        val = None
                        idx += 1
                else:
                    val = None
                    idx += 1
            mapping[key] = val
        return mapping, idx

    parsed, _ = _parse_block(0, 0)
    return parsed


def parse_yaml_safe(text: str) -> Any:
    """Parse YAML safely using PyYAML safe_load when available, else stdlib safe YAML parser."""
    try:
        import yaml  # type: ignore[import-not-found]
    except ImportError:
        return _parse_yaml_stdlib(text)
    try:
        return yaml.safe_load(text)
    except Exception as exc:
        raise ManifestValidationError(f"YAML parse failed: {exc}") from exc


def _load_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ManifestValidationError(f"{path}: invalid JSON: {exc}") from exc


def _strip_shell_comments(script: str) -> str:
    """Return executable shell lines with full-line and unquoted trailing comments removed."""
    cleaned: list[str] = []
    for raw_line in script.splitlines():
        in_single = False
        in_double = False
        out: list[str] = []
        i = 0
        n = len(raw_line)
        while i < n:
            ch = raw_line[i]
            if in_single:
                out.append(ch)
                if ch == "'":
                    in_single = False
            elif in_double:
                out.append(ch)
                if ch == "\\" and i + 1 < n:
                    out.append(raw_line[i + 1])
                    i += 2
                    continue
                if ch == '"':
                    in_double = False
            else:
                if ch == "'":
                    in_single = True
                    out.append(ch)
                elif ch == '"':
                    in_double = True
                    out.append(ch)
                elif ch == "#" and (i == 0 or raw_line[i - 1].isspace()):
                    break
                else:
                    out.append(ch)
            i += 1
        line = "".join(out).strip()
        if line:
            cleaned.append(line)
    return "\n".join(cleaned)


def _walk_values_for_tokens(node: Any, forbidden: tuple[str, ...]) -> list[str]:
    hits: list[str] = []
    if isinstance(node, str):
        for tok in forbidden:
            if tok in node:
                hits.append(tok)
    elif isinstance(node, Mapping):
        for k, v in node.items():
            hits.extend(_walk_values_for_tokens(k, forbidden))
            hits.extend(_walk_values_for_tokens(v, forbidden))
    elif isinstance(node, list):
        for item in node:
            hits.extend(_walk_values_for_tokens(item, forbidden))
    return hits


def _collect_uses_refs(node: Any) -> list[str]:
    refs: list[str] = []
    if isinstance(node, Mapping):
        if "uses" in node:
            ref = node["uses"]
            _require(isinstance(ref, str) and bool(ref.strip()), f"Non-string uses value: {ref!r}")
            refs.append(ref.strip())
        for val in node.values():
            refs.extend(_collect_uses_refs(val))
    elif isinstance(node, list):
        for item in node:
            refs.extend(_collect_uses_refs(item))
    return refs


def validate_official_server_json(path: Path, expect_packages: bool = True) -> None:
    doc = _load_json(path)
    _require(isinstance(doc, dict), f"{path}: root must be object")
    _require(
        doc.get("$schema") == "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
        f"{path}: unexpected $schema {doc.get('$schema')!r}",
    )
    name = doc.get("name", "")
    _require(
        isinstance(name, str) and bool(REVERSE_DNS_RE.fullmatch(name)),
        f"{path}: invalid reverse-DNS name {name!r}",
    )
    desc = doc.get("description", "")
    _require(
        isinstance(desc, str) and 10 <= len(desc) <= 100,
        f"{path}: description must be 10..100 chars (got {len(desc) if isinstance(desc, str) else 'non-str'})",
    )
    version = doc.get("version", "")
    _require(
        isinstance(version, str) and bool(SEMVER_RE.fullmatch(version)),
        f"{path}: invalid semver {version!r}",
    )

    repo = doc.get("repository")
    _require(
        isinstance(repo, dict) and str(repo.get("url", "")).startswith("https://github.com/"),
        f"{path}: missing valid github repository.url",
    )
    _require(repo.get("source") == "github", f"{path}: repository.source must be 'github'")

    meta_pub = doc.get("_meta", {}).get("io.modelcontextprotocol.registry/publisher-provided", {})
    _require(isinstance(meta_pub, dict) and meta_pub.get("mcpName") == name, f"{path}: _meta publisher mcpName must match name")

    if expect_packages:
        packages = doc.get("packages")
        _require(isinstance(packages, list) and len(packages) >= 2, f"{path}: expected pypi + oci packages")
        reg_types = {pkg.get("registryType") for pkg in packages if isinstance(pkg, dict)}
        _require({"pypi", "oci"}.issubset(reg_types), f"{path}: packages must include pypi and oci")
        for pkg in packages:
            _require(isinstance(pkg, dict), f"{path}: package entry must be object")
            _require(isinstance(pkg.get("identifier"), str) and bool(pkg["identifier"]), f"{path}: package identifier missing")
            transport = pkg.get("transport", {})
            _require(
                isinstance(transport, dict) and transport.get("type") in {"stdio", "streamable-http", "sse"},
                f"{path}: invalid package transport",
            )

    remotes = doc.get("remotes", [])
    _require(isinstance(remotes, list) and len(remotes) >= 1, f"{path}: expected at least one remote endpoint")
    for remote in remotes:
        _require(isinstance(remote, dict), f"{path}: remote entry must be object")
        _require(remote.get("type") in {"streamable-http", "sse"}, f"{path}: invalid remote type")
        _require(str(remote.get("url", "")).startswith("https://"), f"{path}: remote url must be https")


def validate_oidc_workflow(path: Path) -> None:
    text = path.read_text(encoding="utf-8")
    doc = parse_yaml_safe(text)
    _require(isinstance(doc, dict), f"{path}: workflow root must be a YAML mapping")

    # 1. Top-level permissions must NEVER grant id-token: write.
    top_perms = doc.get("permissions")
    _require(isinstance(top_perms, dict), f"{path}: top-level permissions mapping required")
    _require(top_perms.get("contents") == "read", f"{path}: top-level contents permission must be 'read'")
    _require("id-token" not in top_perms, f"{path}: workflow-wide id-token permission is disallowed")
    _require(set(top_perms.keys()) == {"contents"}, f"{path}: unexpected top-level permissions {sorted(top_perms.keys())}")

    jobs = doc.get("jobs")
    _require(isinstance(jobs, dict) and len(jobs) >= 2, f"{path}: workflow must separate validation and publishing jobs")
    _require("validate" in jobs and "publish" in jobs, f"{path}: expected distinct 'validate' and 'publish' jobs")

    # 2. Validate every action reference across every job (parsed structurally, not raw regex).
    all_uses = _collect_uses_refs(jobs)
    _require(bool(all_uses), f"{path}: expected at least one SHA-pinned GitHub Action reference")
    for ref in all_uses:
        _require(
            bool(PINNED_ACTION_RE.fullmatch(ref)),
            f"{path}: unpinned GitHub Action reference {ref!r}",
        )

    # 3. Ensure no non-publish job grants id-token: write.
    for job_name, job_def in jobs.items():
        _require(isinstance(job_def, dict), f"{path}: job {job_name!r} must be a mapping")
        j_perms = job_def.get("permissions")
        if job_name != "publish":
            if isinstance(j_perms, Mapping):
                _require(
                    "id-token" not in j_perms,
                    f"{path}: non-publishing job {job_name!r} must not request id-token permission",
                )
            elif j_perms is not None:
                raise ManifestValidationError(f"{path}: job {job_name!r} permissions must be read-only mapping")

    # 4. Validate the validation job runs manifest validation and uploads validated server.json.
    val_job = jobs["validate"]
    val_steps = val_job.get("steps")
    _require(isinstance(val_steps, list) and bool(val_steps), f"{path}: validate job must define steps")
    val_uses = _collect_uses_refs(val_steps)
    _require(
        any(u.startswith("actions/upload-artifact@") for u in val_uses),
        f"{path}: validate job must upload validated server.json artifact",
    )

    # 5. Validate publishing job isolation, gating, permissions, and executable step order.
    pub_job = jobs["publish"]
    pub_perms = pub_job.get("permissions")
    _require(
        isinstance(pub_perms, dict)
        and pub_perms.get("contents") == "read"
        and pub_perms.get("id-token") == "write"
        and set(pub_perms.keys()) == {"contents", "id-token"},
        f"{path}: publish job must grant strictly contents: read and id-token: write",
    )
    needs = pub_job.get("needs")
    needs_list = [needs] if isinstance(needs, str) else (list(needs) if isinstance(needs, list) else [])
    _require("validate" in needs_list, f"{path}: publish job must depend on validate job via needs")

    pub_if = pub_job.get("if")
    _require(isinstance(pub_if, str) and bool(pub_if.strip()), f"{path}: publish job requires explicit gating condition")
    _require(
        "refs/tags/v" in pub_if and "inputs.dry_run == 'false'" in pub_if and "github.event_name == 'push'" in pub_if,
        f"{path}: publish job condition must require trusted release tag ref and explicit publish trigger",
    )

    pub_steps = pub_job.get("steps")
    _require(isinstance(pub_steps, list) and bool(pub_steps), f"{path}: publish job must define steps")
    pub_uses = _collect_uses_refs(pub_steps)
    _require(
        not any(u.startswith("actions/checkout@") for u in pub_uses),
        f"{path}: publish job must not checkout repository code",
    )
    _require(
        any(u.startswith("actions/download-artifact@") for u in pub_uses),
        f"{path}: publish job must consume validated manifest artifact via actions/download-artifact",
    )
    _require(
        any(u.startswith("sigstore/cosign-installer@") for u in pub_uses),
        f"{path}: publish job must install cosign via pinned sigstore/cosign-installer",
    )

    # Concatenate executable (non-comment) commands across publish steps in execution order.
    exec_chunks: list[str] = []
    for step in pub_steps:
        _require(isinstance(step, dict), f"{path}: publish step must be mapping")
        if "run" in step:
            _require(isinstance(step["run"], str), f"{path}: step run must be string")
            exec_chunks.append(_strip_shell_comments(step["run"]))
    exec_script = "\n".join(exec_chunks)

    _require(
        "--certificate-identity-regexp" not in exec_script,
        f"{path}: overly broad --certificate-identity-regexp is disallowed; use exact --certificate-identity",
    )
    _require(
        'release.yml@refs/tags/${MCP_PUBLISHER_VERSION}' in exec_script,
        f"{path}: cosign verification must pin exact upstream release workflow and publisher version tag",
    )
    _require(
        '--certificate-oidc-issuer "https://token.actions.githubusercontent.com"' in exec_script,
        f"{path}: cosign verification must verify GitHub Actions OIDC issuer",
    )

    sha_idx = exec_script.find("sha256sum -c")
    cosign_idx = exec_script.find("cosign verify-blob")
    tar_idx = exec_script.find("tar -xzf")
    validate_idx = exec_script.find("./mcp-publisher validate")
    login_idx = exec_script.find("./mcp-publisher login github-oidc")
    publish_idx = exec_script.find("./mcp-publisher publish")

    _require(sha_idx >= 0, f"{path}: publish job must verify archive SHA-256 via sha256sum -c")
    _require(cosign_idx >= 0, f"{path}: publish job must verify archive via executable cosign verify-blob")
    _require(tar_idx >= 0, f"{path}: publish job must extract verified archive")
    _require(sha_idx < tar_idx and cosign_idx < tar_idx, f"{path}: SHA-256 and cosign verification must run before tar extraction")
    _require(validate_idx > tar_idx, f"{path}: ./mcp-publisher validate must run after extraction")
    _require(login_idx > validate_idx, f"{path}: ./mcp-publisher login github-oidc must run after manifest validation")
    _require(publish_idx > login_idx, f"{path}: ./mcp-publisher publish must run after OIDC login")

    # 6. Also enforce exact certificate identity and SHA-256 verification in validate job.
    val_exec = "\n".join(
        _strip_shell_comments(step["run"])
        for step in val_steps
        if isinstance(step, dict) and isinstance(step.get("run"), str)
    )
    _require(
        "--certificate-identity-regexp" not in val_exec
        and "sha256sum -c" in val_exec
        and "cosign verify-blob" in val_exec
        and 'release.yml@refs/tags/${MCP_PUBLISHER_VERSION}' in val_exec,
        f"{path}: validate job must also verify mcp-publisher archive SHA-256 and exact release workflow identity",
    )

    # 7. Disallow static token references in parsed non-comment workflow values.
    static_hits = _walk_values_for_tokens(doc, ("GITHUB_TOKEN", "NPM_TOKEN"))
    _require(not static_hits, f"{path}: unexpected static token reference {static_hits!r}")


def parse_dockerfile_instructions(text: str) -> list[tuple[str, str]]:
    """Parse active Dockerfile instructions (handling comments and backslash line continuations)."""
    instructions: list[tuple[str, str]] = []
    buf = ""
    for raw_line in text.splitlines():
        stripped = raw_line.strip()
        if not buf and (not stripped or stripped.startswith("#")):
            continue
        if buf and stripped.startswith("#"):
            continue
        if raw_line.rstrip().endswith("\\"):
            buf += raw_line.rstrip()[:-1] + " "
            continue
        full = (buf + raw_line).strip()
        buf = ""
        if not full or full.startswith("#"):
            continue
        parts = full.split(None, 1)
        instr = parts[0].upper()
        arg = parts[1].strip() if len(parts) > 1 else ""
        instructions.append((instr, arg))
    if buf.strip():
        parts = buf.strip().split(None, 1)
        instructions.append((parts[0].upper(), parts[1].strip() if len(parts) > 1 else ""))
    return instructions


def _substitute_docker_args(value: str, args_map: Mapping[str, str]) -> str:
    def _repl(match: re.Match[str]) -> str:
        name = match.group(1) or match.group(2)
        return args_map.get(name, match.group(0))

    return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", _repl, value)


def validate_dockerfile_hardening(dockerfile: Path) -> None:
    instructions = parse_dockerfile_instructions(dockerfile.read_text(encoding="utf-8"))
    _require(bool(instructions), f"{dockerfile}: Dockerfile contains no active instructions")

    global_args: dict[str, str] = {}
    stages: list[dict[str, Any]] = []
    current_stage: dict[str, Any] | None = None

    for instr, arg in instructions:
        if instr == "ARG":
            if "=" in arg:
                k, v = arg.split("=", 1)
                k = k.strip()
                v = v.strip().strip('"').strip("'")
                if current_stage is None:
                    global_args[k] = v
                else:
                    current_stage["args"][k] = v
        elif instr == "FROM":
            tokens = shlex.split(arg)
            image_tokens = [tok for tok in tokens if not tok.startswith("--")]
            _require(bool(image_tokens), f"{dockerfile}: FROM missing base image")
            raw_image = image_tokens[0]
            resolved_image = _substitute_docker_args(raw_image, global_args)
            stage_name = ""
            for idx, tok in enumerate(image_tokens):
                if tok.upper() == "AS" and idx + 1 < len(image_tokens):
                    stage_name = image_tokens[idx + 1]
                    break
            current_stage = {
                "name": stage_name,
                "image": resolved_image,
                "args": dict(global_args),
                "env": {},
                "user": None,
                "entrypoint": None,
            }
            stages.append(current_stage)
        elif current_stage is not None:
            if instr == "ENV":
                for tok in shlex.split(arg):
                    if "=" in tok:
                        ek, ev = tok.split("=", 1)
                        current_stage["env"][ek] = ev
            elif instr == "USER":
                current_stage["user"] = arg.strip()
            elif instr == "ENTRYPOINT":
                current_stage["entrypoint"] = arg.strip()

    _require(len(stages) >= 2, f"{dockerfile}: expected multi-stage Dockerfile with builder and runtime stages")
    stage_names = [s["name"] for s in stages]
    _require("builder" in stage_names, f"{dockerfile}: missing 'builder' stage")
    _require(stages[-1]["name"] == "runtime", f"{dockerfile}: final stage must be named 'runtime'")

    for idx, stage in enumerate(stages):
        img = stage["image"]
        _require(
            bool(IMAGE_DIGEST_RE.search(img)),
            f"{dockerfile}: stage {idx} ({stage['name'] or 'unnamed'}) base image {img!r} is not pinned by @sha256 digest",
        )

    final_stage = stages[-1]
    _require(
        final_stage["env"].get("PYTHONDONTWRITEBYTECODE") == "1",
        f"{dockerfile}: final runtime stage must set ENV PYTHONDONTWRITEBYTECODE=1",
    )
    _require(
        final_stage["user"] == "65532:65532",
        f"{dockerfile}: final runtime stage effective USER must be 65532:65532 (got {final_stage['user']!r})",
    )
    _require(
        bool(final_stage["entrypoint"]),
        f"{dockerfile}: final runtime stage missing active ENTRYPOINT",
    )


def validate_docker_server_yaml(server_yaml: Path) -> None:
    doc = parse_yaml_safe(server_yaml.read_text(encoding="utf-8"))
    _require(isinstance(doc, dict), f"{server_yaml}: root must be a YAML mapping")
    _require(doc.get("name") == "quorumproof-verify", f"{server_yaml}: name must be 'quorumproof-verify'")
    _require(doc.get("image") == "mcp/quorumproof-verify", f"{server_yaml}: image must be 'mcp/quorumproof-verify'")
    _require(doc.get("type") == "server", f"{server_yaml}: type must be 'server'")

    about = doc.get("about")
    _require(isinstance(about, dict), f"{server_yaml}: missing about mapping")
    _require(isinstance(about.get("title"), str) and bool(about["title"].strip()), f"{server_yaml}: missing about.title")
    _require(isinstance(about.get("description"), str) and bool(about["description"].strip()), f"{server_yaml}: missing about.description")

    source = doc.get("source")
    _require(isinstance(source, dict), f"{server_yaml}: missing source mapping")
    _require(
        source.get("dockerfile") == "deploy/docker-mcp/Dockerfile",
        f"{server_yaml}: source.dockerfile must be 'deploy/docker-mcp/Dockerfile'",
    )
    commit = source.get("commit")
    _require(
        isinstance(commit, str) and bool(COMMIT_SHA_RE.fullmatch(commit)),
        f"{server_yaml}: source.commit must be an exact 40-char lowercase hex SHA (got {commit!r})",
    )

    run_cfg = doc.get("run")
    _require(isinstance(run_cfg, dict), f"{server_yaml}: missing run mapping")
    _require(
        run_cfg.get("disableNetwork") is True,
        f"{server_yaml}: run.disableNetwork must be literal boolean true",
    )

    config = doc.get("config")
    _require(isinstance(config, dict), f"{server_yaml}: missing config mapping")
    _require(
        isinstance(config.get("description"), str) and bool(config["description"].strip()),
        f"{server_yaml}: missing config.description",
    )

    # Reject unconditional volume mounts backed by optional or empty-default parameters.
    volumes = run_cfg.get("volumes")
    if volumes is not None:
        _require(isinstance(volumes, list), f"{server_yaml}: run.volumes must be a list")
        params = config.get("parameters") if isinstance(config.get("parameters"), Mapping) else {}
        props = params.get("properties") if isinstance(params.get("properties"), Mapping) else {}
        required_params = set(params.get("required") or []) if isinstance(params.get("required"), list) else set()
        for vol in volumes:
            _require(isinstance(vol, str) and bool(vol.strip()), f"{server_yaml}: invalid volume entry {vol!r}")
            for match in VOLUME_TEMPLATE_RE.finditer(vol):
                param_expr = match.group(1).strip()
                param_name = param_expr.split(".")[-1]
                prop_def = props.get(param_name) if isinstance(props, Mapping) else None
                _require(
                    param_name in required_params,
                    f"{server_yaml}: unconditional volume parameter {param_name!r} must be required",
                )
                if isinstance(prop_def, Mapping) and "default" in prop_def:
                    _require(
                        isinstance(prop_def["default"], str) and bool(prop_def["default"].strip()),
                        f"{server_yaml}: volume parameter {param_name!r} cannot have empty default",
                    )


def validate_action_yml(action_yml: Path) -> None:
    """Validate composite action.yml structure, SHA pinning, and every run step for shell injection."""
    doc = parse_yaml_safe(action_yml.read_text(encoding="utf-8"))
    _require(isinstance(doc, dict), f"{action_yml}: root must be a YAML mapping")
    for key in ("name", "author", "description", "branding", "inputs", "outputs", "runs"):
        _require(key in doc, f"{action_yml}: missing required top-level key {key!r}")

    outputs = doc.get("outputs")
    _require(isinstance(outputs, dict), f"{action_yml}: outputs must be a mapping")
    for out_key in (
        "bundle_sha256",
        "matched_count",
        "drift_count",
        "verdict",
        "action_exit_code",
        "verifier_exit_code",
        "exit_code",
    ):
        _require(out_key in outputs, f"{action_yml}: missing required output {out_key!r}")

    runs = doc.get("runs")
    _require(isinstance(runs, dict) and runs.get("using") == "composite", f"{action_yml}: runs.using must be 'composite'")
    steps = runs.get("steps")
    _require(isinstance(steps, list) and bool(steps), f"{action_yml}: runs.steps must be a non-empty list")

    uses_refs = _collect_uses_refs(steps)
    _require(bool(uses_refs), f"{action_yml}: expected at least one SHA-pinned uses step")
    for ref in uses_refs:
        _require(bool(PINNED_ACTION_RE.fullmatch(ref)), f"{action_yml}: unpinned action reference {ref!r}")

    for idx, step in enumerate(steps):
        _require(isinstance(step, dict), f"{action_yml}: step {idx} must be a mapping")
        if "run" in step:
            run_script = step["run"]
            _require(isinstance(run_script, str), f"{action_yml}: step {idx} run must be a string")
            _require(
                not UNSAFE_INPUT_INTERP_RE.search(run_script),
                f"{action_yml}: step {idx} ({step.get('name', 'unnamed')}) interpolates untrusted inputs directly in shell run block",
            )


def validate_docker_mcp_catalog(repo_root: Path) -> None:
    docker_dir = repo_root / "deploy" / "docker-mcp"
    validate_docker_server_yaml(docker_dir / "server.yaml")
    validate_dockerfile_hardening(docker_dir / "Dockerfile")

    tools_json = docker_dir / "tools.json"
    tools = _load_json(tools_json)
    _require(isinstance(tools, list) and len(tools) >= 3, f"{tools_json}: expected tool list")

    src_dir = str(repo_root / "src")
    if src_dir not in sys.path:
        sys.path.insert(0, src_dir)
    from quorumproof_verify.mcp_server import TOOLS

    expected_names = [t["name"] for t in TOOLS]
    actual_names = [t.get("name") if isinstance(t, dict) else None for t in tools]
    _require(
        actual_names == expected_names,
        f"tools.json names {actual_names} != mcp_server.TOOLS {expected_names}",
    )
    for item in tools:
        _require(isinstance(item, dict), f"{tools_json}: tool entry must be object")
        _require(isinstance(item.get("description"), str) and bool(item["description"]), f"{tools_json}: missing description")
        _require(isinstance(item.get("arguments"), list), f"{tools_json}: arguments must be list")
        for arg in item["arguments"]:
            _require(isinstance(arg, dict) and {"name", "type", "desc"}.issubset(arg.keys()), f"{tools_json}: invalid arg schema")


def validate_repo(repo_root: Path) -> None:
    validate_official_server_json(repo_root / "server.json", expect_packages=True)
    alt_server = repo_root / "deploy" / "official-mcp-registry" / "server.com-quorumproof.json"
    if alt_server.exists():
        validate_official_server_json(alt_server, expect_packages=False)
    validate_oidc_workflow(repo_root / ".github" / "workflows" / "publish-mcp-registry.yml")
    validate_docker_mcp_catalog(repo_root)
    validate_action_yml(repo_root / "action.yml")
    readme = (repo_root / "README.md").read_text(encoding="utf-8")
    _require(
        "mcp-name: io.github.Quorum-Proof/quorumproof-verify" in readme,
        "README.md must contain PyPI Official MCP Registry linkage marker",
    )


def main() -> int:
    repo_root = Path(__file__).resolve().parents[1]
    try:
        validate_repo(repo_root)
    except ManifestValidationError as exc:
        print(f"MANIFEST VALIDATION FAILED: {exc}", file=sys.stderr)
        return 1
    print("ALL OFFICIAL MCP REGISTRY AND DOCKER MCP MANIFEST CHECKS PASSED (exit 0)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
