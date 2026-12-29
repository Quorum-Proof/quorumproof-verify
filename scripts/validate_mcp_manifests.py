#!/usr/bin/env python3
"""Pure-stdlib validator for Official MCP Registry, Docker MCP Catalog, and GitHub Action manifests."""

from __future__ import annotations

import ast
import hashlib
import ipaddress
import json
import re
import shlex
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

REVERSE_DNS_RE = re.compile(r"^[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)+/[a-zA-Z0-9._-]+$")
SEMVER_RE = re.compile(
    r"^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)"
    r"(?:-(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
    r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
PINNED_ACTION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*@[0-9a-f]{40}$")
IMAGE_DIGEST_RE = re.compile(r"@sha256:[0-9a-f]{64}$")
UNSAFE_INPUT_INTERP_RE = re.compile(r"\$\{\{\s*(?:inputs|github\.event)\.")
VOLUME_TEMPLATE_RE = re.compile(r"\{\{\s*([^}|]+)")
PUBLISHER_VERSION_RE = re.compile(
    r"^v(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?$"
)
YAML_BLOCK_HEADER_RE = re.compile(r"^[|>](?:[+-]|[1-9]|[+-][1-9]|[1-9][+-])?$")

OCI_TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")
OCI_PATH_SEG_RE = re.compile(r"^[a-z0-9]+(?:(?:[._]|__|[-]+)[a-z0-9]+)*$")
OCI_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$")
IPV6_HOST_RE = re.compile(r"^\[[0-9a-fA-F:]+\]$")
PORT_RE = re.compile(r"^[1-9][0-9]*$")

EXPECTED_PUBLISHER_CERT_IDENTITY_PREFIX = (
    "https://github.com/modelcontextprotocol/registry/.github/workflows/release.yml@refs/tags/"
)
EXPECTED_PUBLISHER_OIDC_ISSUER = "https://token.actions.githubusercontent.com"

# Explicit allowlist of canonical action repositories and reviewed commit SHAs
# permitted in the privileged OIDC publishing job.
APPROVED_PUBLISH_ACTIONS: dict[str, frozenset[str]] = {
    "actions/download-artifact": frozenset({"9000827ccba6bdab643e8b6fd33ac0654aef8333"}),
    "sigstore/cosign-installer": frozenset({"6f9f17788090df1f26f669e9d70d6ae9567deba6"}),
}
APPROVED_NON_PUBLISH_PERM_SCOPES = frozenset({"contents"})
APPROVED_NON_PUBLISH_PERM_LEVELS = frozenset({"read", "none"})
ALLOWED_WORKFLOW_TRIGGERS = frozenset({"push", "workflow_dispatch"})
SAFE_RELATIVE_PATH_RE = re.compile(r"^[A-Za-z0-9._/-]+$")


class ManifestValidationError(ValueError):
    """Raised when any manifest, workflow, Dockerfile, or action check fails."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise ManifestValidationError(message)


def _split_physical_lines(text: str, *, context: str) -> list[str]:
    """Split text strictly on LF with explicit CRLF normalization (never Unicode line separators)."""
    _require("\x00" not in text, f"{context}: NUL byte is not allowed")
    normalized = text.replace("\r\n", "\n")
    _require("\r" not in normalized, f"{context}: bare CR line ending is not allowed")
    return normalized.split("\n")


def _yaml_quote_start(text: str, pos: int) -> bool:
    """Only a quote at a scalar boundary introduces a quoted value."""
    i = pos - 1
    while i >= 0 and text[i] in " \t":
        i -= 1
    return i < 0 or text[i] in "[{,:" or (text[i] == "-" and not text[:i].strip(" \t"))


def _strip_yaml_comment(line: str) -> str:
    """Strip unquoted YAML comments (`#...` preceded by start-of-line or ASCII whitespace)."""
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
            if ch == "'" and _yaml_quote_start(line, i):
                in_single = True
            elif ch == '"' and _yaml_quote_start(line, i):
                in_double = True
            elif ch == "#" and (i == 0 or line[i - 1] in (" ", "\t")):
                return line[:i].rstrip(" \t")
        i += 1
    return line.rstrip(" \t")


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
            if ch == "'" and _yaml_quote_start(text, i):
                in_single = True
                buf.append(ch)
            elif ch == '"' and _yaml_quote_start(text, i):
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


def _flow_bracket_balance(text: str) -> int:
    """Return unclosed bracket depth (ignoring quotes), or raise on negative imbalance."""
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
            if ch == "'" and _yaml_quote_start(text, i):
                in_single = True
            elif ch == '"' and _yaml_quote_start(text, i):
                in_double = True
            elif ch in "[{":
                depth += 1
            elif ch in "]}":
                depth -= 1
                if depth < 0:
                    raise ManifestValidationError(f"Unbalanced closing bracket in YAML flow: {text!r}")
        i += 1
    if in_single or in_double:
        return 1
    return depth


def _find_mapping_colon(text: str, *, in_flow: bool = False) -> int:
    """Find the first top-level YAML key/value colon outside quotes and flow brackets."""
    in_single = False
    in_double = False
    depth = 0
    prev_non_space = ""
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
                prev_non_space = "'"
        elif in_double:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_double = False
                prev_non_space = '"'
        else:
            if ch == "'" and _yaml_quote_start(text, i):
                in_single = True
            elif ch == '"' and _yaml_quote_start(text, i):
                in_double = True
            elif ch in "[{":
                depth += 1
            elif ch in "]}":
                depth -= 1
                prev_non_space = ch
            elif ch == ":" and depth == 0:
                if (
                    i + 1 == n
                    or text[i + 1] in (" ", "\t")
                    or (in_flow and prev_non_space in ("'", '"', "]", "}"))
                ):
                    return i
            elif ch not in (" ", "\t"):
                prev_non_space = ch
        i += 1
    return -1


def _flow_entries(inner: str) -> list[str]:
    parts = _split_top_level(inner, ",")
    if not parts[-1].strip(" \t"):
        parts.pop()
    _require(all(p.strip(" \t") for p in parts), "Empty YAML flow entry")
    return parts


def _parse_yaml_scalar(raw: str) -> Any:
    s = raw.strip(" \t")
    if not s:
        return None
    if s[0] == "[" and s[-1] == "]":
        inner = s[1:-1].strip(" \t")
        if not inner:
            return []
        return [_parse_yaml_scalar(item) for item in _flow_entries(inner)]
    if s[0] == "{" and s[-1] == "}":
        inner = s[1:-1].strip(" \t")
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for item in _flow_entries(inner):
            idx = _find_mapping_colon(item, in_flow=True)
            if idx < 0:
                raise ManifestValidationError(f"Invalid YAML flow mapping entry: {item!r}")
            raw_key = item[:idx].strip(" \t")
            _require(raw_key != "<<", "Unsupported YAML merge key '<<' in flow mapping")
            k = str(_parse_yaml_scalar(raw_key))
            _require(k not in out, f"Duplicate YAML flow mapping key: {k!r}")
            v = _parse_yaml_scalar(item[idx + 1 :])
            out[k] = v
        return out
    if s[0] == "'":
        _require(bool(re.fullmatch(r"'(?:[^']|'')*'", s)), f"Invalid single-quoted YAML scalar: {s!r}")
        return s[1:-1].replace("''", "'")
    if s[0] == '"':
        try:
            return json.loads(s)
        except ValueError as exc:
            raise ManifestValidationError(f"Invalid double-quoted YAML scalar: {s!r}") from exc
    if s[0] in ("&", "*", "!"):
        raise ManifestValidationError(f"Unsupported YAML anchor/alias/tag syntax: {s!r}")
    if s[0] in ("{", "[", "}", "]"):
        raise ManifestValidationError(f"Malformed YAML flow collection: {s!r}")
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


def _is_yaml_doc_marker(raw_line: str, marker: str) -> bool:
    if not raw_line.startswith(marker):
        return False
    if len(raw_line) > len(marker) and raw_line[len(marker)] not in (" ", "\t"):
        return False
    stripped = _strip_yaml_comment(raw_line)
    if stripped != marker:
        raise ManifestValidationError(
            f"Unsupported inline content on YAML document marker line: {raw_line!r}"
        )
    return True


def _measure_yaml_indent(raw_line: str, line_no: int) -> int:
    indent = 0
    for ch in raw_line:
        if ch == " ":
            indent += 1
        elif ch == "\t":
            raise ManifestValidationError(f"Tab indentation is not allowed in YAML at line {line_no}")
        else:
            break
    return indent


def _parse_yaml_stdlib(text: str) -> Any:
    """Single deterministic, pure-stdlib YAML 1.2 subset parser for workflows, actions, and catalogs."""
    raw_lines = _split_physical_lines(text, context="YAML")
    final_lf = text.endswith("\n")
    if final_lf:
        raw_lines.pop()  # split() sentinel, not an empty line in a literal block
    n = len(raw_lines)

    def _next_meaningful(idx: int) -> int:
        while idx < n:
            raw = raw_lines[idx]
            if _is_yaml_doc_marker(raw, "---") or _is_yaml_doc_marker(raw, "..."):
                return idx
            stripped = _strip_yaml_comment(raw)
            if stripped.strip(" \t"):
                return idx
            idx += 1
        return n

    def _collect_flow_value(initial: str, start_idx: int) -> tuple[str, int]:
        buf = initial
        idx = start_idx + 1
        while _flow_bracket_balance(buf) > 0:
            if idx >= n:
                raise ManifestValidationError(f"Unterminated YAML flow structure starting at line {start_idx + 1}")
            raw = raw_lines[idx]
            if _is_yaml_doc_marker(raw, "---") or _is_yaml_doc_marker(raw, "..."):
                raise ManifestValidationError(
                    f"Unexpected YAML document marker inside flow structure at line {idx + 1}"
                )
            piece = _strip_yaml_comment(raw).strip(" \t")
            if piece:
                buf = f"{buf} {piece}"
            idx += 1
        return buf, idx

    def _consume_block_scalar(start_idx: int, parent_indent: int, header: str) -> tuple[str, int]:
        style = header[0]
        rest_hdr = header[1:]
        chomp = ""
        explicit_indent: int | None = None
        for ch in rest_hdr:
            if ch in ("+", "-"):
                chomp = ch
            elif ch.isdigit():
                explicit_indent = int(ch)

        block_lines: list[str] = []
        block_indent: int | None = (
            parent_indent + explicit_indent if explicit_indent is not None else None
        )
        i = start_idx
        while i < n:
            raw = raw_lines[i]
            if _is_yaml_doc_marker(raw, "---") or _is_yaml_doc_marker(raw, "..."):
                break
            if not raw.strip(" \t"):
                block_lines.append("")
                i += 1
                continue
            indent = len(raw) - len(raw.lstrip(" "))
            if indent <= parent_indent:
                break
            if block_indent is None:
                block_indent = indent
            elif indent < block_indent:
                raise ManifestValidationError(
                    f"Invalid dedented line inside YAML block scalar at line {i + 1}"
                )
            block_lines.append(raw[block_indent:])
            i += 1
        terminated = i < n or final_lf
        while block_lines and block_lines[-1] == "" and chomp != "+":
            block_lines.pop()
            terminated = True
        if style == "|":
            content = "\n".join(block_lines)
        else:
            raise ManifestValidationError("Folded YAML scalars are unsupported. Use literal blocks.")
        if chomp != "-" and block_lines and terminated:
            content += "\n"
        return content, i

    def _parse_block(idx: int, min_indent: int) -> tuple[Any, int]:
        idx = _next_meaningful(idx)
        if idx >= n:
            return None, idx
        raw = raw_lines[idx]
        if _is_yaml_doc_marker(raw, "---") or _is_yaml_doc_marker(raw, "..."):
            return None, idx
        indent = _measure_yaml_indent(raw, idx + 1)
        if indent < min_indent:
            return None, idx
        line = _strip_yaml_comment(raw)
        content = line[indent:]
        if content == "-" or content.startswith("- "):
            return _parse_sequence(idx, indent)
        if not content.startswith(("{", "[")) and _find_mapping_colon(content) >= 0:
            return _parse_mapping(idx, indent)
        if content.startswith(("{", "[")):
            flow_text, next_i = _collect_flow_value(content, idx)
            return _parse_yaml_scalar(flow_text), next_i
        return _parse_yaml_scalar(content), idx + 1

    def _parse_sequence(idx: int, seq_indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        while True:
            idx = _next_meaningful(idx)
            if idx >= n:
                break
            raw = raw_lines[idx]
            if _is_yaml_doc_marker(raw, "---") or _is_yaml_doc_marker(raw, "..."):
                break
            indent = _measure_yaml_indent(raw, idx + 1)
            if indent < seq_indent:
                break
            if indent > seq_indent:
                raise ManifestValidationError(f"Unexpected YAML sequence indentation at line {idx + 1}")
            line = _strip_yaml_comment(raw)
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
                raw_key = rest[:colon_idx].strip(" \t")
                _require(raw_key != "<<", f"Unsupported YAML merge key '<<' at line {idx + 1}")
                key = str(_parse_yaml_scalar(raw_key))
                val_str = rest[colon_idx + 1 :].strip(" \t")
                item_map: dict[str, Any] = {}
                if YAML_BLOCK_HEADER_RE.fullmatch(val_str):
                    # Use item_indent (mapping key indent), NOT seq_indent, so sibling keys
                    # like `if`, `shell`, or `permissions` after multiline values are preserved.
                    val, idx = _consume_block_scalar(idx + 1, item_indent, val_str)
                elif val_str:
                    if val_str.startswith(("{", "[")):
                        flow_text, idx = _collect_flow_value(val_str, idx)
                        val = _parse_yaml_scalar(flow_text)
                    else:
                        val = _parse_yaml_scalar(val_str)
                        idx += 1
                else:
                    val, idx = _parse_block(idx + 1, item_indent + 1)
                item_map[key] = val
                next_idx = _next_meaningful(idx)
                if next_idx < n:
                    next_raw = raw_lines[next_idx]
                    if not (_is_yaml_doc_marker(next_raw, "---") or _is_yaml_doc_marker(next_raw, "...")):
                        next_indent = _measure_yaml_indent(next_raw, next_idx + 1)
                        if next_indent > item_indent:
                            raise ManifestValidationError(
                                f"Unexpected YAML mapping indentation in sequence item at line {next_idx + 1}"
                            )
                        if next_indent == item_indent:
                            more, idx = _parse_mapping(next_idx, item_indent)
                            for mk, mv in more.items():
                                _require(
                                    mk not in item_map,
                                    f"Duplicate YAML mapping key {mk!r} in sequence item near line {next_idx + 1}",
                                )
                                item_map[mk] = mv
                items.append(item_map)
            else:
                if YAML_BLOCK_HEADER_RE.fullmatch(rest):
                    val, idx = _consume_block_scalar(idx + 1, seq_indent, rest)
                elif rest.startswith(("{", "[")):
                    flow_text, idx = _collect_flow_value(rest, idx)
                    val = _parse_yaml_scalar(flow_text)
                else:
                    val = _parse_yaml_scalar(rest)
                    idx += 1
                items.append(val)
        return items, idx

    def _parse_mapping(idx: int, map_indent: int) -> tuple[dict[str, Any], int]:
        mapping: dict[str, Any] = {}
        while True:
            idx = _next_meaningful(idx)
            if idx >= n:
                break
            raw = raw_lines[idx]
            if _is_yaml_doc_marker(raw, "---") or _is_yaml_doc_marker(raw, "..."):
                break
            indent = _measure_yaml_indent(raw, idx + 1)
            if indent < map_indent:
                break
            if indent > map_indent:
                raise ManifestValidationError(f"Unexpected YAML mapping indentation at line {idx + 1}")
            line = _strip_yaml_comment(raw)
            content = line[indent:]
            if content == "-" or content.startswith("- "):
                break
            colon_idx = _find_mapping_colon(content)
            if colon_idx < 0:
                raise ManifestValidationError(f"Expected YAML mapping entry at line {idx + 1}: {content!r}")
            raw_key = content[:colon_idx].strip(" \t")
            _require(raw_key != "<<", f"Unsupported YAML merge key '<<' at line {idx + 1}")
            key = str(_parse_yaml_scalar(raw_key))
            _require(key not in mapping, f"Duplicate YAML mapping key {key!r} at line {idx + 1}")
            val_str = content[colon_idx + 1 :].strip(" \t")
            if YAML_BLOCK_HEADER_RE.fullmatch(val_str):
                val, idx = _consume_block_scalar(idx + 1, map_indent, val_str)
            elif val_str:
                if val_str.startswith(("{", "[")):
                    flow_text, idx = _collect_flow_value(val_str, idx)
                    val = _parse_yaml_scalar(flow_text)
                else:
                    val = _parse_yaml_scalar(val_str)
                    idx += 1
            else:
                next_idx = _next_meaningful(idx + 1)
                if next_idx < n:
                    next_raw = raw_lines[next_idx]
                    if _is_yaml_doc_marker(next_raw, "---") or _is_yaml_doc_marker(next_raw, "..."):
                        val = None
                        idx += 1
                    else:
                        next_indent = _measure_yaml_indent(next_raw, next_idx + 1)
                        next_line = _strip_yaml_comment(next_raw)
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

    start_idx = _next_meaningful(0)
    if start_idx < n and _is_yaml_doc_marker(raw_lines[start_idx], "---"):
        start_idx = _next_meaningful(start_idx + 1)
        if start_idx < n and _is_yaml_doc_marker(raw_lines[start_idx], "---"):
            raise ManifestValidationError(
                f"Multiple YAML documents are not allowed (extra '---' at line {start_idx + 1})"
            )

    if start_idx >= n:
        return None
    if _is_yaml_doc_marker(raw_lines[start_idx], "..."):
        tail = _next_meaningful(start_idx + 1)
        if tail < n:
            raise ManifestValidationError(
                f"Unexpected trailing YAML content after '...' at line {tail + 1}: {raw_lines[tail]!r}"
            )
        return None

    parsed, end_idx = _parse_block(start_idx, 0)
    end_idx = _next_meaningful(end_idx)
    if end_idx < n and _is_yaml_doc_marker(raw_lines[end_idx], "..."):
        end_idx = _next_meaningful(end_idx + 1)
    if end_idx < n:
        raise ManifestValidationError(
            f"Unexpected trailing YAML content or additional document at line {end_idx + 1}: {raw_lines[end_idx]!r}"
        )
    return parsed


def parse_yaml_safe(text: str) -> Any:
    """Parse YAML deterministically with the built-in pure-stdlib YAML 1.2 subset parser."""
    return _parse_yaml_stdlib(text)


def _reject_duplicate_json_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        _require(k not in out, f"Duplicate JSON object key: {k!r}")
        out[k] = v
    return out


def _reject_json_constant(value: str) -> Any:
    raise ManifestValidationError(f"Invalid JSON constant: {value}")


def _load_json(path: Path) -> Any:
    try:
        return json.loads(
            path.read_bytes().decode("utf-8"),
            object_pairs_hook=_reject_duplicate_json_keys,
            parse_constant=_reject_json_constant,
        )
    except ManifestValidationError as exc:
        raise ManifestValidationError(f"{path}: {exc}") from exc
    except (OSError, ValueError) as exc:
        raise ManifestValidationError(f"{path}: invalid JSON: {exc}") from exc


def _validate_oci_registry(registry: str, context: str) -> None:
    _require(bool(registry), f"{context}: OCI registry component is empty")
    host = registry
    port_str: str | None = None
    if registry.startswith("["):
        end_bracket = registry.find("]")
        _require(end_bracket >= 0, f"{context}: malformed IPv6 OCI registry {registry!r}")
        host = registry[: end_bracket + 1]
        rem = registry[end_bracket + 1 :]
        if rem:
            _require(rem.startswith(":"), f"{context}: malformed OCI registry port {registry!r}")
            port_str = rem[1:]
        try:
            ipaddress.IPv6Address(host[1:-1])
        except ValueError as exc:
            raise ManifestValidationError(f"{context}: invalid IPv6 OCI registry host") from exc
        _require(bool(IPV6_HOST_RE.fullmatch(host)), f"{context}: invalid IPv6 OCI registry host {registry!r}")
    else:
        _require(registry.count(":") <= 1, f"{context}: malformed OCI registry {registry!r}")
        if ":" in registry:
            host, port_str = registry.split(":", 1)
        _require(
            bool(host) and not host.startswith(".") and not host.endswith(".") and ".." not in host,
            f"{context}: invalid OCI registry host {registry!r}",
        )
        _require(
            all(HOST_LABEL_RE.fullmatch(lbl) for lbl in host.split(".")),
            f"{context}: invalid OCI registry host label {registry!r}",
        )
    if port_str is not None:
        _require(
            bool(PORT_RE.fullmatch(port_str)) and 1 <= int(port_str) <= 65535,
            f"{context}: invalid OCI registry port {registry!r}",
        )


def _parse_oci_reference(ref: str, context: str) -> tuple[str, str | None, str | None]:
    """Parse an OCI image reference into (repository, tag, digest), preserving registry host:port."""
    _require(
        isinstance(ref, str) and bool(ref) and not any(ch.isspace() or ord(ch) < 32 for ch in ref),
        f"{context}: invalid OCI reference {ref!r}",
    )
    _require(ref.count("@") <= 1, f"{context}: OCI reference contains multiple '@' separators: {ref!r}")
    digest: str | None = None
    name_and_tag = ref
    if "@" in ref:
        name_and_tag, digest = ref.split("@", 1)
        _require(
            bool(OCI_DIGEST_RE.fullmatch(digest)),
            f"{context}: invalid OCI sha256 digest in reference {ref!r}",
        )
    _require(
        bool(name_and_tag)
        and not name_and_tag.startswith("/")
        and not name_and_tag.endswith("/")
        and "//" not in name_and_tag,
        f"{context}: invalid OCI repository path {ref!r}",
    )

    slash_idx = name_and_tag.rfind("/")
    prefix = name_and_tag[: slash_idx + 1] if slash_idx >= 0 else ""
    last_seg = name_and_tag[slash_idx + 1 :] if slash_idx >= 0 else name_and_tag

    tag: str | None = None
    if ":" in last_seg:
        _require(last_seg.count(":") == 1, f"{context}: malformed OCI tag separator in {ref!r}")
        last_name, tag = last_seg.split(":", 1)
        _require(
            bool(last_name) and bool(tag) and bool(OCI_TAG_RE.fullmatch(tag)),
            f"{context}: invalid OCI tag in reference {ref!r}",
        )
        repository = prefix + last_name
    else:
        repository = name_and_tag

    parts = repository.split("/")
    if len(parts) == 1:
        # Reject stripped registry hostnames such as `registry.example:1.2.3`.
        _require(
            "." not in parts[0] and ":" not in parts[0],
            f"{context}: OCI reference is missing repository path after registry {ref!r}",
        )
        path_parts = parts
    elif "." in parts[0] or ":" in parts[0] or parts[0] == "localhost":
        _validate_oci_registry(parts[0], context)
        path_parts = parts[1:]
    else:
        path_parts = parts
    _require(
        bool(path_parts) and all(OCI_PATH_SEG_RE.fullmatch(seg) for seg in path_parts),
        f"{context}: invalid OCI repository path segment in {ref!r}",
    )
    return repository, tag, digest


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


def _valid_https_endpoint(value: Any) -> bool:
    if not isinstance(value, str) or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value):
        return False
    try:
        url = urlsplit(value)
        host = url.hostname
        port = url.port  # Fail on malformed ports and values outside 0..65535.
        if url.scheme != "https" or not host or url.username is not None or port == 0:
            return False
        if url.netloc.endswith(":") or "\\" in url.netloc:
            return False
        if url.netloc.startswith("["):
            if not re.fullmatch(r"\[[0-9A-Fa-f:.]+\](?::[0-9]+)?", url.netloc):
                return False
            ipaddress.IPv6Address(host)
        elif re.fullmatch(r"[0-9.]+", host):
            ipaddress.IPv4Address(host)
        elif len(host) > 253 or not all(
            len(label) <= 63 and HOST_LABEL_RE.fullmatch(label) for label in host.split(".")
        ):
            return False
    except ValueError:
        return False
    return True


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
        isinstance(repo, dict)
        and isinstance(repo.get("url"), str)
        and repo["url"].startswith("https://github.com/"),
        f"{path}: missing valid github repository.url",
    )
    _require(repo.get("source") == "github", f"{path}: repository.source must be 'github'")

    meta = doc.get("_meta")
    _require(isinstance(meta, dict), f"{path}: _meta must be object")
    meta_pub = meta.get("io.modelcontextprotocol.registry/publisher-provided")
    _require(
        isinstance(meta_pub, dict) and meta_pub.get("mcpName") == name,
        f"{path}: _meta publisher mcpName must match name",
    )

    if expect_packages:
        packages = doc.get("packages")
        _require(isinstance(packages, list) and len(packages) >= 2, f"{path}: expected pypi + oci packages")
        _require(all(isinstance(pkg, dict) and pkg.get("registryType") in ("pypi", "oci")
                     for pkg in packages), f"{path}: package registryType must be pypi or oci")
        reg_types = {pkg.get("registryType") for pkg in packages if isinstance(pkg, dict)}
        _require({"pypi", "oci"}.issubset(reg_types), f"{path}: packages must include pypi and oci")
        for pkg in packages:
            _require(isinstance(pkg, dict), f"{path}: package entry must be object")
            identifier = pkg.get("identifier")
            _require(isinstance(identifier, str) and bool(identifier.strip()), f"{path}: package identifier missing")
            transport = pkg.get("transport")
            _require(
                isinstance(transport, dict)
                and isinstance(transport.get("type"), str)
                and transport["type"] in {"stdio", "streamable-http", "sse"},
                f"{path}: invalid package transport",
            )
            if name == "io.github.Quorum-Proof/quorumproof-verify":
                _require(transport["type"] == "stdio", f"{path}: offline packages require stdio")
            reg_type = pkg.get("registryType")
            if reg_type == "pypi":
                pkg_ver = pkg.get("version")
                _require(
                    isinstance(pkg_ver, str) and bool(SEMVER_RE.fullmatch(pkg_ver)),
                    f"{path}: pypi package missing valid semver version ({pkg_ver!r})",
                )
                _require(
                    pkg_ver == version,
                    f"{path}: pypi package version {pkg_ver!r} does not match manifest version {version!r}",
                )
            elif reg_type == "oci":
                _repo, oci_tag, oci_digest = _parse_oci_reference(identifier, str(path))
                _require(
                    oci_tag is not None or oci_digest is not None,
                    f"{path}: oci package identifier {identifier!r} must pin an explicit version tag or @sha256 digest",
                )
                if oci_tag is not None:
                    _require(
                        oci_tag == version,
                        f"{path}: oci package tag {oci_tag!r} does not match manifest version {version!r}",
                    )
                if "version" in pkg:
                    _require(
                        pkg["version"] == version,
                        f"{path}: oci package version {pkg['version']!r} does not match manifest version {version!r}",
                    )

    remotes = doc.get("remotes")
    if name == "io.github.Quorum-Proof/quorumproof-verify":
        _require("remotes" not in doc, f"{path}: offline verifier must not advertise remotes")
        return
    _require(isinstance(remotes, list) and len(remotes) >= 1, f"{path}: expected at least one remote endpoint")
    for remote in remotes:
        _require(isinstance(remote, dict), f"{path}: remote entry must be object")
        _require(
            isinstance(remote.get("type"), str) and remote["type"] in {"streamable-http", "sse"},
            f"{path}: invalid remote type",
        )
        remote_url = remote.get("url")
        _require(
            _valid_https_endpoint(remote_url),
            f"{path}: remote url must be https with a valid host and port",
        )


# ---------------------------------------------------------------------------
# GitHub Actions `if:` Boolean expression parser and truth-table verifier
# ---------------------------------------------------------------------------

_GHA_EXPR_ALLOWED_IDENTS = frozenset(
    {
        "github.ref",
        "github.ref_type",
        "github.ref_name",
        "github.event_name",
        "inputs.dry_run",
        "github.event.inputs.dry_run",
    }
)


def _tokenize_gha_expr(expr: str, path: Path) -> list[tuple[str, str]]:
    tokens: list[tuple[str, str]] = []
    i = 0
    n = len(expr)
    while i < n:
        ch = expr[i]
        if ch in (" ", "\t", "\n", "\r"):
            i += 1
            continue
        if expr.startswith("&&", i):
            tokens.append(("AND", "&&"))
            i += 2
            continue
        if expr.startswith("||", i):
            tokens.append(("OR", "||"))
            i += 2
            continue
        if expr.startswith("==", i):
            tokens.append(("EQ", "=="))
            i += 2
            continue
        if expr.startswith("!=", i):
            tokens.append(("NEQ", "!="))
            i += 2
            continue
        if ch == "!":
            tokens.append(("NOT", "!"))
            i += 1
            continue
        if ch == "(":
            tokens.append(("LPAREN", "("))
            i += 1
            continue
        if ch == ")":
            tokens.append(("RPAREN", ")"))
            i += 1
            continue
        if ch == ",":
            tokens.append(("COMMA", ","))
            i += 1
            continue
        if ch == "'":
            i += 1
            buf: list[str] = []
            closed = False
            while i < n:
                if expr[i] == "'":
                    if i + 1 < n and expr[i + 1] == "'":
                        buf.append("'")
                        i += 2
                        continue
                    closed = True
                    i += 1
                    break
                buf.append(expr[i])
                i += 1
            _require(closed, f"{path}: unterminated string literal in publish if expression")
            tokens.append(("STR", "".join(buf)))
            continue
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (expr[j].isalnum() or expr[j] in ("_", ".", "-")):
                j += 1
            tokens.append(("IDENT", expr[i:j]))
            i = j
            continue
        raise ManifestValidationError(
            f"{path}: unsupported token {expr[i:]!r} in publish job gating condition"
        )
    return tokens


def _parse_gha_publish_expr(raw_if: str, path: Path) -> Any:
    """Parse a GitHub Actions `if:` condition into an AST restricted to safe publish predicates."""
    s = raw_if.strip(" \t\n\r")
    _require(bool(s), f"{path}: publish job requires explicit gating condition")
    if "${{" in s or "}}" in s:
        _require(
            s.startswith("${{") and s.endswith("}}") and s.count("${{") == 1 and s.count("}}") == 1,
            f"{path}: publish job gating condition must be a single pure expression without surrounding text",
        )
        s = s[3:-2].strip(" \t\n\r")
    _require(bool(s), f"{path}: publish job gating condition is empty")

    tokens = _tokenize_gha_expr(s, path)
    pos = 0

    def _peek() -> tuple[str, str] | None:
        return tokens[pos] if pos < len(tokens) else None

    def _consume(expected_kind: str | None = None) -> tuple[str, str]:
        nonlocal pos
        _require(pos < len(tokens), f"{path}: unexpected end of publish job gating condition")
        tok = tokens[pos]
        if expected_kind is not None:
            _require(
                tok[0] == expected_kind,
                f"{path}: expected {expected_kind} in publish job gating condition, got {tok[1]!r}",
            )
        pos += 1
        return tok

    def _parse_or() -> Any:
        node = _parse_and()
        while _peek() is not None and _peek()[0] == "OR":
            _consume("OR")
            node = ("OR", node, _parse_and())
        return node

    def _parse_and() -> Any:
        node = _parse_unary()
        while _peek() is not None and _peek()[0] == "AND":
            _consume("AND")
            node = ("AND", node, _parse_unary())
        return node

    def _parse_unary() -> Any:
        if _peek() is not None and _peek()[0] == "NOT":
            _consume("NOT")
            # Actions binds ! before equality. Require explicit grouping so a
            # negated comparison has the same meaning in both evaluators.
            if pos + 1 < len(tokens) and tokens[pos + 1][0] in ("EQ", "NEQ"):
                raise ManifestValidationError(f"{path}: parenthesize the comparison after a negation")
            return ("NOT", _parse_unary())
        return _parse_primary()

    def _parse_primary() -> Any:
        tok = _peek()
        if tok is None:
            raise ManifestValidationError(f"{path}: unexpected end of publish job gating condition")
        if tok[0] == "LPAREN":
            _consume("LPAREN")
            node = _parse_or()
            _consume("RPAREN")
            return node
        if tok[0] == "IDENT":
            ident = _consume("IDENT")[1]
            if _peek() is not None and _peek()[0] == "LPAREN":
                _consume("LPAREN")
                if ident == "success":
                    _consume("RPAREN")
                    return ("SUCCESS",)
                if ident == "startsWith":
                    arg1 = _consume("IDENT")[1]
                    _require(
                        arg1 in _GHA_EXPR_ALLOWED_IDENTS,
                        f"{path}: unsupported identifier {arg1!r} in startsWith()",
                    )
                    _consume("COMMA")
                    arg2 = _consume("STR")[1]
                    _consume("RPAREN")
                    return ("STARTS_WITH", arg1, arg2)
                raise ManifestValidationError(
                    f"{path}: unsupported function {ident!r} in publish job gating condition"
                )
            _require(
                ident in _GHA_EXPR_ALLOWED_IDENTS,
                f"{path}: unsupported identifier {ident!r} in publish job gating condition",
            )
            op_tok = _peek()
            if op_tok is None or op_tok[0] not in ("EQ", "NEQ"):
                raise ManifestValidationError(
                    f"{path}: identifier {ident!r} must be compared explicitly with == or != in publish job condition"
                )
            op = _consume()[0]
            rhs = _consume("STR")[1]
            return (op, ident, rhs)
        if tok[0] == "STR":
            lhs = _consume("STR")[1]
            op_tok = _peek()
            if op_tok is None or op_tok[0] not in ("EQ", "NEQ"):
                raise ManifestValidationError(
                    f"{path}: bare string literal {lhs!r} is disallowed in publish job gating condition"
                )
            op = _consume()[0]
            ident = _consume("IDENT")[1]
            _require(
                ident in _GHA_EXPR_ALLOWED_IDENTS,
                f"{path}: unsupported identifier {ident!r} in publish job gating condition",
            )
            return (op, ident, lhs)
        raise ManifestValidationError(
            f"{path}: unexpected token {tok[1]!r} in publish job gating condition"
        )

    ast_root = _parse_or()
    _require(
        pos == len(tokens),
        f"{path}: unexpected trailing tokens in publish job gating condition: {tokens[pos:]!r}",
    )
    return ast_root


def _eval_gha_publish_ast(node: Any, env: Mapping[str, str]) -> bool:
    kind = node[0]
    if kind == "OR":
        return _eval_gha_publish_ast(node[1], env) or _eval_gha_publish_ast(node[2], env)
    if kind == "AND":
        return _eval_gha_publish_ast(node[1], env) and _eval_gha_publish_ast(node[2], env)
    if kind == "NOT":
        return not _eval_gha_publish_ast(node[1], env)
    if kind == "SUCCESS":
        return env.get("dependency", "success") == "success"
    if kind == "STARTS_WITH":
        # GitHub Actions startsWith() is case-insensitive, so evaluate case-insensitively
        # to guarantee we never underestimate what can match.
        return env[node[1]].lower().startswith(node[2].lower())
    if kind == "EQ":
        return env[node[1]].lower() == node[2].lower()
    if kind == "NEQ":
        return env[node[1]].lower() != node[2].lower()
    raise ManifestValidationError(f"Unknown GHA expression node: {node!r}")


def _validate_publish_if_expression(pub_if: str, path: Path, *, dry_run_type: str = "choice") -> None:
    ast_root = _parse_gha_publish_expr(pub_if, path)

    def uses_typed_input(node: Any) -> bool:
        if node[0] in ("AND", "OR"):
            return uses_typed_input(node[1]) or uses_typed_input(node[2])
        if node[0] == "NOT":
            return uses_typed_input(node[1])
        return node[0] in ("EQ", "NEQ", "STARTS_WITH") and node[1] == "inputs.dry_run"

    # github.event.inputs contains strings. inputs preserves a Boolean input
    # as a Boolean, which this string-only expression evaluator cannot compare.
    _require(
        dry_run_type == "choice" or not uses_typed_input(ast_root),
        f"{path}: inputs.dry_run string comparisons require a choice input",
    )

    def requires_tag(node: Any) -> bool:
        if node[0] == "OR":
            return requires_tag(node[1]) and requires_tag(node[2])
        if node[0] == "AND":
            return requires_tag(node[1]) or requires_tag(node[2])
        return node == ("STARTS_WITH", "github.ref", "refs/tags/v")

    _require(requires_tag(ast_root), f"{path}: publish job condition requires an explicit version tag on every path")
    explicit_status = bool(re.search(r"\bsuccess\s*\(", pub_if, re.IGNORECASE))
    refs = (
        "refs/tags/v0.1.0",
        "refs/tags/v2.8.4",
        "refs/tags/v1.2.3-rc.1",
        "refs/tags/1.0.0",
        "refs/tags/release-1",
        "refs/heads/main",
        "refs/pull/42/merge",
        "",
    )
    events = ("push", "workflow_dispatch", "pull_request", "pull_request_target", "schedule", "release")
    dry_runs = ("true", "false", "", "yes")

    for ref in refs:
        if ref.startswith("refs/tags/"):
            ref_type = "tag"
            ref_name = ref[len("refs/tags/") :]
        elif ref.startswith("refs/heads/"):
            ref_type = "branch"
            ref_name = ref[len("refs/heads/") :]
        else:
            ref_type = ""
            ref_name = ref
        is_v_tag = ref.startswith("refs/tags/v")
        for event in events:
            for dry_run in dry_runs:
                env = {
                    "github.ref": ref,
                    "github.ref_type": ref_type,
                    "github.ref_name": ref_name,
                    "github.event_name": event,
                    "inputs.dry_run": dry_run if dry_run_type == "choice" else "",
                    "github.event.inputs.dry_run": dry_run,
                }
                if explicit_status:
                    for state in ("failure", "skipped", "cancelled"):
                        _require(not _eval_gha_publish_ast(ast_root, {**env, "dependency": state}),
                                 f"{path}: publish job condition allows an unsuccessful dependency")
                actual = _eval_gha_publish_ast(ast_root, env)
                authorized = is_v_tag and (
                    event == "push" or (event == "workflow_dispatch" and dry_run == "false")
                )
                if actual != authorized:
                    problem = "blocks valid" if authorized else "permits unauthorized"
                    raise ManifestValidationError(
                        f"{path}: publish job condition {problem} trigger "
                        f"(ref={ref!r}, event={event!r}, dry_run={dry_run!r})"
                    )


# ---------------------------------------------------------------------------
# Shell script parser for workflow `run:` step verification
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class _ShellStatement:
    stages: tuple[tuple[str, ...], ...]
    suppressed: bool
    in_control_flow: bool
    raw: str


_SHELL_HEREDOC_RE = re.compile(r"(?<!<)<<(-)?[ \t]*(?:(['\"])([A-Za-z_][A-Za-z0-9_.-]*)\2|([A-Za-z_][A-Za-z0-9_.-]*))")


def _extract_shell_heredocs(line: str) -> list[tuple[bool, str]]:
    """Find unquoted shell heredoc markers (`<<EOF`, `<<'PY'`, `<<-EOF`) on a single line."""
    heredocs: list[tuple[bool, str]] = []
    in_single = False
    in_double = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "\\":
            i += 2
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch == "#" and (i == 0 or line[i - 1] in (" ", "\t")):
            break
        if line.startswith("<<<", i):  # A here-string has no following body.
            i += 3
            continue
        if line.startswith("<<", i):
            m = _SHELL_HEREDOC_RE.match(line, i)
            if m:
                strip_tabs = m.group(1) == "-"
                delim = m.group(3) or m.group(4)
                if delim:
                    heredocs.append((strip_tabs, delim))
                i = m.end()
                continue
        i += 1
    return heredocs


def _strip_single_shell_line_comment(line: str) -> str:
    in_single = False
    in_double = False
    out: list[str] = []
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_single:
            out.append(ch)
            if ch == "'":
                in_single = False
        elif in_double:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(line[i + 1])
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "\\" and i + 1 < n:
                out.append(ch)
                out.append(line[i + 1])
                i += 2
                continue
            if ch == "'":
                in_single = True
                out.append(ch)
            elif ch == '"':
                in_double = True
                out.append(ch)
            elif ch == "#" and (i == 0 or line[i - 1] in (" ", "\t")):
                break
            else:
                out.append(ch)
        i += 1
    return "".join(out).strip(" \t")


def _ends_with_unquoted_backslash(line: str) -> bool:
    """Return True if `line` ends with an active shell backslash continuation (outside quotes/comments)."""
    in_single = False
    in_double = False
    i = 0
    n = len(line)
    while i < n:
        ch = line[i]
        if in_single:
            if ch == "'":
                in_single = False
        elif in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "\\":
                if i + 1 == n:
                    return True
                i += 2
                continue
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == "#" and (i == 0 or line[i - 1] in (" ", "\t")):
                return False
        i += 1
    return False


def _shell_logical_lines(script: str, context: str) -> list[str]:
    """Return comment-stripped logical shell lines with continuations joined and heredoc bodies skipped."""
    raw_lines = _split_physical_lines(script, context=context)
    logical: list[str] = []
    i = 0
    n = len(raw_lines)
    while i < n:
        buf = ""
        pending_heredocs: list[tuple[bool, str]] = []
        while i < n:
            raw = raw_lines[i]
            i += 1
            if not buf and not raw.strip(" \t"):
                break
            if not buf and raw.lstrip(" \t").startswith("#"):
                break
            pending_heredocs.extend(_extract_shell_heredocs(raw))
            if _ends_with_unquoted_backslash(raw):
                # Bash removes both characters, preserving only explicit spaces.
                _require(i < n, f"{context}: unfinished shell continuation")
                buf += raw[:-1]
                continue
            buf += raw
            break
        cleaned = _strip_single_shell_line_comment(buf)
        if cleaned:
            logical.append(cleaned)
        for strip_tabs, delim in pending_heredocs:
            found = False
            while i < n:
                candidate = raw_lines[i]
                i += 1
                if (candidate.lstrip("\t") if strip_tabs else candidate) == delim:
                    found = True
                    break
            _require(found, f"{context}: unterminated shell heredoc {delim!r}")
    return logical


def _split_shell_top_level(text: str, seps: tuple[str, ...]) -> list[tuple[str, str]]:
    """Split shell text on top-level operators outside quotes and `$(...)`, returning (chunk, following_op)."""
    out: list[tuple[str, str]] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    subst_depth = 0
    sorted_seps = sorted(seps, key=len, reverse=True)
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            buf.append(ch)
            if ch == "\\" and i + 1 < n:
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            buf.append(ch)
            buf.append(text[i + 1])
            i += 2
            continue
        if ch == "'":
            in_single = True
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_double = True
            buf.append(ch)
            i += 1
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "(":
            subst_depth += 1
            buf.append("$(")
            i += 2
            continue
        if ch == ")" and subst_depth > 0:
            subst_depth -= 1
            buf.append(ch)
            i += 1
            continue
        if subst_depth == 0:
            matched_sep: str | None = None
            for sep in sorted_seps:
                if text.startswith(sep, i):
                    matched_sep = sep
                    break
            if matched_sep is not None:
                out.append(("".join(buf).strip(" \t"), matched_sep))
                buf = []
                i += len(matched_sep)
                continue
        buf.append(ch)
        i += 1
    out.append(("".join(buf).strip(" \t"), ""))
    return out


def _parse_shell_statements(script: str, context: str) -> tuple[list[_ShellStatement], str]:
    """Parse a workflow `run:` script into structured statements plus the comment-stripped executable text."""
    logical_lines = _shell_logical_lines(script, context)
    executable_text = "\n".join(logical_lines)
    stmts: list[_ShellStatement] = []
    cf_depth = 0
    case_depth = 0

    for line in logical_lines:
        if case_depth > 0:
            stripped = line.strip(" \t")
            if stripped == "esac" or stripped.startswith(("esac ", "esac;")):
                case_depth -= 1
            else:
                stmts.append(_ShellStatement(stages=(), suppressed=False, in_control_flow=True, raw=stripped))
            continue

        # Split line into sequential lists delimited by `;` or background `&` (not `&&`, `>&`, `&>`).
        # Refuse commands that continue a conditional or pipeline across lines.
        parts = _split_shell_top_level(line, ("&&", "||", "|", ";", "&"))
        _require(not (len(parts) > 1 and parts[-1][0] == "" and parts[-2][1] in {"&&", "||", "|"}),
                 f"{context}: unsupported multiline shell operator")
        raw_parts = _split_shell_top_level(line, ("&&", "||", ";", "&"))
        # Re-group `&&` and `||` into AND-OR lists, separated by `;` or `&`
        cur_list: list[tuple[str, str]] = []
        for chunk, op in raw_parts:
            if op in ("&&", "||"):
                cur_list.append((chunk, op))
            elif op == "&" and chunk.endswith((">", "<")):
                # Redirection like `>&2`: keep joined to next chunk
                cur_list.append((chunk + "&", ""))
            else:
                cur_list.append((chunk, op))
                list_has_or = any(item_op in ("||", "&&") for _, item_op in cur_list)
                list_background = op == "&"
                # Rejoin redirected fragments where item_op == "" before last element
                merged_items: list[tuple[str, str]] = []
                acc = ""
                for item_chunk, item_op in cur_list:
                    if item_op == "" and acc:
                        acc = acc + item_chunk
                    elif item_op == "" and item_chunk.endswith("&"):
                        acc = item_chunk
                    else:
                        full_chunk = (acc + item_chunk).strip(" \t")
                        acc = ""
                        if full_chunk:
                            merged_items.append((full_chunk, item_op))
                if acc.strip(" \t"):
                    merged_items.append((acc.strip(" \t"), ""))

                for item_chunk, _item_op in merged_items:
                    chunk_work = item_chunk.strip(" \t")
                    if not chunk_work:
                        continue
                    _require(
                        not re.match(r"(?:function(?:\s|$)|[A-Za-z_][A-Za-z0-9_-]*\s*\(\s*\))", chunk_work),
                        f"{context}: shell function definitions are not allowed",
                    )
                    in_cf = cf_depth > 0 or case_depth > 0
                    suppressed = list_has_or or list_background

                    # Track shell control-flow keywords and subshells/groups.
                    if chunk_work.startswith("case ") or chunk_work == "case":
                        case_depth += 1
                        stmts.append(_ShellStatement(stages=(), suppressed=suppressed, in_control_flow=True, raw=chunk_work))
                        continue
                    if chunk_work in ("fi", "done", "}", ")"):
                        cf_depth = max(0, cf_depth - 1)
                        continue
                    if chunk_work.startswith(("(", "{")):
                        cf_depth += 1
                        in_cf = True
                        if chunk_work.endswith((")", "}")):
                            cf_depth = max(0, cf_depth - 1)
                        stmts.append(_ShellStatement(stages=(), suppressed=suppressed, in_control_flow=True, raw=chunk_work))
                        continue

                    lead_words = chunk_work.split(None, 1)
                    lead = lead_words[0] if lead_words else ""
                    if lead in ("if", "while", "until", "for"):
                        cf_depth += 1
                        in_cf = True
                        chunk_work = lead_words[1].strip(" \t") if len(lead_words) > 1 else ""
                    elif lead in ("elif", "then", "else", "do"):
                        in_cf = True
                        chunk_work = lead_words[1].strip(" \t") if len(lead_words) > 1 else ""
                    if not chunk_work:
                        continue
                    if chunk_work.startswith("! ") or chunk_work == "!":
                        suppressed = True
                        chunk_work = chunk_work[1:].strip(" \t")

                    pipe_chunks = [p for p, _ in _split_shell_top_level(chunk_work, ("|",)) if p]
                    stages: list[tuple[str, ...]] = []
                    parse_ok = True
                    for pc in pipe_chunks:
                        try:
                            argv = tuple(shlex.split(pc, posix=True))
                        except ValueError:
                            parse_ok = False
                            break
                        if argv:
                            stages.append(argv)
                    stmts.append(
                        _ShellStatement(
                            stages=tuple(stages) if parse_ok else (),
                            suppressed=suppressed,
                            in_control_flow=in_cf,
                            raw=item_chunk,
                        )
                    )
                cur_list = []

    return stmts, executable_text


def _strip_shell_comments(script: str) -> str:
    """Return executable shell lines with full-line and unquoted trailing comments removed."""
    return "\n".join(_shell_logical_lines(script, "shell"))


def _require_unconditional_step(step: Any, path: Path, job_name: str, desc: str) -> dict[str, Any]:
    _require(isinstance(step, dict), f"{path}: {job_name} {desc} must be a YAML mapping")
    _require(
        "if" not in step,
        f"{path}: {job_name} {desc} must be unconditional (cannot set 'if')",
    )
    if "continue-on-error" in step:
        _require(
            step["continue-on-error"] is False,
            f"{path}: {job_name} {desc} must not enable continue-on-error",
        )
    if "run" in step:
        _require(
            isinstance(step["run"], str) and bool(step["run"].strip()),
            f"{path}: {job_name} {desc} run block must be a non-empty string",
        )
        shell = step.get("shell")
        if shell is not None:
            _require(
                isinstance(shell, str) and shell.strip() == "bash",
                f"{path}: {job_name} {desc} shell must be bash (got {shell!r})",
            )
    return step


def _require_strict_shell_options(
    stmts: list[_ShellStatement],
    before_idx: int,
    path: Path,
    context: str,
) -> None:
    """Ensure `set -e` and `set -o pipefail` are enabled before `before_idx` and never disabled."""
    errexit = False
    pipefail = False
    for idx, stmt in enumerate(stmts):
        if len(stmt.stages) == 1 and stmt.stages[0] and stmt.stages[0][0] == "set":
            args = stmt.stages[0][1:]
            i = 0
            while i < len(args):
                tok = args[i]
                if tok.startswith("+") and not tok.startswith("+o"):
                    _require("e" not in tok[1:], f"{path}: {context} must not disable errexit via {tok!r}")
                elif tok == "+o" and i + 1 < len(args):
                    opt = args[i + 1]
                    _require(
                        opt not in ("errexit", "pipefail"),
                        f"{path}: {context} must not disable {opt!r}",
                    )
                    i += 2
                    continue
                elif (idx < before_idx and not stmt.in_control_flow and not stmt.suppressed
                      and tok.startswith("-") and not tok.startswith("--")):
                    flags = tok[1:]
                    if "e" in flags:
                        errexit = True
                    if flags.endswith("o") and i + 1 < len(args):
                        if args[i + 1] == "pipefail":
                            pipefail = True
                        elif args[i + 1] == "errexit":
                            errexit = True
                        i += 2
                        continue
                i += 1
    _require(
        errexit and pipefail,
        f"{path}: {context} must enable 'set -e' and 'set -o pipefail' before verification/validation commands",
    )


def _normalize_shell_var_ref(token: str) -> str:
    """Normalize `$archive` and `${archive}` to `${archive}` for consistent archive path binding."""
    m = re.fullmatch(r"\$([A-Za-z_][A-Za-z0-9_]*)", token)
    if m:
        return f"${{{m.group(1)}}}"
    return token


def _extract_sha256sum_archive(stmt: _ShellStatement) -> str | None:
    """If `stmt` is a `printf/echo ... | sha256sum -c -` pipeline, return the checked archive token."""
    if len(stmt.stages) != 2:
        return None
    producer, checker = stmt.stages
    if tuple(checker) != ("sha256sum", "-c", "-"):
        return None
    if tuple(producer) != ("printf", r"%s  %s\n", "${expected_sha256}", "${archive}"):
        return None
    return "${archive}"


def _extract_cosign_verify_blob(
    stmt: _ShellStatement,
    expected_version: str,
    path: Path,
    job_name: str,
) -> str | None:
    """Validate a single `cosign verify-blob` command and return its verified archive target."""
    if not stmt.stages:
        return None
    if not any(stage[:2] == ("cosign", "verify-blob") for stage in stmt.stages):
        return None
    _require(
        len(stmt.stages) == 1,
        f"{path}: {job_name} cosign verify-blob must be a standalone command (not piped)",
    )
    _require(
        not stmt.in_control_flow and not stmt.suppressed,
        f"{path}: {job_name} cosign verify-blob must run unconditionally without failure suppression",
    )
    argv = stmt.stages[0]
    bundle: str | None = None
    cert_id: str | None = None
    oidc_issuer: str | None = None
    positionals: list[str] = []

    i = 2
    while i < len(argv):
        tok = argv[i]
        if tok.startswith(("--certificate-identity-regexp", "--certificate-oidc-issuer-regexp")):
            raise ManifestValidationError(
                f"{path}: overly broad --certificate-identity-regexp is disallowed; use exact --certificate-identity"
            )
        if tok.startswith("--insecure-"):
            raise ManifestValidationError(f"{path}: insecure cosign flag {tok!r} is disallowed")
        if tok == "--bundle":
            _require(i + 1 < len(argv) and bundle is None, f"{path}: invalid/duplicate --bundle in cosign verify-blob")
            bundle = argv[i + 1]
            i += 2
            continue
        if tok.startswith("--bundle="):
            _require(bundle is None, f"{path}: duplicate --bundle in cosign verify-blob")
            bundle = tok.split("=", 1)[1]
            i += 1
            continue
        if tok == "--certificate-identity":
            _require(
                i + 1 < len(argv) and cert_id is None,
                f"{path}: invalid/duplicate --certificate-identity in cosign verify-blob",
            )
            cert_id = argv[i + 1]
            i += 2
            continue
        if tok.startswith("--certificate-identity="):
            _require(cert_id is None, f"{path}: duplicate --certificate-identity in cosign verify-blob")
            cert_id = tok.split("=", 1)[1]
            i += 1
            continue
        if tok == "--certificate-oidc-issuer":
            _require(
                i + 1 < len(argv) and oidc_issuer is None,
                f"{path}: invalid/duplicate --certificate-oidc-issuer in cosign verify-blob",
            )
            oidc_issuer = argv[i + 1]
            i += 2
            continue
        if tok.startswith("--certificate-oidc-issuer="):
            _require(oidc_issuer is None, f"{path}: duplicate --certificate-oidc-issuer in cosign verify-blob")
            oidc_issuer = tok.split("=", 1)[1]
            i += 1
            continue
        if tok.startswith("-"):
            raise ManifestValidationError(f"{path}: unexpected flag {tok!r} in cosign verify-blob")
        positionals.append(tok)
        i += 1

    _require(
        len(positionals) == 1 and bool(positionals[0].strip()),
        f"{path}: {job_name} cosign verify-blob must target exactly one archive file",
    )
    target = _normalize_shell_var_ref(positionals[0].strip())

    allowed_identities = {
        f"{EXPECTED_PUBLISHER_CERT_IDENTITY_PREFIX}${{MCP_PUBLISHER_VERSION}}",
        f"{EXPECTED_PUBLISHER_CERT_IDENTITY_PREFIX}{expected_version}",
    }
    _require(
        cert_id in allowed_identities,
        f"{path}: {job_name} cosign verification must pin exact upstream release workflow identity "
        f"(got {cert_id!r})",
    )
    _require(
        oidc_issuer == EXPECTED_PUBLISHER_OIDC_ISSUER,
        f"{path}: {job_name} cosign verification must verify GitHub Actions OIDC issuer "
        f"({EXPECTED_PUBLISHER_OIDC_ISSUER!r}, got {oidc_issuer!r})",
    )
    expected_bundle = f"{target}.sigstore.json"
    _require(
        bundle is not None and _normalize_shell_var_ref(bundle.strip()) == expected_bundle,
        f"{path}: {job_name} cosign --bundle ({bundle!r}) must match verified archive {expected_bundle!r}",
    )
    return target


def _extract_tar_archive(stmt: _ShellStatement) -> str | None:
    """If `stmt` invokes `tar` extraction, return the archive operand."""
    for stage in stmt.stages:
        if not stage or stage[0] != "tar":
            continue
        has_extract = False
        archive: str | None = None
        i = 1
        while i < len(stage):
            tok = stage[i]
            if tok == "--extract":
                has_extract = True
            elif tok.startswith("--file="):
                archive = tok.split("=", 1)[1]
            elif tok == "--file" and i + 1 < len(stage):
                archive = stage[i + 1]
                i += 2
                continue
            elif tok.startswith("-") and not tok.startswith("--"):
                flags = tok[1:]
                if "x" in flags:
                    has_extract = True
                if "f" in flags:
                    f_pos = flags.index("f")
                    if f_pos + 1 < len(flags):
                        archive = flags[f_pos + 1 :]
                    elif i + 1 < len(stage):
                        archive = stage[i + 1]
                        i += 2
                        continue
            i += 1
        if has_extract:
            return _normalize_shell_var_ref(archive.strip()) if archive else ""
    return None


def _validate_publisher_verification_step(
    step: Any,
    expected_version: str,
    path: Path,
    job_name: str,
) -> None:
    """Shared verification routine enforcing SHA-256 + exact Sigstore cosign before tar extraction."""
    step_map = _require_unconditional_step(step, path, job_name, "mcp-publisher verification step")
    _require("env" not in step_map, f"{path}: {job_name} verification step must inherit only the reviewed environment")
    stmts, exec_text = _parse_shell_statements(step_map["run"], f"{path}:{job_name}")
    _require(
        "--certificate-identity-regexp" not in exec_text
        and "--certificate-oidc-issuer-regexp" not in exec_text,
        f"{path}: overly broad --certificate-identity-regexp is disallowed; use exact --certificate-identity",
    )
    _require(
        not re.search(r"(?m)^\s*(?:export\s+)?MCP_PUBLISHER_VERSION=", exec_text),
        f"{path}: {job_name} verification step must not reassign MCP_PUBLISHER_VERSION",
    )

    sha_idx: int | None = None
    sha_archive: str | None = None
    cosign_idx: int | None = None
    cosign_archive: str | None = None
    tar_hits: list[tuple[int, str, bool, bool]] = []

    for idx, stmt in enumerate(stmts):
        if "cosign" in stmt.raw and "verify-blob" in stmt.raw and not stmt.stages:
            raise ManifestValidationError(
                f"{path}: {job_name} cosign verify-blob must run at top level without control-flow/shell suppression"
            )
        cand_sha = _extract_sha256sum_archive(stmt)
        if cand_sha is not None:
            _require(
                not stmt.in_control_flow and not stmt.suppressed,
                f"{path}: {job_name} sha256sum -c must run unconditionally without failure suppression",
            )
            if sha_idx is None:
                sha_idx = idx
                sha_archive = cand_sha

        cand_cosign = _extract_cosign_verify_blob(stmt, expected_version, path, job_name)
        if cand_cosign is not None and cosign_idx is None:
            cosign_idx = idx
            cosign_archive = cand_cosign

        cand_tar = _extract_tar_archive(stmt)
        if cand_tar is not None:
            tar_hits.append((idx, cand_tar, stmt.in_control_flow, stmt.suppressed))
        elif re.search(r"\btar\b", stmt.raw) and not stmt.stages:
            raise ManifestValidationError(
                f"{path}: {job_name} unexpected tar invocation inside control-flow block"
            )

    if sha_idx is None or sha_archive is None:
        raise ManifestValidationError(f"{path}: {job_name} job must verify archive SHA-256 via sha256sum -c")
    if cosign_idx is None or cosign_archive is None:
        raise ManifestValidationError(
            f"{path}: {job_name} job must verify archive via executable cosign verify-blob"
        )
    _require(bool(tar_hits), f"{path}: {job_name} job must extract verified archive")

    _require(
        sha_archive == cosign_archive,
        f"{path}: {job_name} job sha256sum target ({sha_archive!r}) does not match cosign target ({cosign_archive!r})",
    )
    for tar_idx, tar_archive, tar_cf, tar_supp in tar_hits:
        _require(
            not tar_cf and not tar_supp,
            f"{path}: {job_name} tar extraction must run unconditionally without failure suppression",
        )
        _require(
            sha_idx < tar_idx and cosign_idx < tar_idx,
            f"{path}: {job_name} SHA-256 and cosign verification must run before tar extraction",
        )
        _require(
            tar_archive == sha_archive,
            f"{path}: {job_name} tar extraction archive ({tar_archive!r}) must match verified archive ({sha_archive!r})",
        )

    # Reject reassignment of the verified archive shell variable between verification and extraction.
    var_match = re.fullmatch(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}", sha_archive)
    if var_match:
        var_name = var_match.group(1)
        assign_re = re.compile(rf"(?:^|[;\s])(?:export\s+)?{re.escape(var_name)}=")
        max_tar_idx = max(t[0] for t in tar_hits)
        for mid_idx in range(min(sha_idx, cosign_idx) + 1, max_tar_idx):
            _require(
                not assign_re.search(stmts[mid_idx].raw),
                f"{path}: {job_name} must not reassign verified archive variable {var_name!r} before tar extraction",
            )

    _require_strict_shell_options(stmts, min(sha_idx, cosign_idx), path, f"{job_name} verification step")
    # Treat this procedure as a single reviewed release unit, including all platform
    # checksums, isolated directory, archive identity, extraction and binary path.
    approved = {"v1.8.16": "d11e2975bd087e51df84fe803338c55123c23c930e5c8ddd082e3af3a546a1b3"}
    _require(hashlib.sha256(step_map["run"].encode()).hexdigest() == approved.get(expected_version),
             f"{path}: {job_name} publisher verification procedure differs from reviewed version")


def _is_local_validator_cmd(stmt: _ShellStatement) -> bool:
    if len(stmt.stages) != 1 or stmt.in_control_flow or stmt.suppressed:
        return False
    argv = stmt.stages[0]
    return tuple(argv) == ("python3", "-I", "scripts/validate_mcp_manifests.py")


def _match_publisher_subcmd(stmt: _ShellStatement, subcmd: str, expected_arg: str | None = None) -> bool:
    if len(stmt.stages) != 1:
        return False
    argv = stmt.stages[0]
    if len(argv) < 2 or argv[0] != "./mcp-publisher" or argv[1] != subcmd:
        return False
    if expected_arg is None:
        return True
    return len(argv) == 3 and argv[2] == expected_arg


def _stmt_mentions_publisher_subcmd(stmt: _ShellStatement, subcmds: tuple[str, ...]) -> bool:
    for stage in stmt.stages:
        if len(stage) >= 2 and Path(stage[0]).name == "mcp-publisher" and stage[1] in subcmds:
            return True
    pattern = r"(?:^|[\s/'\"])mcp-publisher['\"]?\s+(?:" + "|".join(re.escape(c) for c in subcmds) + r")\b"
    return bool(re.search(pattern, stmt.raw))


def _step_mutates_server_json(step: Mapping[str, Any]) -> bool:
    """Return True if a step's executable script appears to write or replace `server.json`."""
    run_script = step.get("run")
    if not isinstance(run_script, str):
        return False
    # Inspect non-comment text including heredoc bodies (like the Python version-sync heredoc).
    lines = _split_physical_lines(run_script, context="workflow run step")
    active = "\n".join(ln for ln in lines if not ln.lstrip(" \t").startswith("#"))
    if "server.json" not in active:
        return False
    # Ignore pure read-only `./mcp-publisher validate server.json` steps.
    stmts, _ = _parse_shell_statements(run_script, "workflow step")
    if stmts and all(
        (len(s.stages) == 1 and s.stages[0] and s.stages[0][0] == "set")
        or _match_publisher_subcmd(s, "validate", "server.json")
        for s in stmts
    ):
        return False
    return bool(
        re.search(
            r"(?:write_text|write_bytes|open\([^\n]*server\.json[^\n]*['\"][wa]|>>?\s*['\"]?(?:[^\s'\"]*/)?server\.json|\b(?:mv|cp|tee|sed\s+-i)\b[^\n]*server\.json)",
            active,
        )
    )


def _get_pinned_publisher_version(doc: Mapping[str, Any], job_def: Mapping[str, Any], path: Path, job_name: str) -> str:
    top_env = doc.get("env") if isinstance(doc.get("env"), Mapping) else {}
    job_env = job_def.get("env") if isinstance(job_def.get("env"), Mapping) else {}
    ver = job_env.get("MCP_PUBLISHER_VERSION", top_env.get("MCP_PUBLISHER_VERSION"))
    if not isinstance(ver, str) or not PUBLISHER_VERSION_RE.fullmatch(ver):
        raise ManifestValidationError(
            f"{path}: {job_name} job must pin MCP_PUBLISHER_VERSION to a SemVer tag (got {ver!r})"
        )
    return ver


def _require_safe_defaults(container: Mapping[str, Any], path: Path, context: str) -> None:
    _require("working-directory" not in container,
             f"{path}: {context} must use the default workspace working-directory")
    defaults = container.get("defaults")
    if defaults is None:
        return
    _require(isinstance(defaults, Mapping), f"{path}: {context} defaults must be a mapping")
    run_defaults = defaults.get("run")
    if run_defaults is None:
        return
    _require(isinstance(run_defaults, Mapping), f"{path}: {context} defaults.run must be a mapping")
    _require("working-directory" not in run_defaults,
             f"{path}: {context} must not set defaults.run.working-directory")
    shell = run_defaults.get("shell")
    if shell is not None:
        _require(
            isinstance(shell, str) and shell.strip() == "bash",
            f"{path}: {context} defaults.run.shell must be 'bash' (got {shell!r})",
        )


def validate_oidc_workflow(path: Path) -> None:
    text = path.read_bytes().decode("utf-8")
    doc = parse_yaml_safe(text)
    _require(isinstance(doc, dict), f"{path}: workflow root must be a YAML mapping")
    _require_safe_defaults(doc, path, "workflow")
    _require("env" not in doc, f"{path}: workflow environment overrides are not allowed")

    # 0. Validate workflow triggers fail-closed (no PR/untrusted triggers; dry_run defaults to true).
    triggers = doc.get("on")
    dry_run_type = "absent"
    _require(isinstance(triggers, dict) and bool(triggers), f"{path}: workflow 'on' triggers must be a mapping")
    _require(
        set(triggers.keys()).issubset(ALLOWED_WORKFLOW_TRIGGERS),
        f"{path}: disallowed workflow triggers {sorted(set(triggers.keys()) - ALLOWED_WORKFLOW_TRIGGERS)}",
    )
    if "push" in triggers:
        push_cfg = triggers["push"]
        _require(isinstance(push_cfg, dict), f"{path}: on.push must be a mapping")
        _require("branches" not in push_cfg, f"{path}: on.push must not trigger on branches")
        tags = push_cfg.get("tags")
        _require(
            isinstance(tags, list) and bool(tags) and all(isinstance(t, str) and t.startswith("v") for t in tags),
            f"{path}: on.push.tags must only match 'v*' release tags",
        )
    if "workflow_dispatch" in triggers:
        wd_cfg = triggers["workflow_dispatch"]
        _require(isinstance(wd_cfg, dict), f"{path}: on.workflow_dispatch must be a mapping")
        wd_inputs = wd_cfg.get("inputs")
        _require(isinstance(wd_inputs, dict) and isinstance(wd_inputs.get("dry_run"), dict), f"{path}: workflow_dispatch must define dry_run input")
        _require(wd_inputs["dry_run"].get("type") == "choice"
                 and wd_inputs["dry_run"].get("options") == ["true", "false"]
                 and wd_inputs["dry_run"].get("default") == "true",
                 f"{path}: dry_run must be a string choice with a safe default")
        dry_run_type = wd_inputs["dry_run"]["type"]

    # 1. Top-level permissions must NEVER grant id-token: write or any write permission.
    top_perms = doc.get("permissions")
    _require(isinstance(top_perms, dict), f"{path}: top-level permissions mapping required")
    _require(top_perms.get("contents") == "read", f"{path}: top-level contents permission must be 'read'")
    _require("id-token" not in top_perms, f"{path}: workflow-wide id-token permission is disallowed")
    _require(set(top_perms.keys()) == {"contents"}, f"{path}: unexpected top-level permissions {sorted(top_perms.keys())}")

    jobs = doc.get("jobs")
    _require(isinstance(jobs, dict) and len(jobs) >= 2, f"{path}: workflow must separate validation and publishing jobs")
    _require("validate" in jobs and "publish" in jobs, f"{path}: expected distinct 'validate' and 'publish' jobs")

    # 2. Validate every action reference across every job (parsed structurally, ASCII SHA-pinned).
    all_uses = _collect_uses_refs(jobs)
    _require(bool(all_uses), f"{path}: expected at least one SHA-pinned GitHub Action reference")
    for ref in all_uses:
        _require(
            bool(PINNED_ACTION_RE.fullmatch(ref)),
            f"{path}: unpinned GitHub Action reference {ref!r}",
        )

    # 3. Enforce strict read-only permissions on every non-publishing job.
    for job_name, job_def in jobs.items():
        _require(isinstance(job_def, dict), f"{path}: job {job_name!r} must be a mapping")
        _require("uses" not in job_def, f"{path}: job {job_name!r} must not call external reusable workflows")
        j_perms = job_def.get("permissions")
        if job_name != "publish":
            if isinstance(j_perms, Mapping):
                _require(
                    "id-token" not in j_perms,
                    f"{path}: non-publishing job {job_name!r} must not request id-token permission",
                )
                allowed = {"actions"} if job_name == "release-check" else APPROVED_NON_PUBLISH_PERM_SCOPES
                unexpected_scopes = set(j_perms.keys()) - allowed
                _require(
                    not unexpected_scopes,
                    f"{path}: non-publishing job {job_name!r} requests disallowed permission scopes {sorted(unexpected_scopes)}",
                )
                for scope, level in j_perms.items():
                    _require(
                        isinstance(level, str) and level in APPROVED_NON_PUBLISH_PERM_LEVELS,
                        f"{path}: non-publishing job {job_name!r} permission {scope!r} must be read-only (got {level!r})",
                    )
            elif j_perms is not None:
                raise ManifestValidationError(f"{path}: job {job_name!r} permissions must be read-only mapping")

    # 4. Validate the `validate` job steps, verification routine, validation order, and artifact upload.
    val_job = jobs["validate"]
    _require_safe_defaults(val_job, path, "validate job")
    _require("if" not in val_job, f"{path}: validate job must be unconditional (cannot set 'if')")
    if "continue-on-error" in val_job:
        _require(
            val_job["continue-on-error"] is False,
            f"{path}: validate job must not enable continue-on-error",
        )
    val_pub_version = _get_pinned_publisher_version(doc, val_job, path, "validate")
    _require(val_job.get("env") == {"MCP_PUBLISHER_VERSION": val_pub_version},
             f"{path}: validate job environment is not approved")
    val_steps = val_job.get("steps")
    _require(isinstance(val_steps, list) and bool(val_steps), f"{path}: validate job must define steps")

    val_cosign_install_idx: int | None = None
    val_verify_extract_idx: int | None = None
    val_local_validate_indices: list[int] = []
    val_publisher_validate_idx: int | None = None
    val_upload_idx: int | None = None
    upload_artifact_name: str | None = None
    upload_artifact_path: str | None = None
    last_server_json_write_idx: int = -1

    for idx, step in enumerate(val_steps):
        _require(isinstance(step, dict), f"{path}: validate step {idx} must be a mapping")
        _require_safe_defaults(step, path, f"validate step {idx}")
        _require(("uses" in step) != ("run" in step)
                 and ("uses" not in step or isinstance(step["uses"], str)),
                 f"{path}: validate step {idx} must specify one action or script")
        _require("env" not in step, f"{path}: validate step environment override is not approved")
        uses = step.get("uses")
        if isinstance(uses, str):
            repo, sha = uses.strip().split("@", 1)
            _require_unconditional_step(step, path, "validate", "action")
            _require(set(step) <= {"name", "uses", "with"}, f"{path}: unsupported validation action options")
            if repo == "sigstore/cosign-installer":
                _require(val_cosign_install_idx is None and "with" not in step,
                         f"{path}: expected one default cosign installation")
                _require(
                    sha in APPROVED_PUBLISH_ACTIONS["sigstore/cosign-installer"],
                    f"{path}: validate job uses unreviewed sigstore/cosign-installer SHA {sha!r}",
                )
                val_cosign_install_idx = idx
            elif repo == "actions/upload-artifact":
                _require(sha == "cf430e030ddbb5b0abf93d22962f4752f3646cd9",
                         f"{path}: upload-artifact must use the reviewed SHA")
                with_cfg = step.get("with")
                _require(isinstance(with_cfg, dict), f"{path}: validate upload-artifact step requires 'with' mapping")
                _require(set(with_cfg) == {"name", "path", "if-no-files-found"},
                         f"{path}: unsupported upload-artifact inputs")
                name_val = with_cfg.get("name")
                path_val = with_cfg.get("path")
                _require(
                    isinstance(name_val, str) and bool(name_val.strip()) and not any(c.isspace() for c in name_val),
                    f"{path}: validate upload-artifact must specify non-empty artifact name",
                )
                _require(
                    path_val == "server.json",
                    f"{path}: validate upload-artifact path must be exact 'server.json' (got {path_val!r})",
                )
                _require(
                    with_cfg.get("if-no-files-found") == "error",
                    f"{path}: validate upload-artifact must set if-no-files-found: error",
                )
                _require(val_upload_idx is None, f"{path}: validate job must upload exactly one manifest artifact")
                val_upload_idx = idx
                upload_artifact_name = name_val
                upload_artifact_path = path_val
            elif repo == "actions/checkout":
                _require(idx == 0 and sha == "3d3c42e5aac5ba805825da76410c181273ba90b1"
                         and step.get("with") == {"persist-credentials": False}
                         and step["with"]["persist-credentials"] is False,
                         f"{path}: validation checkout must use the reviewed SHA and inputs")
            elif repo == "actions/setup-python":
                _require(idx == 1 and sha == "6d4fd22b20465ccc0f7354476588e8df7c9ca0e0"
                         and step.get("with") == {"python-version": "3.12"},
                         f"{path}: validation setup-python must use the reviewed SHA and inputs")
            else:
                raise ManifestValidationError(f"{path}: unapproved validation action {repo!r}")
            continue

        run_script = step.get("run")
        if run_script is None:
            continue
        _require(isinstance(run_script, str), f"{path}: validate step {idx} run must be a string")
        stmts, exec_text = _parse_shell_statements(run_script, f"{path}:validate[{idx}]")
        _require(
            "--certificate-identity-regexp" not in exec_text
            and "--certificate-oidc-issuer-regexp" not in exec_text,
            f"{path}: overly broad --certificate-identity-regexp is disallowed; use exact --certificate-identity",
        )

        # Reject any login or publish attempt in validate job.
        for s in stmts:
            _require(
                not _stmt_mentions_publisher_subcmd(s, ("login", "publish")),
                f"{path}: validate job must not authenticate or publish",
            )

        if _step_mutates_server_json(step):
            last_server_json_write_idx = idx

        # Detect local manifest validator invocation.
        has_local_val = any(_is_local_validator_cmd(s) for s in stmts)
        if has_local_val:
            _require_unconditional_step(step, path, "validate", "local manifest validation step")
            local_stmt_idx = next(i for i, s in enumerate(stmts) if _is_local_validator_cmd(s))
            _require_strict_shell_options(stmts, local_stmt_idx, path, "validate local manifest step")
            val_local_validate_indices.append(idx)

        # Detect publisher download/verify/extract step (must pass full shared verification routine).
        has_pub_verify_markers = (
            any(_extract_sha256sum_archive(s) is not None for s in stmts)
            or any(any(st[:2] == ("cosign", "verify-blob") for st in s.stages) for s in stmts)
            or any(_extract_tar_archive(s) is not None for s in stmts)
            or bool(re.search(r"\b(?:cosign|tar)\b", exec_text))
        )
        if has_pub_verify_markers:
            _validate_publisher_verification_step(step, val_pub_version, path, "validate")
            _require(val_verify_extract_idx is None and val_cosign_install_idx is not None,
                     f"{path}: validate job must verify and extract once after installing cosign")
            val_verify_extract_idx = idx

        # Detect `./mcp-publisher validate server.json`.
        pub_val_positions = [
            i for i, s in enumerate(stmts) if _match_publisher_subcmd(s, "validate", "server.json")
        ]
        if pub_val_positions:
            _require_unconditional_step(step, path, "validate", "mcp-publisher validate step")
            _require(len(pub_val_positions) == 1 and val_publisher_validate_idx is None
                     and val_verify_extract_idx is not None,
                     f"{path}: validate job must run publisher validation exactly once after extraction")
            first_pv = pub_val_positions[0]
            _require(
                not stmts[first_pv].in_control_flow and not stmts[first_pv].suppressed,
                f"{path}: validate ./mcp-publisher validate must run unconditionally without failure suppression",
            )
            _require_strict_shell_options(stmts, first_pv, path, "validate mcp-publisher step")
            val_publisher_validate_idx = idx

    _require(
        val_cosign_install_idx is not None,
        f"{path}: validate job must install cosign via approved sigstore/cosign-installer",
    )
    _require(
        val_verify_extract_idx is not None,
        f"{path}: validate job must verify mcp-publisher archive via SHA-256 and exact Sigstore cosign identity",
    )
    _require(
        val_cosign_install_idx < val_verify_extract_idx,
        f"{path}: validate job must install cosign before verifying mcp-publisher archive",
    )
    _require(
        bool(val_local_validate_indices),
        f"{path}: validate job must run unconditional 'python3 -I scripts/validate_mcp_manifests.py'",
    )
    if val_publisher_validate_idx is None:
        raise ManifestValidationError(f"{path}: validate job must run unconditional './mcp-publisher validate server.json'")
    if val_upload_idx is None or upload_artifact_name is None or upload_artifact_path is None:
        raise ManifestValidationError(f"{path}: validate job must upload validated server.json artifact")
    _require(
        val_verify_extract_idx < val_publisher_validate_idx,
        f"{path}: validate job must extract verified mcp-publisher before running './mcp-publisher validate'",
    )
    _require(
        max(val_local_validate_indices) > last_server_json_write_idx,
        f"{path}: validate job must run scripts/validate_mcp_manifests.py after rewriting server.json",
    )
    _require(
        val_publisher_validate_idx > last_server_json_write_idx,
        f"{path}: validate job must run './mcp-publisher validate server.json' after rewriting server.json",
    )
    _require(
        max(val_local_validate_indices) < val_upload_idx and val_publisher_validate_idx < val_upload_idx,
        f"{path}: validate job must complete both manifest validators before uploading artifact",
    )

    # 5. Validate publishing job isolation, gating, permissions, action allowlist, and distinct ordered steps.
    pub_job = jobs["publish"]
    _require_safe_defaults(pub_job, path, "publish job")
    if "continue-on-error" in pub_job:
        _require(
            pub_job["continue-on-error"] is False,
            f"{path}: publish job must not enable continue-on-error",
        )
    pub_version = _get_pinned_publisher_version(doc, pub_job, path, "publish")
    _require(pub_job.get("env") == {"MCP_PUBLISHER_VERSION": val_pub_version},
             f"{path}: publish job environment is not approved")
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
    _validate_publish_if_expression(pub_if, path, dry_run_type=dry_run_type)

    pub_steps = pub_job.get("steps")
    _require(isinstance(pub_steps, list) and bool(pub_steps), f"{path}: publish job must define steps")
    pub_uses = _collect_uses_refs(pub_steps)
    for ref in pub_uses:
        repo, sha = ref.split("@", 1)
        _require(
            repo.lower() != "actions/checkout",
            f"{path}: publish job must not checkout repository code",
        )
        _require(
            repo in APPROVED_PUBLISH_ACTIONS,
            f"{path}: publish job action repository {repo!r} is not in the approved OIDC publish allowlist",
        )
        _require(
            sha in APPROVED_PUBLISH_ACTIONS[repo],
            f"{path}: publish job action {ref!r} does not match a reviewed commit SHA",
        )

    pub_download_idx: int | None = None
    pub_download_dir: str | None = None
    pub_cosign_install_idx: int | None = None
    pub_verify_extract_idx: int | None = None
    pub_validate_idx: int | None = None
    pub_login_idx: int | None = None
    pub_publish_idx: int | None = None
    expected_pub_manifest: str | None = None

    for idx, step in enumerate(pub_steps):
        _require(isinstance(step, dict), f"{path}: publish step {idx} must be a mapping")
        _require_safe_defaults(step, path, f"publish step {idx}")
        _require(("uses" in step) != ("run" in step)
                 and ("uses" not in step or isinstance(step["uses"], str)),
                 f"{path}: publish step {idx} must specify one action or script")
        uses = step.get("uses")
        if isinstance(uses, str):
            repo, _sha = uses.strip().split("@", 1)
            _require(set(step) <= {"name", "uses", "with"}, f"{path}: unsupported publish action options")
            if repo == "actions/download-artifact":
                _require_unconditional_step(step, path, "publish", "download-artifact step")
                with_cfg = step.get("with")
                _require(isinstance(with_cfg, dict), f"{path}: publish download-artifact step requires 'with' mapping")
                _require(set(with_cfg) == {"name", "path"},
                         f"{path}: download must use the current run with only name and path")
                dl_name = with_cfg.get("name")
                dl_path = with_cfg.get("path")
                _require(
                    dl_name == upload_artifact_name,
                    f"{path}: publish download-artifact name {dl_name!r} does not match validate upload name {upload_artifact_name!r}",
                )
                _require(
                    isinstance(dl_path, str)
                    and dl_path == "validated-manifest",
                    f"{path}: publish download-artifact path must be a safe relative directory (got {dl_path!r})",
                )
                _require(pub_download_idx is None, f"{path}: publish job must download artifact once")
                pub_download_idx = idx
                pub_download_dir = dl_path.rstrip("/")
                expected_pub_manifest = f"{pub_download_dir}/{upload_artifact_path}"
            elif repo == "sigstore/cosign-installer":
                _require_unconditional_step(step, path, "publish", "cosign-installer step")
                _require(pub_cosign_install_idx is None and "with" not in step,
                         f"{path}: publish job must use one default cosign installation")
                pub_cosign_install_idx = idx
            continue

        run_script = step.get("run")
        if run_script is None:
            continue
        _require(isinstance(run_script, str), f"{path}: publish step {idx} run must be a string")
        stmts, exec_text = _parse_shell_statements(run_script, f"{path}:publish[{idx}]")
        _require(
            "--certificate-identity-regexp" not in exec_text
            and "--certificate-oidc-issuer-regexp" not in exec_text,
            f"{path}: overly broad --certificate-identity-regexp is disallowed; use exact --certificate-identity",
        )

        # Reject any step modifying the downloaded manifest before publish.
        _require(
            not _step_mutates_server_json(step),
            f"{path}: publish job must not mutate server.json",
        )

        has_pub_verify_markers = (
            any(_extract_sha256sum_archive(s) is not None for s in stmts)
            or any(any(st[:2] == ("cosign", "verify-blob") for st in s.stages) for s in stmts)
            or any(_extract_tar_archive(s) is not None for s in stmts)
            or bool(re.search(r"\b(?:cosign|tar)\b", exec_text))
        )
        if has_pub_verify_markers:
            _validate_publisher_verification_step(step, pub_version, path, "publish")
            _require(pub_verify_extract_idx is None, f"{path}: publish job must verify/extract mcp-publisher once")
            pub_verify_extract_idx = idx

        # Check distinct required publish operations (no suppression, no control-flow hiding, strict shell options).
        step_ops: list[str] = []
        for s_idx, s in enumerate(stmts):
            if _match_publisher_subcmd(s, "validate"):
                _require_unconditional_step(step, path, "publish", "mcp-publisher validate step")
                _require(
                    expected_pub_manifest is not None
                    and _match_publisher_subcmd(s, "validate", expected_pub_manifest),
                    f"{path}: publish ./mcp-publisher validate must target downloaded artifact {expected_pub_manifest!r}",
                )
                _require(
                    not s.in_control_flow and not s.suppressed,
                    f"{path}: publish ./mcp-publisher validate must run unconditionally without failure suppression",
                )
                _require_strict_shell_options(stmts, s_idx, path, "publish validate step")
                _require(pub_validate_idx is None, f"{path}: publish job must run mcp-publisher validate once")
                step_ops.append("validate")
                pub_validate_idx = idx
            elif _match_publisher_subcmd(s, "login"):
                _require_unconditional_step(step, path, "publish", "mcp-publisher login step")
                _require(
                    _match_publisher_subcmd(s, "login", "github-oidc"),
                    f"{path}: publish login must use './mcp-publisher login github-oidc'",
                )
                _require(
                    not s.in_control_flow and not s.suppressed,
                    f"{path}: publish ./mcp-publisher login must run unconditionally without failure suppression",
                )
                _require_strict_shell_options(stmts, s_idx, path, "publish login step")
                _require(pub_login_idx is None, f"{path}: publish job must run mcp-publisher login once")
                step_ops.append("login")
                pub_login_idx = idx
            elif _match_publisher_subcmd(s, "publish"):
                _require_unconditional_step(step, path, "publish", "mcp-publisher publish step")
                _require(
                    expected_pub_manifest is not None
                    and _match_publisher_subcmd(s, "publish", expected_pub_manifest),
                    f"{path}: publish ./mcp-publisher publish must target downloaded artifact {expected_pub_manifest!r}",
                )
                _require(
                    not s.in_control_flow and not s.suppressed,
                    f"{path}: publish ./mcp-publisher publish must run unconditionally without failure suppression",
                )
                _require_strict_shell_options(stmts, s_idx, path, "publish step")
                _require(pub_publish_idx is None, f"{path}: publish job must run mcp-publisher publish once")
                step_ops.append("publish")
                pub_publish_idx = idx
            elif _stmt_mentions_publisher_subcmd(s, ("validate", "login", "publish")):
                raise ManifestValidationError(
                    f"{path}: publish mcp-publisher command must be a clean top-level invocation (got {s.raw!r})"
                )

        if len(step_ops) > 1:
            raise ManifestValidationError(
                f"{path}: publish operations {step_ops!r} must run as distinct ordered steps"
            )

    if pub_download_idx is None or pub_download_dir is None:
        raise ManifestValidationError(
            f"{path}: publish job must consume validated manifest artifact via actions/download-artifact"
        )
    if pub_cosign_install_idx is None:
        raise ManifestValidationError(
            f"{path}: publish job must install cosign via pinned sigstore/cosign-installer"
        )
    if pub_verify_extract_idx is None:
        raise ManifestValidationError(
            f"{path}: publish job must verify archive via executable cosign verify-blob and sha256sum -c"
        )
    _require(
        pub_cosign_install_idx < pub_verify_extract_idx,
        f"{path}: publish job must install cosign before verifying mcp-publisher archive",
    )
    if pub_validate_idx is None:
        raise ManifestValidationError(
            f"{path}: publish job must run ./mcp-publisher validate on downloaded artifact"
        )
    if pub_login_idx is None:
        raise ManifestValidationError(f"{path}: publish job must run ./mcp-publisher login github-oidc")
    if pub_publish_idx is None:
        raise ManifestValidationError(
            f"{path}: publish job must run ./mcp-publisher publish on downloaded artifact"
        )
    _require(
        pub_download_idx < pub_validate_idx and pub_verify_extract_idx < pub_validate_idx,
        f"{path}: ./mcp-publisher validate must run after artifact download and publisher extraction",
    )
    _require(
        pub_validate_idx < pub_login_idx,
        f"{path}: ./mcp-publisher login github-oidc must run after manifest validation",
    )
    _require(
        pub_login_idx < pub_publish_idx,
        f"{path}: ./mcp-publisher publish must run after OIDC login",
    )

    # Only the reviewed gate can authorize an exact, protected release. Bind the
    # final verified bytes and upload directly, with no intervening action or shell.
    def digest(value: Any) -> str:
        canonical = json.dumps(value, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode()).hexdigest()

    # Only the reviewed version sync, local validator and action sequence can
    # produce the approved artifact. Pin script contents, not YAML formatting.
    _require(len(val_steps) == 8 and val_local_validate_indices == [3]
             and val_cosign_install_idx == 4 and val_verify_extract_idx == 5
             and val_steps[0].get("uses", "").startswith("actions/checkout@")
             and val_steps[1].get("uses", "").startswith("actions/setup-python@")
             and set(val_steps[2]) == {"name", "if", "run"}
             and val_steps[2]["if"] == "startsWith(github.ref, 'refs/tags/v')"
             and isinstance(val_steps[2]["run"], str)
             and hashlib.sha256(val_steps[2]["run"].encode()).hexdigest()
                 == "31dce6d33e003719de5350e123de583faa4d635266716e9223b963bf812668dc"
             and val_steps[3]["run"].strip() == "set -euo pipefail\npython3 -I scripts/validate_mcp_manifests.py",
             f"{path}: expected reviewed validation steps and inputs")
    _require(len(pub_steps) == 6 and pub_download_idx == 0 and pub_cosign_install_idx == 1
             and pub_verify_extract_idx == 2,
             f"{path}: expected only reviewed publish operations")
    _require(needs_list == ["validate", "release-check"] and
             digest(jobs.get("release-check")) == "4a4e8037155a7a844681a12bded47d6d5cb6aa3ca698e5436df2597585f06322",
             f"{path}: exact commit CI and protected release tag gate required")
    _require(val_publisher_validate_idx == val_verify_extract_idx + 1
             and val_upload_idx == val_publisher_validate_idx + 1
             and val_upload_idx == len(val_steps) - 1
             and pub_validate_idx == pub_verify_extract_idx + 1
             and pub_login_idx == pub_validate_idx + 1
             and pub_publish_idx == pub_login_idx + 1
             and pub_publish_idx == len(pub_steps) - 1
             and digest([val_steps[-2:], val_job.get("outputs"), pub_steps[-3:]])
                 == "c3ea3048d2447e07bc0b2f32f3e6589c184e0cb42c61fbb1d8ee02d41741a9c4",
             f"{path}: validation, digest binding and publication must match the reviewed sequence")

    # 6. Disallow static token references in parsed non-comment workflow values.
    static_hits = _walk_values_for_tokens(doc, ("GITHUB_TOKEN", "NPM_TOKEN"))
    _require(not static_hits, f"{path}: unexpected static token reference {static_hits!r}")


# ---------------------------------------------------------------------------
# Dockerfile parser (LF/CRLF only, heredoc-aware, full ENV & ENTRYPOINT checks)
# ---------------------------------------------------------------------------

_DOCKER_DIRECTIVE_RE = re.compile(r"^[ \t]*#[ \t]*([A-Za-z]+)[ \t]*=[ \t]*(.*?)[ \t]*$")
_DOCKER_HEREDOC_RE = re.compile(r"(?<!<)<<(-)?(?:(['\"])([^'\"\s]+)\2|([A-Za-z_][A-Za-z0-9_.-]*))")


def _extract_dockerfile_heredocs(instr: str, arg: str) -> list[tuple[bool, str]]:
    """Extract unquoted Dockerfile heredoc markers (`<<EOF`, `<<-EOF`, `<<"EOF"`, `<<'EOF'`)."""
    if instr not in {"RUN", "COPY", "ADD"} or "<<" not in arg:
        return []
    heredocs: list[tuple[bool, str]] = []
    in_single = False
    in_double = False
    i = 0
    n = len(arg)
    while i < n:
        ch = arg[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue
        if ch == "\\":
            i += 2
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if arg.startswith("<<", i):
            # Require a complete BuildKit token. Shell-only redirections with
            # detached delimiters cannot consume Dockerfile instructions.
            m = _DOCKER_HEREDOC_RE.match(arg, i)
            if (m is None or (i and arg[i - 1] not in " \t")
                    or (m.end() < n and arg[m.end()] not in " \t")):
                raise ManifestValidationError("Ambiguous Dockerfile heredoc marker")
            delim = m.group(3) or m.group(4)
            _require(bool(re.fullmatch(r"[A-Za-z_][A-Za-z_0-9.-]*", delim)),
                     "Unsupported Dockerfile heredoc delimiter")
            heredocs.append((m.group(1) == "-", delim))
            i = m.end()
            continue
        i += 1
    _require(not in_single and not in_double, "Ambiguous quoting in Dockerfile heredoc")
    return heredocs


def parse_dockerfile_instructions(text: str) -> list[tuple[str, str]]:
    """Parse active Dockerfile instructions using LF/CRLF lines, parser directives, and heredocs."""
    raw_lines = _split_physical_lines(text.removeprefix("\ufeff"), context="Dockerfile")
    n = len(raw_lines)
    i = 0

    # Parse leading parser directives (e.g. `# syntax=...`, `# escape=...`).
    while i < n:
        m = _DOCKER_DIRECTIVE_RE.match(raw_lines[i])
        if not m:
            break
        directive = m.group(1).lower()
        value = m.group(2)
        # This catalog uses the built-in frontend. No external frontend
        # digest has been approved, including one supplied via a tag.
        _require(directive != "syntax", "Unsupported Dockerfile syntax directive")
        if directive == "escape":
            _require(
                value == "\\",
                f"Unsupported Dockerfile escape directive {value!r}; only '\\\\' is supported",
            )
        i += 1

    instructions: list[tuple[str, str]] = []
    buf = ""
    while i < n:
        raw_line = raw_lines[i]
        i += 1
        stripped = raw_line.strip(" \t")
        if not stripped or stripped.startswith("#"):
            continue
        rstripped = raw_line.rstrip(" \t")
        # Continuation removes the escaped newline, not the next line's
        # indentation. Two backslashes end a physical line literally.
        escapes = len(rstripped) - len(rstripped.rstrip("\\"))
        if escapes == 1:
            buf += rstripped[:-1]
            continue
        _require(escapes <= 2, "Ambiguous Dockerfile continuation")
        full = (buf + raw_line).strip(" \t")
        buf = ""
        if not full or full.startswith("#"):
            continue
        parts = re.split(r"[ \t]+", full, maxsplit=1)
        instr = parts[0].upper()
        arg = parts[1].strip(" \t") if len(parts) > 1 else ""
        instructions.append((instr, arg))

        # Consume any BuildKit / shell heredoc bodies so embedded lines are never parsed as instructions.
        heredocs = _extract_dockerfile_heredocs(instr, arg)
        for strip_tabs, delim in heredocs:
            closed = False
            while i < n:
                body_line = raw_lines[i]
                i += 1
                if (body_line.lstrip("\t") if strip_tabs else body_line) == delim:
                    closed = True
                    break
            _require(closed, f"Unterminated Dockerfile heredoc {delim!r}")

    _require(not buf, "Unterminated Dockerfile continuation")
    return instructions


def _substitute_docker_args(value: str, args_map: Mapping[str, str]) -> str:
    def _repl(match: re.Match[str]) -> str:
        name = match.group(1) or match.group(2)
        return args_map.get(name, match.group(0))

    return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", _repl, value)


def _docker_scope(raw: str, values: Mapping[str, str]) -> Mapping[str, str]:
    # shlex removes quotation and escaping. Keep literal or ambiguous dollar
    # references unresolved rather than treating them as verified defaults.
    return {} if "'" in raw or "\\" in raw else values


def _parse_dockerfile_env(arg: str, stage_args: Mapping[str, str], dockerfile: Path) -> list[tuple[str, str]]:
    """Parse both Docker ENV syntaxes (`ENV K=V ...` and legacy `ENV K V`) in instruction order."""
    s = arg.strip(" \t")
    _require(bool(s), f"{dockerfile}: empty ENV instruction")
    stage_args = _docker_scope(s, stage_args)

    # Determine whether the first token contains an unquoted `=`.
    in_single = False
    in_double = False
    is_kv_form = False
    i = 0
    while i < len(s):
        ch = s[i]
        if in_single:
            if ch == "'":
                in_single = False
        elif in_double:
            if ch == "\\" and i + 1 < len(s):
                i += 2
                continue
            if ch == '"':
                in_double = False
        else:
            if ch == "\\":
                i += 2
                continue
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == "=":
                is_kv_form = i > 0
                break
            elif ch in (" ", "\t"):
                is_kv_form = False
                break
        i += 1

    if is_kv_form:
        try:
            tokens = shlex.split(s, posix=True)
        except ValueError as exc:
            raise ManifestValidationError(f"{dockerfile}: malformed ENV instruction {arg!r}: {exc}") from exc
        pairs: list[tuple[str, str]] = []
        for tok in tokens:
            _require("=" in tok, f"{dockerfile}: invalid key=value ENV token {tok!r}")
            ek, ev = tok.split("=", 1)
            _require(bool(ek), f"{dockerfile}: empty ENV key in {tok!r}")
            pairs.append((ek, _substitute_docker_args(ev, stage_args)))
        return pairs

    # Legacy space-separated syntax: `ENV <key> <value>` (entire remainder is the single value).
    parts = re.split(r"[ \t]+", s, maxsplit=1)
    _require(len(parts) == 2 and bool(parts[0]), f"{dockerfile}: malformed legacy ENV instruction {arg!r}")
    return [(parts[0], _substitute_docker_args(parts[1], stage_args))]


def _validate_dockerfile_entrypoint(raw_entrypoint: str | None, dockerfile: Path) -> None:
    """Parse Dockerfile ENTRYPOINT (exec-form JSON array or shell-form) and require a nonempty command."""
    if not isinstance(raw_entrypoint, str) or not raw_entrypoint.strip(" \t"):
        raise ManifestValidationError(f"{dockerfile}: final runtime stage missing active ENTRYPOINT")
    ep = raw_entrypoint.strip(" \t")
    if ep.startswith("["):
        try:
            parsed = json.loads(ep)
        except ValueError as exc:
            raise ManifestValidationError(
                f"{dockerfile}: final runtime stage has malformed exec-form ENTRYPOINT {ep!r}"
            ) from exc
        _require(
            isinstance(parsed, list)
            and len(parsed) >= 1
            and all(isinstance(tok, str) for tok in parsed)
            and bool(parsed[0].strip()),
            f"{dockerfile}: final runtime stage exec-form ENTRYPOINT must be a non-empty list of executable strings (got {ep!r})",
        )
        return
    try:
        tokens = shlex.split(ep, posix=True)
    except ValueError as exc:
        raise ManifestValidationError(
            f"{dockerfile}: final runtime stage has malformed shell-form ENTRYPOINT {ep!r}"
        ) from exc
    _require(
        len(tokens) >= 1 and bool(tokens[0].strip()),
        f"{dockerfile}: final runtime stage shell-form ENTRYPOINT must contain a non-empty command",
    )


def validate_dockerfile_hardening(dockerfile: Path) -> None:
    instructions = parse_dockerfile_instructions(dockerfile.read_bytes().decode("utf-8"))
    _require(bool(instructions), f"{dockerfile}: Dockerfile contains no active instructions")

    global_args: dict[str, str] = {}
    stages: list[dict[str, Any]] = []
    current_stage: dict[str, Any] | None = None

    for instr, arg in instructions:
        if instr == "ARG":
            key, separator, value = arg.partition("=")
            _require(bool(re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9]*", key)),
                     f"{dockerfile}: unsupported ARG declaration")
            scope = global_args if current_stage is None else current_stage["args"]
            if separator:
                try:
                    defaults = shlex.split(value, posix=True)
                except ValueError as exc:
                    raise ManifestValidationError(f"{dockerfile}: malformed ARG default") from exc
                _require(len(defaults) <= 1, f"{dockerfile}: unsupported ARG default")
                visible = scope if current_stage is None else {**scope, **current_stage["env"]}
                scope[key] = _substitute_docker_args(defaults[0] if defaults else "", _docker_scope(value, visible))
            elif current_stage is not None and key in global_args:
                scope[key] = global_args[key]
        elif instr == "FROM":
            try:
                tokens = shlex.split(arg, posix=True)
            except ValueError as exc:
                raise ManifestValidationError(f"{dockerfile}: malformed FROM instruction {arg!r}") from exc
            image_tokens = [tok for tok in tokens if not tok.startswith("--")]
            _require(bool(image_tokens), f"{dockerfile}: FROM missing base image")
            raw_image = image_tokens[0]
            resolved_image = _substitute_docker_args(raw_image, _docker_scope(arg, global_args))
            _require("$" not in resolved_image, f"{dockerfile}: unresolved FROM image")
            stage_name = ""
            for idx, tok in enumerate(image_tokens):
                if tok.upper() == "AS" and idx + 1 < len(image_tokens):
                    stage_name = image_tokens[idx + 1]
                    break
            current_stage = {
                "name": stage_name,
                "image": resolved_image,
                # Pre-FROM arguments must be redeclared inside a stage.
                "args": {},
                "env": {},
                "user": None,
                "entrypoint": None,
            }
            stages.append(current_stage)
        elif current_stage is not None:
            if instr == "ENV":
                visible = {**current_stage["args"], **current_stage["env"]}
                for ek, ev in _parse_dockerfile_env(arg, visible, dockerfile):
                    if ek == "PYTHONDONTWRITEBYTECODE":
                        _require("$" not in ev, f"{dockerfile}: unresolved ENV PYTHONDONTWRITEBYTECODE")
                    current_stage["env"][ek] = ev
            elif instr == "USER":
                current_stage["user"] = arg.strip(" \t")
            elif instr == "ENTRYPOINT":
                current_stage["entrypoint"] = arg.strip(" \t")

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
    _validate_dockerfile_entrypoint(final_stage["entrypoint"], dockerfile)


# Bump the revision and digest together after verifying the Dockerfile blob
# at the new revision. Validation does not require a network or git checkout.
_DOCKER_REVIEWED_SOURCE = {
    "00af1079a269c67635e60cee38929771dc42b8d7": "6a4de09359d6125f1451c4809225c4fdc2eb6379142754af0cf88f3ddcfc7fb9",
}


def validate_docker_server_yaml(server_yaml: Path) -> None:
    doc = parse_yaml_safe(server_yaml.read_bytes().decode("utf-8"))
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
        source.get("project") == "https://github.com/Quorum-Proof/quorumproof-verify"
        and source.get("branch") == "main",
        f"{server_yaml}: source must reference the canonical repository and branch",
    )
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

    _require(commit in _DOCKER_REVIEWED_SOURCE, f"{server_yaml}: source.commit is not a reviewed revision")
    dockerfile = server_yaml.with_name("Dockerfile")
    _require(dockerfile.is_file() and not dockerfile.is_symlink(),
             f"{server_yaml}: missing reviewed Dockerfile")
    raw = dockerfile.read_bytes().replace(b"\r\n", b"\n")
    _require(b"\r" not in raw and hashlib.sha256(raw).hexdigest() == _DOCKER_REVIEWED_SOURCE[commit],
             f"{server_yaml}: Dockerfile does not match the reviewed source.commit")


def validate_action_yml(action_yml: Path) -> None:
    """Validate composite action.yml structure, SHA pinning, and every run step for shell injection."""
    doc = parse_yaml_safe(action_yml.read_bytes().decode("utf-8"))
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


# ---------------------------------------------------------------------------
# Static AST extraction of MCP server TOOLS (zero checkout code execution)
# ---------------------------------------------------------------------------

def _eval_static_ast_node(node: ast.AST, constants: Mapping[str, Any], path: Path) -> Any:
    if isinstance(node, ast.Constant):
        return node.value
    if isinstance(node, ast.List):
        return [_eval_static_ast_node(el, constants, path) for el in node.elts]
    if isinstance(node, ast.Tuple):
        return tuple(_eval_static_ast_node(el, constants, path) for el in node.elts)
    if isinstance(node, ast.Dict):
        out: dict[Any, Any] = {}
        for k_node, v_node in zip(node.keys, node.values):
            if k_node is None:
                raise ManifestValidationError(f"{path}: dict unpacking is not permitted in static TOOLS schema")
            k = _eval_static_ast_node(k_node, constants, path)
            _require(k not in out, f"{path}: duplicate key {k!r} in static TOOLS schema")
            out[k] = _eval_static_ast_node(v_node, constants, path)
        return out
    if isinstance(node, ast.UnaryOp) and isinstance(node.op, (ast.UAdd, ast.USub)):
        val = _eval_static_ast_node(node.operand, constants, path)
        if type(val) in (int, float):
            return +val if isinstance(node.op, ast.UAdd) else -val
    if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
        _require(node.id in constants, f"{path}: non-literal symbol {node.id!r} in static TOOLS schema")
        return constants[node.id]
    raise ManifestValidationError(
        f"{path}: unsupported non-declarative AST node {type(node).__name__} in TOOLS definition"
    )


def _extract_mcp_server_tools_static(mcp_server_py: Path) -> list[dict[str, Any]]:
    """Extract `TOOLS` from `mcp_server.py` purely via AST without importing or executing checkout code."""
    try:
        source = mcp_server_py.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(mcp_server_py))
    except (OSError, SyntaxError) as exc:
        raise ManifestValidationError(f"{mcp_server_py}: failed to parse MCP server source: {exc}") from exc

    # Only declarations reachable from TOOLS are part of the catalog. Resolve
    # them in source order and allow a single binding per referenced name.
    bindings: dict[str, list[tuple[ast.Name, ast.expr]]] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.AnnAssign) and stmt.value is not None:
            target = stmt.target
        elif isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
            target = stmt.targets[0]
        else:
            continue
        if isinstance(target, ast.Name):
            bindings.setdefault(target.id, []).append((target, stmt.value))

    constants: dict[str, Any] = {}
    permitted: set[ast.AST] = set()

    def resolve(name: str, before: int) -> None:
        options = bindings.get(name, [])
        _require(len(options) == 1, f"{mcp_server_py}: expected one static binding for {name}")
        target, value = options[0]
        _require(target.lineno < before, f"{mcp_server_py}: unresolved static name {name}")
        if name in constants:
            return
        permitted.add(target)
        for ref in ast.walk(value):
            if isinstance(ref, (ast.Call, ast.Attribute, ast.Subscript, ast.comprehension)):
                raise ManifestValidationError(
                    f"{mcp_server_py}: unsupported non-declarative AST node {type(ref).__name__}"
                )
            if isinstance(ref, ast.Name):
                resolve(ref.id, target.lineno)
                permitted.add(ref)
        constants[name] = _eval_static_ast_node(value, constants, mcp_server_py)

    resolve("TOOLS", len(source.splitlines()) + 1)
    # The sole runtime use is a literal response to tools/list. Do not
    # interpret Python calls, aliases or mutations as declarative data.
    for ret in ast.walk(tree):
        if isinstance(ret, ast.Return) and isinstance(ret.value, ast.Dict):
            for key, result in zip(ret.value.keys, ret.value.values):
                if isinstance(key, ast.Constant) and key.value == "result" and isinstance(result, ast.Dict):
                    for subkey, value in zip(result.keys, result.values):
                        if isinstance(subkey, ast.Constant) and subkey.value == "tools" and isinstance(value, ast.Name) and value.id == "TOOLS":
                            permitted.add(value)
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in constants:
            _require(node in permitted, f"{mcp_server_py}: non-declarative reference to {node.id}")
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            _require(node.name not in constants, f"{mcp_server_py}: redefined {node.name}")
        elif isinstance(node, ast.alias):
            symbol = node.asname or node.name.split(".")[0]
            _require(symbol != "*" and symbol not in constants, f"{mcp_server_py}: ambiguous import {symbol}")
    tools_value = constants["TOOLS"]
    _require(isinstance(tools_value, list), f"{mcp_server_py}: missing static TOOLS list")
    for entry in tools_value:
        _require(
            isinstance(entry, dict) and isinstance(entry.get("name"), str) and bool(entry["name"].strip()),
            f"{mcp_server_py}: invalid TOOLS entry {entry!r}",
        )
    return tools_value


def validate_docker_mcp_catalog(repo_root: Path) -> None:
    docker_dir = repo_root / "deploy" / "docker-mcp"
    validate_docker_server_yaml(docker_dir / "server.yaml")
    validate_dockerfile_hardening(docker_dir / "Dockerfile")

    tools_json = docker_dir / "tools.json"
    tools = _load_json(tools_json)
    _require(isinstance(tools, list) and len(tools) >= 3, f"{tools_json}: expected tool list")

    mcp_tools = _extract_mcp_server_tools_static(repo_root / "src" / "quorumproof_verify" / "mcp_server.py")

    expected_names = [t["name"] for t in mcp_tools]
    actual_names = [t.get("name") if isinstance(t, dict) else None for t in tools]
    _require(
        actual_names == expected_names,
        f"tools.json names {actual_names} != mcp_server.TOOLS {expected_names}",
    )
    for item, src_tool in zip(tools, mcp_tools):
        _require(isinstance(item, dict), f"{tools_json}: tool entry must be object")
        _require(isinstance(item.get("description"), str) and bool(item["description"].strip()), f"{tools_json}: missing description")
        _require(isinstance(item.get("arguments"), list), f"{tools_json}: arguments must be list")
        arg_names: list[str] = []
        for arg in item["arguments"]:
            _require(
                isinstance(arg, dict)
                and {"name", "type", "desc"}.issubset(arg.keys())
                and all(isinstance(arg[k], str) and bool(arg[k].strip()) for k in ("name", "type", "desc")),
                f"{tools_json}: invalid arg schema",
            )
            arg_names.append(arg["name"])
        schema = src_tool.get("inputSchema")
        context = f"{tools_json}: tool {item['name']!r}"
        _require(isinstance(schema, dict) and schema.get("type") == "object", f"{context}: invalid inputSchema")
        props = schema.get("properties", {} if schema.get("additionalProperties") is False else None)
        _require(isinstance(props, dict), f"{context}: missing or malformed properties")
        _require(arg_names == list(props), f"{context}: arguments {arg_names} != mcp_server schema {list(props)}")
        for arg in item["arguments"]:
            spec = props[arg["name"]]
            _require(isinstance(spec, dict), f"{context}: invalid property")
            kind = spec.get("type")
            _require(kind in ("integer", "number", "boolean", "string", "array", "object")
                     and arg["type"] == kind, f"{context}: incompatible type for {arg['name']}")


def _check_readme_marker(readme: str) -> None:
    markers = re.findall(r"(?<![\w-])mcp-name:[ \t]*([^\s`]+)", readme)
    _require(markers == ["io.github.Quorum-Proof/quorumproof-verify"],
             "README.md must contain the exact PyPI Official MCP Registry linkage marker")


def validate_repo(repo_root: Path) -> None:
    validate_official_server_json(repo_root / "server.json", expect_packages=True)
    alt_server = repo_root / "deploy" / "official-mcp-registry" / "server.com-quorumproof.json"
    if alt_server.exists():
        validate_official_server_json(alt_server, expect_packages=False)
    validate_oidc_workflow(repo_root / ".github" / "workflows" / "publish-mcp-registry.yml")
    validate_docker_mcp_catalog(repo_root)
    validate_action_yml(repo_root / "action.yml")
    readme = (repo_root / "README.md").read_text(encoding="utf-8")
    _check_readme_marker(readme)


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
