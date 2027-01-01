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
YAML_BLOCK_HEADER_RE = re.compile(r"^[|>](?:[+-]|[1-9]|[+-][1-9]|[1-9][+-])?$")

OCI_TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")
OCI_PATH_SEG_RE = re.compile(r"^[a-z0-9]+(?:(?:[._]|__|[-]+)[a-z0-9]+)*$")
OCI_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$")
IPV6_HOST_RE = re.compile(r"^\[[0-9a-fA-F:]+\]$")
PORT_RE = re.compile(r"^[1-9][0-9]*$")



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


def _scan_flow_line(line: str, stack: list[str], *, line_no: int) -> tuple[str, bool]:
    """Incrementally scan one physical YAML flow line, stripping comments and rejecting multiline quotes."""
    in_single = False
    in_double = False
    closed = False
    end = len(line)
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
            if ch == "#" and (i == 0 or line[i - 1] in (" ", "\t")):
                end = i
                break
            if closed:
                if ch in (" ", "\t"):
                    i += 1
                    continue
                raise ManifestValidationError(
                    f"Unexpected trailing content after YAML flow collection at line {line_no}: {line[i:]!r}"
                )
            if ch == "'" and _yaml_quote_start(line, i):
                in_single = True
            elif ch == '"' and _yaml_quote_start(line, i):
                in_double = True
            elif ch == "[":
                stack.append("]")
            elif ch == "{":
                stack.append("}")
            elif ch in "]}":
                if not stack or stack[-1] != ch:
                    raise ManifestValidationError(
                        f"Unbalanced or mismatched closing bracket in YAML flow at line {line_no}: {line!r}"
                    )
                stack.pop()
                if not stack:
                    closed = True
        i += 1
    if in_single or in_double:
        raise ManifestValidationError(
            f"Unsupported multiline or unterminated quoted YAML scalar in flow collection at line {line_no}"
        )
    return line[:end].strip(" \t"), closed


def _find_mapping_colon(text: str, *, in_flow: bool = False) -> int:
    """Find the first top-level YAML key/value colon outside quotes and flow brackets."""
    in_single = False
    in_double = False
    depth = 0
    prev_was_json_token = False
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
                prev_was_json_token = depth == 0
        elif in_double:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_double = False
                prev_was_json_token = depth == 0
        else:
            if ch == "'" and _yaml_quote_start(text, i):
                in_single = True
                prev_was_json_token = False
            elif ch == '"' and _yaml_quote_start(text, i):
                in_double = True
                prev_was_json_token = False
            elif ch in "[{":
                depth += 1
                prev_was_json_token = False
            elif ch in "]}":
                depth -= 1
                prev_was_json_token = depth == 0
            elif ch == ":" and depth == 0:
                if (
                    i + 1 == n
                    or text[i + 1] in (" ", "\t")
                    or (in_flow and prev_was_json_token)
                ):
                    return i
                prev_was_json_token = False
            elif ch not in (" ", "\t"):
                prev_was_json_token = False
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
        out_seq: list[Any] = []
        for item in _flow_entries(inner):
            item_s = item.strip(" \t")
            if (
                _find_mapping_colon(item_s, in_flow=True) >= 0
                or item_s == "?"
                or item_s.startswith(("? ", "?\t"))
            ):
                raise ManifestValidationError(
                    f"Unsupported implicit mapping entry in YAML flow sequence: {item_s!r}"
                )
            out_seq.append(_parse_yaml_scalar(item_s))
        return out_seq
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
            _require(not re.match(r"\?(?:[ \t]|$)", raw_key), "Unsupported explicit YAML flow mapping key")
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
    # In a plain scalar a colon may be part of a URL or image tag, but it
    # cannot precede separation whitespace or end a scalar.
    if s[0] in ",#|>%@`" or re.match(r"[-?:](?:[ \t]|$)", s) or re.search(r":(?:[ \t]|$)", s):
        raise ManifestValidationError(f"Invalid plain YAML scalar: {s!r}")
    if s in ("true", "True", "TRUE"):
        return True
    if s in ("false", "False", "FALSE"):
        return False
    if s in ("null", "Null", "NULL", "~"):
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
        stack: list[str] = []
        first_piece, _ = _scan_flow_line(initial, stack, line_no=start_idx + 1)
        parts: list[str] = [first_piece] if first_piece else []
        idx = start_idx + 1
        while stack:
            if idx >= n:
                raise ManifestValidationError(f"Unterminated YAML flow structure starting at line {start_idx + 1}")
            raw = raw_lines[idx]
            if _is_yaml_doc_marker(raw, "---") or _is_yaml_doc_marker(raw, "..."):
                raise ManifestValidationError(
                    f"Unexpected YAML document marker inside flow structure at line {idx + 1}"
                )
            piece, _ = _scan_flow_line(raw, stack, line_no=idx + 1)
            if piece:
                parts.append(piece)
            idx += 1
        return " ".join(parts), idx

    def _consume_block_scalar(start_idx: int, parent_indent: int, header: str) -> tuple[str, int]:
        style = header[0]
        if style != "|":
            raise ManifestValidationError("Folded YAML scalars are unsupported. Use literal blocks.")
        rest_hdr = header[1:]
        chomp = ""
        explicit_indent: int | None = None
        for ch in rest_hdr:
            if ch in ("+", "-"):
                chomp = ch
            elif ch.isdigit():
                explicit_indent = int(ch)

        block_lines: list[str] = []
        pending_empty_spaces: list[int] = []
        block_indent: int | None = (
            parent_indent + explicit_indent if explicit_indent is not None else None
        )
        i = start_idx
        while i < n:
            raw = raw_lines[i]
            if _is_yaml_doc_marker(raw, "---") or _is_yaml_doc_marker(raw, "..."):
                break
            if not raw.strip(" "):
                if block_indent is None:
                    pending_empty_spaces.append(len(raw))
                elif len(raw) > block_indent:
                    block_lines.append(raw[block_indent:])
                else:
                    block_lines.append("")
                i += 1
                continue
            indent = len(raw) - len(raw.lstrip(" "))
            if indent <= parent_indent:
                break
            if block_indent is None:
                block_indent = indent
                for sp in pending_empty_spaces:
                    if sp > block_indent:
                        raise ManifestValidationError(
                            f"Leading empty line in YAML block scalar exceeds detected indentation at line {i + 1}"
                        )
                    block_lines.append("")
                pending_empty_spaces.clear()
            elif indent < block_indent:
                raise ManifestValidationError(
                    f"Invalid dedented line inside YAML block scalar at line {i + 1}"
                )
            block_lines.append(raw[block_indent:])
            i += 1
        if pending_empty_spaces:
            block_lines.extend([""] * len(pending_empty_spaces))
        terminated = i < n or final_lf
        while block_lines and block_lines[-1] == "" and chomp != "+":
            block_lines.pop()
            terminated = True
        content = "\n".join(block_lines)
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

    def _nested_value(idx: int, key_indent: int) -> tuple[Any, int]:
        """A sequence may share its key's indent. A sibling key stays with its parent."""
        next_idx = _next_meaningful(idx + 1)
        if next_idx < n:
            raw = raw_lines[next_idx]
            indent = _measure_yaml_indent(raw, next_idx + 1)
            content = _strip_yaml_comment(raw)[indent:]
            if indent > key_indent or (indent == key_indent and (content == "-" or content.startswith("- "))):
                return _parse_block(next_idx, indent)
        return None, idx + 1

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
                    val, idx = _nested_value(idx, item_indent)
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
                val, idx = _nested_value(idx, map_indent)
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
    except (OSError, ValueError, RecursionError) as exc:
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
    """Read direct references from a jobs mapping or a composite action's steps."""
    refs: list[str] = []

    def collect(entry: Any) -> None:
        if isinstance(entry, Mapping) and "uses" in entry:
            ref = entry["uses"]
            _require(isinstance(ref, str) and bool(ref.strip()), f"Non-string uses value: {ref!r}")
            refs.append(ref.strip())

    def collect_steps(steps: Any) -> None:
        if isinstance(steps, list):
            for step in steps:
                collect(step)

    if isinstance(node, Mapping):
        for job in node.values():
            collect(job)
            if isinstance(job, Mapping):
                collect_steps(job.get("steps"))
    else:
        collect_steps(node)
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


_GITHUB_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$")
_GITHUB_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_PYPI_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")


def _valid_github_repo_url(value: Any) -> bool:
    if (
        not isinstance(value, str)
        or not value.startswith("https://")
        or any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value)
        or "?" in value
        or "#" in value
        or "\\" in value
    ):
        return False
    try:
        url = urlsplit(value)
    except ValueError:
        return False
    if url.scheme != "https" or url.netloc != "github.com" or url.query or url.fragment:
        return False
    path = url.path
    if not path.startswith("/"):
        return False
    trimmed = path[:-1] if path.endswith("/") else path
    if not trimmed.startswith("/"):
        return False
    segments = trimmed[1:].split("/")
    if len(segments) != 2:
        return False
    owner, repo_name = segments
    if not _GITHUB_OWNER_RE.fullmatch(owner):
        return False
    if repo_name in (".", "..", ".git") or not _GITHUB_REPO_RE.fullmatch(repo_name):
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
        isinstance(repo, dict) and _valid_github_repo_url(repo.get("url")),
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

    is_offline = name == "io.github.Quorum-Proof/quorumproof-verify"
    require_packages = expect_packages or is_offline
    if require_packages or "packages" in doc:
        packages = doc.get("packages")
        if require_packages:
            _require(isinstance(packages, list) and len(packages) >= 2, f"{path}: expected pypi + oci packages")
        else:
            _require(
                isinstance(packages, list) and len(packages) >= 1,
                f"{path}: packages must be a non-empty list when present",
            )
        _require(
            all(isinstance(pkg, dict) and pkg.get("registryType") in ("pypi", "oci") for pkg in packages),
            f"{path}: package registryType must be pypi or oci",
        )
        if require_packages:
            reg_types = {pkg.get("registryType") for pkg in packages}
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
            if is_offline:
                _require(transport["type"] == "stdio", f"{path}: offline packages require stdio")
            elif transport["type"] in ("streamable-http", "sse"):
                _require(
                    _valid_https_endpoint(transport.get("url")),
                    f"{path}: package transport url must be https with a valid host and port",
                )
            reg_type = pkg.get("registryType")
            if reg_type == "pypi":
                _require(
                    bool(_PYPI_NAME_RE.fullmatch(identifier)),
                    f"{path}: invalid pypi package identifier {identifier!r}",
                )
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
    if is_offline:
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
    # Restrict leaves to predicates that partition the input space exactly.
    # Only the tag prefix, event type and dry-run flags can affect the result.
    # No expression may exclude an individual version or a subset of tags.
    def validate_leaves(node: Any) -> bool:
        kind = node[0]
        if kind in ("AND", "OR"):
            left = validate_leaves(node[1])
            right = validate_leaves(node[2])
            return left or right
        if kind == "NOT":
            return validate_leaves(node[1])
        if kind == "SUCCESS":
            return True
        allowed = {
            "github.event_name": {"push", "workflow_dispatch"},
            "inputs.dry_run": {"true", "false"},
            "github.event.inputs.dry_run": {"true", "false"},
        }
        _require(node == ("STARTS_WITH", "github.ref", "refs/tags/v") or (
            kind in ("EQ", "NEQ") and node[2] in allowed.get(node[1], set())
        ), f"{path}: unsupported predicate blocks valid trigger or falls outside release policy")
        return False

    explicit_status = validate_leaves(ast_root)
    refs = ("refs/tags/v1", "refs/tags/V1", "refs/TaGs/V1", "refs/tags/1",
            "refs/heads/v1", "refs/heads/V1", "")
    events = ("push", "workflow_dispatch", "other")
    dry_runs = ("true", "false", "", "other")

    for ref in refs:
        normalized_ref = ref.lower()
        if normalized_ref.startswith("refs/tags/"):
            ref_type = "tag"
            ref_name = ref[len("refs/tags/") :]
        elif normalized_ref.startswith("refs/heads/"):
            ref_type = "branch"
            ref_name = ref[len("refs/heads/") :]
        else:
            ref_type = ""
            ref_name = ref
        # Model Actions' case-insensitive predicate here. The release script
        # independently enforces the literal tag spelling before publication.
        is_v_tag = normalized_ref.startswith("refs/tags/v")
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
# Review executable blocks as complete programs. Text matching individual shell
# commands cannot establish their expansion, reachability or execution order.
# These pins cover the decoded YAML script (UTF-8, LF, including its final LF).
# Update a pin only after reviewing the corresponding workflow change.
_RELEASE_SCRIPTS = {
    "tag synchronization": "32d29e0adf7ccab9ecbe41adc7f407e6236d9a6263807dfe0e991e9342d474ea",
    "local manifest validation": "d7493b4ef7b6393d162e3dda8112a808002d3ac2b333f94f4637a7e15118580c",
    "cosign verification and extraction": "d11e2975bd087e51df84fe803338c55123c23c930e5c8ddd082e3af3a546a1b3",
    "publisher validation": "28ac36ba424de93637725228ca0dfe4be9e8554d7fc2b8f42919435dbc1bb7a6",
    "protected tag and CI": "0177f6050a67e2b16c7306275806f2e7e42eea7f8158c583662b7d682bbffebc",
    "artifact validation": "5e704f3af82f9c507a73006bd359de8d004a2995ea083f0658a340a0e7ad51eb",
    "OIDC login": "2d8eeb4aa2ad1ea3bdb82674f68aa0addbd8a407021224f4a16ab033ff7f3326",
    "publication": "fe125b9c964bb953c57d54d9ac8926b43d269c6f9645fb6f75cb6b6ce0534a4d",
}
_RELEASE_ACTIONS = {
    "actions/checkout": "3d3c42e5aac5ba805825da76410c181273ba90b1",
    "actions/setup-python": "6d4fd22b20465ccc0f7354476588e8df7c9ca0e0",
    "actions/upload-artifact": "cf430e030ddbb5b0abf93d22962f4752f3646cd9",
    "actions/download-artifact": "9000827ccba6bdab643e8b6fd33ac0654aef8333",
    "sigstore/cosign-installer": "6f9f17788090df1f26f669e9d70d6ae9567deba6",
}


def _release_action(step: Mapping[str, Any], action: str, location: Path, **inputs: Any) -> None:
    _require(step.get("uses") == action + "@" + _RELEASE_ACTIONS[action],
             f"{location}: {action} requires its reviewed commit SHA at this position")
    fields = {"name", "uses", "with"} if inputs else {"name", "uses"}
    _require(set(step) == fields and step.get("with", {}) == inputs,
             f"{location}: {action} inputs must match the reviewed configuration")


def _release_script(step: Mapping[str, Any], program: str, path: Path, **bindings: Any) -> None:
    run = step.get("run")
    _require(isinstance(run, str) and bool(run.strip()), f"{path}: {program} requires a nonempty run script")
    _require(set(step) == {"name", "run", *bindings} and all(step[k] == v for k, v in bindings.items()),
             f"{path}: unexpected environment, inputs or options for {program}")
    digest = hashlib.sha256(run.encode("utf-8")).hexdigest()
    _require(digest == _RELEASE_SCRIPTS[program],
             f"{path}: {program} differs from the reviewed script (sha256 {digest})")


def _release_steps(job: Mapping[str, Any], name: str, size: int, path: Path) -> list[dict[str, Any]]:
    steps = job.get("steps")
    _require(isinstance(steps, list), f"{path}: {name} must have a step list")
    for i, step in enumerate(steps):
        _require(isinstance(step, dict), f"{path}: {name} step {i} must be a mapping")
        _require("working-directory" not in step, f"{path}: {name} step {i} cannot set working-directory")
        _require("continue-on-error" not in step, f"{path}: {name} step {i} cannot set continue-on-error")
        if name != "validate" or i != 2:
            _require("if" not in step, f"{path}: {name} step {i} must be unconditional")
        _require(isinstance(step.get("name"), str), f"{path}: {name} step {i} name must be a string")
        if name == "publish" and "uses" in step:
            action = step["uses"]
            _require(isinstance(action, str) and action.partition("@")[0] in
                     {"actions/download-artifact", "sigstore/cosign-installer"},
                     f"{path}: action not in the approved OIDC publish allowlist")
    _require(len(steps) == size, f"{path}: {name} requires {size} distinct ordered steps")
    return steps


def validate_oidc_workflow(path: Path) -> None:
    doc = parse_yaml_safe(path.read_bytes().decode("utf-8"))
    _require(isinstance(doc, dict), f"{path}: workflow root must be a YAML mapping")
    _require(isinstance(doc.get("name"), str), f"{path}: workflow name must be a string")
    _require("defaults" not in doc, f"{path}: workflow defaults and working-directory cannot be overridden")
    _require("env" not in doc, f"{path}: workflow environment overrides are not allowed")
    triggers = doc.get("on")
    _require(isinstance(triggers, dict) and bool(triggers), f"{path}: workflow triggers must be a mapping")
    _require(set(triggers) == {"push", "workflow_dispatch"} and triggers["push"] == {"tags": ["v*"]},
             f"{path}: on.push must contain only the reviewed v* tag filter")
    dispatch = triggers["workflow_dispatch"]
    _require(isinstance(dispatch, dict) and set(dispatch) == {"inputs"}
             and isinstance(dispatch["inputs"], dict) and set(dispatch["inputs"]) == {"dry_run"},
             f"{path}: workflow_dispatch requires the dry_run input")
    dry = dispatch["inputs"]["dry_run"]
    _require(isinstance(dry, dict) and dry.get("type") == "choice" and dry.get("default") == "true"
             and dry.get("options") == ["true", "false"] and dry.get("required") is False
             and set(dry) <= {"type", "description", "options", "default", "required"},
             f"{path}: dry_run must be a string choice with a safe default")
    _require("description" not in dry or isinstance(dry["description"], str),
             f"{path}: dry_run description must be a string")
    _require(doc.get("permissions") == {"contents": "read"},
             f"{path}: only contents read is permitted, workflow-wide id-token is forbidden")
    _require(set(doc) == {"name", "on", "permissions", "jobs"}, f"{path}: unreviewed workflow fields")
    jobs = doc["jobs"]
    _require(isinstance(jobs, dict) and set(jobs) == {"validate", "release-check", "publish"},
             f"{path}: expected validate, release-check and publish jobs")
    for ref in _collect_uses_refs(jobs):
        _require(bool(PINNED_ACTION_RE.fullmatch(ref)), f"{path}: unpinned GitHub Action reference")
    for name, job in jobs.items():
        _require(isinstance(job, dict), f"{path}: {name} must be a mapping")
        _require("defaults" not in job, f"{path}: {name} defaults and working-directory cannot be overridden")
        _require(job.get("runs-on") == "ubuntu-latest" and "container" not in job and "services" not in job,
                 f"{path}: {name} must use the reviewed hosted runner without containers or services")
        keys = {"runs-on", "timeout-minutes", "permissions", "steps"}
        if name != "release-check":
            keys.add("env")
            _require(job.get("env") == {"MCP_PUBLISHER_VERSION": "v1.8.16"},
                     f"{path}: {name} job environment or publisher version is not approved")
        if name == "validate":
            keys.add("outputs")
            perms = job.get("permissions", doc["permissions"])
            _require(isinstance(perms, dict), f"{path}: validate permissions must be a read-only mapping")
            _require(set(perms) == {"contents"}, f"{path}: validate has disallowed permission scopes")
            _require(perms["contents"] == "read", f"{path}: validate must be read-only")
        elif name == "publish":
            keys.update({"if", "needs", "concurrency"})
            concurrency = job.get("concurrency")
            _require(isinstance(concurrency, dict)
                     and set(concurrency) == {"group", "cancel-in-progress"}
                     and concurrency.get("group") == "qp-mcp-publish-${{ github.ref }}"
                     and concurrency.get("cancel-in-progress") is False,
                     f"{path}: publish concurrency must serialize releases per ref without cancellation")
            _require(job.get("permissions") == {"contents": "read", "id-token": "write"},
                     f"{path}: only publishing can request the OIDC permission")
        else:
            _require(job.get("permissions") == {"actions": "read"}, f"{path}: release-check needs actions read")
        _require(set(job) <= keys and job.get("timeout-minutes") == (25 if name == "release-check" else 15),
                 f"{path}: unexpected job options or timeout in {name}")

    validate = jobs["validate"]
    publish = jobs["publish"]
    _require(publish.get("needs") == ["validate", "release-check"], f"{path}: missing release prerequisites")
    condition = publish.get("if")
    _require(isinstance(condition, str), f"{path}: expected a publish condition")
    _validate_publish_if_expression(condition, path)
    val = _release_steps(validate, "validate", 8, path)
    pub = _release_steps(publish, "publish", 6, path)
    guard = _release_steps(jobs["release-check"], "release-check", 1, path)
    _release_script(guard[0], "protected tag and CI", path, env={
        "GH_TOKEN": "${{ github.token }}", "TAG_CREATED": "${{ github.event.created }}",
        "TAG_DELETED": "${{ github.event.deleted }}", "TAG_PROTECTED": "${{ github.ref_protected }}",
        "DRY_RUN": "${{ inputs.dry_run }}",
    })

    _release_action(val[0], "actions/checkout", path, **{"persist-credentials": False})
    _release_action(val[1], "actions/setup-python", path, **{"python-version": "3.12"})
    _release_script(val[2], "tag synchronization", path, **{"if": "startsWith(github.ref, 'refs/tags/v')"})
    _release_script(val[3], "local manifest validation", path, id="local_manifest")
    for setup, verify in ((val[4], val[5]), (pub[1], pub[2])):
        _release_action(setup, "sigstore/cosign-installer", path)
        _release_script(verify, "cosign verification and extraction", path)
    _release_script(val[6], "publisher validation", path, id="validated",
                    env={"LOCAL_DIGEST": "${{ steps.local_manifest.outputs.digest }}"})
    _require(validate.get("outputs") == {"manifest_digest": "${{ steps.validated.outputs.digest }}"},
             f"{path}: manifest_digest must come from validation")
    _release_action(val[7], "actions/upload-artifact", path, name="validated-server-json",
                    **{"path": "server.json", "if-no-files-found": "error"})
    _release_action(pub[0], "actions/download-artifact", path,
                    name="validated-server-json", path="validated-manifest")
    digest = "${{ needs.validate.outputs.manifest_digest }}"
    _release_script(pub[3], "artifact validation", path, env={"VALIDATED_DIGEST": digest})
    _release_script(pub[4], "OIDC login", path)
    _release_script(pub[5], "publication", path, env={"VALIDATED_DIGEST": digest, "GH_TOKEN": "${{ github.token }}"})
    _require(not _walk_values_for_tokens(doc, ("GITHUB_TOKEN", "NPM_TOKEN")),
             f"{path}: unexpected static token reference")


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
    continuing = False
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
        continuing = escapes == 1
        if continuing:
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

    _require(not continuing, "Unterminated Dockerfile continuation")
    return instructions


def _substitute_docker_args(value: str, args_map: Mapping[str, str | None]) -> str:
    def _repl(match: re.Match[str]) -> str:
        name = match.group(1) or match.group(2)
        resolved = args_map.get(name)
        return match.group(0) if resolved is None else resolved

    return re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)", _repl, value)


_DOCKER_VAR_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _split_docker_words(text: str, context: str) -> list[str]:
    """Split Dockerfile words on unquoted ASCII whitespace while preserving quotes and escapes."""
    words: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_single:
            buf.append(ch)
            if ch == "'":
                in_single = False
            i += 1
        elif in_double:
            if ch == "\\":
                _require(i + 1 < n, f"{context}: trailing escape in double-quoted string")
                buf.append(ch)
                buf.append(text[i + 1])
                i += 2
                continue
            buf.append(ch)
            if ch == '"':
                in_double = False
            i += 1
        else:
            if ch == "\\":
                _require(i + 1 < n, f"{context}: trailing escape in Dockerfile instruction")
                buf.append(ch)
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == "'":
                in_single = True
                buf.append(ch)
                i += 1
            elif ch == '"':
                in_double = True
                buf.append(ch)
                i += 1
            elif ch in (" ", "\t"):
                if buf:
                    words.append("".join(buf))
                    buf = []
                i += 1
            else:
                buf.append(ch)
                i += 1
    _require(not in_single and not in_double, f"{context}: unterminated quote in Dockerfile instruction")
    if buf:
        words.append("".join(buf))
    return words


def _split_env_kv(token: str, context: str) -> tuple[str, str]:
    """Split a raw ENV key=value token on its first unquoted '='."""
    in_single = False
    in_double = False
    i = 0
    n = len(token)
    while i < n:
        ch = token[i]
        if in_single:
            if ch == "'":
                in_single = False
            i += 1
        elif in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
        else:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == "=":
                return token[:i], token[i + 1 :]
            i += 1
    raise ManifestValidationError(f"{context}: invalid key=value ENV token {token!r}")


def _expand_docker_word(
    raw: str,
    values: Mapping[str, str | None],
    context: str,
    *,
    process_quotes: bool = True,
) -> tuple[str, bool]:
    """Expand Docker variables while preserving quote and escape boundaries."""
    out: list[str] = []
    unresolved = False
    in_single = False
    in_double = False
    i = 0
    n = len(raw)

    while i < n:
        ch = raw[i]
        if in_single:
            if ch == "'":
                in_single = False
            else:
                out.append(ch)
            i += 1
            continue

        if ch == "\\":
            _require(i + 1 < n, f"{context}: trailing escape in Dockerfile value {raw!r}")
            nxt = raw[i + 1]
            if in_double:
                if nxt in ('"', "$", "\\"):
                    out.append(nxt)
                else:
                    out.append(ch)
                    out.append(nxt)
            elif process_quotes:
                out.append(nxt)
            else:
                if nxt in ("$", "\\"):
                    out.append(nxt)
                else:
                    out.append(ch)
                    out.append(nxt)
            i += 2
            continue

        if process_quotes:
            if in_double:
                if ch == '"':
                    in_double = False
                    i += 1
                    continue
            else:
                if ch == "'":
                    in_single = True
                    i += 1
                    continue
                if ch == '"':
                    in_double = True
                    i += 1
                    continue

        if ch == "$":
            if i + 1 >= n:
                out.append("$")
                i += 1
                continue
            nxt = raw[i + 1]
            if nxt == "{":
                end = raw.find("}", i + 2)
                _require(end != -1, f"{context}: unterminated variable expansion in {raw!r}")
                inner = raw[i + 2 : end]
                _require(
                    bool(_DOCKER_VAR_NAME_RE.fullmatch(inner)),
                    f"{context}: unsupported Docker variable expansion '${{{inner}}}'",
                )
                val = values.get(inner)
                if val is None:
                    unresolved = True
                    out.append(raw[i : end + 1])
                else:
                    out.append(val)
                i = end + 1
                continue
            var_match = _DOCKER_VAR_NAME_RE.match(raw, i + 1)
            if var_match is not None:
                name = var_match.group(0)
                val = values.get(name)
                if val is None:
                    unresolved = True
                    out.append(raw[i : var_match.end()])
                else:
                    out.append(val)
                i = var_match.end()
                continue
            if nxt in "0123456789*@#?-$!":
                raise ManifestValidationError(
                    f"{context}: unsupported Docker variable expansion '${nxt}'"
                )
            out.append("$")
            i += 1
            continue

        out.append(ch)
        i += 1

    _require(not in_single and not in_double, f"{context}: unterminated quote in Dockerfile value {raw!r}")
    return "".join(out), unresolved


def _parse_dockerfile_env(
    arg: str,
    stage_args: Mapping[str, str | None],
    dockerfile: Path,
) -> list[tuple[str, str | None]]:
    """Parse both Docker ENV syntaxes (`ENV K=V ...` and legacy `ENV K V`) in instruction order."""
    s = arg.strip(" \t")
    _require(bool(s), f"{dockerfile}: empty ENV instruction")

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
                _require(i + 1 < len(s), f"{dockerfile}: trailing escape in ENV instruction {arg!r}")
                i += 2
                continue
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == "=":
                _require(i > 0, f"{dockerfile}: empty ENV key in {arg!r}")
                is_kv_form = True
                break
            elif ch in (" ", "\t"):
                is_kv_form = False
                break
        i += 1

    if is_kv_form:
        tokens = _split_docker_words(s, f"{dockerfile}: ENV")
        pairs: list[tuple[str, str | None]] = []
        for tok in tokens:
            raw_key, raw_val = _split_env_kv(tok, f"{dockerfile}: ENV")
            ek, key_unresolved = _expand_docker_word(raw_key, stage_args, f"{dockerfile}: ENV key")
            _require(not key_unresolved, f"{dockerfile}: unresolved ENV key {raw_key!r}")
            _require(bool(ek) and "=" not in ek, f"{dockerfile}: empty or invalid ENV key in {tok!r}")
            ev, val_unresolved = _expand_docker_word(raw_val, stage_args, f"{dockerfile}: ENV value")
            pairs.append((ek, None if val_unresolved else ev))
        return pairs

    # Legacy space-separated syntax: `ENV <key> <value>` (entire remainder is the single value).
    parts = re.split(r"[ \t]+", s, maxsplit=1)
    _require(len(parts) == 2 and bool(parts[0]), f"{dockerfile}: malformed legacy ENV instruction {arg!r}")
    raw_key, raw_val = parts[0], parts[1]
    _require(
        not any(ch in raw_key for ch in ("'", '"', "\\")),
        f"{dockerfile}: unsupported quoted or escaped legacy ENV key {raw_key!r}",
    )
    ek, key_unresolved = _expand_docker_word(
        raw_key, stage_args, f"{dockerfile}: ENV key", process_quotes=False
    )
    _require(not key_unresolved, f"{dockerfile}: unresolved ENV key {raw_key!r}")
    _require(bool(ek) and "=" not in ek, f"{dockerfile}: empty or invalid ENV key in {arg!r}")
    ev, val_unresolved = _expand_docker_word(
        raw_val, stage_args, f"{dockerfile}: ENV value", process_quotes=False
    )
    return [(ek, None if val_unresolved else ev)]


def _strip_dockerfile_shell_comment(cmd: str) -> str:
    """Strip an unquoted POSIX shell comment (`#...` at word start) from a single shell-form command."""
    in_single = False
    in_double = False
    at_word_start = True
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if in_single:
            if ch == "'":
                in_single = False
            at_word_start = False
            i += 1
            continue
        if in_double:
            if ch == "\\" and i + 1 < n:
                i += 2
                at_word_start = False
                continue
            if ch == '"':
                in_double = False
            at_word_start = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            at_word_start = False
            i += 2
            continue
        if ch == "'":
            in_single = True
            at_word_start = False
            i += 1
            continue
        if ch == '"':
            in_double = True
            at_word_start = False
            i += 1
            continue
        if ch == "#" and at_word_start:
            return cmd[:i].rstrip(" \t")
        at_word_start = ch in (" ", "\t", ";", "&", "|", "(", ")")
        i += 1
    return cmd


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
    ep_code = _strip_dockerfile_shell_comment(ep)
    if not ep_code:
        raise ManifestValidationError(
            f"{dockerfile}: final runtime stage shell-form ENTRYPOINT must contain a non-empty command"
        )
    try:
        lexer = shlex.shlex(ep_code, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        lexer.commenters = ""  # _strip_dockerfile_shell_comment preserved literal hashes.
        tokens = list(lexer)
    except ValueError as exc:
        raise ManifestValidationError(
            f"{dockerfile}: final runtime stage has malformed shell-form ENTRYPOINT {ep!r}"
        ) from exc
    # An assignment or redirection may precede a command, but neither is
    # itself an executable. Accept only simple literal command names here.
    redirects = {"<", ">", ">>", "<>", ">|", ">&", "<&"}
    i = 0
    while i < len(tokens):
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", tokens[i]):
            i += 1
            continue
        if tokens[i].isdigit() and i + 1 < len(tokens) and tokens[i + 1] in redirects:
            i += 1
        if tokens[i] not in redirects:
            break
        _require(
            i + 1 < len(tokens) and tokens[i + 1] and not re.fullmatch(r"[<>&|;()]+", tokens[i + 1]),
            f"{dockerfile}: malformed ENTRYPOINT redirection",
        )
        i += 2
    _require(
        i < len(tokens) and bool(re.fullmatch(r"[A-Za-z0-9_./+-]+", tokens[i])),
        f"{dockerfile}: final runtime stage shell-form ENTRYPOINT must contain an executable command",
    )


def validate_dockerfile_hardening(dockerfile: Path) -> None:
    instructions = parse_dockerfile_instructions(dockerfile.read_bytes().decode("utf-8"))
    _require(bool(instructions), f"{dockerfile}: Dockerfile contains no active instructions")

    global_args: dict[str, str | None] = {}
    stages: list[dict[str, Any]] = []
    current_stage: dict[str, Any] | None = None

    for instr, arg in instructions:
        if instr == "ARG":
            key, separator, value = arg.partition("=")
            _require(bool(re.fullmatch(r"[a-zA-Z_][a-zA-Z_0-9]*", key)),
                     f"{dockerfile}: unsupported ARG declaration")
            scope = global_args if current_stage is None else current_stage["args"]
            if separator:
                _require(
                    not (value and value[0] in (" ", "\t")),
                    f"{dockerfile}: unsupported ARG default",
                )
                defaults = _split_docker_words(value, f"{dockerfile}: ARG")
                _require(len(defaults) <= 1, f"{dockerfile}: unsupported ARG default")
                visible = scope if current_stage is None else {**scope, **current_stage["env"]}
                if defaults:
                    expanded, unresolved = _expand_docker_word(
                        defaults[0], visible, f"{dockerfile}: ARG"
                    )
                    scope[key] = None if unresolved else expanded
                else:
                    scope[key] = ""
            elif current_stage is not None:
                if key not in scope:
                    scope[key] = global_args.get(key)
            else:
                scope.setdefault(key, None)
        elif instr == "FROM":
            tokens = _split_docker_words(arg, f"{dockerfile}: FROM")
            image_tokens = [tok for tok in tokens if not tok.startswith("--")]
            _require(bool(image_tokens), f"{dockerfile}: FROM missing base image")
            raw_image = image_tokens[0]
            resolved_image, unresolved_image = _expand_docker_word(
                raw_image, global_args, f"{dockerfile}: FROM"
            )
            _require(
                not unresolved_image and "$" not in resolved_image,
                f"{dockerfile}: unresolved FROM image",
            )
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
                        _require(ev is not None, f"{dockerfile}: unresolved ENV PYTHONDONTWRITEBYTECODE")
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
    "ed43fe5d20cef2bb41b2557757e3d208ed45b094": "7939e041947940e70a6329ff6145fc5c81ee25a9d4f39157d2fa4b850af08cce",
}


# Canonical JSON of the tool declarations extracted from each reviewed build
# source. Implementation changes can retain the same declared tool interface.
_REVIEWED_TOOL_SCHEMAS = {
    "ed43fe5d20cef2bb41b2557757e3d208ed45b094": "970006c59fe92e5b7411871dc837b4681e224441d4541f23c674ca34ee00301a",
}


def _schema_digest(tools: list[dict[str, Any]]) -> str:
    encoded = json.dumps(tools, sort_keys=True, separators=(",", ":"), allow_nan=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def validate_docker_server_yaml(server_yaml: Path) -> str:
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

    # Optional single bind mount. The operator supplies its source explicitly.
    # Matching the entire spec rules out extra mounts, modes and template filters.
    volumes = run_cfg.get("volumes", [])
    _require(isinstance(volumes, list), f"{server_yaml}: run.volumes must be a list")
    if volumes:
        _require(
            volumes == ["{{quorumproof-verify.evidence_dir}}:/workspace/evidence:ro"],
            f"{server_yaml}: only the read-only evidence volume is allowed",
        )
        params = config.get("parameters")
        _require(
            isinstance(params, Mapping) and params.get("type") == "object"
            and isinstance(params.get("required"), list) and "evidence_dir" in params["required"],
            f"{server_yaml}: volume parameter evidence_dir must be required",
        )
        props = params.get("properties")
        source_param = props.get("evidence_dir") if isinstance(props, Mapping) else None
        _require(
            isinstance(source_param, Mapping) and source_param.get("type") == "string"
            and "default" not in source_param,
            f"{server_yaml}: volume parameter evidence_dir must be a string without a default",
        )

    _require(commit in _DOCKER_REVIEWED_SOURCE, f"{server_yaml}: source.commit is not a reviewed revision")
    dockerfile = server_yaml.with_name("Dockerfile")
    _require(dockerfile.is_file() and not dockerfile.is_symlink(),
             f"{server_yaml}: missing reviewed Dockerfile")
    raw = dockerfile.read_bytes().replace(b"\r\n", b"\n")
    _require(b"\r" not in raw and hashlib.sha256(raw).hexdigest() == _DOCKER_REVIEWED_SOURCE[commit],
             f"{server_yaml}: Dockerfile does not match the reviewed source.commit")
    return commit


def validate_action_yml(action_yml: Path) -> None:
    """Validate composite action.yml structure, SHA pinning, and every run step for shell injection."""
    doc = parse_yaml_safe(action_yml.read_bytes().decode("utf-8"))
    _require(isinstance(doc, dict), f"{action_yml}: root must be a YAML mapping")
    for key in ("name", "author", "description", "branding", "inputs", "outputs", "runs"):
        _require(key in doc, f"{action_yml}: missing required top-level key {key!r}")

    outputs = doc.get("outputs")
    _require(isinstance(outputs, dict), f"{action_yml}: outputs must be a mapping")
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

    verify_steps = [step for step in steps if step.get("id") == "verify"]
    _require(len(verify_steps) == 1 and isinstance(verify_steps[0].get("run"), str)
             and verify_steps[0]["run"].strip(), f"{action_yml}: expected exactly one verify step")
    expected_outputs = {
        "bundle_sha256", "chain_head_sha256", "matched_count", "drift_count", "verdict",
        "signature_verified", "action_exit_code", "verifier_exit_code", "exit_code",
    }
    for key in sorted(expected_outputs):
        output = outputs.get(key)
        _require(isinstance(output, dict)
                 and output.get("value") == "${{ steps.verify.outputs." + key + " }}",
                 f"{action_yml}: output {key!r} must reference the matching verify step output")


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
    # Accept only the direct response in the module-level handler. A nested
    # function, parameter or unrelated return cannot stand in for the catalog.
    handlers = [fn for fn in tree.body if isinstance(fn, ast.FunctionDef) and fn.name == "handle_message"]
    _require(len(handlers) == 1, f"{mcp_server_py}: expected one handle_message function")
    handler = handlers[0]
    _require(not handler.decorator_list, f"{mcp_server_py}: unexpected handler wrapper")
    expected = ast.parse(
        'if method == "tools/list":\n'
        '    return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}'
    ).body[0]
    branches = [
        stmt for stmt in handler.body if isinstance(stmt, ast.If)
        and any(isinstance(node, ast.Constant) and node.value == "tools/list" for node in ast.walk(stmt.test))
    ]
    _require(len(branches) == 1 and ast.dump(branches[0]) == ast.dump(expected),
             f"{mcp_server_py}: missing or ambiguous tools/list response")
    permitted.update(n for n in ast.walk(branches[0]) if isinstance(n, ast.Name) and n.id == "TOOLS")
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and node.id in constants:
            _require(node in permitted, f"{mcp_server_py}: non-declarative reference to {node.id}")
        elif isinstance(node, ast.arg):
            _require(node.arg not in constants, f"{mcp_server_py}: shadowed declaration {node.arg}")
        elif isinstance(node, ast.ExceptHandler):
            _require(node.name not in constants, f"{mcp_server_py}: shadowed exception binding")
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
    commit = validate_docker_server_yaml(docker_dir / "server.yaml")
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

    _require(_REVIEWED_TOOL_SCHEMAS.get(commit) == _schema_digest(mcp_tools),
             f"{tools_json}: tool schema differs from the reviewed source.commit")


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
