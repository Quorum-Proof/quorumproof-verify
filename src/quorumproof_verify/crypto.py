"""Safe POSIX descriptor-relative hashing, manifest, and Ed25519 helpers."""

from __future__ import annotations

import base64
import binascii
import fnmatch
import hashlib
import json
import math
import os
import re
import stat
import subprocess
import tempfile
import unicodedata
from collections import Counter
from collections.abc import Iterable, Sequence
from contextlib import ExitStack
from pathlib import Path
from typing import Any, NoReturn

MANIFEST = "MANIFEST.sha256"
EVIDENCE = "evidence_bundle.json"
SIGNOFF = "RELEASE-SIGNOFF.md"
ENVELOPE = "MANIFEST.sig.json"
LEGACY_SIGNATURE = "MANIFEST.sha256.sig"
ENVELOPE_SCHEMA = "quorumproof.sig-envelope/2"
ENVELOPE_PURPOSE = "quorumproof.manifest.v2"
SIGNATURE_DOMAIN = b"QUORUMPROOF-MANIFEST-V2\x00"
SHA256_HEX = re.compile(r"[0-9a-f]{64}")

ALLOWED_ML_DSA_ALGS: dict[str, int] = {
    "ml-dsa-44": 2420,
    "ml-dsa-65": 3309,
    "ml-dsa-87": 4627,
}
ALLOWED_SLH_DSA_ALGS: dict[str, int] = {
    "slh-dsa-sha2-256f": 49856,
    "slh-dsa-sha2-256s": 29792,
    "slh-dsa-shake-256f": 49856,
    "slh-dsa-shake-256s": 29792,
}
ALLOWED_ENVELOPE_ALGS: frozenset[str] = frozenset(
    {"ed25519", "ecdsa-p521-sha512"}
    | set(ALLOWED_ML_DSA_ALGS)
    | set(ALLOWED_SLH_DSA_ALGS)
)
_SLH_SPKI_PREFIX_TO_ALG: dict[bytes, str] = {
    bytes.fromhex("3050300b0609608648016503040319034100"): "slh-dsa-sha2-256f",
    bytes.fromhex("3050300b0609608648016503040318034100"): "slh-dsa-sha2-256s",
    bytes.fromhex("3050300b060960864801650304031f034100"): "slh-dsa-shake-256f",
    bytes.fromhex("3050300b060960864801650304031e034100"): "slh-dsa-shake-256s",
}
TRUSTED_OPENSSL_PATHS: tuple[str, ...] = (
    "/opt/homebrew/opt/openssl@4/bin/openssl",
    "/opt/homebrew/opt/openssl@3.5/bin/openssl",
    "/opt/homebrew/bin/openssl",
    "/usr/local/bin/openssl",
    "/usr/bin/openssl",
)
MAX_SLH_SIG_B64_CHARS = 131072

DEFAULT_VCS_EXCLUDES = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".pytest_cache",
        ".DS_Store",
    }
)
DEFAULT_ROOT_ARTIFACT_FILES = frozenset(
    {
        MANIFEST,
        ENVELOPE,
        LEGACY_SIGNATURE,
    }
)
DEFAULT_MANIFEST_EXCLUDES = DEFAULT_VCS_EXCLUDES | DEFAULT_ROOT_ARTIFACT_FILES


def fold_path_part(part: str) -> str:
    """Canonicalize Unicode composition and case for case-insensitive path comparisons."""
    return unicodedata.normalize("NFD", unicodedata.normalize("NFD", part).casefold())


def fold_relpath(rel: str) -> str:
    """Fold every component of a POSIX relative manifest path."""
    return "/".join(fold_path_part(part) for part in rel.split("/"))


def is_unsafe_manifest_path(name: str) -> bool:
    """Reject empty, tilde-prefixed, backslash, control, Unicode-separator, surrogate, or '..' paths."""
    return (
        not name
        or name.startswith("~")
        or "\\" in name
        or any(
            ord(char) < 32
            or ord(char) == 127
            or 0x80 <= ord(char) <= 0x9F
            or ord(char) in (0x2028, 0x2029)
            or 0xD800 <= ord(char) <= 0xDFFF
            for char in name
        )
        or any(part in ("", ".", "..") for part in name.split("/"))
    )


class CliError(Exception):
    """Structured CLI error mapped to deterministic exit codes."""

    def __init__(self, code: str, message: str, exit_code: int = 3) -> None:
        super().__init__(message)
        self.code = code
        self.exit_code = exit_code


def sha256_bytes(data: bytes) -> str:
    """Return lowercase hex SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def canonical_json(value: dict[str, Any]) -> bytes:
    """Serialize a mapping deterministically in UTF-8 compact sorted JSON."""
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for name, value in pairs:
        if name in result:
            raise ValueError(f"Duplicate JSON key {name!r}")
        result[name] = value
    return result


def _reject_constant(value: str) -> NoReturn:
    raise ValueError(f"Invalid JSON constant {value}")


def _finite_float(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError(f"Non-finite JSON number {value}")
    return number


def json_object(raw: bytes, code: str, name: str) -> dict[str, Any]:
    """Decode strict UTF-8 JSON object rejecting duplicate keys and non-finite numbers."""
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
            parse_float=_finite_float,
        )
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise CliError(code, f"{name}: {exc}") from exc
    if not isinstance(value, dict):
        raise CliError(code, f"{name} must contain a JSON object")
    return value


def require_posix_dir_fd() -> None:
    """Verify POSIX dir_fd and O_NOFOLLOW support before opening directories."""
    if os.open not in os.supports_dir_fd or not hasattr(os, "O_NOFOLLOW"):
        raise CliError(
            "BUNDLE_PLATFORM_UNSUPPORTED",
            "Verification requires POSIX descriptor-relative reads",
        )


def open_dir_nofollow(directory: Path, error_code: str = "UNSAFE_BUNDLE_ROOT") -> int:
    """Open a directory without following symlinks on the final component."""
    require_posix_dir_fd()
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        return os.open(directory, flags)
    except (OSError, ValueError) as exc:
        raise CliError(error_code, f"Cannot safely open directory {str(directory)!r}") from exc


def _open_at(root_fd: int, name: str, stack: ExitStack) -> int:
    parts = name.split("/")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    parent = root_fd
    for directory in parts[:-1]:
        parent = os.open(directory, flags | os.O_DIRECTORY, dir_fd=parent)
        stack.callback(os.close, parent)
    fd = os.open(parts[-1], flags, dir_fd=parent)
    stack.callback(os.close, fd)
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode):
        raise CliError("BUNDLE_FILE_UNSAFE", f"{name!r} must be a regular file")
    return fd


def read_at(root_fd: int, name: str, limit: int) -> bytes:
    """Read a regular file under root_fd without following symlinks."""
    with ExitStack() as stack:
        try:
            fd = _open_at(root_fd, name, stack)
            info = os.fstat(fd)
            if info.st_size > limit:
                raise CliError(
                    "BUNDLE_FILE_TOO_LARGE", f"{name!r} exceeds {limit} bytes"
                )
            data = bytearray()
            while chunk := os.read(fd, min(65536, limit + 1 - len(data))):
                data.extend(chunk)
                if len(data) > limit:
                    raise CliError(
                        "BUNDLE_FILE_TOO_LARGE", f"{name!r} exceeds {limit} bytes"
                    )
        except FileNotFoundError:
            raise
        except CliError:
            raise
        except OSError as exc:
            raise CliError(
                "BUNDLE_FILE_UNREADABLE", f"Cannot safely read {name!r}"
            ) from exc
    return bytes(data)


def sha256_at_with_size(root_fd: int, name: str, limit: int | None = None) -> tuple[str, int]:
    """Stream-compute SHA-256 hex digest and byte count of a regular file under root_fd."""
    with ExitStack() as stack:
        try:
            fd = _open_at(root_fd, name, stack)
            info = os.fstat(fd)
            if limit is not None and info.st_size > limit:
                raise CliError(
                    "BUNDLE_FILE_TOO_LARGE", f"{name!r} exceeds {limit} bytes"
                )
            hasher = hashlib.sha256()
            total = 0
            while chunk := os.read(fd, 65536):
                total += len(chunk)
                if limit is not None and total > limit:
                    raise CliError(
                        "BUNDLE_FILE_TOO_LARGE", f"{name!r} exceeds {limit} bytes"
                    )
                hasher.update(chunk)
        except FileNotFoundError:
            raise
        except CliError:
            raise
        except OSError as exc:
            raise CliError(
                "BUNDLE_FILE_UNREADABLE", f"Cannot safely read {name!r}"
            ) from exc
    return hasher.hexdigest(), total


def sha256_at(root_fd: int, name: str, limit: int | None = None) -> str:
    """Stream-compute SHA-256 hex digest of a regular file under root_fd."""
    digest, _ = sha256_at_with_size(root_fd, name, limit=limit)
    return digest


def required_file(root_fd: int, name: str, limit: int) -> bytes:
    """Read a required regular file under root_fd or raise BUNDLE_FILE_MISSING."""
    try:
        return read_at(root_fd, name, limit)
    except FileNotFoundError as exc:
        raise CliError("BUNDLE_FILE_MISSING", f"Missing {name!r}") from exc


def read_regular_file(path: Path, limit: int, error_code: str, label: str) -> bytes:
    """Read an arbitrary path safely without following symlinks."""
    require_posix_dir_fd()
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except FileNotFoundError as exc:
        raise CliError(error_code, f"Missing {label}: {str(path)!r}") from exc
    except OSError as exc:
        raise CliError(error_code, f"Cannot safely read {label}: {str(path)!r}") from exc
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise CliError(error_code, f"{label} must be a regular file")
        if info.st_size > limit:
            raise CliError(error_code, f"{label} exceeds {limit} bytes")
        data = bytearray()
        while chunk := os.read(fd, min(65536, limit + 1 - len(data))):
            data.extend(chunk)
            if len(data) > limit:
                raise CliError(error_code, f"{label} exceeds {limit} bytes")
        return bytes(data)
    except CliError:
        raise
    except OSError as exc:
        raise CliError(error_code, f"Cannot safely read {label}: {str(path)!r}") from exc
    finally:
        os.close(fd)


def write_regular_file(path: Path, data: bytes, error_code: str) -> None:
    """Atomically write bytes to path, refusing symlinks or directories at target."""
    tmp_path: Path | None = None
    try:
        if path.is_symlink():
            raise CliError(error_code, f"Refusing symlink output target {str(path)!r}")
        if path.exists() and path.is_dir():
            raise CliError(error_code, f"Refusing directory output target {str(path)!r}")
        if ".." in path.parts and not path.parent.exists():
            raise CliError(
                error_code,
                f"Parent directory for output target {str(path)!r} does not exist",
            )
        parent = path.parent if str(path.parent) else Path(".")
        parent_real = Path(os.path.realpath(parent))
        if not parent_real.exists():
            parent_real.mkdir(parents=True, exist_ok=True)
        resolved_target = parent_real / path.name
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{path.name}.",
            suffix=".tmp",
            dir=str(parent_real),
        )
        tmp_path = Path(tmp_name)
        try:
            view = memoryview(data)
            written = 0
            while written < len(view):
                written += os.write(fd, view[written:])
            os.chmod(fd, 0o644)
        finally:
            os.close(fd)
        os.replace(tmp_path, resolved_target)
    except OSError as exc:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise CliError(error_code, f"Cannot write {str(path)!r}: {exc}") from exc


def parse_manifest(raw: bytes, required: Sequence[str] = ()) -> dict[str, str]:
    """Parse MANIFEST.sha256 entries while rejecting traversal and duplicate paths."""
    try:
        manifest = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise CliError(
            "MANIFEST_UTF8_INVALID", "MANIFEST.sha256 must contain valid UTF-8"
        ) from exc

    entries: dict[str, str] = {}
    raw_lines = manifest.split("\n")
    if raw_lines and raw_lines[-1] == "":
        raw_lines.pop()
    for line_number, line in enumerate(raw_lines, start=1):
        if line.endswith("\r"):
            line = line[:-1]
        if not line.strip():
            continue
        if len(line) < 66 or not SHA256_HEX.fullmatch(line[:64]):
            raise CliError(
                "MANIFEST_ENTRY_INVALID",
                f"Invalid digest or path on line {line_number}",
            )
        rest = line[64:]
        stripped = rest.lstrip(" \t")
        ws_prefix = rest[: len(rest) - len(stripped)]
        sep2 = line[64:66]
        if "\t" in ws_prefix:
            name = stripped
            if not name:
                raise CliError(
                    "MANIFEST_ENTRY_INVALID",
                    f"Invalid digest or path delimiter on line {line_number}",
                )
        elif sep2 in ("  ", " *"):
            name = line[66:]
        elif line[64] == " " and not line[65].isspace() and line[65] != "*":
            name = line[65:]
        else:
            raise CliError(
                "MANIFEST_ENTRY_INVALID",
                f"Invalid digest or path delimiter on line {line_number}",
            )
        digest = line[:64]
        if is_unsafe_manifest_path(name):
            raise CliError("UNSAFE_MANIFEST_PATH", f"Unsafe path on line {line_number}")
        if name in entries:
            raise CliError(
                "DUPLICATE_MANIFEST_ENTRY", f"Duplicate manifest path {name!r}"
            )
        entries[name] = digest

    for req in required:
        if req not in entries:
            raise CliError("MANIFEST_ENTRY_MISSING", f"Missing digest for {req}")
    if not entries:
        raise CliError("MANIFEST_EMPTY", "MANIFEST.sha256 contains no file entries")
    return entries


def _is_excluded(rel: str, name: str, excludes: Sequence[str], *, is_dir: bool = False) -> bool:
    if rel in DEFAULT_VCS_EXCLUDES:
        return True
    if not is_dir and rel in DEFAULT_ROOT_ARTIFACT_FILES:
        return True
    return any(
        fnmatch.fnmatch(rel, pat) or fnmatch.fnmatch(name, pat) for pat in excludes
    )


def _same_entry_via_case_probe(dir_fd: int, name: str, st: os.stat_result) -> bool:
    """Return True when dir_fd resolves swapped case to the exact same inode as name."""
    swapped = name.swapcase()
    if swapped == name:
        return False
    try:
        alt = os.lstat(swapped, dir_fd=dir_fd)
    except OSError:
        return False
    return (alt.st_dev, alt.st_ino) == (st.st_dev, st.st_ino)


def walk_regular_files(
    root_fd: int,
    *,
    excludes: Sequence[str] = (),
    extra_skip_relpaths: Iterable[str] = (),
    skip_folded_inodes: Iterable[tuple[str, tuple[int, int]]] = (),
) -> list[str]:
    """Walk directory descriptor safely without following symlinks; return sorted relpaths."""
    skip_set = set(extra_skip_relpaths)
    skip_inode_map: dict[str, set[tuple[int, int]]] = {}
    for f_rel, ino in skip_folded_inodes:
        skip_inode_map.setdefault(f_rel, set()).add(ino)
    collected: list[str] = []

    def _walk(dir_fd: int, prefix: str) -> None:
        try:
            with os.scandir(dir_fd) as entries:
                items = sorted(entries, key=lambda e: e.name)
        except OSError as exc:
            loc = prefix or "."
            raise CliError(
                "MANIFEST_DIR_UNREADABLE", f"Cannot list directory {loc!r}: {exc}"
            ) from exc
        folded_counts = Counter(fold_path_part(e.name) for e in items)
        for entry in items:
            name = entry.name
            rel = f"{prefix}/{name}" if prefix else name
            if _is_excluded(rel, name, excludes, is_dir=True):
                continue
            try:
                st = os.lstat(name, dir_fd=dir_fd)
            except OSError as exc:
                raise CliError(
                    "MANIFEST_FILE_UNREADABLE", f"Cannot inspect {rel!r}"
                ) from exc
            if stat.S_ISLNK(st.st_mode):
                raise CliError(
                    "MANIFEST_SYMLINK_REJECTED", f"Refusing symlink {rel!r}"
                )
            if stat.S_ISDIR(st.st_mode):
                try:
                    sub_fd = os.open(
                        name,
                        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_NONBLOCK,
                        dir_fd=dir_fd,
                    )
                except OSError as exc:
                    raise CliError(
                        "MANIFEST_DIR_UNREADABLE", f"Cannot open directory {rel!r}: {exc}"
                    ) from exc
                try:
                    _walk(sub_fd, rel)
                finally:
                    os.close(sub_fd)
            elif stat.S_ISREG(st.st_mode):
                if rel in skip_set or rel in DEFAULT_ROOT_ARTIFACT_FILES:
                    continue
                if (
                    (st.st_dev, st.st_ino)
                    in skip_inode_map.get(fold_relpath(rel), ())
                    and folded_counts[fold_path_part(name)] == 1
                    and _same_entry_via_case_probe(dir_fd, name, st)
                ):
                    continue
                collected.append(rel)
            else:
                raise CliError(
                    "MANIFEST_FILE_UNSAFE", f"{rel!r} must be a regular file or directory"
                )

    _walk(root_fd, "")
    return sorted(collected)


def build_signature_envelope(manifest: bytes, privkey_path: Path) -> bytes:
    """Sign MANIFEST.sha256 bytes using optional cryptography Ed25519 key."""
    try:
        from cryptography.exceptions import UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import (
            Encoding,
            PublicFormat,
            load_pem_private_key,
        )
    except ImportError as exc:
        raise CliError(
            "CRYPTOGRAPHY_REQUIRED",
            "Install quorumproof-verify[cryptography] to use --sign-key",
        ) from exc

    pem_bytes = read_regular_file(
        privkey_path, 65536, "PRIVKEY_INVALID", "Ed25519 private key PEM"
    )
    try:
        key = load_pem_private_key(pem_bytes, None)
    except (ValueError, TypeError, UnsupportedAlgorithm) as exc:
        raise CliError(
            "PRIVKEY_INVALID", "Supply an unencrypted Ed25519 private key PEM"
        ) from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise CliError(
            "PRIVKEY_ALGORITHM_MISMATCH", "Expected an Ed25519 private key PEM"
        )

    pub_pem = key.public_key().public_bytes(
        Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
    )
    key_id = "ed25519:" + sha256_bytes(pub_pem.strip())[:16]
    manifest_digest = sha256_bytes(manifest)
    payload = {
        "alg": "ed25519",
        "key_id": key_id,
        "manifest_sha256": manifest_digest,
        "purpose": ENVELOPE_PURPOSE,
        "schema": ENVELOPE_SCHEMA,
    }
    signature = key.sign(SIGNATURE_DOMAIN + canonical_json(payload))
    envelope = {
        "schema": ENVELOPE_SCHEMA,
        "purpose": ENVELOPE_PURPOSE,
        "manifest_sha256": manifest_digest,
        "signatures": [
            {
                "alg": "ed25519",
                "key_id": key_id,
                "sig_b64": base64.b64encode(signature).decode("ascii"),
            }
        ],
    }
    return (json.dumps(envelope, indent=2) + "\n").encode("utf-8")


def _parse_envelope(raw: bytes, manifest: bytes) -> tuple[str, dict[str, dict[str, str]]]:
    envelope = json_object(raw, "ENVELOPE_INVALID_JSON", ENVELOPE)
    if (
        envelope.get("schema") != ENVELOPE_SCHEMA
        or envelope.get("purpose") != ENVELOPE_PURPOSE
    ):
        raise CliError(
            "ENVELOPE_FORMAT_INVALID", "Unexpected signature envelope schema or purpose"
        )
    manifest_digest = sha256_bytes(manifest)
    if envelope.get("manifest_sha256") != manifest_digest:
        raise CliError(
            "ENVELOPE_MANIFEST_SHA256_MISMATCH", "Envelope manifest digest differs", 1
        )

    signatures = envelope.get("signatures")
    if not isinstance(signatures, list) or not signatures:
        raise CliError(
            "ENVELOPE_SIGNATURES_MISSING", "Envelope must contain signatures"
        )

    by_algorithm: dict[str, dict[str, str]] = {}
    for entry in signatures:
        if not isinstance(entry, dict) or any(
            not isinstance(entry.get(field), str) or not entry[field]
            for field in ("alg", "key_id", "sig_b64")
        ):
            raise CliError("ENVELOPE_SIGNATURE_INVALID", "Invalid signature entry")
        raw_alg = entry["alg"]
        algorithm = raw_alg.lower()
        if algorithm not in ALLOWED_ENVELOPE_ALGS:
            raise CliError(
                "ENVELOPE_UNKNOWN_ALG",
                f"Unsupported envelope signature algorithm {raw_alg!r}",
            )
        if algorithm in by_algorithm:
            raise CliError(
                "ENVELOPE_DUPLICATE_ALG", f"Duplicate envelope algorithm {algorithm!r}"
            )
        if raw_alg != algorithm:
            raise CliError(
                "ENVELOPE_ALGORITHM_CASE_INVALID",
                f"Envelope algorithm {raw_alg!r} must be lowercase",
            )
        by_algorithm[algorithm] = entry
    return manifest_digest, by_algorithm


def _envelope_signature(raw: bytes, manifest: bytes, pem: bytes) -> tuple[bytes, bytes]:
    manifest_digest, by_algorithm = _parse_envelope(raw, manifest)
    ed25519 = by_algorithm.get("ed25519")
    if ed25519 is None:
        raise CliError(
            "ENVELOPE_MISSING_ED25519_SIGNATURE", "Envelope lacks an Ed25519 signature"
        )
    key_id = "ed25519:" + sha256_bytes(pem.strip())[:16]
    if ed25519["key_id"] != key_id:
        raise CliError(
            "ED25519_KEY_ID_MISMATCH",
            "Envelope key ID differs from the supplied PEM",
            1,
        )
    try:
        signature = base64.b64decode(ed25519["sig_b64"], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise CliError(
            "ED25519_SIGNATURE_ENCODING_INVALID", "Expected base64 signature bytes"
        ) from exc

    payload = {
        "alg": "ed25519",
        "key_id": key_id,
        "manifest_sha256": manifest_digest,
        "purpose": ENVELOPE_PURPOSE,
        "schema": ENVELOPE_SCHEMA,
    }
    return SIGNATURE_DOMAIN + canonical_json(payload), signature


def _parse_single_public_key_pem(pem_bytes: bytes) -> bytes:
    """Strictly parse a single ASCII PEM PUBLIC KEY block with zero extra data."""
    if pem_bytes.startswith(b"\xef\xbb\xbf"):
        raise ValueError("PEM BOM rejected")
    try:
        text = pem_bytes.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise ValueError("PEM must be ASCII") from exc
    begin = "-----BEGIN PUBLIC KEY-----"
    end = "-----END PUBLIC KEY-----"
    if not text.startswith(begin) or not text.endswith(end):
        raise ValueError("Invalid PEM boundary")
    if text.count(begin) != 1 or text.count(end) != 1:
        raise ValueError("Multiple PEM blocks rejected")
    body = "".join(text[len(begin) : -len(end)].split())
    if not body:
        raise ValueError("Empty PEM body")
    return base64.b64decode(body, validate=True)


def _find_trusted_openssl() -> str:
    """Resolve OpenSSL strictly from pinned trusted non-writable system paths."""
    my_uid = os.getuid()
    for candidate in TRUSTED_OPENSSL_PATHS:
        try:
            resolved = os.path.realpath(candidate)
            st = os.lstat(resolved)
            if not stat.S_ISREG(st.st_mode) or (st.st_mode & 0o022) != 0:
                continue
            if st.st_uid not in (0, my_uid):
                continue
            parent_st = os.lstat(os.path.dirname(resolved))
            if not stat.S_ISDIR(parent_st.st_mode) or (parent_st.st_mode & 0o022) != 0:
                continue
            if parent_st.st_uid not in (0, my_uid):
                continue
            if any(
                (os.lstat(ancestor).st_mode & 0o002) != 0
                for ancestor in Path(resolved).parents
            ):
                continue
        except OSError:
            continue
        return resolved
    raise CliError(
        "SLH_DSA_VERIFICATION_UNAVAILABLE",
        "No trusted OpenSSL binary found to verify SLH-DSA signatures",
    )


def verify_slh_dsa_signature(root_fd: int, manifest: bytes, pubkey: Path) -> str:
    """Verify Category-5 FIPS-205 SLH-DSA witness in MANIFEST.sig.json via trusted OpenSSL."""
    pem = read_regular_file(
        pubkey, 65536, "SLH_DSA_PUBKEY_INVALID", "SLH-DSA public key PEM"
    )
    try:
        der = _parse_single_public_key_pem(pem)
    except (ValueError, binascii.Error) as exc:
        raise CliError(
            "SLH_DSA_PUBKEY_INVALID", f"Invalid SLH-DSA public key PEM: {exc}"
        ) from exc

    detected_alg = _SLH_SPKI_PREFIX_TO_ALG.get(der[:18]) if len(der) == 82 else None
    if detected_alg is None:
        raise CliError(
            "SLH_DSA_PUBKEY_ALGORITHM_MISMATCH",
            "Expected a Category-5 FIPS-205 SLH-DSA public key PEM",
        )

    try:
        envelope = read_at(root_fd, ENVELOPE, 512 * 1024)
    except FileNotFoundError as exc:
        raise CliError(
            "MISSING_SLH_DSA_ENVELOPE", f"Missing {ENVELOPE} for SLH-DSA verification"
        ) from exc

    manifest_digest, by_algorithm = _parse_envelope(envelope, manifest)
    entry = by_algorithm.get(detected_alg)
    if entry is None:
        raise CliError(
            "ENVELOPE_MISSING_SLH_DSA_SIGNATURE",
            f"Envelope lacks a {detected_alg} signature",
        )

    pem_stripped = pem.strip()
    key_id = f"{detected_alg}:{sha256_bytes(pem_stripped)[:16]}"
    if entry["key_id"] != key_id:
        raise CliError(
            "SLH_DSA_KEY_ID_MISMATCH",
            "Envelope SLH-DSA key ID differs from the supplied PEM",
            1,
        )

    sig_b64 = entry["sig_b64"]
    if len(sig_b64) > MAX_SLH_SIG_B64_CHARS:
        raise CliError(
            "SLH_DSA_SIGNATURE_LENGTH_INVALID", "SLH-DSA signature exceeds size limit"
        )
    try:
        sig_bytes = base64.b64decode(sig_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise CliError(
            "SLH_DSA_SIGNATURE_ENCODING_INVALID", "Expected base64 SLH-DSA signature"
        ) from exc

    expected_len = ALLOWED_SLH_DSA_ALGS[detected_alg]
    if len(sig_bytes) != expected_len:
        raise CliError(
            "SLH_DSA_SIGNATURE_LENGTH_INVALID",
            f"{detected_alg} signature must be {expected_len} bytes, got {len(sig_bytes)}",
        )

    payload = {
        "alg": detected_alg,
        "key_id": key_id,
        "manifest_sha256": manifest_digest,
        "purpose": ENVELOPE_PURPOSE,
        "schema": ENVELOPE_SCHEMA,
    }
    signing_bytes = SIGNATURE_DOMAIN + canonical_json(payload)

    ossl = _find_trusted_openssl()
    with tempfile.TemporaryDirectory(prefix="qp_vfy_slh_") as td:
        os.chmod(td, 0o700)
        pub_p = Path(td) / "pub.pem"
        msg_p = Path(td) / "msg.bin"
        sig_p = Path(td) / "sig.bin"
        pub_p.write_bytes(pem_stripped + b"\n")
        msg_p.write_bytes(signing_bytes)
        sig_p.write_bytes(sig_bytes)
        try:
            proc = subprocess.run(
                [
                    ossl,
                    "pkeyutl",
                    "-verify",
                    "-pubin",
                    "-inkey",
                    str(pub_p),
                    "-rawin",
                    "-in",
                    str(msg_p),
                    "-sigfile",
                    str(sig_p),
                ],
                capture_output=True,
                text=True,
                check=False,
                timeout=30,
                env={
                    "PATH": "/usr/bin:/bin",
                    "LC_ALL": "C",
                    "LANG": "C",
                    "OPENSSL_CONF": "/dev/null",
                },
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise CliError(
                "SLH_DSA_VERIFICATION_UNAVAILABLE",
                f"Failed to invoke OpenSSL for SLH-DSA verification: {exc}",
            ) from exc
        if proc.returncode != 0:
            raise CliError(
                "SLH_DSA_SIGNATURE_INVALID",
                "SLH-DSA signature verification failed",
                1,
            )
    return detected_alg


def verify_signature(
    root_fd: int,
    manifest: bytes,
    pubkey: Path,
    allow_legacy: bool,
    *,
    envelope_path: Path | None = None,
    envelope_rel: str | None = None,
) -> str:
    """Verify Ed25519 signature on MANIFEST.sha256 using optional cryptography extra."""
    try:
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
    except ImportError as exc:
        raise CliError(
            "CRYPTOGRAPHY_REQUIRED",
            "Install quorumproof-verify[cryptography] to use --pubkey",
        ) from exc

    pem = read_regular_file(
        pubkey, 65536, "PUBKEY_INVALID", "Ed25519 public key PEM"
    )
    try:
        key = load_pem_public_key(pem)
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise CliError(
            "PUBKEY_INVALID", "Supply a readable Ed25519 public key PEM"
        ) from exc
    if not isinstance(key, Ed25519PublicKey):
        raise CliError(
            "PUBKEY_ALGORITHM_MISMATCH", "Expected an Ed25519 public key PEM"
        )

    suite = "ed25519"
    if envelope_path is not None:
        if envelope_rel is not None:
            envelope = required_file(root_fd, envelope_rel, 512 * 1024)
        else:
            envelope = read_regular_file(
                envelope_path, 512 * 1024, "BUNDLE_FILE_MISSING", ENVELOPE
            )
        payload, signature = _envelope_signature(envelope, manifest, pem)
    else:
        try:
            envelope = read_at(root_fd, ENVELOPE, 512 * 1024)
        except FileNotFoundError as exc:
            if not allow_legacy:
                raise CliError(
                    "LEGACY_SIG_DISALLOWED_BY_POLICY", f"Missing {ENVELOPE}"
                ) from exc
            payload = manifest
            signature = required_file(root_fd, LEGACY_SIGNATURE, 128)
            suite = "ed25519-legacy"
        else:
            payload, signature = _envelope_signature(envelope, manifest, pem)

    if len(signature) != 64:
        raise CliError(
            "ED25519_SIGNATURE_LENGTH_INVALID", "Ed25519 signatures contain 64 bytes"
        )
    try:
        key.verify(signature, payload)
    except InvalidSignature as exc:
        raise CliError(
            "ED25519_SIGNATURE_INVALID", "Ed25519 signature does not match", 1
        ) from exc
    return suite
