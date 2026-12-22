"""SLH-DSA verification in plain Python, against signatures that OpenSSL 4.1.1 made.

The keys were thrown away. The signatures are of the bundle that `_build_signed_bundle` makes by
default, so they also go through the command line as a whole.
"""

from __future__ import annotations

import base64
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest
from quorumproof_verify import crypto, slh_dsa
from test_verifier_parity_regressions import _build_signed_bundle, _canonical_json, _invoke

FIXTURE = json.loads((Path(__file__).parent / "fixtures/slh_dsa_openssl.json").read_text(encoding="utf-8"))
ALGORITHMS = sorted(FIXTURE["signatures"])


def _known(algorithm: str) -> tuple[bytes, bytes, bytes]:
    """Public key, signed message and signature."""
    known = FIXTURE["signatures"][algorithm]
    body = known["public_key"].split("-----")[2]
    message = b"QUORUMPROOF-MANIFEST-V2\x00" + _canonical_json(
        {
            "alg": algorithm,
            "key_id": known["key_id"],
            "manifest_sha256": FIXTURE["manifest_sha256"],
            "purpose": "quorumproof.manifest.v2",
            "schema": "quorumproof.sig-envelope/2",
        }
    )
    return base64.b64decode(body)[18:], message, base64.b64decode(known["sig_b64"])


def _flip(data: bytes, position: int, bit: int = 0) -> bytes:
    changed = bytearray(data)
    changed[position] ^= 1 << bit
    return bytes(changed)


def test_the_four_sets_are_those_of_the_envelope() -> None:
    assert {name: p.signature_length for name, p in slh_dsa.PARAMETERS.items()} == crypto.ALLOWED_SLH_DSA_ALGS
    assert ALGORITHMS == sorted(crypto.ALLOWED_SLH_DSA_ALGS) == sorted(crypto._SLH_SPKI_PREFIX_TO_ALG.values())


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_a_signature_by_openssl_is_valid_and_nothing_near_it_is(algorithm: str) -> None:
    key, message, signature = _known(algorithm)
    p = slh_dsa.PARAMETERS[algorithm]
    assert slh_dsa.verify(algorithm, key, message, signature)

    # One bit in every part of the signature: R, the first and last value and path of the FORS trees, and in every layer
    # of the hypertree the first chain, the last chain of the message, the checksum and both ends of the path
    layer, bottom = slh_dsa.LEN + p.h // p.d, 1 + p.k * (1 + p.a)
    places = [0, 1, 2, p.a + 1, bottom - 1]
    places += [bottom + n * layer + part for n in range(p.d) for part in (0, 63, 64, 66, 67, layer - 1)]
    assert places[-1] == len(signature) // 32 - 1
    for place in places:
        assert not slh_dsa.verify(algorithm, key, message, _flip(signature, 32 * place + place % 32, place % 8)), place
    for position in (0, 31, 32, 63):
        assert not slh_dsa.verify(algorithm, _flip(key, position), message, signature), position
    for other in (_flip(message, 0), _flip(message, len(message) - 1), message[:-1], message + b"\0", b""):
        assert not slh_dsa.verify(algorithm, key, other, signature)


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_wrong_lengths_and_other_sets_are_refused(algorithm: str) -> None:
    key, message, signature = _known(algorithm)
    for wrong in (b"", signature[:-1], signature[:-32], signature + b"\0", signature + bytes(32), bytes(len(signature))):
        assert not slh_dsa.verify(algorithm, key, message, wrong)
    for wrong in (b"", key[:-1], key + b"\0", bytes(64)):
        assert not slh_dsa.verify(algorithm, wrong, message, signature)
    for other in ALGORITHMS:
        assert slh_dsa.verify(other, key, message, signature) == (other == algorithm)


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_every_byte_of_the_root_is_compared(monkeypatch: pytest.MonkeyPatch, algorithm: str) -> None:
    """The key is part of the message hash too, which would hide a comparison that stops early. So that hash stays as it was."""
    key, message, signature = _known(algorithm)
    real = slh_dsa._message_digest
    monkeypatch.setattr(slh_dsa, "_message_digest", lambda sha2, r, _, *rest: real(sha2, r, key, *rest))
    assert slh_dsa.verify(algorithm, key, message, signature)
    assert not any(slh_dsa.verify(algorithm, _flip(key, position), message, signature) for position in range(32, 64))


def test_the_context_is_part_of_what_is_signed() -> None:
    key, message, signature = _known(ALGORITHMS[0])
    assert slh_dsa.verify_internal(ALGORITHMS[0], key, b"\0\0" + message, signature)
    for other in (message, b"\0\1x" + message, b"\1\0" + message):
        assert not slh_dsa.verify_internal(ALGORITHMS[0], key, other, signature)


@pytest.mark.parametrize("algorithm", ALGORITHMS)
def test_a_bundle_is_verified_without_any_other_program(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, algorithm: str
) -> None:
    """Until Dec 22, 2026 the verdict was the exit code of whatever a fixed path led to."""
    known = FIXTURE["signatures"][algorithm]
    (tmp_path / "slh.pem").write_text(known["public_key"])
    signature = {"sig_b64": known["sig_b64"]}

    def attach(envelope: dict[str, Any]) -> None:
        assert envelope["manifest_sha256"] == FIXTURE["manifest_sha256"], "the stored signatures are of another bundle"
        envelope["signatures"].append({"alg": algorithm, "key_id": known["key_id"], **signature})

    def verify(name: str) -> tuple[int, dict[str, Any]]:
        bundle, ed25519 = _build_signed_bundle(tmp_path / name, envelope_mutator=attach)
        return _invoke(
            capsys, "bundle", str(bundle), "--pubkey", str(ed25519), "--slh-dsa-pubkey", str(tmp_path / "slh.pem"), "--require-slh-dsa", "--strict"
        )

    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: pytest.fail("a program was started"))
    code, report = verify("valid")
    assert (code, report["suites_verified"]) == (0, ["ed25519", algorithm])
    raw = base64.b64decode(known["sig_b64"])
    for name, changed in (("zeros", bytes(len(raw))), ("one bit", _flip(raw, len(raw) // 2))):
        signature["sig_b64"] = base64.b64encode(changed).decode("ascii")
        code, report = verify(name)
        assert (code, report["error"]) == (3, "SLH_DSA_SIGNATURE_INVALID")
