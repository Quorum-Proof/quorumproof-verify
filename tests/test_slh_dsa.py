"""SLH-DSA verification in plain Python, against signatures that OpenSSL 4.1.1 made.

A signature is up to 50 KB, so the fixture keeps the SHA-256 of what OpenSSL wrote, and `_sign`
makes the same bytes again from the same key. For each parameter set this is how it was made:

    openssl genpkey -algorithm SLH-DSA-SHA2-256S -pkeyopt hexseed:SEED -out key.pem
    openssl pkeyutl -sign -inkey key.pem -rawin -in message -out signature -pkeyopt deterministic:1

SEED is `_seed(algorithm)` in hex, and the message is the one that `_known` builds. It belongs to the
bundle that `_build_signed_bundle` makes by default, so the signatures also go through the command
line as a whole.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import subprocess
from functools import cache
from pathlib import Path
from typing import Any

import pytest
from quorumproof_verify import crypto, slh_dsa
from test_verifier_parity_regressions import _build_signed_bundle, _canonical_json, _invoke

FIXTURE = json.loads((Path(__file__).parent / "fixtures/slh_dsa_openssl.json").read_text(encoding="utf-8"))
ALGORITHMS = sorted(FIXTURE["signatures"])


WOTS_PRF, FORS_PRF = 5, 6  # address types that only a signer needs, section 4.2


def _seed(algorithm: str) -> bytes:
    """A key for these tests only: SK.seed, SK.prf and PK.seed."""
    return hashlib.shake_256(b"quorumproof-verify test key " + algorithm.encode("ascii")).digest(96)


def _sign(algorithm: str, seed: bytes, message: bytes) -> tuple[bytes, bytes]:
    """slh_keygen_internal and slh_sign (Algorithms 18 and 22) without extra randomness: public key and signature.

    It is slow and leaks its key through its timing, so it belongs to the tests.
    """
    p, height = slh_dsa.PARAMETERS[algorithm], slh_dsa.PARAMETERS[algorithm].h // slh_dsa.PARAMETERS[algorithm].d
    secret, prf, public_seed = seed[:32], seed[32:64], seed[64:]
    hash_one, hash_many = slh_dsa._hashes(p.sha2, public_seed)

    def climb(address: tuple[int, int, int, int], nodes: list[bytes], index: int, first: int = 0) -> tuple[list[bytes], bytes]:
        """The path beside one leaf, and the root of the tree."""
        path = []
        while len(nodes) > 1:
            path.append(nodes[index >> len(path) ^ 1])
            level = len(path)
            nodes = [hash_many((*address, level, (first >> level) + n), nodes[2 * n] + nodes[2 * n + 1]) for n in range(len(nodes) // 2)]
        return path, nodes[0]

    def chains(layer: int, tree: int, pair: int, steps: list[int]) -> list[bytes]:
        values = []
        for chain, count in enumerate(steps):
            value = hash_one((layer, tree, WOTS_PRF, pair, chain, 0), secret)
            for step in range(count):
                value = hash_one((layer, tree, slh_dsa.WOTS_HASH, pair, chain, step), value)
            values.append(value)
        return values

    def hypertree_layer(layer: int, tree: int, pair: int) -> tuple[list[bytes], bytes]:
        ends = [b"".join(chains(layer, tree, n, [slh_dsa.W - 1] * slh_dsa.LEN)) for n in range(1 << height)]
        leaves = [hash_many((layer, tree, slh_dsa.WOTS_PK, n, 0, 0), data) for n, data in enumerate(ends)]
        return climb((layer, tree, slh_dsa.TREE, 0), leaves, pair)

    public_key = public_seed + hypertree_layer(p.d - 1, 0, 0)[1]
    framed = b"\0\0" + message
    r = hmac.digest(prf, public_seed + framed, "sha512")[:32] if p.sha2 else hashlib.shake_256(prf + public_seed + framed).digest(32)
    cuts = [(p.k * p.a + 7) // 8, (p.h - height + 7) // 8, (height + 7) // 8]
    digest = slh_dsa._message_digest(p.sha2, r, public_key, framed, sum(cuts))
    tree = int.from_bytes(digest[cuts[0] : cuts[0] + cuts[1]], "big") % (1 << (p.h - height))
    pair = int.from_bytes(digest[cuts[0] + cuts[1] :], "big") % (1 << height)

    parts, roots = [r], []
    for i, leaf in enumerate(slh_dsa._digits(digest[: cuts[0]], p.a, p.k)):
        first = i << p.a
        secrets = [hash_one((0, tree, FORS_PRF, pair, 0, first + n), secret) for n in range(1 << p.a)]
        leaves = [hash_one((0, tree, slh_dsa.FORS_TREE, pair, 0, first + n), value) for n, value in enumerate(secrets)]
        path, root = climb((0, tree, slh_dsa.FORS_TREE, pair), leaves, leaf, first)
        parts += [secrets[leaf], *path]
        roots.append(root)
    node = hash_many((0, tree, slh_dsa.FORS_ROOTS, pair, 0, 0), b"".join(roots))
    for layer in range(p.d):
        steps = slh_dsa._digits(node, 4, 64)
        steps += slh_dsa._digits((sum(slh_dsa.W - 1 - step for step in steps) << 4).to_bytes(2, "big"), 4, 3)
        parts += chains(layer, tree, pair, steps)
        path, node = hypertree_layer(layer, tree, pair)
        parts += path
        tree, pair = tree >> height, tree % (1 << height)
    return public_key, b"".join(parts)


@cache
def _known(algorithm: str) -> tuple[bytes, bytes, bytes]:
    """Public key, signed message and signature, the last one byte for byte as OpenSSL wrote it."""
    known = FIXTURE["signatures"][algorithm]
    message = b"QUORUMPROOF-MANIFEST-V2\x00" + _canonical_json(
        {
            "alg": algorithm,
            "key_id": known["key_id"],
            "manifest_sha256": FIXTURE["manifest_sha256"],
            "purpose": "quorumproof.manifest.v2",
            "schema": "quorumproof.sig-envelope/2",
        }
    )
    public_key, signature = _sign(algorithm, _seed(algorithm), message)
    assert public_key == base64.b64decode(known["public_key"].split("-----")[2])[18:]
    assert hashlib.sha256(signature).hexdigest() == known["signature_sha256"]
    return public_key, message, signature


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
    known, raw = FIXTURE["signatures"][algorithm], _known(algorithm)[2]
    (tmp_path / "slh.pem").write_text(known["public_key"])
    signature = {"sig_b64": base64.b64encode(raw).decode("ascii")}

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
    for name, changed in (("zeros", bytes(len(raw))), ("one bit", _flip(raw, len(raw) // 2))):
        signature["sig_b64"] = base64.b64encode(changed).decode("ascii")
        code, report = verify(name)
        assert (code, report["error"]) == (3, "SLH_DSA_SIGNATURE_INVALID")
