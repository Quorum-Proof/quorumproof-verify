"""SLH-DSA verification (FIPS 205) for the four Category-5 parameter sets.

It needs nothing but the hash functions of the standard library, so no other program has to be
found, trusted or run. Names follow the standard; "Algorithm" and "section" refer to FIPS 205.
Everything here is public, so nothing has to take constant time.
"""

from __future__ import annotations

import hashlib
import struct
from collections.abc import Callable, Sequence
from typing import NamedTuple

N = 32  # bytes of a hash, a node and a seed
W = 16  # a hash chain has W - 1 steps
LEN = 67  # chains of one WOTS+ signature: 64 for the message, 3 for its checksum

# Types of an address, section 4.2
WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS = range(5)


class Parameters(NamedTuple):
    """Table 2. All four sets have n = 32 and lg_w = 4."""

    h: int  # height of the whole hypertree
    d: int  # its layers
    a: int  # height of a FORS tree
    k: int  # FORS trees
    sha2: bool

    @property
    def signature_length(self) -> int:
        return (1 + self.k * (1 + self.a) + self.h + self.d * LEN) * N


PARAMETERS = {
    "slh-dsa-sha2-256s": Parameters(h=64, d=8, a=14, k=22, sha2=True),
    "slh-dsa-sha2-256f": Parameters(h=68, d=17, a=9, k=35, sha2=True),
    "slh-dsa-shake-256s": Parameters(h=64, d=8, a=14, k=22, sha2=False),
    "slh-dsa-shake-256f": Parameters(h=68, d=17, a=9, k=35, sha2=False),
}

# (layer, tree, type, word, word, word), data -> hash. The words are key pair, chain or height, and hash or index.
Hash = Callable[[tuple[int, int, int, int, int, int], bytes], bytes]


def _hashes(sha2: bool, seed: bytes) -> tuple[Hash, Hash]:
    """F for one value, and H and T for more than one (section 11)."""
    if not sha2:

        def shake(address: tuple[int, ...], data: bytes) -> bytes:
            return hashlib.shake_256(seed + struct.pack(">I4xQIIII", *address) + data).digest(N)

        return shake, shake

    # The seed fills the first block, and the address is compressed to 22 bytes.
    small, large = hashlib.sha256(seed.ljust(64, b"\0")), hashlib.sha512(seed.ljust(128, b"\0"))

    def sha256(address: tuple[int, ...], data: bytes) -> bytes:
        found = small.copy()
        found.update(struct.pack(">BQBIII", *address) + data)
        return found.digest()

    def sha512(address: tuple[int, ...], data: bytes) -> bytes:
        found = large.copy()
        found.update(struct.pack(">BQBIII", *address) + data)
        return found.digest()[:N]

    return sha256, sha512


def _message_digest(sha2: bool, r: bytes, public_key: bytes, message: bytes, length: int) -> bytes:
    """H_msg (section 11)."""
    if not sha2:
        return hashlib.shake_256(r + public_key + message).digest(length)
    seed = r + public_key[:N] + hashlib.sha512(r + public_key + message).digest()
    return hashlib.sha512(seed + b"\0\0\0\0").digest()[:length]  # MGF1, whose first block is enough


def _digits(data: bytes, bits: int, count: int) -> list[int]:
    """base_2b, Algorithm 4: the first `count` numbers of `bits` bits each."""
    value, length = int.from_bytes(data, "big"), 8 * len(data)
    return [value >> (length - (i + 1) * bits) & (1 << bits) - 1 for i in range(count)]


def _root(hash_many: Hash, address: tuple[int, int, int, int], leaf: bytes, index: int, path: Sequence[bytes], first: int = 0) -> bytes:
    """Climb from a leaf to the root of its tree (in Algorithms 11 and 17). `first` is the index of the tree's first leaf among all of them."""
    node, position = leaf, first + index
    for height, sibling in enumerate(path, 1):
        pair = sibling + node if position & 1 else node + sibling
        position >>= 1
        node = hash_many((*address, height, position), pair)
    return node


def _wots_key(hash_one: Hash, hash_many: Hash, layer: int, tree: int, pair: int, message: bytes, chains: Sequence[bytes]) -> bytes:
    """wots_pkFromSig, Algorithm 8: every chain is walked to its end."""
    digits = _digits(message, 4, 64)
    checksum = sum(W - 1 - digit for digit in digits) << 4
    digits += _digits(checksum.to_bytes(2, "big"), 4, 3)
    ends = []
    for chain, (start, value) in enumerate(zip(digits, chains, strict=True)):
        for step in range(start, W - 1):
            value = hash_one((layer, tree, WOTS_HASH, pair, chain, step), value)
        ends.append(value)
    return hash_many((layer, tree, WOTS_PK, pair, 0, 0), b"".join(ends))


def verify(algorithm: str, public_key: bytes, message: bytes, signature: bytes) -> bool:
    """slh_verify, Algorithm 24, for the pure version with an empty context."""
    return verify_internal(algorithm, public_key, b"\0\0" + message, signature)


def verify_internal(algorithm: str, public_key: bytes, message: bytes, signature: bytes) -> bool:
    """slh_verify_internal, Algorithm 20."""
    p = PARAMETERS[algorithm]
    if len(public_key) != 2 * N or len(signature) != p.signature_length:
        return False
    parts = [signature[i : i + N] for i in range(0, len(signature), N)]
    r, fors, hypertree = parts[0], parts[1 : 1 + p.k * (1 + p.a)], parts[1 + p.k * (1 + p.a) :]
    hash_one, hash_many = _hashes(p.sha2, public_key[:N])

    # What the message selects: a leaf in each FORS tree, and the key pair at the bottom of the hypertree
    height = p.h // p.d
    cuts = [(p.k * p.a + 7) // 8, (p.h - height + 7) // 8, (height + 7) // 8]
    digest = _message_digest(p.sha2, r, public_key, message, sum(cuts))
    leaves = _digits(digest[: cuts[0]], p.a, p.k)
    tree = int.from_bytes(digest[cuts[0] : cuts[0] + cuts[1]], "big") % (1 << (p.h - height))
    pair = int.from_bytes(digest[cuts[0] + cuts[1] :], "big") % (1 << height)

    # fors_pkFromSig, Algorithm 17
    roots = []
    for i, leaf in enumerate(leaves):
        secret, *path = fors[i * (1 + p.a) : (i + 1) * (1 + p.a)]
        first = i << p.a
        start = hash_one((0, tree, FORS_TREE, pair, 0, first + leaf), secret)
        roots.append(_root(hash_many, (0, tree, FORS_TREE, pair), start, leaf, path, first))
    node = hash_many((0, tree, FORS_ROOTS, pair, 0, 0), b"".join(roots))

    # ht_verify, Algorithm 13: each layer signs the root of the one below it
    for layer in range(p.d):
        chains = hypertree[layer * (LEN + height) :][:LEN]
        path = hypertree[layer * (LEN + height) + LEN :][:height]
        leaf_key = _wots_key(hash_one, hash_many, layer, tree, pair, node, chains)
        node = _root(hash_many, (layer, tree, TREE, 0), leaf_key, pair, path)
        tree, pair = tree >> height, tree % (1 << height)
    return node == public_key[N:]
