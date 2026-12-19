"""Merkle tree with domain-separated, 16-byte truncated SHA-256.

leaf = H(0x00 || canonical)[:16]; node = H(0x01 || L || R)[:16].
An odd node at a level is promoted unchanged (never duplicated), so a proof
only contains siblings that exist. Direction comes from the leaf index bits;
the verifier must know leaf_count (from the signed batch manifest).
"""
import hashlib

HLEN = 16


def leaf_hash(canonical: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + canonical).digest()[:HLEN]


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()[:HLEN]


def build(leaves: list) -> list:
    """Return all levels, level 0 = leaves, last level = [root]."""
    if not leaves:
        raise ValueError("empty batch")
    levels = [list(leaves)]
    while len(levels[-1]) > 1:
        cur = levels[-1]
        nxt = [node_hash(cur[i], cur[i + 1]) for i in range(0, len(cur) - 1, 2)]
        if len(cur) % 2:
            nxt.append(cur[-1])
        levels.append(nxt)
    return levels


def root(levels: list) -> bytes:
    return levels[-1][0]


def prove(levels: list, index: int) -> list:
    if not 0 <= index < len(levels[0]):
        raise IndexError("leaf index out of range")
    proof, i = [], index
    for level in levels[:-1]:
        if i % 2 == 1:
            proof.append(level[i - 1])
        elif i + 1 < len(level):
            proof.append(level[i + 1])
        i //= 2
    return proof


def proof_length(index: int, leaf_count: int) -> int:
    k, i, n = 0, index, leaf_count
    while n > 1:
        if i % 2 == 1 or i + 1 < n:
            k += 1
        i //= 2
        n = (n + 1) // 2
    return k


def root_from_proof(leaf: bytes, index: int, leaf_count: int, proof: list) -> bytes:
    """Fold a proof to a root. Raises ValueError on any structural mismatch."""
    if not 0 <= index < leaf_count:
        raise ValueError("index out of range")
    if len(leaf) != HLEN or any(len(p) != HLEN for p in proof):
        raise ValueError("bad hash length")
    if len(proof) != proof_length(index, leaf_count):
        raise ValueError("wrong proof length")
    h, i, n, k = leaf, index, leaf_count, 0
    while n > 1:
        if i % 2 == 1:
            h = node_hash(proof[k], h)
            k += 1
        elif i + 1 < n:
            h = node_hash(h, proof[k])
            k += 1
        i //= 2
        n = (n + 1) // 2
    return h
