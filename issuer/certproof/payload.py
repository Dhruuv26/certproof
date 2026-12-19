"""QR payload (binary, QR byte mode).

ver(1) | key_id(4) | batch_id(2) | leaf_index(2) | rest | sig(64) | depth(1) | proof(depth*16)

`rest` is the canonical certificate bytes after its first 7 bytes (ver, key_id, batch_id are
shared with the header). canonical = payload[0:7] + rest. Text form for paste: "CVP1:" + base64url.
"""
import base64
from dataclasses import dataclass

from .canon import CanonError, VER, read_uvarint
from .merkle import HLEN

PREFIX = "CVP1:"


class PayloadError(ValueError):
    pass


@dataclass(frozen=True)
class Payload:
    canonical: bytes
    signature: bytes
    leaf_index: int
    proof: list


def encode(canonical: bytes, signature: bytes, leaf_index: int, proof: list) -> bytes:
    if len(signature) != 64 or not 0 <= leaf_index < 65536 or len(proof) > 255:
        raise PayloadError("bad field")
    if any(len(p) != HLEN for p in proof):
        raise PayloadError("bad proof element")
    return (canonical[:5] + canonical[5:7] + leaf_index.to_bytes(2, "big") + canonical[7:]
            + signature + bytes([len(proof)]) + b"".join(proof))


def _rest_len(buf: bytes, start: int) -> int:
    """Length of the `rest` section starting at `start` (name, roll, degree, dept, year)."""
    pos = start
    for _ in range(2):  # name, roll
        n, pos = read_uvarint(buf, pos)
        pos += n
    return pos + 4 - start


def decode(buf: bytes) -> Payload:
    try:
        if len(buf) < 9 or buf[0] != VER:
            raise PayloadError("bad version or truncated")
        leaf_index = int.from_bytes(buf[7:9], "big")
        n = _rest_len(buf, 9)
        end_rest = 9 + n
        if len(buf) < end_rest + 65:
            raise PayloadError("truncated")
        sig = buf[end_rest:end_rest + 64]
        depth = buf[end_rest + 64]
        proof_start = end_rest + 65
        if len(buf) != proof_start + depth * HLEN:
            raise PayloadError("bad proof length")
        proof = [buf[proof_start + i * HLEN: proof_start + (i + 1) * HLEN] for i in range(depth)]
        return Payload(buf[:7] + buf[9:end_rest], sig, leaf_index, proof)
    except CanonError as e:
        raise PayloadError(str(e)) from e


def to_text(buf: bytes) -> str:
    return PREFIX + base64.urlsafe_b64encode(buf).decode().rstrip("=")


def from_text(s: str) -> bytes:
    s = "".join(s.split())
    if not s.startswith(PREFIX):
        raise PayloadError("missing CVP1: prefix")
    b = s[len(PREFIX):]
    try:
        return base64.urlsafe_b64decode(b + "=" * (-len(b) % 4))
    except ValueError as e:
        raise PayloadError("bad base64") from e
