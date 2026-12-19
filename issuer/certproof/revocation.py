"""Revocation list: exact, per-batch sets of leaf indices, Golomb-Rice coded gaps.

body = ver(1)=1 | key_id(4) | seq(4) | issued_at(4) | n_batches(uvarint)
       then per batch (batch_id strictly increasing):
       batch_id(2) | count(uvarint, >=1) | k(1) | nbytes(uvarint) | rice data
file = body || signature(64) over "CVP1/revlist" 0x00 body
Gap g = idx - prev - 1 (prev starts at -1); code = unary(g >> k) as 1s ended by 0, then k low bits.
"""
from dataclasses import dataclass

from . import sign
from .canon import CanonError, read_uvarint, uvarint


class RevocationError(ValueError):
    pass


class BitWriter:
    def __init__(self):
        self.buf, self.cur, self.n = bytearray(), 0, 0

    def bit(self, b):
        self.cur = (self.cur << 1) | b
        self.n += 1
        if self.n == 8:
            self.buf.append(self.cur); self.cur = self.n = 0

    def bits(self, v, count):
        for i in range(count - 1, -1, -1):
            self.bit((v >> i) & 1)

    def finish(self) -> bytes:
        while self.n:
            self.bit(0)
        return bytes(self.buf)


def rice_encode(indices: list, k: int) -> bytes:
    w, prev = BitWriter(), -1
    for idx in indices:
        gap = idx - prev - 1
        for _ in range(gap >> k):
            w.bit(1)
        w.bit(0)
        w.bits(gap & ((1 << k) - 1), k)
        prev = idx
    return w.finish()


def rice_decode(data: bytes, count: int, k: int) -> list:
    pos, total, out, prev = 0, len(data) * 8, [], -1

    def bit():
        nonlocal pos
        if pos >= total:
            raise RevocationError("truncated rice data")
        b = (data[pos >> 3] >> (7 - (pos & 7))) & 1
        pos += 1
        return b

    for _ in range(count):
        q = 0
        while bit():
            q += 1
            if q > 65536:
                raise RevocationError("gap too large")
        r = 0
        for _ in range(k):
            r = (r << 1) | bit()
        idx = prev + 1 + (q << k) + r
        if idx > 65535:
            raise RevocationError("index out of range")
        out.append(idx)
        prev = idx
    if total - pos >= 8 or any(bit() for _ in range(total - pos)):
        raise RevocationError("non-zero or excess padding")
    return out


def best_k(indices: list):
    best = None
    for k in range(0, 16):
        data = rice_encode(indices, k)
        if best is None or len(data) < len(best[1]):
            best = (k, data)
    return best


@dataclass(frozen=True)
class RevList:
    key_id: int
    seq: int
    issued_at: int
    by_batch: dict  # batch_id -> sorted list of leaf indices


def encode_body(rl: RevList) -> bytes:
    out = bytearray([1]) + rl.key_id.to_bytes(4, "big") + rl.seq.to_bytes(4, "big") \
        + rl.issued_at.to_bytes(4, "big")
    batches = sorted((b, sorted(set(i))) for b, i in rl.by_batch.items() if i)
    out += uvarint(len(batches))
    for batch_id, idxs in batches:
        k, data = best_k(idxs)
        out += batch_id.to_bytes(2, "big") + uvarint(len(idxs)) + bytes([k]) + uvarint(len(data)) + data
    return bytes(out)


def decode_body(body: bytes) -> RevList:
    try:
        if len(body) < 14 or body[0] != 1:
            raise RevocationError("bad version or truncated")
        key_id, seq, issued = (int.from_bytes(body[a:b], "big") for a, b in ((1, 5), (5, 9), (9, 13)))
        n, pos = read_uvarint(body, 13)
        by_batch, last = {}, -1
        for _ in range(n):
            batch_id = int.from_bytes(body[pos:pos + 2], "big")
            if len(body) < pos + 2 or batch_id <= last:
                raise RevocationError("batch ids must be increasing")
            last = batch_id
            count, pos = read_uvarint(body, pos + 2)
            if count < 1 or pos >= len(body):
                raise RevocationError("bad count")
            k = body[pos]
            if k > 15:
                raise RevocationError("bad k")
            nbytes, pos = read_uvarint(body, pos + 1)
            data = body[pos:pos + nbytes]
            if len(data) != nbytes:
                raise RevocationError("truncated")
            pos += nbytes
            by_batch[batch_id] = rice_decode(data, count, k)
        if pos != len(body):
            raise RevocationError("trailing bytes")
        return RevList(key_id, seq, issued, by_batch)
    except CanonError as e:
        raise RevocationError(str(e)) from e


def sign_revlist(sk, rl: RevList) -> bytes:
    body = encode_body(rl)
    return body + sign.sign_body(sk, sign.D_REVLIST, body)


def open_revlist(pub: bytes, blob: bytes) -> RevList:
    if len(blob) < 78 or not sign.verify_body(pub, sign.D_REVLIST, blob[:-64], blob[-64:]):
        raise RevocationError("bad signature")
    return decode_body(blob[:-64])
