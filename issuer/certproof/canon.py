"""Canonical binary encoding of a certificate's signed fields.

Layout: ver(1) | key_id(4,BE) | batch_id(2,BE) | name | roll | degree(1) | dept(1) | year(2,BE)
name and roll are uvarint-length-prefixed UTF-8.
"""
import re
import unicodedata
from dataclasses import dataclass

VER = 1
MAX_NAME_BYTES = 120
ROLL_RE = re.compile(r"^[A-Z0-9]{4,16}$")
_NAME_PUNCT = set(".-'")
YEAR_MIN, YEAR_MAX = 2000, 2100


class CanonError(ValueError):
    pass


@dataclass(frozen=True)
class Cert:
    key_id: int
    batch_id: int
    name: str
    roll: str
    degree: int
    dept: int
    year: int


def normalize_name(raw: str) -> str:
    s = unicodedata.normalize("NFC", raw)
    s = " ".join(s.split())  # splits on all Unicode whitespace, incl. NBSP
    s = unicodedata.normalize("NFC", s)
    if not s:
        raise CanonError("name is empty")
    for ch in s:
        cat = unicodedata.category(ch)
        if not (cat[0] in "LM" or ch == " " or ch in _NAME_PUNCT):
            raise CanonError(f"character not allowed in name: U+{ord(ch):04X}")
    if len(s.encode("utf-8")) > MAX_NAME_BYTES:
        raise CanonError("name too long")
    return s


def normalize_roll(raw: str) -> str:
    s = raw.strip()
    if not s.isascii():  # check BEFORE upper(): 'ß'.upper() == 'SS'
        raise CanonError("roll number must be ASCII")
    s = s.upper()
    if not ROLL_RE.match(s):
        raise CanonError("roll number must be 4-16 characters, A-Z and 0-9")
    return s


def make_cert(key_id, batch_id, name, roll, degree, dept, year) -> Cert:
    """Normalizing constructor. Use this for issuer input."""
    return Cert(key_id, batch_id, normalize_name(name), normalize_roll(roll),
                degree, dept, year)


def uvarint(n: int) -> bytes:
    if n < 0:
        raise CanonError("negative varint")
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def read_uvarint(buf: bytes, pos: int):
    n = shift = 0
    while True:
        if pos >= len(buf) or shift > 28:
            raise CanonError("bad varint")
        b = buf[pos]
        pos += 1
        n |= (b & 0x7F) << shift
        if not b & 0x80:
            return n, pos
        shift += 7


def _check_range(name, v, bits):
    if not isinstance(v, int) or not 0 <= v < (1 << bits):
        raise CanonError(f"{name} out of range")


def encode(c: Cert) -> bytes:
    """Encode an already-canonical Cert. Raises if fields are not canonical."""
    _check_range("key_id", c.key_id, 32)
    _check_range("batch_id", c.batch_id, 16)
    _check_range("degree", c.degree, 8)
    _check_range("dept", c.dept, 8)
    if not YEAR_MIN <= c.year <= YEAR_MAX:
        raise CanonError("year out of range")
    if normalize_name(c.name) != c.name:
        raise CanonError("name is not in canonical form")
    if normalize_roll(c.roll) != c.roll:
        raise CanonError("roll is not in canonical form")
    name, roll = c.name.encode("utf-8"), c.roll.encode("ascii")
    return (bytes([VER]) + c.key_id.to_bytes(4, "big") + c.batch_id.to_bytes(2, "big")
            + uvarint(len(name)) + name + uvarint(len(roll)) + roll
            + bytes([c.degree, c.dept]) + c.year.to_bytes(2, "big"))


def decode(buf: bytes) -> Cert:
    """Strict decode: anything that does not re-encode to the same bytes is rejected."""
    try:
        if len(buf) < 7 or buf[0] != VER:
            raise CanonError("bad version or truncated")
        key_id = int.from_bytes(buf[1:5], "big")
        batch_id = int.from_bytes(buf[5:7], "big")
        pos = 7
        n, pos = read_uvarint(buf, pos)
        name = buf[pos:pos + n].decode("utf-8")  # raises UnicodeDecodeError (a ValueError)
        if len(buf[pos:pos + n]) != n:
            raise CanonError("truncated name")
        pos += n
        n, pos = read_uvarint(buf, pos)
        roll = buf[pos:pos + n].decode("ascii")
        if len(buf[pos:pos + n]) != n:
            raise CanonError("truncated roll")
        pos += n
        if len(buf) != pos + 4:
            raise CanonError("bad length")
        degree, dept = buf[pos], buf[pos + 1]
        year = int.from_bytes(buf[pos + 2:pos + 4], "big")
        cert = Cert(key_id, batch_id, name, roll, degree, dept, year)
        if encode(cert) != buf:
            raise CanonError("not canonical")
        return cert
    except CanonError:
        raise
    except ValueError as e:
        raise CanonError(str(e)) from e
