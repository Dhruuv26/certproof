import pytest
from certproof.canon import (CanonError, Cert, decode, encode, make_cert,
                             normalize_name, normalize_roll, uvarint)

def mk(**kw):
    d = dict(key_id=1, batch_id=7, name="Aarthi Venkataraman", roll="KV22CS0417",
             degree=1, dept=1, year=2026)
    d.update(kw)
    return make_cert(**d)

def test_roundtrip():
    c = mk()
    assert decode(encode(c)) == c

def test_known_layout():
    b = encode(mk(name="Asha K", roll="KV22CS0001"))
    assert b[:7].hex() == "01" "00000001" "0007"
    assert b[7] == 6 and b[8:14] == b"Asha K"
    assert b[-4:].hex() == "0101" "07ea"

def test_name_whitespace_and_nfc():
    assert normalize_name("  Karthik \u00a0 Subramanian\t") == "Karthik Subramanian"
    assert normalize_name("Jose\u0301") == "Jos\u00e9"          # e + combining acute -> NFC
    assert encode(mk(name="Jose\u0301")) == encode(mk(name="Jos\u00e9"))

def test_tamil_name_allowed():
    assert decode(encode(mk(name="அருண் குமார்"))).name == "அருண் குமார்"

@pytest.mark.parametrize("bad", ["", "   ", "A\u200bB", "Ann<script>", "Ann1", "D\u2019Souza", "A\x00B", "x" * 121])
def test_bad_names(bad):
    with pytest.raises(CanonError):
        normalize_name(bad)

def test_ascii_punct_names_ok():
    assert normalize_name("D'Souza") == "D'Souza"
    assert normalize_name("Mary-Jane K.") == "Mary-Jane K."

def test_roll_rules():
    assert normalize_roll(" kv22cs0417 ") == "KV22CS0417"
    for bad in ["KV2", "KV22 CS0417", "KV22CS0417\u00df", "K\u0430V22CS0417", "A" * 17]:
        with pytest.raises(CanonError):
            normalize_roll(bad)

def test_encode_rejects_noncanonical_fields():
    with pytest.raises(CanonError):
        encode(Cert(1, 7, " Asha", "KV22CS0001", 1, 1, 2026))
    with pytest.raises(CanonError):
        encode(Cert(1, 7, "Asha", "kv22cs0001", 1, 1, 2026))

@pytest.mark.parametrize("field,val", [("key_id", 2**32), ("batch_id", 65536), ("degree", 256),
                                       ("dept", -1), ("year", 1999), ("year", 2101)])
def test_range_checks(field, val):
    d = dict(key_id=1, batch_id=7, name="Asha", roll="KV22CS0001", degree=1, dept=1, year=2026)
    d[field] = val
    with pytest.raises(CanonError):
        encode(Cert(**d))

def test_decode_rejects_malformed():
    good = encode(mk())
    assert decode(good)
    for bad in [b"", good[:-1], good + b"\x00", b"\x02" + good[1:], good[:7]]:
        with pytest.raises(CanonError):
            decode(bad)

def test_decode_rejects_nonminimal_varint():
    c = mk(name="Asha", roll="KV22CS0001")
    good = encode(c)
    # re-encode name length 4 as two bytes 0x84 0x00
    bad = good[:7] + b"\x84\x00" + good[8:]
    with pytest.raises(CanonError):
        decode(bad)

def test_decode_rejects_invalid_utf8_and_noncanonical_unicode():
    good = encode(mk(name="Asha", roll="KV22CS0001"))
    with pytest.raises(CanonError):
        decode(good[:8] + b"\xff\xfe" + good[10:])
    # name in NFD form must not decode even if signed bytes contained it
    nfd = "Jose\u0301".encode()
    raw = (b"\x01" + (1).to_bytes(4, "big") + (7).to_bytes(2, "big") + uvarint(len(nfd)) + nfd
           + uvarint(10) + b"KV22CS0001" + bytes([1, 1]) + (2026).to_bytes(2, "big"))
    with pytest.raises(CanonError):
        decode(raw)

def test_key_and_batch_are_in_the_bytes():
    assert encode(mk(key_id=1)) != encode(mk(key_id=2))
    assert encode(mk(batch_id=7)) != encode(mk(batch_id=8))
