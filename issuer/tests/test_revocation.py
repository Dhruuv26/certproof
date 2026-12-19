import random
import pytest
from certproof import revocation as rv, sign

sk, pub = sign.keypair_from_seed(bytes([2]) * 32)

@pytest.mark.parametrize("seed", range(20))
def test_rice_roundtrip_random(seed):
    r = random.Random(seed)
    n = r.choice([1, 2, 10, 100, 500])
    idx = sorted(r.sample(range(10000), n))
    k, data = rv.best_k(idx)
    assert rv.rice_decode(data, n, k) == idx

def test_edge_indices():
    for idx in ([0], [65535], [0, 1, 2], [0, 65535]):
        k, data = rv.best_k(idx)
        assert rv.rice_decode(data, len(idx), k) == idx

def test_revlist_sign_open_roundtrip():
    rl = rv.RevList(2, 5, 1_760_000_000, {8: [1, 7], 7: [3, 4, 900]})
    out = rv.open_revlist(pub, rv.sign_revlist(sk, rl))
    assert out == rv.RevList(2, 5, 1_760_000_000, {7: [3, 4, 900], 8: [1, 7]})

def test_signature_and_every_bitflip_in_body_caught():
    blob = rv.sign_revlist(sk, rv.RevList(2, 5, 1_760_000_000, {7: [3, 4, 900]}))
    for i in range(len(blob) * 8):
        bad = bytearray(blob); bad[i // 8] ^= 1 << (i % 8)
        with pytest.raises(rv.RevocationError): rv.open_revlist(pub, bytes(bad))
    with pytest.raises(rv.RevocationError): rv.open_revlist(pub, blob[:-1])

def test_decoder_rejects_malformed_bodies():
    good = rv.encode_body(rv.RevList(2, 5, 1, {7: [3, 4, 900]}))
    for bad in [good[:-1], good + b"\x00", b"", b"\x02" + good[1:]]:
        with pytest.raises(rv.RevocationError): rv.decode_body(bad)
    # unsorted / duplicate batch ids
    dup = bytearray(good)
    with pytest.raises(rv.RevocationError):
        rv.decode_body(rv.encode_body(rv.RevList(2, 5, 1, {7: [1]})) [:13] + b"\x02"
                       + b"\x00\x07\x01\x00\x01\x00" + b"\x00\x07\x01\x00\x01\x00")

def test_nonzero_padding_rejected():
    k, data = rv.best_k([3])
    bad = bytearray(data); bad[-1] |= 1
    if bad != data:
        with pytest.raises(rv.RevocationError): rv.rice_decode(bytes(bad), 1, k)
