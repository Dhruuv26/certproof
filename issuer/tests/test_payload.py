import pytest
from certproof import canon, merkle, payload, sign

sk, PUB = sign.keypair_from_seed(bytes(range(32)))

def make(n=50, i=17, name="Aarthi Venkataraman"):
    cs = [canon.encode(canon.make_cert(1, 7, name if k == i else f"Student {chr(65 + k % 26)}", f"KV22CS{k:04d}", 1, 1, 2026)) for k in range(n)]
    lv = merkle.build([merkle.leaf_hash(c) for c in cs])
    return cs[i], sign.sign_cert(sk, cs[i]), i, merkle.prove(lv, i)

def test_roundtrip():
    c, s, i, p = make()
    pl = payload.decode(payload.encode(c, s, i, p))
    assert (pl.canonical, pl.signature, pl.leaf_index, pl.proof) == (c, s, i, p)

def test_empty_proof_single_leaf():
    c = canon.encode(canon.make_cert(1, 7, "Asha K", "KV22CS0001", 1, 1, 2026))
    pl = payload.decode(payload.encode(c, bytes(64), 0, []))
    assert pl.proof == [] and pl.canonical == c

def test_text_form_roundtrip():
    b = payload.encode(*make())
    assert payload.from_text(payload.to_text(b)) == b
    assert payload.from_text("  " + payload.to_text(b)[:20] + "\n" + payload.to_text(b)[20:]) == b
    with pytest.raises(payload.PayloadError): payload.from_text("hello")

def test_every_truncation_and_extension_rejected():
    b = payload.encode(*make())
    for k in range(len(b)):
        with pytest.raises((payload.PayloadError, ValueError)):
            payload.decode(b[:k])
    with pytest.raises(payload.PayloadError): payload.decode(b + b"\x00")

def test_size_for_10000_leaves():
    n = 10000
    cs = [canon.encode(canon.make_cert(1, 7, "Aarthi Venkataraman", f"KV22CS{k:04d}", 1, 1, 2026)) for k in range(n)]
    lv = merkle.build([merkle.leaf_hash(c) for c in cs])
    sizes = [len(payload.encode(cs[i], bytes(64), i, merkle.prove(lv, i))) for i in range(0, n, 97)]
    assert max(sizes) < 600
    print("max payload bytes @10k:", max(sizes))
