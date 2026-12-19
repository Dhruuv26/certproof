import pytest
from certproof import manifest as mf, sign

root_sk, root_pub = sign.keypair_from_seed(bytes([1]) * 32)
sk1, pub1 = sign.keypair_from_seed(bytes([2]) * 32)

def km(**kw):
    d = dict(seq=1, issued_at=1_750_000_000, college="Kaveri Valley Institute of Technology",
             degrees={1: "B.Tech"}, depts={1: "Computer Science and Engineering"},
             keys=[mf.key_entry(1, pub1, 1_700_000_000, 1_900_000_000, "active")])
    d.update(kw)
    return mf.key_manifest(root_sk, **d)

def test_key_manifest_roundtrip_and_wrong_domain():
    env = km()
    obj = mf.open_envelope(root_pub, sign.D_KEYS, env)
    assert obj["seq"] == 1 and obj["keys"][0]["status"] == "active"
    with pytest.raises(mf.ManifestError): mf.open_envelope(root_pub, sign.D_BATCH, env)
    with pytest.raises(mf.ManifestError): mf.open_envelope(pub1, sign.D_KEYS, env)

def test_tampered_body_rejected():
    env = km()
    env["body"] = env["body"].replace('"seq":1', '"seq":2')
    with pytest.raises(mf.ManifestError): mf.open_envelope(root_pub, sign.D_KEYS, env)

def test_batch_manifest_signed_by_signing_key_not_root():
    env = mf.batch_manifest(sk1, batch_id=7, leaf_count=13, root=bytes(16), issued_at=1_750_000_100, key_id=1)
    assert mf.open_envelope(pub1, sign.D_BATCH, env)["batch_id"] == 7
    with pytest.raises(mf.ManifestError): mf.open_envelope(root_pub, sign.D_BATCH, env)
    with pytest.raises(mf.ManifestError): mf.open_envelope(pub1, sign.D_KEYS, env)

def test_compromised_entry_carries_pins():
    e = mf.key_entry(1, pub1, 0, 10, "compromised", [(7, bytes(16))])
    assert e["pinned_roots"] == [{"batch_id": 7, "root": "00" * 16}]
