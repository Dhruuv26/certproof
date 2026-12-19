import pytest
from certproof import sign as s

SEED = bytes(range(32))

def test_sign_verify_and_domain_separation():
    sk, pub = s.keypair_from_seed(SEED)
    body = b"x" * 40
    sig = s.sign_body(sk, s.D_BATCH, body)
    assert s.verify_body(pub, s.D_BATCH, body, sig)
    assert not s.verify_body(pub, s.D_REVLIST, body, sig)      # manifest sig not valid as revlist
    assert not s.verify_cert(pub, body, sig)                   # nor as a cert signature

def test_cert_sig_flips():
    sk, pub = s.keypair_from_seed(SEED)
    canon = b"\x01certificate-bytes"
    sig = s.sign_cert(sk, canon)
    assert s.verify_cert(pub, canon, sig)
    for i in range(len(canon)):
        bad = bytearray(canon); bad[i] ^= 1
        assert not s.verify_cert(pub, bytes(bad), sig)
    for i in range(64):
        bad = bytearray(sig); bad[i] ^= 1
        assert not s.verify_cert(pub, canon, bytes(bad))

def test_wrong_key_and_lengths():
    sk, pub = s.keypair_from_seed(SEED)
    _, pub2 = s.keypair_from_seed(bytes([9]) * 32)
    sig = s.sign_cert(sk, b"abc")
    assert not s.verify_cert(pub2, b"abc", sig)
    assert not s.verify_cert(pub[:31], b"abc", sig)
    assert not s.verify_cert(pub, b"abc", sig[:63])
    assert not s.verify_cert(b"\x00" * 32, b"abc", sig)

def test_malleated_s_rejected():
    sk, pub = s.keypair_from_seed(SEED)
    sig = s.sign_cert(sk, b"abc")
    S = int.from_bytes(sig[32:], "little")
    mall = sig[:32] + ((S + s.L) % 2**256).to_bytes(32, "little")
    assert S + s.L < 2**256
    assert not s.verify_cert(pub, b"abc", mall)

def test_deterministic():
    sk, _ = s.keypair_from_seed(SEED)
    assert s.sign_cert(sk, b"abc") == s.sign_cert(sk, b"abc")
