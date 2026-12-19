"""Ed25519 signing with per-role domain separation and pinned strictness.

cert message     = "CVP1/cert"     || 0x00 || SHA256(canonical)
keys message     = "CVP1/keys"     || 0x00 || body   (signed by root key)
batch message    = "CVP1/batch"    || 0x00 || body   (signed by a signing key)
revlist message  = "CVP1/revlist"  || 0x00 || body
"""
import hashlib

from nacl.exceptions import CryptoError
from nacl.signing import SigningKey, VerifyKey

# Ed25519 group order. Signatures with S >= L are malleable; we reject them
# explicitly so behaviour does not depend on the library version.
L = 2**252 + 27742317777372353535851937790883648493

D_CERT = b"CVP1/cert"
D_KEYS = b"CVP1/keys"
D_BATCH = b"CVP1/batch"
D_REVLIST = b"CVP1/revlist"


def keypair_from_seed(seed: bytes):
    sk = SigningKey(seed)
    return sk, bytes(sk.verify_key)


def cert_message(canonical: bytes) -> bytes:
    return D_CERT + b"\x00" + hashlib.sha256(canonical).digest()


def body_message(domain: bytes, body: bytes) -> bytes:
    return domain + b"\x00" + body


def _sign(sk: SigningKey, msg: bytes) -> bytes:
    return sk.sign(msg).signature


def _verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pub) != 32 or len(sig) != 64:
        return False
    if int.from_bytes(sig[32:], "little") >= L:
        return False
    try:
        VerifyKey(pub).verify(msg, sig)
        return True
    except (CryptoError, ValueError):
        return False


def sign_cert(sk, canonical): return _sign(sk, cert_message(canonical))
def verify_cert(pub, canonical, sig): return _verify(pub, cert_message(canonical), sig)
def sign_body(sk, domain, body): return _sign(sk, body_message(domain, body))
def verify_body(pub, domain, body, sig): return _verify(pub, body_message(domain, body), sig)
