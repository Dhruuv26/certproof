"""Week 1 checkpoint: 1,000-cert batch, every proof verifies, any flipped bit fails."""
import random
from certproof import canon, merkle, sign

N = 1000
rng = random.Random(1)
sk, PUB = sign.keypair_from_seed(bytes(range(32)))
FIRST = ["Aarthi", "Mohammed", "Karthik", "Divya", "Surya", "Meenakshi", "Rahul", "Nandhini"]
LAST = ["Venkataraman", "Irfan S", "Subramanian", "Raghavan", "Prakash", "Sundaram", "Nair", "K"]

def build():
    certs = [canon.make_cert(1, 7, f"{FIRST[i % 8]} {LAST[(i // 8) % 8]}", f"KV22CS{i:04d}", 1, 1, 2026)
             for i in range(N)]
    bs = [canon.encode(c) for c in certs]
    sigs = [sign.sign_cert(sk, b) for b in bs]
    levels = merkle.build([merkle.leaf_hash(b) for b in bs])
    return bs, sigs, levels

BS, SIGS, LEVELS = build()
ROOT = merkle.root(LEVELS)

def check(canonical, sig, index, proof, root=ROOT, count=N):
    """Minimal reference verifier: decode -> signature -> proof -> root."""
    try:
        canon.decode(canonical)
        if not sign.verify_cert(PUB, canonical, sig):
            return False
        return merkle.root_from_proof(merkle.leaf_hash(canonical), index, count, proof) == root
    except ValueError:
        return False

def flip(b, bit):
    x = bytearray(b); x[bit // 8] ^= 1 << (bit % 8); return bytes(x)

def test_all_genuine_certs_verify():
    for i in range(N):
        assert check(BS[i], SIGS[i], i, merkle.prove(LEVELS, i))

def test_every_bit_flip_in_canonical_fails_for_sample():
    for i in rng.sample(range(N), 25):
        p = merkle.prove(LEVELS, i)
        for bit in range(len(BS[i]) * 8):
            assert not check(flip(BS[i], bit), SIGS[i], i, p), (i, bit)

def test_every_bit_flip_in_signature_and_proof_fails_for_sample():
    for i in rng.sample(range(N), 25):
        p = merkle.prove(LEVELS, i)
        for bit in range(512):
            assert not check(BS[i], flip(SIGS[i], bit), i, p), (i, "sig", bit)
        for k in range(len(p)):
            for bit in range(128):
                q = list(p); q[k] = flip(q[k], bit)
                assert not check(BS[i], SIGS[i], i, q), (i, "proof", k, bit)

def test_swapped_proofs_and_wrong_root_fail():
    for i in rng.sample(range(N), 50):
        j = (i + 1) % N
        assert not check(BS[i], SIGS[i], i, merkle.prove(LEVELS, j))
        assert not check(BS[i], SIGS[i], i, merkle.prove(LEVELS, i), root=bytes(16))
