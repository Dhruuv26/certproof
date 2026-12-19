"""Regenerate spec/vectors/*.json. Run only when the format intentionally changes;
tests/test_vectors.py fails if the committed files differ from current code."""
import json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from certproof import canon, merkle, payload, sign

OUT = pathlib.Path(__file__).resolve().parents[2] / "spec" / "vectors"
SEED = bytes(range(32))


def canon_vectors():
    valid_in = [
        dict(key_id=1, batch_id=7, name="Aarthi Venkataraman", roll="KV22CS0417", degree=1, dept=1, year=2026),
        dict(key_id=1, batch_id=7, name="  Mohammed \u00a0 Irfan S ", roll="kv22ec0032", degree=1, dept=2, year=2026),
        dict(key_id=2, batch_id=8, name="Jose\u0301 D'Souza", roll="KV21ME0108", degree=1, dept=4, year=2025),
        dict(key_id=2, batch_id=8, name="அருண் குமார்", roll="KV22CE0005", degree=1, dept=5, year=2026),
    ]
    valid = []
    for d in valid_in:
        c = canon.make_cert(**d)
        valid.append({"input": d, "normalized": {"name": c.name, "roll": c.roll},
                      "canonical_hex": canon.encode(c).hex()})
    bad_inputs = [
        dict(key_id=1, batch_id=7, name="", roll="KV22CS0001", degree=1, dept=1, year=2026),
        dict(key_id=1, batch_id=7, name="A\u200bB", roll="KV22CS0001", degree=1, dept=1, year=2026),
        dict(key_id=1, batch_id=7, name="D\u2019Souza", roll="KV22CS0001", degree=1, dept=1, year=2026),
        dict(key_id=1, batch_id=7, name="Asha", roll="KV22CS00\u00df1", degree=1, dept=1, year=2026),
        dict(key_id=1, batch_id=7, name="Asha", roll="KV22CS0001", degree=1, dept=1, year=1999),
    ]
    good = canon.encode(canon.make_cert(**valid_in[0]))
    nfd = "Jose\u0301".encode()
    nfd_raw = (b"\x01" + (1).to_bytes(4, "big") + (7).to_bytes(2, "big") + canon.uvarint(len(nfd)) + nfd
               + canon.uvarint(10) + b"KV22CS0001" + bytes([1, 1]) + (2026).to_bytes(2, "big"))
    bad_bytes = {
        "truncated": good[:-1].hex(),
        "trailing_byte": (good + b"\x00").hex(),
        "wrong_version": (b"\x02" + good[1:]).hex(),
        "nonminimal_varint": (good[:7] + bytes([0x80 | good[7], 0x00]) + good[8:]).hex(),
        "nfd_name": nfd_raw.hex(),
    }
    return {"valid": valid, "invalid_inputs": bad_inputs, "invalid_canonical_bytes": bad_bytes}


def merkle_vectors():
    out = []
    for n in [1, 2, 3, 5, 7, 8, 13]:
        ls = [merkle.leaf_hash(b"vector-leaf-%d" % i) for i in range(n)]
        lv = merkle.build(ls)
        out.append({
            "leaf_count": n,
            "leaf_preimages_hex": [(b"vector-leaf-%d" % i).hex() for i in range(n)],
            "root": merkle.root(lv).hex(),
            "proofs": [{"index": i, "proof": [h.hex() for h in merkle.prove(lv, i)]} for i in range(n)],
        })
    return {"hash_len": merkle.HLEN, "trees": out}


def sign_vectors():
    sk, pub = sign.keypair_from_seed(SEED)
    canonical = canon.encode(canon.make_cert(1, 7, "Aarthi Venkataraman", "KV22CS0417", 1, 1, 2026))
    sig = sign.sign_cert(sk, canonical)
    S = int.from_bytes(sig[32:], "little")
    mall = sig[:32] + ((S + sign.L) % 2**256).to_bytes(32, "little")
    body = b"manifest-body-example"
    flipped = bytearray(canonical); flipped[10] ^= 1
    return {
        "seed_hex": SEED.hex(), "public_key_hex": pub.hex(),
        "cert": {"canonical_hex": canonical.hex(), "signature_hex": sig.hex(),
                 "expect_valid": True},
        "cert_negative": [
            {"why": "canonical byte flipped", "canonical_hex": bytes(flipped).hex(), "signature_hex": sig.hex()},
            {"why": "malleated S (S+L)", "canonical_hex": canonical.hex(), "signature_hex": mall.hex()},
            {"why": "signature truncated", "canonical_hex": canonical.hex(), "signature_hex": sig[:63].hex()},
        ],
        "batch": {"body_hex": body.hex(), "signature_hex": sign.sign_body(sk, sign.D_BATCH, body).hex()},
        "keys": {"body_hex": body.hex(), "signature_hex": sign.sign_body(sk, sign.D_KEYS, body).hex()},
        "revlist": {"body_hex": body.hex(), "signature_hex": sign.sign_body(sk, sign.D_REVLIST, body).hex()},
        "domains": {"cert": sign.D_CERT.decode(), "keys": sign.D_KEYS.decode(), "batch": sign.D_BATCH.decode(), "revlist": sign.D_REVLIST.decode()},
    }


def payload_vectors():
    sk, pub = sign.keypair_from_seed(SEED)
    names = ["Aarthi Venkataraman", "Mohammed Irfan S", "Karthik Subramanian", "Divya Raghavan", "Surya Prakash"]
    cs = [canon.encode(canon.make_cert(1, 7, names[i % 5], f"KV22CS{i:04d}", 1, 1, 2026)) for i in range(13)]
    lv = merkle.build([merkle.leaf_hash(c) for c in cs])
    items = []
    for i in (0, 4, 12):
        sig = sign.sign_cert(sk, cs[i])
        raw = payload.encode(cs[i], sig, i, merkle.prove(lv, i))
        items.append({"index": i, "payload_hex": raw.hex(), "text": payload.to_text(raw),
                      "canonical_hex": cs[i].hex(), "signature_hex": sig.hex()})
    good = bytes.fromhex(items[1]["payload_hex"])
    return {"public_key_hex": pub.hex(), "leaf_count": 13, "root": merkle.root(lv).hex(), "items": items,
            "invalid_payload_hex": {"truncated": good[:-1].hex(), "trailing_byte": (good + b"\x00").hex(),
                                    "empty": ""}}


def all_vectors():
    return {"canon.json": canon_vectors(), "merkle.json": merkle_vectors(), "sign.json": sign_vectors(),
            "payload.json": payload_vectors()}


if __name__ == "__main__":
    for name, data in all_vectors().items():
        (OUT / name).write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
        print("wrote", name)
