"""Deterministic end-to-end scenario for the TS verifier: rotation, compromise, revocation, rollback."""
import datetime as dt, json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from certproof import canon, manifest as mf, merkle, payload, revocation as rv, sign

OUT = pathlib.Path(__file__).resolve().parents[2] / "spec" / "vectors" / "scenario.json"
ts = lambda y, m, d: int(dt.datetime(y, m, d, tzinfo=dt.timezone.utc).timestamp())
COLLEGE = "Kaveri Valley Institute of Technology"
DEGREES = {1: "B.Tech"}
DEPTS = {1: "Computer Science and Engineering", 2: "Electronics and Communication Engineering",
         3: "Electrical and Electronics Engineering", 4: "Mechanical Engineering", 5: "Civil Engineering"}
root_sk, root_pub = sign.keypair_from_seed(bytes([0xA1]) * 32)
other_sk, _ = sign.keypair_from_seed(bytes([0xA2]) * 32)
k1_sk, k1_pub = sign.keypair_from_seed(bytes([0xB1]) * 32)
k2_sk, k2_pub = sign.keypair_from_seed(bytes([0xB2]) * 32)
NAMES = ["Aarthi Venkataraman", "Mohammed Irfan S", "Karthik Subramanian", "Divya Raghavan",
         "Surya Prakash", "Meenakshi Sundaram"]


def batch(key_id, batch_id, sk, issued_at, n, year, prefix="KV22CS"):
    cs = [canon.encode(canon.make_cert(key_id, batch_id, NAMES[i % 6], f"{prefix}{i:04d}", 1, 1, year)) for i in range(n)]
    lv = merkle.build([merkle.leaf_hash(c) for c in cs])
    env = mf.batch_manifest(sk, batch_id=batch_id, leaf_count=n, root=merkle.root(lv), issued_at=issued_at, key_id=key_id)
    pl = [payload.encode(c, sign.sign_cert(sk, c), i, merkle.prove(lv, i)).hex() for i, c in enumerate(cs)]
    return {"env": env, "root": merkle.root(lv).hex(), "payloads": pl}

b7 = batch(1, 7, k1_sk, ts(2025, 6, 1), 6, 2025)
b8 = batch(2, 8, k2_sk, ts(2026, 7, 15), 4, 2026)
b9 = batch(1, 9, k1_sk, ts(2025, 12, 1), 2, 2026, "KV22XX")   # forged later with the stolen key, backdated

E = lambda *a, **k: mf.key_entry(*a, **k)
keys = lambda seq, entries, when: mf.key_manifest(root_sk, seq=seq, issued_at=when, college=COLLEGE,
                                                    degrees=DEGREES, depts=DEPTS, keys=entries)
k1_active = E(1, k1_pub, ts(2024, 1, 1), ts(2030, 1, 1), "active")
k1_retired = E(1, k1_pub, ts(2024, 1, 1), ts(2026, 6, 30), "retired")
k2_active = E(2, k2_pub, ts(2026, 7, 1), ts(2032, 1, 1), "active")
k1_comp = E(1, k1_pub, ts(2024, 1, 1), ts(2026, 6, 30), "compromised", [(7, bytes.fromhex(b7["root"]))])

keys_v1 = keys(1, [k1_active], ts(2025, 1, 1))
keys_v2 = keys(2, [k1_retired, k2_active], ts(2026, 7, 1))
keys_v3 = keys(3, [k1_comp, k2_active], ts(2026, 11, 1))
keys_forged = mf.key_manifest(other_sk, seq=9, issued_at=ts(2026, 11, 2), college=COLLEGE,
                              degrees=DEGREES, depts=DEPTS, keys=[k1_active])

rev1 = rv.sign_revlist(k2_sk, rv.RevList(2, 1, ts(2026, 9, 1), {7: [3], 8: [1]}))
rev2 = rv.sign_revlist(k2_sk, rv.RevList(2, 2, ts(2026, 11, 14), {7: [3, 5], 8: [1]}))
rev1_alt = rv.sign_revlist(k2_sk, rv.RevList(2, 1, ts(2026, 9, 1), {7: [0], 8: [2]}))   # same seq, different content
rev_by_compromised = rv.sign_revlist(k1_sk, rv.RevList(1, 3, ts(2026, 12, 1), {7: [0]}))

# genuine key-1 batch issued AFTER key 1 retired (2026-06-30): must be refused on date alone
b10 = {"env": mf.batch_manifest(k1_sk, batch_id=10, leaf_count=3, root=bytes([7]) * 16, issued_at=ts(2026, 8, 1), key_id=1)}
# a second, different root for the already-published batch 7, signed by the real key 1
b7_alt = {"env": mf.batch_manifest(k1_sk, batch_id=7, leaf_count=6, root=bytes([9]) * 16, issued_at=ts(2025, 6, 2), key_id=1)}

out = {"root_pub": root_pub.hex(), "keys": {"v1": keys_v1, "v2": keys_v2, "v3": keys_v3, "forged": keys_forged},
       "batches": {"b7": b7, "b8": b8, "b9": b9, "b10": b10, "b7_alt": b7_alt},
       "revlists": {"r1": rev1.hex(), "r2": rev2.hex(), "by_compromised": rev_by_compromised.hex(), "r1_alt": rev1_alt.hex()},
       "times": {"b7": ts(2025, 6, 1), "b8": ts(2026, 7, 15), "r1": ts(2026, 9, 1), "r2": ts(2026, 11, 14)}}
OUT.write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8", newline="\n")
print("wrote", OUT.name, OUT.stat().st_size, "bytes")
