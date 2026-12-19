"""Write a signed batch of N certificates to a JSON file for cross-language checks.
Usage: python tools/make_bench_batch.py 10000 ../verifier/tests/fixtures/batch10k.json"""
import json, pathlib, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import datetime as dt
from certproof import canon, manifest as mf, merkle, payload, sign

n = int(sys.argv[1]); out = pathlib.Path(sys.argv[2])
sk, pub = sign.keypair_from_seed(bytes(range(32)))
first = ["Aarthi", "Mohammed", "Karthik", "Divya", "Surya", "Meenakshi", "Rahul", "Nandhini", "Harini", "Vignesh"]
last = ["Venkataraman", "Irfan S", "Subramanian", "Raghavan", "Prakash", "Sundaram", "Nair", "Krishnan", "Iyer", "Pillai"]
cs = [canon.encode(canon.make_cert(1, 9, f"{first[i % 10]} {last[(i // 10) % 10]}", f"KV22CS{i:05d}", 1, 1, 2026)) for i in range(n)]
lv = merkle.build([merkle.leaf_hash(c) for c in cs])
items = [payload.encode(c, sign.sign_cert(sk, c), i, merkle.prove(lv, i)).hex() for i, c in enumerate(cs)]
ts = lambda y, m, d: int(dt.datetime(y, m, d, tzinfo=dt.timezone.utc).timestamp())
root_sk, root_pub = sign.keypair_from_seed(bytes([0xC1]) * 32)
keys_env = mf.key_manifest(root_sk, seq=1, issued_at=ts(2026, 7, 1), college="Kaveri Valley Institute of Technology", degrees={1: "Bachelor of Technology"},
                           depts={1: "Computer Science and Engineering"}, keys=[mf.key_entry(1, pub, ts(2024, 1, 1), ts(2032, 1, 1), "active")])
batch_env = mf.batch_manifest(sk, batch_id=9, leaf_count=n, root=merkle.root(lv), issued_at=ts(2026, 7, 15), key_id=1)
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps({"public_key_hex": pub.hex(), "leaf_count": n, "root": merkle.root(lv).hex(),
                           "payload_hex": items,
                           "issuer_root_pub": root_pub.hex(), "keys_env": keys_env, "batch_env": batch_env}), encoding="utf-8", newline="\n")
print(f"{n} certs, max payload {max(len(h) // 2 for h in items)} B, root {merkle.root(lv).hex()}")
