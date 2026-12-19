"""QR payload size and QR version against batch size, with a 32-byte-hash ablation.
Payload = 9 (header) + rest-of-certificate + 64 (signature) + 1 (depth) + depth * hash_len.
Worst case over every leaf index of a batch of that size. QR version comes from segno for a payload of that length (version depends only on length, mode and ECC)."""
import csv, os, pathlib, random, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "issuer"))
import segno
from certproof import canon, merkle, payload

OUT = pathlib.Path(__file__).parent / "results" / "size_vs_batch.csv"
SIZES = [1, 10, 100, 500, 1000, 2500, 5000, 10000, 20000, 40000, 65536]
NAMES = {"typical (19-char name)": "Aarthi Venkataraman", "long (60-char name)": "Venkata Subramanya Lakshmi Narasimha Rajagopalan Parthasarathy"[:60].strip()}

def base_len(name):               # bytes of everything except the proof hashes
    c = canon.encode(canon.make_cert(1, 1, name, "KV22CS0417", 1, 1, 2026))
    return 9 + (len(c) - 7) + 64 + 1

def max_depth(n):                 # worst case over all leaf indices
    return max(merkle.proof_length(i, n) for i in range(n)) if n <= 70000 else None

def qr_version(length, ecc):
    return segno.make(random.Random(length).randbytes(length), mode="byte", error=ecc.lower(), micro=False, boost_error=False, encoding=None).version

rows = []
for n in SIZES:
    d = max_depth(n)
    for label, name in NAMES.items():
        b = base_len(name)
        for hl in (16, 32):
            size = b + d * hl
            r = {"batch_size": n, "max_proof_depth": d, "name": label, "hash_bytes": hl, "payload_bytes": size, "under_600": size < 600}
            for ecc in "LMQ":
                v = qr_version(size, ecc); r[f"qr_version_{ecc}"] = v; r[f"qr_modules_{ecc}"] = 17 + 4 * v
            rows.append(r)
with open(OUT, "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)

# measured check against a real signed 10,000-certificate batch (if the fixture exists)
import json
fx = pathlib.Path(__file__).resolve().parents[1] / "verifier" / "tests" / "fixtures" / "batch10k.json"
if fx.exists():
    sizes = [len(h) // 2 for h in json.loads(fx.read_text(encoding="utf-8"))["payload_hex"]]
    print(f"measured on a real 10,000-certificate batch: min {min(sizes)} B, max {max(sizes)} B")
print(f"{'batch':>6} {'depth':>5}  16-byte hashes: typ/long (QR v @M)   32-byte hashes: typ/long (QR v @M)")
for n in SIZES:
    g = {(r['name'][:3], r['hash_bytes']): r for r in rows if r["batch_size"] == n}
    t16, l16, t32, l32 = g[("typ", 16)], g[("lon", 16)], g[("typ", 32)], g[("lon", 32)]
    print(f"{n:>6} {t16['max_proof_depth']:>5}  {t16['payload_bytes']:>4}/{l16['payload_bytes']:<4} (v{t16['qr_version_M']:>2}/{l16['qr_version_M']:>2})            {t32['payload_bytes']:>4}/{l32['payload_bytes']:<4} (v{t32['qr_version_M']:>2}/{l32['qr_version_M']:>2})")
