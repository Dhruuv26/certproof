"""Revocation list size at 1% and 5% revoked, five encodings.
Hash-based (key is the 16-byte leaf hash): A sorted 8-byte IDs, B Golomb-coded set, C Bloom filter.
Index-based (key is batch_id + leaf_index, which every QR already carries): D bitmap, E Rice-coded gaps.
B and C are probabilistic: a false positive marks a genuine certificate REVOKED. Target 1e-9 per lookup.
Run: python bench/revocation_sizes.py"""
import csv, hashlib, math, pathlib, random, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "issuer"))
from certproof import revocation as rv

FP_BITS = 30          # GCS: false-positive rate 2^-30 ~ 9.3e-10
BLOOM_FP = 1e-9
BATCH = 10_000        # leaves per batch
OUT = pathlib.Path(__file__).parent / "results" / "revocation_sizes.csv"


def ids8(batch, idx):  # stand-in for leaf hash prefix (uniform random 8 bytes)
    return int.from_bytes(hashlib.sha256(b"leaf%d/%d" % (batch, idx)).digest()[:8], "big")


def size_sorted(ids):  return 8 * len(ids)

def size_gcs(ids):
    n = len(ids)
    m = n << FP_BITS
    vals = sorted({i % m for i in ids})
    prev, w = 0, rv.BitWriter()
    for v in vals:
        g = v - prev
        for _ in range(g >> FP_BITS): w.bit(1)
        w.bit(0); w.bits(g & ((1 << FP_BITS) - 1), FP_BITS); prev = v
    return len(w.finish())

def size_bloom(ids):
    return math.ceil(-len(ids) * math.log(BLOOM_FP) / (math.log(2) ** 2) / 8)

def size_bitmap(by_batch, n_batches):  # one bitmap per batch that has any revocation
    return sum(math.ceil(BATCH / 8) + 2 for b in by_batch if by_batch[b])

def size_rice(by_batch):
    return len(rv.encode_body(rv.RevList(1, 1, 1, by_batch)))


rows = []
for total in (10_000, 100_000):
    nb = total // BATCH
    for pct in (1, 5):
        rnd = random.Random(total + pct)
        by_batch = {b: sorted(rnd.sample(range(BATCH), BATCH * pct // 100)) for b in range(nb)}
        ids = [ids8(b, i) for b, l in by_batch.items() for i in l]
        r = {"issued": total, "revoked_pct": pct, "revoked": len(ids),
             "A_sorted_8B": size_sorted(ids), "B_gcs_fp1e-9": size_gcs(ids),
             "C_bloom_fp1e-9": size_bloom(ids), "D_bitmap_exact": size_bitmap(by_batch, nb),
             "E_rice_index_exact": size_rice(by_batch)}
        rows.append(r)
OUT.parent.mkdir(exist_ok=True)
with open(OUT, "w", newline="", encoding="utf-8") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
hdr = list(rows[0])
print("  ".join(f"{h:>15}" for h in hdr))
for r in rows: print("  ".join(f"{r[h]:>15}" for h in hdr))
print("\nbytes per revoked cert:")
for r in rows:
    print(f"{r['issued']:>7} issued, {r['revoked_pct']}%: " + ", ".join(
        f"{k[0]}={r[k] / r['revoked']:.1f}" for k in hdr[3:]))
