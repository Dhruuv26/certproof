"""Builds attacks/corpus.json (named attacks with hand-written expectations) and attacks/fuzz.json (mutations whose expected
result comes from the Python reference). Both languages run the same files: issuer/tests/test_attacks.py and verifier/tests/attacks.test.ts."""
import copy, datetime as dt, json, os, pathlib, random, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "issuer"))
from certproof import canon, manifest as mf, merkle, payload, revocation as rv, sign
from certproof.refverify import RefStore

HERE = pathlib.Path(os.environ.get("ATTACKS_OUT") or pathlib.Path(__file__).resolve().parent)   # ATTACKS_OUT lets scripts/reproduce.py compare without overwriting
ts = lambda y, m, d: int(dt.datetime(y, m, d, tzinfo=dt.timezone.utc).timestamp())
NAMES = ["Aarthi Venkataraman", "Mohammed Irfan S", "Karthik Subramanian", "Divya Raghavan", "Surya Prakash", "Meenakshi Sundaram"]
DEGREES, DEPTS = {1: "Bachelor of Technology"}, {1: "Computer Science and Engineering", 2: "Electronics and Communication Engineering"}

seed = lambda b: sign.keypair_from_seed(bytes([b]) * 32)
root_sk, root_pub = seed(0xA1); other_root_sk, _ = seed(0xA2)
k1_sk, k1_pub = seed(0xB1); k2_sk, k2_pub = seed(0xB2); atk_sk, atk_pub = seed(0xE1)


class Batch:
    def __init__(self, key_id, sk, batch_id, n, issued_at, year, prefix, names=NAMES):
        self.key_id, self.sk, self.batch_id, self.n = key_id, sk, batch_id, n
        self.canons = [canon.encode(canon.make_cert(key_id, batch_id, names[i % len(names)], f"{prefix}{i:04d}", 1, 1, year)) for i in range(n)]
        self.levels = merkle.build([merkle.leaf_hash(c) for c in self.canons])
        self.root = merkle.root(self.levels)
        self.sigs = [sign.sign_cert(sk, c) for c in self.canons]
        self.env = mf.batch_manifest(sk, batch_id=batch_id, leaf_count=n, root=self.root, issued_at=issued_at, key_id=key_id)

    def payload(self, i): return payload.encode(self.canons[i], self.sigs[i], i, merkle.prove(self.levels, i))
    def proof(self, i): return merkle.prove(self.levels, i)


B1 = Batch(1, k1_sk, 1, 20, ts(2025, 6, 1), 2025, "KV21CS")
B2 = Batch(2, k2_sk, 2, 20, ts(2026, 7, 15), 2026, "KV22CS")
B5 = Batch(2, k2_sk, 5, 10, ts(2026, 7, 16), 2026, "KV22EC")
B5_DRAFT = Batch(2, k2_sk, 5, 10, ts(2026, 7, 10), 2026, "KV22EC", names=["Draft Student One", "Draft Student Two", "Draft Student Three"])   # same id, never published
B9 = Batch(1, k1_sk, 9, 4, ts(2025, 12, 1), 2026, "KV21XX")                       # forged later with the stolen key 1, backdated
B7_ALT = mf.batch_manifest(k1_sk, batch_id=1, leaf_count=20, root=bytes([9]) * 16, issued_at=ts(2025, 6, 2), key_id=1)   # a second root for batch 1
B_LATE = mf.batch_manifest(k1_sk, batch_id=10, leaf_count=3, root=bytes([7]) * 16, issued_at=ts(2026, 8, 1), key_id=1)  # key 1 signs after it retired
B_WRONGKEY = mf.batch_manifest(atk_sk, batch_id=11, leaf_count=3, root=bytes([5]) * 16, issued_at=ts(2026, 8, 1), key_id=2)   # attacker claims key 2

E = mf.key_entry
def keys(seq, entries, when, college="Kaveri Valley Institute of Technology", sk=root_sk):
    return mf.key_manifest(sk, seq=seq, issued_at=when, college=college, degrees=DEGREES, depts=DEPTS, keys=entries)
k1_active = E(1, k1_pub, ts(2024, 1, 1), ts(2030, 1, 1), "active")
k1_retired = E(1, k1_pub, ts(2024, 1, 1), ts(2026, 6, 30), "retired")
k2_active = E(2, k2_pub, ts(2026, 7, 1), ts(2032, 1, 1), "active")
k1_comp = E(1, k1_pub, ts(2024, 1, 1), ts(2026, 6, 30), "compromised", [(1, B1.root)])
K = {"keys_v1": keys(1, [k1_active], ts(2025, 1, 1)), "keys_v2": keys(2, [k1_retired, k2_active], ts(2026, 7, 1)),
     "keys_v3": keys(3, [k1_comp, k2_active], ts(2026, 11, 1)), "keys_forged": keys(9, [k1_active], ts(2026, 11, 2), sk=other_root_sk),
     "keys_v2_conflict": keys(2, [k1_retired, k2_active], ts(2026, 7, 1), college="Kaveri Valley Institute (renamed)")}
tampered = copy.deepcopy(K["keys_v2"]); tampered["body"] = tampered["body"].replace('"seq":2', '"seq":9')
K["keys_v2_tampered"] = tampered

R = lambda sk, kid, seq, when, d: rv.sign_revlist(sk, rv.RevList(kid, seq, when, d))
REV = {"rev_r1": R(k2_sk, 2, 1, ts(2026, 9, 1), {1: [3]}), "rev_r2": R(k2_sk, 2, 2, ts(2026, 11, 14), {1: [3, 5], 2: [1]}),
       "rev_r1_alt": R(k2_sk, 2, 1, ts(2026, 9, 1), {1: [0], 2: [2]}), "rev_by_compromised": R(k1_sk, 1, 4, ts(2026, 12, 1), {1: [0]}),
       "rev_late_window": R(k1_sk, 1, 7, ts(2026, 9, 10), {1: [1]})}
flipped = bytearray(REV["rev_r2"]); flipped[20] ^= 1
REV["rev_r2_flipped"] = bytes(flipped); REV["rev_r2_cut"] = REV["rev_r2"][:60]

FILES = {n: {"type": "env", "data": e} for n, e in K.items()}
FILES.update({"batch_b1": {"type": "env", "data": B1.env}, "batch_b2": {"type": "env", "data": B2.env}, "batch_b5": {"type": "env", "data": B5.env},
              "batch_b9": {"type": "env", "data": B9.env}, "batch_b1_alt": {"type": "env", "data": B7_ALT}, "batch_late": {"type": "env", "data": B_LATE},
              "batch_wrongkey": {"type": "env", "data": B_WRONGKEY}, "batch_b5_draft": {"type": "env", "data": B5_DRAFT.env}})
FILES.update({n: {"type": "bin", "hex": b.hex()} for n, b in REV.items()})

def ops(*pairs): return [{"op": o, "file": f, "expect": "ok"} for o, f in pairs]
STORES = {
    "current": ops(("keys", "keys_v2"), ("batch", "batch_b1"), ("batch", "batch_b2"), ("batch", "batch_b5"), ("revlist", "rev_r2")),
    "keys_only": ops(("keys", "keys_v2")),
    "empty": [],
    "old_phone": ops(("keys", "keys_v1"), ("batch", "batch_b1")),
    "no_b2": ops(("keys", "keys_v2"), ("batch", "batch_b1")),
}

def raw(b): return bytes(b).hex()
def ex(verdict, reason=None, **kw): return {"verdict": verdict, **({"reason": reason} if reason else {}), **kw}
P = []   # payload attacks
def atk(id, title, desc, store, data, expect): P.append({"id": id, "title": title, "description": desc, "store": store, "payload_hex": raw(data), "expect": expect})

# --- controls
atk("control-valid-old-key", "Control: genuine certificate, first signing key", "A certificate signed by the retired key.", "current", B1.payload(0), ex("VALID", roll="KV21CS0000"))
atk("control-valid-new-key", "Control: genuine certificate, rotated key", "A certificate signed by the current key.", "current", B2.payload(7), ex("VALID", roll="KV22CS0007"))
atk("control-revoked", "Control: genuine but revoked", "Revoked in the current list.", "current", B1.payload(3), ex("REVOKED", roll="KV21CS0003"))

# --- 1. changed name / fields
def edit_canon(batch, i, **kw):
    c = canon.decode(batch.canons[i]); c = canon.Cert(**{**c.__dict__, **kw}); return canon.encode(c)
b = bytearray(B1.payload(4)); at = bytes(b).find(b"Surya"); b[at + 1] = ord("e")            # 'Surya' -> 'Serya': same length, still a valid name
atk("changed-name-same-length", "Changed name, same length", "One letter of the name edited directly in the QR bytes.", "current", b, ex("INVALID", "BAD_SIGNATURE"))
atk("changed-name-longer", "Changed name, different length", "Name re-encoded as a longer name; original signature and proof kept.", "current",
    payload.encode(edit_canon(B1, 4, name="Surya Prakash Iyer"), B1.sigs[4], 4, B1.proof(4)), ex("INVALID", "BAD_SIGNATURE"))
atk("changed-roll", "Changed roll number", "Roll number swapped for another student's.", "current", payload.encode(edit_canon(B1, 4, roll="KV21CS0001"), B1.sigs[4], 4, B1.proof(4)), ex("INVALID", "BAD_SIGNATURE"))
atk("changed-year", "Changed graduation year", "Year changed from 2025 to 2026.", "current", payload.encode(edit_canon(B1, 4, year=2026), B1.sigs[4], 4, B1.proof(4)), ex("INVALID", "BAD_SIGNATURE"))
atk("changed-department", "Changed department", "Department code changed to ECE.", "current", payload.encode(edit_canon(B1, 4, dept=2), B1.sigs[4], 4, B1.proof(4)), ex("INVALID", "BAD_SIGNATURE"))

# --- 2. swapped QR / signature / proof
atk("swapped-qr", "Swapped QR (someone else's genuine code on your paper)", "A genuine QR from student 4 printed on a certificate that shows another name. The code is real, so it verifies; the verifier shows the name inside the code (student 4's), so a human comparing it with the person in front of them catches the swap. This is the limit of any signed-document scheme.", "current", B1.payload(4), ex("VALID", roll="KV21CS0004"))
atk("swapped-signature", "Signature from another certificate", "Student 4's data with student 5's signature.", "current", payload.encode(B1.canons[4], B1.sigs[5], 4, B1.proof(4)), ex("INVALID", "BAD_SIGNATURE"))
atk("swapped-proof", "Proof from another certificate", "Student 4's data and signature with student 6's proof (same depth).", "current", payload.encode(B1.canons[4], B1.sigs[4], 4, B1.proof(6)), ex("INVALID", "ROOT_MISMATCH"))

# --- 3. replayed old root / draft batch
atk("replayed-draft-root", "Replayed old root (unpublished draft of a batch)", "A genuine certificate from a draft of batch 5 that the college never published: valid signature and a valid proof, but to a root that is not the published one.", "current", B5_DRAFT.payload(1), ex("INVALID", "ROOT_MISMATCH"))

# --- 4. forged signatures
fake = Batch(2, atk_sk, 2, 20, ts(2026, 7, 15), 2026, "KV22CS")
atk("forged-attacker-key", "Forged: signed with the attacker's own key", "Attacker builds a complete batch (certificate, tree, proof) claiming key 2 but signs with their own key.", "current", fake.payload(3), ex("INVALID", "BAD_SIGNATURE"))
unk = Batch(9, atk_sk, 2, 20, ts(2026, 7, 15), 2026, "KV22CS")
atk("forged-unknown-key-id", "Forged: key id the college never published", "Certificate claims key 9.", "current", unk.payload(3), ex("INVALID", "UNKNOWN_KEY"))
atk("forged-random-signature", "Forged: random signature", "64 random bytes in place of the signature.", "current", payload.encode(B2.canons[3], random.Random(1).randbytes(64), 3, B2.proof(3)), ex("INVALID", "BAD_SIGNATURE"))
atk("forged-zero-signature", "Forged: all-zero signature", "64 zero bytes.", "current", payload.encode(B2.canons[3], bytes(64), 3, B2.proof(3)), ex("INVALID", "BAD_SIGNATURE"))
S_ = int.from_bytes(B2.sigs[3][32:], "little")
atk("malleated-signature", "Forged: malleated signature (S + L)", "The classic second encoding of a valid Ed25519 signature; rejected by an explicit S < L check.", "current", payload.encode(B2.canons[3], B2.sigs[3][:32] + ((S_ + sign.L) % 2**256).to_bytes(32, "little"), 3, B2.proof(3)), ex("INVALID", "BAD_SIGNATURE"))
import hashlib
atk("signed-without-domain", "Cross-protocol: key signed the bare hash", "If the issuer's key were ever tricked into signing SHA-256(certificate) with no role prefix, that signature must still not verify (domain separation).", "current", payload.encode(B2.canons[3], k2_sk.sign(hashlib.sha256(B2.canons[3]).digest()).signature, 3, B2.proof(3)), ex("INVALID", "BAD_SIGNATURE"))
bsig = bytes.fromhex(B2.env["sig"])
atk("batch-signature-as-certificate-signature", "Cross-protocol: batch manifest signature reused", "The real signature from a batch manifest (domain 'batch') pasted in as a certificate signature.", "current", payload.encode(B2.canons[3], bsig, 3, B2.proof(3)), ex("INVALID", "BAD_SIGNATURE"))

# --- 5. proofs
p = B2.payload(9); depth = p[-(16 * len(B2.proof(9))) - 1]; pr = B2.proof(9)
atk("truncated-proof-drop-last", "Truncated proof (last element dropped)", "Last sibling hash removed and depth byte reduced.", "current", payload.encode(B2.canons[9], B2.sigs[9], 9, pr[:-1]), ex("INVALID", "BAD_PROOF"))
atk("truncated-bytes", "Truncated QR data", "The payload cut off in the middle of the proof.", "current", p[:-20], ex("INVALID", "MALFORMED"))
atk("extended-proof", "Extended proof", "An extra 16 bytes appended to the proof.", "current", payload.encode(B2.canons[9], B2.sigs[9], 9, pr + [bytes(16)]), ex("INVALID", "BAD_PROOF"))
atk("empty-proof", "Empty proof in a 20-certificate batch", "Depth byte 0.", "current", payload.encode(B2.canons[9], B2.sigs[9], 9, []), ex("INVALID", "BAD_PROOF"))
atk("wrong-leaf-index", "Wrong leaf index", "Header index changed to another position whose proof has the same length.", "current", payload.encode(B2.canons[9], B2.sigs[9], 10, pr), ex("INVALID", "ROOT_MISMATCH"))
atk("leaf-index-out-of-range", "Leaf index beyond the batch", "Index 25 in a 20-certificate batch.", "current", payload.encode(B2.canons[9], B2.sigs[9], 25, pr), ex("INVALID", "BAD_PROOF"))
atk("proof-bit-flip", "One flipped bit in a proof hash", "A single bit changed in the first proof element.", "current", payload.encode(B2.canons[9], B2.sigs[9], 9, [bytes([pr[0][0] ^ 1]) + pr[0][1:]] + pr[1:]), ex("INVALID", "ROOT_MISMATCH"))

# --- 6. cross batch / key
def relabel(batch, i, **kw):                         # change header fields (they are inside the signed bytes)
    c = canon.decode(batch.canons[i]); return payload.encode(canon.encode(canon.Cert(**{**c.__dict__, **kw})), batch.sigs[i], i, batch.proof(i))
atk("moved-to-other-batch-other-key", "Certificate relabelled into another batch (different key)", "Batch 1's certificate relabelled as batch 2, which belongs to key 2.", "current", relabel(B1, 3, batch_id=2), ex("INVALID", "KEY_MISMATCH"))
atk("moved-to-other-batch-same-key", "Certificate relabelled into another batch (same key)", "Batch 2's certificate relabelled as batch 5, also key 2: the signed bytes changed, so the signature fails.", "current", relabel(B2, 3, batch_id=5), ex("INVALID", "BAD_SIGNATURE"))
atk("key-substitution", "Key id swapped in the header", "Batch 2's certificate relabelled as key 1.", "current", relabel(B2, 3, key_id=1), ex("INVALID", "KEY_MISMATCH"))

# --- 7. garbage and state
atk("garbage-empty", "Empty QR", "No bytes.", "current", b"", ex("INVALID", "MALFORMED"))
atk("garbage-url", "A URL QR code", "Some other QR code entirely.", "current", b"https://example.com/verify?id=123", ex("INVALID", "MALFORMED"))
atk("garbage-random", "Random bytes", "400 random bytes.", "current", random.Random(2).randbytes(400), ex("INVALID", "MALFORMED"))
atk("trailing-byte", "Genuine payload plus one byte", "Exact length is enforced.", "current", B1.payload(0) + b"\x00", ex("INVALID", "MALFORMED"))
atk("unknown-batch", "Certificate from a batch this phone has not downloaded", "Phone has not updated since batch 2 was published.", "no_b2", B2.payload(7), ex("INVALID", "UNKNOWN_BATCH"))
atk("phone-never-updated-after-rotation", "Phone that missed the key rotation", "Phone still has the first key list; the certificate is signed by the second key.", "old_phone", B2.payload(7), ex("INVALID", "UNKNOWN_KEY"))
atk("no-data-at-all", "Phone with no verification data", "Never downloaded anything.", "empty", B1.payload(0), ex("INVALID", "NO_KEYS"))
atk("batch-not-downloaded-but-keys-are", "Keys but no batches", "Key list present, no batch list.", "keys_only", B1.payload(0), ex("INVALID", "UNKNOWN_BATCH"))

# --- bundle attacks: ordered steps against one store, then optional payload checks
BUNDLE = []
def bundle(id, title, desc, steps, then=()):
    BUNDLE.append({"id": id, "title": title, "description": desc, "steps": [{"op": o, "file": f, "expect": e} for o, f, e in steps],
                   "then": [{"payload_hex": raw(d), "expect": x} for d, x in then]})
bundle("rollback-key-manifest", "Replayed old key list", "After the phone has key list 3, an attacker (or stale host) serves lists 2 and 1.", [("keys", "keys_v3", "ok"), ("keys", "keys_v2", "ROLLBACK"), ("keys", "keys_v1", "ROLLBACK")])
bundle("forged-key-manifest", "Key list signed by another root", "A complete, well-formed key list signed by the wrong root key.", [("keys", "keys_forged", "BAD_SIGNATURE")], [(B1.payload(0), ex("INVALID", "NO_KEYS"))])
bundle("tampered-key-manifest", "Key list edited after signing", "Sequence number changed in the signed text.", [("keys", "keys_v2_tampered", "BAD_SIGNATURE")])
bundle("key-manifest-conflict", "Two different key lists with the same number", "Both correctly signed by the root; the phone refuses to guess.", [("keys", "keys_v2", "ok"), ("keys", "keys_v2_conflict", "CONFLICT")])
bundle("batch-root-conflict", "A second root for a published batch", "Batch 5 is already known; a different root (even correctly signed) is refused, and draft certificates stay invalid.", [("keys", "keys_v2", "ok"), ("batch", "batch_b5", "ok"), ("batch", "batch_b5_draft", "CONFLICT")], [(B5_DRAFT.payload(1), ex("INVALID", "ROOT_MISMATCH")), (B5.payload(1), ex("VALID", roll="KV22EC0001"))])
bundle("batch-signed-by-attacker", "Batch record signed with the wrong key", "Attacker claims key 2 but signs with their own.", [("keys", "keys_v2", "ok"), ("batch", "batch_wrongkey", "BAD_SIGNATURE")])
bundle("retired-key-late-batch", "Retired key signs a batch after its end date", "Genuine key 1, but the batch is dated after key 1 retired.", [("keys", "keys_v2", "ok"), ("batch", "batch_late", "KEY_NOT_TRUSTED")])
bundle("compromised-key-backdated-batch", "Stolen key backdates a new batch", "Key 1 was withdrawn (list 3). A batch it signs with an old date is refused: only the pinned batches stay trusted.", [("keys", "keys_v3", "ok"), ("batch", "batch_b1", "ok"), ("batch", "batch_b9", "KEY_NOT_TRUSTED")], [(B9.payload(0), ex("INVALID", "UNKNOWN_BATCH")), (B1.payload(0), ex("VALID", roll="KV21CS0000"))])
bundle("compromise-after-acceptance", "Forged batch already accepted, then the key is withdrawn", "The forged batch was accepted before the withdrawal. Once list 3 arrives its certificates stop verifying; genuine pinned ones keep working.",
       [("keys", "keys_v2", "ok"), ("batch", "batch_b1", "ok"), ("batch", "batch_b9", "ok"), ("keys", "keys_v3", "ok")], [(B9.payload(0), ex("INVALID", "KEY_NOT_TRUSTED")), (B1.payload(0), ex("VALID", roll="KV21CS0000"))])
bundle("revocation-rollback", "Revocation list rolled back to un-revoke", "Older list served after a newer one; the revoked certificate stays revoked.", [("keys", "keys_v2", "ok"), ("batch", "batch_b1", "ok"), ("revlist", "rev_r2", "ok"), ("revlist", "rev_r1", "ROLLBACK")], [(B1.payload(5), ex("REVOKED", roll="KV21CS0005"))])
bundle("revocation-conflict", "Two different revocation lists with the same number", "Same sequence, different contents.", [("keys", "keys_v2", "ok"), ("batch", "batch_b1", "ok"), ("revlist", "rev_r1", "ok"), ("revlist", "rev_r1_alt", "CONFLICT")], [(B1.payload(3), ex("REVOKED", roll="KV21CS0003")), (B1.payload(0), ex("VALID", roll="KV21CS0000"))])
bundle("revocation-tampered", "Revocation list with one bit flipped", "Signature no longer matches.", [("keys", "keys_v2", "ok"), ("revlist", "rev_r2_flipped", "BAD_SIGNATURE")])
bundle("revocation-truncated", "Revocation list cut short", "Fewer bytes than a signature plus header.", [("keys", "keys_v2", "ok"), ("revlist", "rev_r2_cut", "MALFORMED")])
bundle("revocation-from-withdrawn-key", "Revocation list signed by a withdrawn key", "The stolen key cannot publish revocations (it could otherwise revoke everyone).", [("keys", "keys_v3", "ok"), ("revlist", "rev_by_compromised", "BAD_SIGNATURE")])
bundle("revocation-outside-key-window", "Revocation list signed after its key retired", "Genuine key, wrong time.", [("keys", "keys_v2", "ok"), ("revlist", "rev_late_window", "KEY_NOT_TRUSTED")])

# --- exhaustive: every single-bit flip and every truncation of three payloads must give INVALID
EXH = [{"store": "current", "payload_hex": raw(B1.payload(0))}, {"store": "current", "payload_hex": raw(B2.payload(7))}, {"store": "current", "payload_hex": raw(B1.payload(3))}]

corpus = {"files": FILES, "stores": STORES, "payload_attacks": P, "bundle_attacks": BUNDLE, "exhaustive": EXH}


# ---------- Python reference run: verify every hand-written expectation, then build the fuzz corpus ----------
def build(ops_list):
    s = RefStore(root_pub)
    for o in ops_list:
        f = FILES[o["file"]]
        got = {"keys": lambda: s.accept_key_manifest(f["data"]), "batch": lambda: s.accept_batch(f["data"]), "revlist": lambda: s.accept_revocations(bytes.fromhex(f["hex"]))}[o["op"]]()
        assert got == o["expect"], (o, got)
    return s

def check(store, hexs, expect, label):
    v, r, info = store.verify(bytes.fromhex(hexs))
    assert v == expect["verdict"] and (expect.get("reason") in (None, r)), f"{label}: expected {expect}, reference says {(v, r)}"
    if "roll" in expect: assert info and info["roll"] == expect["roll"], label

for a in P: check(build(STORES[a["store"]]), a["payload_hex"], a["expect"], a["id"])
for b in BUNDLE:
    s = RefStore(root_pub)
    for st in b["steps"]:
        f = FILES[st["file"]]
        got = {"keys": lambda: s.accept_key_manifest(f["data"]), "batch": lambda: s.accept_batch(f["data"]), "revlist": lambda: s.accept_revocations(bytes.fromhex(f["hex"]))}[st["op"]]()
        assert got == st["expect"], (b["id"], st, got)
    for t in b["then"]: check(s, t["payload_hex"], t["expect"], b["id"])
for e in EXH:
    s, base = build(STORES[e["store"]]), bytes.fromhex(e["payload_hex"])
    for i in range(len(base) * 8):
        m = bytearray(base); m[i // 8] ^= 1 << (i % 8)
        assert s.verify(bytes(m))[0] == "INVALID", ("bit flip gave a non-INVALID verdict", i)
    for n in range(len(base)): assert s.verify(base[:n])[0] == "INVALID", ("truncation", n)

rnd = random.Random(7)
pool = [B1.payload(i) for i in range(20)] + [B2.payload(i) for i in range(20)] + [B5.payload(i) for i in range(10)] + [B9.payload(i) for i in range(4)] + [B5_DRAFT.payload(i) for i in range(5)]
def mutate(b):
    b = bytearray(b); k = rnd.choice(["flip"] * 5 + ["flip2"] * 2 + ["byte"] * 2 + ["trunc", "extend", "splice", "delete", "insert", "random", "none"])
    if k == "flip": i = rnd.randrange(len(b) * 8); b[i // 8] ^= 1 << (i % 8)
    elif k == "flip2":
        for _ in range(2): i = rnd.randrange(len(b) * 8); b[i // 8] ^= 1 << (i % 8)
    elif k == "byte": b[rnd.randrange(len(b))] = rnd.randrange(256)
    elif k == "trunc": b = b[:rnd.randrange(len(b))]
    elif k == "extend": b += rnd.randbytes(rnd.randrange(1, 40))
    elif k == "splice": o = bytearray(rnd.choice(pool)); c = rnd.randrange(len(b)); b = b[:c] + o[rnd.randrange(len(o)):]
    elif k == "delete": del b[rnd.randrange(len(b))]
    elif k == "insert": b.insert(rnd.randrange(len(b) + 1), rnd.randrange(256))
    elif k == "random": b = bytearray(rnd.randbytes(rnd.randrange(0, 420)))
    return bytes(b)
stores = {n: build(o) for n, o in STORES.items()}
fuzz = []
for _ in range(1500):
    sname = rnd.choice(["current", "current", "current", "no_b2", "old_phone", "keys_only", "empty"])
    m = mutate(rnd.choice(pool)); v, r, _i = stores[sname].verify(m)
    fuzz.append({"store": sname, "payload_hex": m.hex(), "verdict": v, "reason": r})
pool_set = {p.hex() for p in pool}
bad = [f for f in fuzz if f["verdict"] in ("VALID", "REVOKED") and f["payload_hex"] not in pool_set]
assert not bad, f"{len(bad)} MUTATED payloads were accepted"          # no mutation of a genuine payload may ever be accepted
from collections import Counter
print("fuzz outcomes:", dict(Counter((f["verdict"], f["reason"]) for f in fuzz)))
corpus["root_pub"] = root_pub.hex(); fuzz_doc = {"root_pub": root_pub.hex(), "files": FILES, "stores": STORES, "cases": fuzz}
(HERE / "corpus.json").write_text(json.dumps(corpus, indent=1), encoding="utf-8", newline="\n"); (HERE / "fuzz.json").write_text(json.dumps(fuzz_doc), encoding="utf-8", newline="\n")
print(f"{len(P)} payload attacks, {len(BUNDLE)} bundle attacks, exhaustive: {sum(len(bytes.fromhex(e['payload_hex'])) * 9 for e in EXH)} mutations, fuzz: {len(fuzz)}")
