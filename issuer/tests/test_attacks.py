"""Attack suite, Python side: the same corpus the TypeScript verifier runs (attacks/corpus.json)."""
import json, pathlib
import pytest
from certproof.refverify import RefStore

ROOT = pathlib.Path(__file__).resolve().parents[2] / "attacks"
C = json.loads((ROOT / "corpus.json").read_text(encoding="utf-8"))
F = json.loads((ROOT / "fuzz.json").read_text(encoding="utf-8"))
ROOT_PUB = bytes.fromhex(C["root_pub"])

def apply(store, op):
    f = C["files"][op["file"]]
    return {"keys": lambda: store.accept_key_manifest(f["data"]), "batch": lambda: store.accept_batch(f["data"]),
            "revlist": lambda: store.accept_revocations(bytes.fromhex(f["hex"]))}[op["op"]]()

def build(name):
    s = RefStore(ROOT_PUB)
    for op in C["stores"][name]: assert apply(s, op) == "ok"
    return s

def check(store, payload_hex, expect):
    v, r, info = store.verify(bytes.fromhex(payload_hex))
    assert v == expect["verdict"], (v, r)
    if "reason" in expect: assert r == expect["reason"]
    if "roll" in expect: assert info["roll"] == expect["roll"]      # identity comes from the signed data

@pytest.mark.parametrize("a", C["payload_attacks"], ids=lambda a: a["id"])
def test_payload_attack(a): check(build(a["store"]), a["payload_hex"], a["expect"])

@pytest.mark.parametrize("b", C["bundle_attacks"], ids=lambda b: b["id"])
def test_bundle_attack(b):
    s = RefStore(ROOT_PUB)
    for step in b["steps"]: assert apply(s, step) == step["expect"], step
    for t in b["then"]: check(s, t["payload_hex"], t["expect"])

@pytest.mark.parametrize("i", range(len(C["exhaustive"])))
def test_no_single_bit_flip_or_truncation_is_ever_accepted(i):
    e = C["exhaustive"][i]; s = build(e["store"]); base = bytes.fromhex(e["payload_hex"])
    for bit in range(len(base) * 8):
        m = bytearray(base); m[bit // 8] ^= 1 << (bit % 8)
        assert s.verify(bytes(m))[0] == "INVALID", bit
    for n in range(len(base)): assert s.verify(base[:n])[0] == "INVALID", n

def test_every_documented_attack_family_is_present():
    ids = " ".join(a["id"] for a in C["payload_attacks"]) + " " + " ".join(b["id"] for b in C["bundle_attacks"])
    for needle in ["changed-name", "swapped-qr", "replayed-draft-root", "forged-attacker-key", "truncated-proof", "rollback-key-manifest", "revocation-rollback", "compromised-key-backdated-batch"]:
        assert needle in ids

def test_fuzz_never_accepts_a_mutated_payload():
    genuine = {a["payload_hex"] for a in C["payload_attacks"] if a["expect"]["verdict"] != "INVALID"}
    stores = {n: build(n) for n in C["stores"]}
    for c in F["cases"]:
        assert stores[c["store"]].verify(bytes.fromhex(c["payload_hex"]))[:2] == (c["verdict"], c["reason"])
