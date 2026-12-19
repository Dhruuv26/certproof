"""Committed golden vectors must match current code AND decode/verify through the public API.
The TypeScript verifier runs the same files."""
import json, pathlib, sys
import pytest
ROOT = pathlib.Path(__file__).resolve().parents[2] / "spec" / "vectors"
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
import gen_vectors
from certproof import canon, merkle, sign

def load(n): return json.loads((ROOT / n).read_text(encoding="utf-8"))

@pytest.mark.parametrize("name", ["canon.json", "merkle.json", "sign.json", "payload.json"])
def test_committed_vectors_are_current(name):
    expected = json.loads(json.dumps(gen_vectors.all_vectors()[name], ensure_ascii=False))
    assert load(name) == expected

def test_canon_vectors():
    v = load("canon.json")
    for e in v["valid"]:
        c = canon.make_cert(**e["input"])
        assert (c.name, c.roll) == (e["normalized"]["name"], e["normalized"]["roll"])
        assert canon.encode(c).hex() == e["canonical_hex"]
        assert canon.decode(bytes.fromhex(e["canonical_hex"])) == c
    for d in v["invalid_inputs"]:
        with pytest.raises(canon.CanonError): canon.encode(canon.make_cert(**d))
    for why, h in v["invalid_canonical_bytes"].items():
        with pytest.raises(canon.CanonError, match=".*"): canon.decode(bytes.fromhex(h))

def test_merkle_vectors():
    for t in load("merkle.json")["trees"]:
        n = t["leaf_count"]
        for p in t["proofs"]:
            leaf = merkle.leaf_hash(bytes.fromhex(t["leaf_preimages_hex"][p["index"]]))
            r = merkle.root_from_proof(leaf, p["index"], n, [bytes.fromhex(x) for x in p["proof"]])
            assert r.hex() == t["root"]

def test_sign_vectors():
    v = load("sign.json")
    pub = bytes.fromhex(v["public_key_hex"])
    assert sign.verify_cert(pub, bytes.fromhex(v["cert"]["canonical_hex"]), bytes.fromhex(v["cert"]["signature_hex"]))
    for n in v["cert_negative"]:
        assert not sign.verify_cert(pub, bytes.fromhex(n["canonical_hex"]), bytes.fromhex(n["signature_hex"])), n["why"]
    b = bytes.fromhex(v["batch"]["body_hex"])
    assert sign.verify_body(pub, sign.D_BATCH, b, bytes.fromhex(v["batch"]["signature_hex"]))
    assert not sign.verify_body(pub, sign.D_REVLIST, b, bytes.fromhex(v["batch"]["signature_hex"]))

def test_payload_vectors():
    from certproof import payload
    v = load("payload.json")
    pub = bytes.fromhex(v["public_key_hex"])
    for it in v["items"]:
        pl = payload.decode(bytes.fromhex(it["payload_hex"]))
        assert pl.canonical.hex() == it["canonical_hex"] and pl.leaf_index == it["index"]
        assert payload.from_text(it["text"]).hex() == it["payload_hex"]
        assert sign.verify_cert(pub, pl.canonical, pl.signature)
        r = merkle.root_from_proof(merkle.leaf_hash(pl.canonical), pl.leaf_index, v["leaf_count"], pl.proof)
        assert r.hex() == v["root"]
    for h in v["invalid_payload_hex"].values():
        with pytest.raises(ValueError): payload.decode(bytes.fromhex(h))

def test_scenario_is_current():
    import runpy
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools" / "make_scenario.py"
    before = (ROOT / "scenario.json").read_text(encoding="utf-8")
    runpy.run_path(str(tools))
    assert (ROOT / "scenario.json").read_text(encoding="utf-8") == before
