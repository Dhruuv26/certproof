"""Builds everything for the live demo in OUT:
  bundle-v1/   what the phone downloads before the demo (key rotation already happened, one certificate revoked)
  bundle-v2/   published later, during the demo ("Check for updates"): one new batch and one new revocation
  pdfs/        one certificate per situation: valid (old key), valid (new key), revoked, revoked later, not downloaded yet, tampered, forged, swapped
  cases.json   the expected result of each PDF with bundle v1 and with bundle v2, plus the root public key for the verifier build
  README-demo.txt
Every expectation is checked against the Python reference verifier before the files are written.
  python tools/make_demo.py C:\\kvit-demo      (add --no-png to skip rasterising the PDFs)"""
import argparse, csv, json, pathlib, shutil, sys, time
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from certproof import canon, keys, manifest as mf, merkle, payload, pdf, pipeline as pl, revocation as rv, sign
from certproof.refverify import RefStore

ap = argparse.ArgumentParser(); ap.add_argument("out"); ap.add_argument("--no-png", action="store_true"); a = ap.parse_args()
OUT = pathlib.Path(a.out); shutil.rmtree(OUT, ignore_errors=True); (OUT / "pdfs").mkdir(parents=True)
keys.KDF_N = 2 ** 12
DAY = 86400; now = int(time.time())
ws = pl.Workspace(OUT / "workspace")
NAMES = ["Aarthi Venkataraman", "Mohammed Irfan S", "Karthik Subramanian", "Divya Raghavan", "Surya Prakash", "Meenakshi Sundaram", "Rahul Nair", "Nandhini Krishnan"]

def write_csv(name, start, n, dept="CSE", code="CS"):
    p = OUT / name
    with open(p, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(pl.CSV_COLUMNS)
        for i in range(start, start + n): w.writerow([f"KV22{code}{i:04d}", NAMES[i % len(NAMES)], "B.Tech", dept, 2026])
    return p

pl.init(ws, "root-demo", "sign-demo-1", now - 60 * DAY)
A = pl.issue(ws, write_csv("batchA.csv", 0, 12), "sign-demo-1", now - 50 * DAY)                    # signed by key 1
pl.rotate(ws, "root-demo", "sign-demo-2", now - 30 * DAY)                                          # key rotation
B = pl.issue(ws, write_csv("batchB.csv", 100, 6, "ECE", "EC"), "sign-demo-2", now - 20 * DAY)      # signed by key 2
pl.revoke(ws, ["KV22CS0002"], "sign-demo-2", now - 10 * DAY)
shutil.copytree(ws.publish, OUT / "bundle-v1")
C = pl.issue(ws, write_csv("batchC.csv", 200, 4, "MECH", "ME"), "sign-demo-2", now - 3600)          # published later
pl.revoke(ws, ["KV22CS0002", "KV22EC0101"], "sign-demo-2", now - 1800)
shutil.copytree(ws.publish, OUT / "bundle-v2")
col = ws.college(); root_pub = bytes.fromhex(ws.state()["root_pub"])
st = ws.state(); key2 = next(e for e in st["key_entries"] if e["key_id"] == 2)

def roster(batch):  return pl.read_roster(ws, batch)
def sheet(name, roll, dept_code, year, serial, label, root_hex, data):
    d = next(v for v in col["depts"].values() if v["code"] == dept_code)
    return pdf.CertSheet(college=col["name"], name=name, roll=roll, degree_name="Bachelor of Technology", dept_name=d["name"], year=year, serial=serial, batch_label=label, root_hex=root_hex, payload=data)

pdfs, cases = {}, {}
def genuine(file, batch_id, idx, v1, v2, why):
    r = roster(batch_id)[idx]; shutil.copy(ws.out / f"B{batch_id:03d}" / "pdf" / f"{r['roll']}.pdf", OUT / "pdfs" / file)
    res = {1: A, 2: B, 3: C}[batch_id]; pdfs[file] = res.payloads[idx]
    cases[file] = {"why": why, "payload_hex": res.payloads[idx].hex(), "v1": v1, "v2": v2, "roll": r["roll"], "name": r["name"]}
V = lambda verdict, reason=None: {"verdict": verdict, **({"reason": reason} if reason else {})}

genuine("1-valid-old-key.pdf", 1, 1, V("VALID"), V("VALID"), "Signed by the first signing key, which has since been retired.")
genuine("2-valid-new-key.pdf", 2, 0, V("VALID"), V("VALID"), "Signed by the rotated key: old and new certificates both verify.")
genuine("3-revoked.pdf", 1, 2, V("REVOKED"), V("REVOKED"), "Genuine, but the college revoked it.")
genuine("4-revoked-later.pdf", 2, 1, V("VALID"), V("REVOKED"), "Valid until the phone downloads the newer revocation list.")
genuine("5-not-downloaded-yet.pdf", 3, 0, V("INVALID", "UNKNOWN_BATCH"), V("VALID"), "A batch published after the phone last updated; verifies once it updates.")

# 6. tampered: the attacker edits the year on the paper AND in the QR, keeping the original signature
src = roster(1)[3]; c0 = canon.decode(A.payloads and payload.decode(A.payloads[3]).canonical); p0 = payload.decode(A.payloads[3])
tam = canon.encode(canon.Cert(**{**c0.__dict__, "year": 2027}))
tampered = payload.encode(tam, p0.signature, p0.leaf_index, p0.proof)
pdf.render(OUT / "pdfs" / "6-tampered.pdf", sheet(c0.name, c0.roll, "CSE", 2027, "B1-0004", "B-1", A.root_hex, tampered))
pdfs["6-tampered.pdf"] = tampered
cases["6-tampered.pdf"] = {"why": "Graduation year edited on the paper and in the QR; the signature no longer matches.", "payload_hex": tampered.hex(), "v1": V("INVALID", "BAD_SIGNATURE"), "v2": V("INVALID", "BAD_SIGNATURE"), "roll": c0.roll, "name": c0.name}

# 7. forged: a complete fake (own key, own tree) that claims to come from key 2
atk_sk, _ = sign.keypair_from_seed(b"\xE1" * 32)
fake_names = ["Priya Anand", "Harish Kumar", "Nisha Rao", "Vikram Reddy"]
fc = [canon.encode(canon.make_cert(2, 2, n, f"KV22EC{900 + i}", 1, 2, 2026)) for i, n in enumerate(fake_names)]
lv = merkle.build([merkle.leaf_hash(x) for x in fc]); forged = payload.encode(fc[1], sign.sign_cert(atk_sk, fc[1]), 1, merkle.prove(lv, 1))
pdf.render(OUT / "pdfs" / "7-forged.pdf", sheet("Harish Kumar", "KV22EC901", "ECE", 2026, "B2-0002", "B-2", merkle.root(lv).hex(), forged))
pdfs["7-forged.pdf"] = forged
cases["7-forged.pdf"] = {"why": "A fake certificate: a complete batch and proof signed with the attacker's own key, claiming to be key 2.", "payload_hex": forged.hex(), "v1": V("INVALID", "BAD_SIGNATURE"), "v2": V("INVALID", "BAD_SIGNATURE"), "roll": "KV22EC901", "name": "Harish Kumar"}

# 8. swapped: a genuine QR (student 4's) printed on a certificate that says someone else
g = roster(1)[4]
pdf.render(OUT / "pdfs" / "8-swapped-qr.pdf", sheet("Rahul Nair", "KV22CS0099", "CSE", 2026, "B1-0099", "B-1", A.root_hex, A.payloads[4]))
pdfs["8-swapped-qr.pdf"] = A.payloads[4]
cases["8-swapped-qr.pdf"] = {"why": "Paper says Rahul Nair, but the QR is Surya Prakash's genuine one. It verifies, and the verifier shows Surya Prakash's name from inside the code: the person checking must compare it with the person in front of them.", "payload_hex": A.payloads[4].hex(), "v1": V("VALID"), "v2": V("VALID"), "roll": g["roll"], "name": g["name"]}

# check every expectation with the independent Python verifier, with both bundles
def store(bundle, upto):
    s = RefStore(root_pub); b = OUT / bundle
    assert s.accept_key_manifest(json.loads((b / "keys.json").read_text(encoding="utf-8"))) == "ok"
    for env in json.loads((b / "batches.json").read_text(encoding="utf-8"))["batches"]: assert s.accept_batch(env) == "ok"
    assert s.accept_revocations((b / "revoked.bin").read_bytes()) == "ok"
    return s
for ver, bundle in (("v1", "bundle-v1"), ("v2", "bundle-v2")):
    s = store(bundle, ver)
    for f, c in cases.items():
        v, r, info = s.verify(bytes.fromhex(c["payload_hex"]))
        assert v == c[ver]["verdict"] and (c[ver].get("reason") in (None, r)), (f, ver, v, r, c[ver])
        if v in ("VALID", "REVOKED") and f != "8-swapped-qr.pdf": assert info["roll"] == c["roll"], (f, ver)
        if f == "8-swapped-qr.pdf": assert info["roll"] == g["roll"]                          # identity comes from the code, not the paper

for f, c in cases.items(): c["code"] = payload.to_text(bytes.fromhex(c["payload_hex"]))        # the paste-in form of each QR (backup if a camera misbehaves)
(OUT / "cases.json").write_text(json.dumps({"root_pub": root_pub.hex(), "college": col["name"], "cases": cases}, indent=1), encoding="utf-8", newline="\n")
(OUT / "demo-codes.txt").write_text("Backup: tap 'Paste code instead' and paste the line for the certificate you are showing.\n\n" + "\n\n".join(f"{f}\n{c['code']}" for f, c in cases.items()) + "\n", encoding="utf-8", newline="\n")
rows = "\n".join(f"{f:<26} v1: {c['v1']['verdict'] + (' (' + c['v1']['reason'] + ')' if 'reason' in c['v1'] else ''):<30} v2: {c['v2']['verdict'] + (' (' + c['v2']['reason'] + ')' if 'reason' in c['v2'] else ''):<30} {c['why']}" for f, c in cases.items())
(OUT / "README-demo.txt").write_text(f"""KVIT verifier demo files
Root public key (VITE_ROOT_PUB for the verifier build): {root_pub.hex()}

bundle-v1 = what the phone downloads before the demo. bundle-v2 = published during the demo (copy its files over dist/bundle/ and tap "Check for updates").

{rows}
""", encoding="utf-8", newline="\n")
if not a.no_png:
    import pymupdf
    (OUT / "png").mkdir()
    for f in cases: pymupdf.open(OUT / "pdfs" / f)[0].get_pixmap(dpi=200).save(OUT / "png" / (f[:-4] + ".png"))
print(f"demo written to {OUT}\nroot public key: {root_pub.hex()}"); print(rows)
