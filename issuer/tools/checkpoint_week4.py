"""Week 4 checkpoint, Python half: issue 100 PDFs (+3 revocations), rasterize each page to PNG.
Then run:  E2E_DIR=<workspace> npx vitest run tests/e2e_pdf.test.ts   (in verifier/)"""
import csv, os, pathlib, shutil, sys, time
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import pymupdf
from certproof import cli, keys

DPI = int(os.environ.get("DPI", "200"))
W = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/tmp/w4")
shutil.rmtree(W, ignore_errors=True); W.mkdir(parents=True)
keys.KDF_N = 2 ** 12
os.environ.update(CERTPROOF_ROOT_PASS="root-demo", CERTPROOF_SIGN_PASS="sign-demo")
first = ["Aarthi", "Mohammed", "Karthik", "Divya", "Surya", "Meenakshi", "Rahul", "Nandhini", "Harini", "Vignesh"]
last = ["Venkataraman", "Irfan S", "Subramanian", "Raghavan", "Prakash", "Sundaram", "Nair", "Krishnan", "Iyer", "Pillai"]
depts = ["CSE", "ECE", "EEE", "MECH", "CIVIL"]
with open(W / "students.csv", "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f); w.writerow(["roll", "name", "degree", "dept", "year"])
    for i in range(100):
        d = depts[i % 5]
        w.writerow([f"KV22{ {'CSE':'CS','ECE':'EC','EEE':'EE','MECH':'ME','CIVIL':'CE'}[d] }{i:04d}", f"{first[i % 10]} {last[(i // 10) % 10]}", "B.Tech", d, 2026])
now = int(time.time())
base = ["-w", str(W / "ws"), "--now", str(now)]
assert cli.main(base + ["init"]) == 0
t = time.time(); assert cli.main(base + ["issue", str(W / "students.csv")]) == 0; print(f"issue: {time.time() - t:.1f}s")
assert cli.main(base + ["revoke", "KV22CS0000", "KV22EC0031", "KV22CE0094"]) == 0
png = W / "png"; png.mkdir()
pdfs = sorted((W / "ws/out/B001/pdf").glob("*.pdf"))
t = time.time()
for p in pdfs:
    pymupdf.open(p)[0].get_pixmap(dpi=DPI).save(png / (p.stem + ".png"))
print(f"{len(pdfs)} PDFs rasterized at {DPI} dpi in {time.time() - t:.1f}s; sizes: "
      f"{min(p.stat().st_size for p in pdfs) // 1024}-{max(p.stat().st_size for p in pdfs) // 1024} KB")
print("E2E_DIR=" + str(W / "ws"), "E2E_PNG=" + str(png))
