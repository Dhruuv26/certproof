"""Build everything the browser test needs under OUT (default /tmp/e2e):
bundle/ (published files), cases.json (paste codes), revoked-v2.bin (a later revocation list),
qr.mjpeg (fake camera feed showing a real certificate PDF's QR). Prints the root public key."""
import csv, io, json, os, pathlib, shutil, sys, time
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import pymupdf
from PIL import Image
from certproof import keys, payload, pipeline as pl

OUT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/tmp/e2e")
shutil.rmtree(OUT, ignore_errors=True); OUT.mkdir(parents=True)
keys.KDF_N = 2 ** 12
now = int(time.time())
ws = pl.Workspace(OUT / "ws")
pl.init(ws, "r", "s1", now - 86400 * 40)
NAMES = ["Aarthi Venkataraman", "Mohammed Irfan S", "Karthik Subramanian", "Divya Raghavan", "Surya Prakash", "Meenakshi Sundaram"]

def csvfile(name, start, n):
    p = OUT / name
    with open(p, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f); w.writerow(pl.CSV_COLUMNS)
        for i in range(start, start + n): w.writerow([f"KV22CS{i:04d}", NAMES[i % 6], "B.Tech", "CSE", 2026])
    return p

r1 = pl.issue(ws, csvfile("a.csv", 0, 12), "s1", now - 86400 * 30)
pl.rotate(ws, "r", "s2", now - 86400 * 20)
r2 = pl.issue(ws, csvfile("b.csv", 100, 6), "s2", now - 86400 * 10)
pl.revoke(ws, ["KV22CS0002"], "s2", now - 86400 * 5)
bundle = OUT / "bundle"; shutil.copytree(ws.publish, bundle)
pl.revoke(ws, ["KV22CS0105"], "s2", now - 3600)                      # a later revocation, served after "Check for updates"
shutil.copy(ws.publish / "revoked.bin", OUT / "revoked-v2.bin")

t = lambda r, i: payload.to_text(r.payloads[i])
tampered = list(t(r1, 5)); k = 30; tampered[k] = "A" if tampered[k] != "A" else "B"
cases = {"root_pub": ws.state()["root_pub"],
         "valid_old_key": {"text": t(r1, 1), "roll": "KV22CS0001", "name": NAMES[1]},
         "valid_new_key": {"text": t(r2, 0), "roll": "KV22CS0100", "name": NAMES[100 % 6]},
         "revoked": {"text": t(r1, 2), "roll": "KV22CS0002"},
         "tampered": "".join(tampered),
         "becomes_revoked": {"text": t(r2, 5), "roll": "KV22CS0105"},
         "camera": {"roll": "KV22CS0100", "name": NAMES[100 % 6]}}
(OUT / "cases.json").write_text(json.dumps(cases, indent=1), encoding="utf-8", newline="\n")

# fake camera: crop the QR from a real PDF, place it on a 1280x720 'camera frame', write as MJPEG
page = pymupdf.open(r2.out_dir / "pdf" / "KV22CS0100.pdf")[0].get_pixmap(dpi=200)
img = Image.open(io.BytesIO(page.tobytes("png"))).convert("RGB")
W, H = img.size
q = int(44 / 25.4 * 200)
box = (W - int(20 / 25.4 * 200) - q - 40, H - int(18 / 25.4 * 200) - q - 40, W - int(20 / 25.4 * 200) + 40, H - int(18 / 25.4 * 200) + 40)
crop = img.crop(box); crop = crop.resize((int(crop.width * 1.5), int(crop.height * 1.5)), Image.LANCZOS)
frame = Image.new("RGB", (1280, 720), (150, 150, 140)); frame.paste(crop, ((1280 - crop.width) // 2, (720 - crop.height) // 2))
buf = io.BytesIO(); frame.save(buf, "JPEG", quality=90)
(OUT / "qr.mjpeg").write_bytes(buf.getvalue() * 60)
# a camera feed with no QR in it (for the scanning-screen screenshot)
blank = Image.new("RGB", (1280, 720), (92, 96, 90))
b2 = io.BytesIO(); blank.save(b2, "JPEG", quality=85)
(OUT / "blank.mjpeg").write_bytes(b2.getvalue() * 30)
print(cases["root_pub"])
