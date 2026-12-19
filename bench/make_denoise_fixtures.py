"""Fixtures for verifier/tests/denoise.test.ts: (1) a golden input/output pair computed by OpenCV with the same kernel, so the TypeScript blur is checked
against the one the simulation used; (2) a noisy QR frame that jsQR cannot read raw but reads after the blur."""
import json, pathlib, sys
import cv2, numpy as np
sys.path.insert(0, str(pathlib.Path(__file__).parent))
import scan_sim as ss

OUT = pathlib.Path(__file__).resolve().parents[1] / "verifier" / "tests" / "fixtures"; OUT.mkdir(exist_ok=True)
rng = np.random.default_rng(3); img = rng.integers(0, 256, (11, 17)).astype(np.uint8)
exp = cv2.sepFilter2D(img, -1, ss.K5, ss.K5, borderType=cv2.BORDER_REPLICATE)
(OUT / "denoise-golden.json").write_text(json.dumps({"w": 17, "h": 11, "input": img.flatten().tolist(), "expected": exp.flatten().tolist()}), encoding="utf-8", newline="\n")

p = {**ss.BASE, "noise": 10, "frac": 0.65, "mode": "roi"}; version, m = ss.matrix(ss.P16, "M")
import subprocess, tempfile
READ_JS = """const {PNG}=require('pngjs'),jsQR=require('jsqr'),fs=require('fs');
  const i=PNG.sync.read(fs.readFileSync(process.argv[1]));const c=jsQR(new Uint8ClampedArray(i.data),i.width,i.height,{inversionAttempts:'dontInvert'});
  console.log(c&&Buffer.from(c.binaryData).toString('hex')===process.argv[2]?'READ':'NO');"""
def reads(png):       # paths go through argv, never inside the JS source (backslashes in Windows paths break it)
    r = subprocess.run(["node", "-e", READ_JS, str(png), ss.P16.hex()], cwd=OUT.parent.parent, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return r.stdout.strip()
tmpdir = pathlib.Path(tempfile.mkdtemp())
for seed in range(40):
    frame = ss.render(m, p, np.random.default_rng(seed), np.random.default_rng(seed + 1), 0)
    assert cv2.imwrite(str(OUT / "noisy-qr.png"), frame)
    blurred = cv2.sepFilter2D(frame, -1, ss.K5, ss.K5, borderType=cv2.BORDER_REPLICATE); assert cv2.imwrite(str(tmpdir / "b.png"), blurred)
    if reads(OUT / "noisy-qr.png") == "NO" and reads(tmpdir / "b.png") == "READ":
        (OUT / "noisy-qr.json").write_text(json.dumps({"payload_hex": ss.P16.hex(), "seed": seed, "noise_sigma": 10}), encoding="utf-8", newline="\n"); print("fixture seed", seed, "(raw fails, blurred reads)"); break
else: raise SystemExit("no suitable seed")
