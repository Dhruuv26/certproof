"""SIMULATED print-and-photograph scan matrix. No printer was used: every number here comes from this model, not from paper.
The decoder is the one the app uses (jsQR, via verifier/scripts/decode-dir.mjs) on frames downscaled the way the app does (max side 960 px).

Model of one trial (white page, caption text beside the code): QR matrix -> printed at `qr_mm` with ink spread (dot gain, mm) -> photographed so that it fills `frame_fraction` of the frame height
-> random placement and rotation, perspective tilt, uneven lighting, defocus blur, sensor noise, JPEG compression -> 1280x720 frame -> 960x540 for the decoder.

  python bench/scan_sim.py run [dir] [seconds]   # generate + decode each cell (resumable; repeat until 'all done')
  python bench/scan_sim.py aggregate [dir]       # writes bench/results/scan_sim.csv"""
import csv, hashlib, json, pathlib, random, sys
import cv2, numpy as np, segno

HERE = pathlib.Path(__file__).parent
FX = json.loads((HERE.parent / "verifier" / "selftest" / "fixture.json").read_text(encoding="utf-8"))
P16 = bytes.fromhex(FX["scan_payload_hex"])                                   # a real certificate from a 10,000-certificate batch
P32 = P16 + random.Random(5).randbytes(14 * 16)                               # same, if every proof hash were 32 bytes instead of 16
K5 = np.array([1, 4, 6, 4, 1], np.float32) / 16     # the 5-tap binomial blur the scanner applies before decoding (sigma = 1 px)
TRIALS, FRAMES, S, W, H = 12, 6, 16, 1280, 720        # an attempt = 6 frames (about half a second of video)
BASE = dict(ecc="M", qr_mm=44, frac=0.5, blur=0.8, noise=4, jpeg=80, tilt=10, light=0.25, gain_mm=0.05, hash=16, mode="shipped")   # sweeps B-D describe the scanner as shipped

def cells():
    out = []
    for ecc in "LMQ":
        for mm in (25, 35, 44):
            for frac in (0.25, 0.35, 0.5, 0.65):
                for mode in ("app960", "roi", "roi_blur", "shipped"): out.append(("A_size_and_distance", {**BASE, "ecc": ecc, "qr_mm": mm, "frac": frac, "mode": mode}))
    for k, vals in {"blur": (0, 0.8, 1.5, 2.5, 3.5), "noise": (0, 4, 10, 20, 30), "jpeg": (95, 80, 50, 25, 10), "tilt": (0, 15, 30, 45, 60),
                    "light": (0, 0.25, 0.5, 0.7, 0.85), "gain_mm": (0, 0.05, 0.1, 0.15, 0.2)}.items():
        for v in vals:
            if v != BASE[k]: out.append((f"B_{k}", {**BASE, k: v}))
    for h in (16, 32):
        for frac in (0.35, 0.5, 0.65): out.append(("C_hash_size", {**BASE, "hash": h, "frac": frac}))
    for ecc in "LMQ":
        for dmg in (3, 6, 10, 15): out.append(("D_damage", {**BASE, "ecc": ecc, "frac": 0.65, "mode": "shipped", "damage": dmg}))
    for noise in (4, 10, 20):
        for frac in (0.5, 0.65):
            for mode in ("roi", "roi_blur", "shipped"): out.append(("E_denoise", {**BASE, "noise": noise, "frac": frac, "mode": mode}))
    seen, uniq = set(), []
    for g, p in out:
        key = (g, json.dumps(p, sort_keys=True))
        if key not in seen: seen.add(key); uniq.append((g, p))
    return uniq

def matrix(data, ecc):
    q = segno.make(data, mode="byte", error=ecc.lower(), micro=False, boost_error=False, encoding=None)
    return q.version, np.array([[bool(v) for v in row] for row in q.matrix])

def render(m, p, rt, rf, k=0):
    """rt: per-attempt randomness (where the code sits, light direction); rf: per-frame randomness (hand jitter, sensor noise)."""
    n = len(m); big = np.full(((n + 8) * S, (n + 8) * S), 255, np.uint8)       # 4-module quiet zone, as on the certificate
    big[4 * S:(4 + n) * S, 4 * S:(4 + n) * S] = np.kron(np.where(m, 0, 255).astype(np.uint8), np.ones((S, S), np.uint8))
    if p.get("damage", 0) > 0:                                                       # creases, scratches, smudges: random blocks of 3-7 modules turned white or black
        dr = np.random.default_rng(int(rt.integers(1 << 30))); area = 0
        while area < p["damage"] / 100 * n * n:
            w, hh = dr.integers(3, 8, 2); x, y = dr.integers(4, 4 + n - w), dr.integers(4, 4 + n - hh)
            big[y * S:(y + hh) * S, x * S:(x + w) * S] = 0 if dr.random() < 0.5 else 255; area += w * hh
    r = int(round(p["gain_mm"] / (p["qr_mm"] / (n + 8)) * S / 2))                # ink spread, as a fraction of one module
    if r > 0: big = cv2.erode(big, np.ones((2 * r + 1, 2 * r + 1), np.uint8))   # growing the dark = eroding the light
    side = max(8, int(round(p["frac"] * H))); img = cv2.resize(big, (side, side), interpolation=cv2.INTER_AREA)
    ct = np.cos(np.radians(p["tilt"])); hw, hh = side / 2, side / 2
    quad = np.float32([[-hw * (0.5 + 0.5 * ct), -hh * ct], [hw * (0.5 + 0.5 * ct), -hh * ct], [hw, hh], [-hw, hh]])      # far edge shorter: perspective tilt
    th = np.radians(rt.uniform(-8, 8) + rf.uniform(-0.8, 0.8)); R = np.array([[np.cos(th), -np.sin(th)], [np.sin(th), np.cos(th)]], np.float32)
    quad = quad @ R.T + np.float32([W / 2 + rt.uniform(-60, 60) + rf.uniform(-5, 5), H / 2 + rt.uniform(-30, 30) + rf.uniform(-5, 5)])
    M = cv2.getPerspectiveTransform(np.float32([[0, 0], [side, 0], [side, side], [0, side]]), quad)
    frame = cv2.warpPerspective(img, M, (W, H), flags=cv2.INTER_LINEAR, borderMode=cv2.BORDER_CONSTANT, borderValue=int(rt.uniform(225, 245))).astype(np.float32)   # the rest of the page is white paper
    cx, cy = quad.mean(axis=0); bar_h = max(2, int(side * 0.022))                                              # caption text beside the QR, as on the certificate
    for i in range(7):
        y = int(cy - side * 0.40 + i * side * 0.075); x1 = int(cx - side * 0.62); x0 = int(x1 - side * rt.uniform(0.5, 0.95))
        cv2.rectangle(frame, (x0, y), (x1, y + bar_h), float(rt.uniform(20, 70)), -1)
    if p["light"] > 0:
        a = rt.uniform(0, 2 * np.pi); yy, xx = np.mgrid[0:H, 0:W]; ramp = ((xx / W - .5) * np.cos(a) + (yy / H - .5) * np.sin(a)) + .5
        frame *= 1 - p["light"] * np.clip(ramp, 0, 1)
    if p["blur"] > 0: frame = cv2.GaussianBlur(frame, (0, 0), p["blur"] * rf.uniform(0.8, 1.25))
    if p["noise"] > 0: frame += rf.normal(0, p["noise"], frame.shape)
    frame = np.clip(frame, 0, 255).astype(np.uint8)
    ok, enc = cv2.imencode(".jpg", frame, [cv2.IMWRITE_JPEG_QUALITY, int(p["jpeg"])]); frame = cv2.imdecode(enc, cv2.IMREAD_GRAYSCALE)
    if p["mode"] == "shipped":                                                      # the scanner's schedule, one decode per tick, cycle of 5:
        c = k % 5                                                                   # ROI raw, ROI denoised, ROI raw, ROI denoised, whole frame shrunk to 960 px
        if c == 4: return cv2.resize(frame, (960, 540), interpolation=cv2.INTER_AREA)
        roi = frame[H // 2 - 288:H // 2 + 288, W // 2 - 288:W // 2 + 288]
        return roi if c % 2 == 0 else cv2.sepFilter2D(roi, -1, K5, K5, borderType=cv2.BORDER_REPLICATE)
    if p["mode"] == "roi_blur": return cv2.sepFilter2D(frame[H // 2 - 288:H // 2 + 288, W // 2 - 288:W // 2 + 288], -1, K5, K5, borderType=cv2.BORDER_REPLICATE)   # exactly the scanner's denoise
    if p["mode"] == "roi": return frame[H // 2 - 288:H // 2 + 288, W // 2 - 288:W // 2 + 288]      # central square at native resolution (where the on-screen frame points)
    return cv2.resize(frame, (960, 540), interpolation=cv2.INTER_AREA)            # the app downsizes frames to a 960 px maximum before decoding

def cell_id(g, p): return hashlib.sha1(json.dumps([g, p], sort_keys=True).encode()).hexdigest()[:10]

def make_cell(args):
    d, g, p = args
    data = P16 if p["hash"] == 16 else P32; version, m = matrix(data, p["ecc"])
    cid = cell_id(g, p); (d / cid).mkdir(parents=True, exist_ok=True)
    trials = []
    for t in range(TRIALS):
        seed = int(cid, 16) % (2**31) + t * 1000; files = []
        for k in range(FRAMES):
            f = d / cid / f"{t:02d}_{k}.png"                                         # same placement for every frame of an attempt, fresh jitter and noise per frame
            cv2.imwrite(str(f), render(m, p, np.random.default_rng(seed), np.random.default_rng(seed + 1 + k), k)); files.append(str(f))
        trials.append(files)
    side = max(8, p["frac"] * H); scale = 0.75 if p["mode"] == "app960" else 1.0     # for "shipped" this is the ROI (native resolution) figure
    return {"id": cid, "group": g, "params": p, "qr_version": version, "modules": len(m), "px_per_module": round(side * scale / (len(m) + 8), 2),
            "payload_len": len(data), "payload_hex": data.hex(), "trials": trials}

def run(d, budget=240):
    """Generate -> decode -> record -> delete images, cell by cell. Resumable: rerun until it prints 'all done'."""
    import shutil, subprocess, time
    t0 = time.time(); (d / "results").mkdir(parents=True, exist_ok=True); todo = cells(); done = 0
    for g, p in todo:
        res = d / "results" / f"{cell_id(g, p)}.json"
        if res.exists(): done += 1; continue
        if time.time() - t0 > budget: break
        cell = make_cell((d, g, p)); cm = d / cell["id"] / "manifest.json"; cm.write_text(json.dumps([cell]), encoding="utf-8", newline="\n")
        subprocess.run(["node", "scripts/decode-dir.mjs", str(cm), str(d / cell["id"] / "decoded.json")], cwd=HERE.parent / "verifier", check=True, capture_output=True)
        res.write_text(json.dumps({"cell": {k: v for k, v in cell.items() if k != "trials"}, "decoded": json.loads((d / cell["id"] / "decoded.json").read_text(encoding="utf-8"))[cell["id"]]}), encoding="utf-8", newline="\n")
        shutil.rmtree(d / cell["id"]); done += 1
    print(f"{done} of {len(todo)} cells", "- all done" if done == len(todo) else "- run again", flush=True)

def aggregate(d):
    rows = []; valid = {cell_id(g, p) for g, p in cells()}                           # ignore results of superseded cell definitions
    for f in sorted((d / "results").glob("*.json")):
        if f.stem not in valid: continue
        r = json.loads(f.read_text(encoding="utf-8")); c, trials = r["cell"], r["decoded"]
        frames = [x for t in trials for x in t]; okf = [x for x in frames if x["ok"]]; okt = [t for t in trials if any(x["ok"] for x in t)]; ms = sorted(x["ms"] for x in frames)
        rows.append({"group": c["group"], "damage": 0, **c["params"], "qr_version": c["qr_version"], "payload_bytes": c["payload_len"], "px_per_module": c["px_per_module"],
                     "attempts": len(trials), "frames_per_attempt": len(trials[0]), "frame_success_rate": round(len(okf) / len(frames), 3),
                     "attempt_success_rate": round(len(okt) / len(trials), 3), "median_ms_per_frame": round(ms[len(ms) // 2], 1)})
    rows.sort(key=lambda x: (x["group"], x["mode"], x["ecc"], x["qr_mm"], x["frac"]))
    import os
    out = pathlib.Path(os.environ.get("SCANSIM_OUT", HERE / "results" / "scan_sim.csv"))
    with open(out, "w", newline="", encoding="utf-8") as f: w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    print("wrote", out, len(rows), "cells")

if __name__ == "__main__":
    cmd = sys.argv[1]; d = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else "/tmp/scansim")
    {"run": lambda d: run(d, int(sys.argv[3]) if len(sys.argv) > 3 else 240), "aggregate": aggregate}[cmd](d)
