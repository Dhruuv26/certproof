"""Charts for the report, in the project's paper/ink/green/oxblood palette. Each chart is skipped if its CSV is missing.
Run after the benchmark scripts:  python bench/make_charts.py"""
import csv, json, pathlib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib import font_manager

HERE = pathlib.Path(__file__).parent; RES, OUT = HERE / "results", HERE / "charts"; OUT.mkdir(exist_ok=True)
PAPER, INK, SOFT, RULE, SEAL, OX = "#F4F0E6", "#1B1A17", "#55503F", "#CBC2AA", "#1F4D3A", "#7E2530"
FONTS = HERE.parent / "issuer" / "certproof" / "assets" / "fonts"
for f in ["IBMPlexSans-Regular.ttf", "IBMPlexSans-SemiBold.ttf", "IBMPlexMono-Regular.ttf"]: font_manager.fontManager.addfont(str(FONTS / f))
plt.rcParams.update({"font.family": "IBM Plex Sans", "font.size": 10, "figure.facecolor": PAPER, "axes.facecolor": PAPER, "savefig.facecolor": PAPER,
    "axes.edgecolor": INK, "axes.labelcolor": INK, "xtick.color": INK, "ytick.color": INK, "text.color": INK, "axes.grid": True, "grid.color": RULE,
    "grid.linewidth": 0.6, "axes.spines.top": False, "axes.spines.right": False, "legend.frameon": False})

def rows(name):
    p = RES / name
    return list(csv.DictReader(open(p, encoding="utf-8"))) if p.exists() else None

def save(fig, name): fig.savefig(OUT / name, dpi=160, bbox_inches="tight"); plt.close(fig); print("wrote", name)

def chart_size():
    r = rows("size_vs_batch.csv")
    if not r: return
    fig, (a, b) = plt.subplots(1, 2, figsize=(11, 4.2))
    for hl, col in ((16, SEAL), (32, OX)):
        for name, ls in (("typical (19-char name)", "-"), ("long (60-char name)", "--")):
            pts = [(int(x["batch_size"]), int(x["payload_bytes"]), int(x["qr_version_M"])) for x in r if int(x["hash_bytes"]) == hl and x["name"] == name]
            a.plot([p[0] for p in pts], [p[1] for p in pts], ls, color=col, marker="o", ms=3, label=f"{hl}-byte hashes, {name.split(' ')[0]} name")
            if ls == "-": b.plot([p[0] for p in pts], [p[2] for p in pts], ls, color=col, marker="o", ms=3, label=f"{hl}-byte hashes")
    for ax in (a, b): ax.set_xscale("log"); ax.axvline(10000, color=SOFT, lw=0.8, ls=":"); ax.set_xlabel("certificates in the batch")
    a.axhline(600, color=OX, lw=1.2); a.text(1.2, 612, "600 B target", color=OX, fontsize=9)
    a.set_ylabel("QR payload (bytes), worst case in batch"); a.set_title("Payload size vs batch size", loc="left", fontweight="bold"); a.legend(fontsize=8, loc="upper left", bbox_to_anchor=(0.02, 0.88))
    b.set_ylabel("QR version at error correction M (higher = denser)"); b.set_title("QR density vs batch size", loc="left", fontweight="bold"); b.legend(fontsize=8)
    a.text(10500, 130, "10,000", color=SOFT, fontsize=8); save(fig, "01-payload-size-vs-batch.png")

def chart_revocation():
    r = rows("revocation_sizes.csv")
    if not r: return
    enc = [("A_sorted_8B", "sorted 8-byte IDs", SOFT), ("B_gcs_fp1e-9", "Golomb-coded set (probabilistic)", "#8C8470"), ("C_bloom_fp1e-9", "Bloom filter (probabilistic)", OX),
           ("D_bitmap_exact", "per-batch bitmap (exact)", "#6E8F7D"), ("E_rice_index_exact", "Rice-coded indices (exact, shipped)", SEAL)]
    fig, ax = plt.subplots(figsize=(10.5, 4.4)); w = 0.16
    for j, (k, lab, col) in enumerate(enc):
        xs = [i + (j - 2) * w for i in range(len(r))]; vals = [int(x[k]) for x in r]
        bars = ax.bar(xs, vals, w, color=col, label=lab)
        for x, v in zip(xs, vals): ax.text(x, v * 1.08, f"{v:,}", ha="center", fontsize=6.5, rotation=90, va="bottom")
    ax.set_yscale("log"); ax.set_ylim(60, 120000)
    ax.set_xticks(range(len(r))); ax.set_xticklabels([f"{int(x['issued']):,} issued\n{x['revoked_pct']}% revoked ({int(x['revoked']):,})" for x in r])
    ax.set_ylabel("revocation list size (bytes, log scale)"); ax.set_title("Revocation list size by encoding", loc="left", fontweight="bold"); ax.legend(fontsize=8, ncol=2, loc="upper left"); ax.grid(axis="x", visible=False)
    save(fig, "02-revocation-sizes.png")

def chart_latency():
    p = RES / "latency_node.json"
    if not p.exists(): return
    d = json.loads(p.read_text(encoding="utf-8")); phone = json.loads((RES / "latency_phone.json").read_text(encoding="utf-8")) if (RES / "latency_phone.json").exists() else None
    fig, (a, b) = plt.subplots(1, 2, figsize=(11, 4))
    st = d["stages"]; labels = ["decode QR + fields", "Ed25519 signature", "Merkle proof (14 hashes)"]; vals = [st["decode"]["p50_ms"], st["signature"]["p50_ms"], st["merkle"]["p50_ms"]]
    a.barh(labels[::-1], vals[::-1], color=[OX, SEAL, "#8C8470"]); a.set_xscale("log"); a.set_xlim(0.005, 5)
    for i, v in enumerate(vals[::-1]): a.text(v * 1.15, i, f"{v:.3f} ms", va="center", fontsize=9)
    v = d["verdict"]; a.set_title(f"Where one verification spends its time (median)\nfull verdict: median {v['p50_ms']:.2f} ms, p99 {v['p99_ms']:.2f} ms, slowest {v['max_ms']:.1f} ms of {v['n']:,}", loc="left", fontsize=10, fontweight="bold")
    a.set_xlabel("milliseconds (log scale)"); a.grid(axis="y", visible=False)
    xs = [r["batches"] for r in d["startup"]]; ys = [r["ms"] for r in d["startup"]]
    b.plot(xs, ys, "o-", color=SEAL, label="this laptop (Node)")
    if phone and phone.get("accept_batch_ms_median"): b.plot(xs, [phone["accept_batch_ms_median"] * x for x in xs], "s--", color=OX, label=f"phone (projected from {phone['accept_batch_ms_median']:.1f} ms per batch)")
    b.set_xscale("log"); b.set_yscale("log"); b.set_xlabel("batches stored on the device"); b.set_ylabel("milliseconds to rebuild the trust store at start-up")
    b.set_title("Start-up cost grows with the number of batches", loc="left", fontsize=10, fontweight="bold"); b.legend(fontsize=8)
    save(fig, "03-latency.png")

def chart_scan():
    r = rows("scan_sim.csv")
    if not r: return
    A = [x for x in r if x["group"].startswith("A")]
    fig, (a, b) = plt.subplots(1, 2, figsize=(11.5, 4.2), sharey=True)
    col = {"L": "#6E8F7D", "M": SEAL, "Q": OX}
    for ax, mode, ttl in ((a, "app960", "Before: whole frame shrunk to 960 px"), (b, "shipped", "Shipped: central square at full resolution, alternating denoise")):
        for e in "LMQ":
            pts = sorted((float(x["px_per_module"]), float(x["attempt_success_rate"]) * 100) for x in A if x["mode"] == mode and x["ecc"] == e)
            ax.scatter([p[0] for p in pts], [p[1] for p in pts], s=22, color=col[e], alpha=.75, label=f"error correction {e}")
        ax.set_title(ttl, loc="left", fontsize=10, fontweight="bold"); ax.set_xlabel("pixels per QR module in the analysed image"); ax.set_ylim(-3, 103); ax.axvline(4, color=SOFT, lw=.8, ls=":")
    a.set_ylabel("attempts that read the certificate within about half a second (%)"); a.legend(fontsize=8, loc="lower right")
    fig.suptitle("SIMULATED print and photograph: reading success against how large the code appears (3 print sizes x 4 distances x 3 error-correction levels)", fontsize=9, x=0.01, ha="left", y=1.02)
    save(fig, "04-scan-size-and-distance.png")
    base = {"blur": 0.8, "noise": 4, "jpeg": 80, "tilt": 10, "light": 0.25, "gain_mm": 0.05}
    names = {"blur": "defocus blur (sigma, px)", "noise": "sensor noise (sigma)", "jpeg": "JPEG quality", "tilt": "tilt (degrees)", "light": "uneven lighting (0 to 1)", "gain_mm": "ink spread (mm)"}
    fig, axs = plt.subplots(2, 3, figsize=(11.5, 6), sharey=True)
    for ax, (k, lab) in zip(axs.flat, names.items()):
        pts = sorted({float(x[k]): x for x in r if x["group"] == "B_" + k or (x["group"].startswith("A") and x["ecc"] == "M" and x["qr_mm"] == "44" and x["frac"] == "0.5" and x["mode"] == "shipped")}.items())
        ax.plot([p[0] for p in pts], [float(p[1]["attempt_success_rate"]) * 100 for p in pts], "o-", color=SEAL, label="attempt")
        ax.plot([p[0] for p in pts], [float(p[1]["frame_success_rate"]) * 100 for p in pts], "o--", color=OX, ms=3, label="single frame")
        ax.set_xlabel(lab); ax.set_ylim(-3, 103); ax.axvline(base[k], color=SOFT, lw=.8, ls=":")
        if k == "jpeg": ax.invert_xaxis()
    axs[0][0].set_ylabel("read successfully (%)"); axs[1][0].set_ylabel("read successfully (%)"); axs[0][0].legend(fontsize=8)
    fig.suptitle("SIMULATED: one degradation at a time (error correction M, 44 mm, filling half the frame height). Dotted line = baseline setting", fontsize=9, x=0.01, ha="left", y=0.995)
    fig.tight_layout(); save(fig, "05-scan-degradations.png")
    C = [x for x in r if x["group"] == "C_hash_size"]
    fig, ax = plt.subplots(figsize=(6.5, 4)); fr = sorted({float(x["frac"]) for x in C}); w = .35
    for j, (h, c) in enumerate(((16, SEAL), (32, OX))):
        v = [next(float(x["attempt_success_rate"]) * 100 for x in C if int(x["hash"]) == h and float(x["frac"]) == f) for f in fr]
        ax.bar([i + (j - .5) * w for i in range(len(fr))], v, w, color=c, label=f"{h}-byte hashes (QR version {next(x['qr_version'] for x in C if int(x['hash']) == h)})")
    ax.set_xticks(range(len(fr))); ax.set_xticklabels([f"fills {int(f * 100)}% of frame" for f in fr]); ax.set_ylabel("attempts read (%)"); ax.legend(fontsize=8)
    ax.set_title("SIMULATED: cost of 32-byte hashes (denser QR)", loc="left", fontsize=10, fontweight="bold"); save(fig, "06-scan-hash-ablation.png")

def chart_damage():
    r = rows("scan_sim.csv")
    if not r: return
    D = [x for x in r if x["group"] == "D_damage"]
    if not D: return
    base0 = {x["ecc"]: x for x in r if x["group"].startswith("A") and x["mode"] == "shipped" and x["qr_mm"] == "44" and x["frac"] == "0.65"}
    fig, (a, b) = plt.subplots(1, 2, figsize=(11, 4), sharey=True); col = {"L": "#6E8F7D", "M": SEAL, "Q": OX}
    for ax, key, ttl in ((a, "attempt_success_rate", "Attempt (about half a second of video)"), (b, "frame_success_rate", "Single frame")):
        for e in "LMQ":
            pts = [(0, float(base0[e][key]) * 100)] + sorted((float(x["damage"]), float(x[key]) * 100) for x in D if x["ecc"] == e)
            ax.plot([p[0] for p in pts], [p[1] for p in pts], "o-", color=col[e], label=f"error correction {e}")
        ax.set_xlabel("share of the code area damaged (creases, smudges, scratches), %"); ax.set_title(ttl, loc="left", fontsize=10, fontweight="bold"); ax.set_ylim(-3, 103)
    a.set_ylabel("read successfully (%)"); a.legend(fontsize=8)
    fig.suptitle("SIMULATED: why error correction matters (44 mm code filling 65% of the frame height)", fontsize=9, x=0.01, ha="left", y=1.02)
    save(fig, "07-scan-damage.png")

if __name__ == "__main__":
    chart_size(); chart_revocation(); chart_latency(); chart_scan(); chart_damage()
