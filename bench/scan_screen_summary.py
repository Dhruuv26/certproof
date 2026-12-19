"""Summarises the real-device (laptop screen -> phone) scan timing log. Input: bench/results/scan_screen.csv with columns trial,variant,result,ms_to_read
(the self-test page's 'Copy as CSV' output). A trial counts as a success when its result starts with 'read'."""
import csv, pathlib, statistics, sys
R = pathlib.Path(__file__).parent / "results"; src = R / "scan_screen.csv"
if not src.exists(): sys.exit("save the self-test page's CSV as bench/results/scan_screen.csv first")
rows = list(csv.DictReader(open(src, encoding="utf-8"))); by = {}
for r in rows: by.setdefault(r["variant"], []).append(r)
out = []
for v, rs in sorted(by.items()):
    ok = [float(r["ms_to_read"]) for r in rs if r["result"].startswith("read")]
    out.append({"variant": v, "trials": len(rs), "read": len(ok), "success_rate": round(len(ok) / len(rs), 2), "median_ms": round(statistics.median(ok)) if ok else "", "max_ms": round(max(ok)) if ok else ""})
with open(R / "scan_screen_summary.csv", "w", newline="", encoding="utf-8") as f: w = csv.DictWriter(f, fieldnames=list(out[0])); w.writeheader(); w.writerows(out)
print(f"{'variant':<14}{'trials':>7}{'read':>6}{'rate':>7}{'median ms':>11}{'max ms':>8}")
for o in out: print(f"{o['variant']:<14}{o['trials']:>7}{o['read']:>6}{o['success_rate']:>7.0%}{o['median_ms']:>11}{o['max_ms']:>8}")
sys.path.insert(0, str(pathlib.Path(__file__).parent))
import make_charts as mc, matplotlib.pyplot as plt
fig, ax = plt.subplots(figsize=(10, 3.8)); labels = [o["variant"] for o in out]
ax.bar(range(len(out)), [o["success_rate"] * 100 for o in out], color=mc.SEAL); ax.set_xticks(range(len(out))); ax.set_xticklabels([l.replace("ECC ", "").replace(" mm", "\nmm") for l in labels], fontsize=8)
for i, o in enumerate(out): ax.text(i, o["success_rate"] * 100 + 2, f"{o['median_ms']} ms" if o["median_ms"] != "" else "", ha="center", fontsize=7)
ax.set_ylim(0, 112); ax.set_ylabel("trials read (%)"); ax.set_title("REAL DEVICE: laptop screen to phone, by error correction and displayed size (label = median time to read)", loc="left", fontsize=9, fontweight="bold")
mc.save(fig, "08-scan-screen.png")
