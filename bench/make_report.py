"""Writes docs/BENCHMARKS.md from bench/results/* so the numbers in the report cannot drift from the data."""
import csv, json, pathlib
H = pathlib.Path(__file__).resolve().parent; R = H / "results"; D = H.parent / "docs"
rd = lambda n: list(csv.DictReader(open(R / n, encoding="utf-8")))
size, rev, sim = rd("size_vs_batch.csv"), rd("revocation_sizes.csv"), rd("scan_sim.csv")
lat = json.loads((R / "latency_node.json").read_text(encoding="utf-8"))
phone = json.loads((R / "latency_phone.json").read_text(encoding="utf-8")) if (R / "latency_phone.json").exists() else None
scr = list(csv.DictReader(open(R / "scan_screen_summary.csv", encoding="utf-8"))) if (R / "scan_screen_summary.csv").exists() else None
pct = lambda x: f"{float(x) * 100:.0f}%"
sz = lambda n, name, hl: next(x for x in size if int(x["batch_size"]) == n and x["name"].startswith(name) and int(x["hash_bytes"]) == hl)
a = lambda ecc, mm, fr, mode: next(x for x in sim if x["group"].startswith("A") and x["ecc"] == ecc and x["qr_mm"] == str(mm) and x["frac"] == str(fr) and x["mode"] == mode)
b = lambda k, v: next(x for x in sim if x["group"] == "B_" + k and float(x[k]) == v)
base = a("M", 44, 0.5, "shipped")
mean = {m: [sum(float(x[k]) for x in sim if x["group"].startswith("A") and x["mode"] == m) / 36 * 100 for k in ("attempt_success_rate", "frame_success_rate")] for m in ("app960", "shipped")}
v = lat["verdict"]; st = lat["stages"]; su = {r["batches"]: r["ms"] for r in lat["startup"]}

def _screen():
    if not scr: return "**The real-device test (laptop screen to your phone) is in `docs/SCAN_TEST.md`.**"
    tot = sum(int(r["trials"]) for r in scr); ok = sum(int(r["read"]) for r in scr)
    rows = "\n".join(f"| {r['variant']} | {r['read']}/{r['trials']} | {r['median_ms'] or '-'} | {r['max_ms'] or '-'} |" for r in scr)
    return (f"### Real device: laptop screen to phone (measured on phone, **not paper**)\n\n{ok} of {tot} trials read and verified VALID. "
            "Only 5 trials per variant and one phone, so a variant's rate moves in steps of 20 points. "
            "A screen is backlit and has no ink spread, so these say nothing about print quality.\n\n"
            "| Variant | Read | Median ms | Max ms |\n|---|---|---|---|\n" + rows + "\n\n![screen to phone](../bench/charts/08-scan-screen.png)")
L = f"""# Benchmarks and measurements

Everything here is generated from `bench/results/` by `bench/make_report.py`. **Provenance is stated for every number**: *measured* (real code, real signatures, this laptop),
*measured on phone* (your Brave on Android), or *simulated* (a model of printing and photographing; no printer was used).

## The headline claim

> Verifies in under 100 ms, fully offline, QR under 600 bytes for 10,000-certificate batches, all tampering detected.

| Claim | Result | Provenance |
|---|---|---|
| Verification under 100 ms | median **{v['p50_ms']:.2f} ms**, p99 **{v['p99_ms']:.2f} ms**, slowest {v['max_ms']:.1f} ms over all {v['n']:,} certificates of a 10,000 batch (payload to verdict, signature included). On your phone the app showed 2 to 5 ms per result in week 5{'; the self-test page measured median ' + f"{phone['p50_ms']:.2f} ms, p99 {phone['p99_ms']:.2f} ms" if phone else '; run the self-test page for the full distribution (docs/SCAN_TEST.md)'}. | measured ({lat['machine']}, Node {lat['node']}); phone as stated |
| Fully offline | The PWA loads and verifies after the server is stopped and the browser is fully restarted (automated, real Chromium), and the airplane-mode test on your Brave phone was reported as passing after the week 5 fix. | measured |
| QR under 600 bytes at 10,000 certificates | **{sz(10000, 'typ', 16)['payload_bytes']} bytes** with a typical name, **{sz(10000, 'long', 16)['payload_bytes']} bytes** with a 60-character name (proof depth {sz(10000, 'typ', 16)['max_proof_depth']}). A real signed 10,000-certificate batch measured 229 to 337 bytes. QR version {sz(10000, 'typ', 16)['qr_version_M']} to {sz(10000, 'long', 16)['qr_version_M']} at error correction M. | measured / computed from the real encoder |
| All tampering detected | **37 certificate attacks and 15 data-feed attacks** all give the expected verdict in both languages; **no** single-bit flip or truncation of a genuine certificate is ever accepted (5,031 mutations); 1,500 random mutations give identical verdicts in TypeScript and Python. Negative controls confirm the suite fails when the verifier is deliberately broken. See `docs/ATTACKS.md`. | measured |

## 1. QR size against batch size

![payload size](../bench/charts/01-payload-size-vs-batch.png)

| Batch | Proof depth | 16-byte hashes (shipped): typical / long name | QR ver. @M | 32-byte hashes: typical / long name | QR ver. @M |
|---|---|---|---|---|---|
""" + "\n".join(f"| {int(n):,} | {sz(n, 'typ', 16)['max_proof_depth']} | {sz(n, 'typ', 16)['payload_bytes']} / {sz(n, 'long', 16)['payload_bytes']} B | {sz(n, 'typ', 16)['qr_version_M']} / {sz(n, 'long', 16)['qr_version_M']} | {sz(n, 'typ', 32)['payload_bytes']} / {sz(n, 'long', 32)['payload_bytes']} B | {sz(n, 'typ', 32)['qr_version_M']} / {sz(n, 'long', 32)['qr_version_M']} |" for n in (1, 100, 1000, 10000, 20000, 65536)) + f"""

**Why 16-byte hashes.** At 10,000 certificates, 32-byte hashes would still fit under 600 bytes ({sz(10000, 'typ', 32)['payload_bytes']} to {sz(10000, 'long', 32)['payload_bytes']}) but the code would be version {sz(10000, 'typ', 32)['qr_version_M']} to {sz(10000, 'long', 32)['qr_version_M']} instead of {sz(10000, 'typ', 16)['qr_version_M']} to {sz(10000, 'long', 16)['qr_version_M']}, and they exceed 600 bytes from about 20,000 certificates.
The simulated scan test (section 4) shows the cost of density: with 32-byte hashes a code filling half the frame is read {pct(next(x for x in sim if x['group']=='C_hash_size' and x['hash']=='32' and x['frac']=='0.5')['attempt_success_rate'])} of the time, against {pct(next(x for x in sim if x['group']=='C_hash_size' and x['hash']=='16' and x['frac']=='0.5')['attempt_success_rate'])} for 16-byte hashes. The security argument for truncation is in `spec/FORMAT.md` (the issuer chooses every leaf, and each certificate is also signed).
The format caps a batch at 65,536 certificates (2-byte leaf index); the payload stops growing at depth 16.

## 2. Revocation list size

![revocation sizes](../bench/charts/02-revocation-sizes.png)

| Issued | Revoked | Sorted 8-byte IDs | Golomb-coded set | Bloom (FP 1e-9) | Bitmap | **Rice-coded indices (shipped)** |
|---|---|---|---|---|---|---|
""" + "\n".join(f"| {int(x['issued']):,} | {x['revoked_pct']}% ({int(x['revoked']):,}) | {int(x['A_sorted_8B']):,} B | {int(x['B_gcs_fp1e-9']):,} B | {int(x['C_bloom_fp1e-9']):,} B | {int(x['D_bitmap_exact']):,} B | **{int(x['E_rice_index_exact']):,} B** |" for x in rev) + f"""

The shipped encoding is exact (no false positives) and the smallest, because a certificate's position in its batch needs far fewer bits than a 64-bit hash. Golomb-coded sets and Bloom filters are probabilistic: a false positive would mark a genuine certificate REVOKED.

## 3. Speed

![latency](../bench/charts/03-latency.png)

- Per stage (median): decode **{st['decode']['p50_ms']:.3f} ms**, Ed25519 signature **{st['signature']['p50_ms']:.3f} ms**, Merkle proof **{st['merkle']['p50_ms']:.3f} ms**. The signature is about {st['signature']['p50_ms'] / v['p50_ms'] * 100:.0f}% of the total; everything else is noise.
- **Start-up cost** (rebuilding the trust store from storage re-checks one signature per batch): {su[1]:.1f} ms for 1 batch, {su[100]:.0f} ms for 100, {su[1000]:,.0f} ms for 1,000 on this laptop; about {su[1000] / 1000:.2f} ms per batch{f", and {phone['accept_batch_ms_median']:.1f} ms per batch on your phone" if phone else ' (the self-test page measures the phone figure)'}. A college with a few dozen batches is fine; this grows linearly, and verifying batches lazily on first use would remove it if it ever matters.
- Camera decoding is a separate cost from verification: jsQR takes about 40 to 80 ms per frame on this laptop for the 576-pixel central square. The "under 100 ms" claim is defined as payload to verdict, camera decode reported separately.

## 4. Scan reliability: SIMULATED print and photograph

**No printer was used.** `bench/scan_sim.py` renders the real 330-byte certificate payload as a QR code and passes it through a model of printing (ink spread) and photographing (code fills 25 to 65% of the frame height, perspective tilt, uneven lighting, defocus, sensor noise, JPEG compression, caption text beside the code), then decodes it with **jsQR, the decoder the app uses**, requiring a byte-exact match.
An *attempt* is six consecutive jittered frames (about half a second of video at the app's scan rate). Each cell is 12 attempts, so **differences under about 15 percentage points are sampling noise**. Only one decoder (jsQR) and one payload were tested; a real phone camera, real paper and real printers are not modelled and may differ in either direction.
{_screen()}

![size and distance](../bench/charts/04-scan-size-and-distance.png)

What the simulation changed in the app: the scanner used to shrink each frame to 960 px; it now decodes the central square (where the on-screen frame points) at native resolution, alternating raw and lightly denoised copies, with the whole frame every fifth try. Averaged over all 36 size, distance and error-correction cells, a half-second attempt reads **{mean['shipped'][0]:.0f}%** (single frame **{mean['shipped'][1]:.0f}%**) against **{mean['app960'][0]:.0f}%** ({mean['app960'][1]:.0f}%) before. At the default (44 mm code, error correction M, filling half the frame height) the rate is **{pct(base['attempt_success_rate'])}** ({pct(a('M', 44, 0.5, 'app960')['attempt_success_rate'])} before); filling 65% of the frame it is **{pct(a('M', 44, 0.65, 'shipped')['attempt_success_rate'])}**.
The rule of thumb is about 4 pixels per module in the analysed image: a code needs to fill roughly half the camera frame, i.e. hold the phone about 15 to 20 cm from a 44 mm code. Codes printed at 25 mm are marginal.

![degradations](../bench/charts/05-scan-degradations.png)

With the shipped scanner (half-frame, M, 44 mm): defocus blur of sigma 2.5 px or more reads nothing (**hold steady and let the camera focus**); sensor noise sigma 10 still reads {pct(b('noise', 10)['attempt_success_rate'])} (raw jsQR would read 0%); tilt up to 30 degrees is fine, 45 degrees reads {pct(b('tilt', 45)['attempt_success_rate'])}; ink spread of 0.15 mm or more (cheap inkjet on plain paper) drops to {pct(b('gain_mm', 0.15)['attempt_success_rate'])}, so **print certificates on a laser printer or at a print shop**. The flat or rising curves for JPEG quality and lighting are within sampling noise (low-quality JPEG smooths sensor noise slightly).

![damage](../bench/charts/07-scan-damage.png)

Error correction level **M is the default**: level L collapses with only a few percent of the code damaged, M tolerates about 6%, and level Q tolerates more but is denser, so it reads worse when the print is clean. (The damage model is random white and black blocks; real creases and stains are a different shape.)

![hash size](../bench/charts/06-scan-hash-ablation.png)

## What this does not show
- Real printing and photographing (no printer), other decoders (ZXing, the phone's native scanner), other phones, or very bad light.
- Phone speed is one device (Android, 8 cores, 4 GB) measured while online; the CPU-bound check does not depend on the network, but other phones may differ.
- The screen-to-phone scan test has 5 trials per variant; it cannot resolve differences smaller than 20 points.

## Reproduce
```
python issuer/tools/make_bench_batch.py 10000 verifier/tests/fixtures/batch10k.json
python bench/size_vs_batch.py ; python bench/revocation_sizes.py
cd verifier && BENCH_OUT=../bench/results/latency_node.json npx vitest run tests/bench.test.ts && cd ..
python bench/scan_sim.py run /tmp/scansim 240     # repeat until it prints "all done" (about 20 minutes in total)
python bench/scan_sim.py aggregate /tmp/scansim
python bench/make_charts.py ; python bench/make_report.py
```
"""
(D / "BENCHMARKS.md").write_text(L, encoding="utf-8", newline="\n"); print("wrote docs/BENCHMARKS.md", len(L), "chars")
