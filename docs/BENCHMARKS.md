# Benchmarks and measurements

Everything here is generated from `bench/results/` by `bench/make_report.py`. **Provenance is stated for every number**: *measured* (real code, real signatures, this laptop),
*measured on phone* (your Brave on Android), or *simulated* (a model of printing and photographing; no printer was used).

## The headline claim

> Verifies in under 100 ms, fully offline, QR under 600 bytes for 10,000-certificate batches, all tampering detected.

| Claim | Result | Provenance |
|---|---|---|
| Verification under 100 ms | median **1.23 ms**, p99 **2.32 ms**, slowest 19.2 ms over all 10,000 certificates of a 10,000 batch (payload to verdict, signature included). On your phone the app showed 2 to 5 ms per result in week 5; the self-test page measured median 1.30 ms, p99 2.10 ms. | measured (Intel(R) Xeon(R) Processor @ 2.30GHz x1, Node v22.23.5); phone as stated |
| Fully offline | The PWA loads and verifies after the server is stopped and the browser is fully restarted (automated, real Chromium), and the airplane-mode test on your Brave phone was reported as passing after the week 5 fix. | measured |
| QR under 600 bytes at 10,000 certificates | **333 bytes** with a typical name, **374 bytes** with a 60-character name (proof depth 14). A real signed 10,000-certificate batch measured 229 to 337 bytes. QR version 14 to 15 at error correction M. | measured / computed from the real encoder |
| All tampering detected | **37 certificate attacks and 15 data-feed attacks** all give the expected verdict in both languages; **no** single-bit flip or truncation of a genuine certificate is ever accepted (5,031 mutations); 1,500 random mutations give identical verdicts in TypeScript and Python. Negative controls confirm the suite fails when the verifier is deliberately broken. See `docs/ATTACKS.md`. | measured |

## 1. QR size against batch size

![payload size](../bench/charts/01-payload-size-vs-batch.png)

| Batch | Proof depth | 16-byte hashes (shipped): typical / long name | QR ver. @M | 32-byte hashes: typical / long name | QR ver. @M |
|---|---|---|---|---|---|
| 1 | 0 | 109 / 150 B | 7 / 8 | 109 / 150 B | 7 / 8 |
| 100 | 7 | 221 / 262 B | 11 / 12 | 333 / 374 B | 14 / 15 |
| 1,000 | 10 | 269 / 310 B | 12 / 13 | 429 / 470 B | 16 / 17 |
| 10,000 | 14 | 333 / 374 B | 14 / 15 | 557 / 598 B | 18 / 19 |
| 20,000 | 15 | 349 / 390 B | 14 / 15 | 589 / 630 B | 19 / 20 |
| 65,536 | 16 | 365 / 406 B | 15 / 15 | 621 / 662 B | 19 / 20 |

**Why 16-byte hashes.** At 10,000 certificates, 32-byte hashes would still fit under 600 bytes (557 to 598) but the code would be version 18 to 19 instead of 14 to 15, and they exceed 600 bytes from about 20,000 certificates.
The simulated scan test (section 4) shows the cost of density: with 32-byte hashes a code filling half the frame is read 42% of the time, against 83% for 16-byte hashes. The security argument for truncation is in `spec/FORMAT.md` (the issuer chooses every leaf, and each certificate is also signed).
The format caps a batch at 65,536 certificates (2-byte leaf index); the payload stops growing at depth 16.

## 2. Revocation list size

![revocation sizes](../bench/charts/02-revocation-sizes.png)

| Issued | Revoked | Sorted 8-byte IDs | Golomb-coded set | Bloom (FP 1e-9) | Bitmap | **Rice-coded indices (shipped)** |
|---|---|---|---|---|---|---|
| 10,000 | 1% (100) | 800 B | 395 B | 540 B | 1,252 B | **121 B** |
| 10,000 | 5% (500) | 4,000 B | 1,974 B | 2,696 B | 1,252 B | **382 B** |
| 100,000 | 1% (1,000) | 8,000 B | 3,948 B | 5,392 B | 12,520 B | **1,080 B** |
| 100,000 | 5% (5,000) | 40,000 B | 19,738 B | 26,958 B | 12,520 B | **3,703 B** |

The shipped encoding is exact (no false positives) and the smallest, because a certificate's position in its batch needs far fewer bits than a 64-bit hash. Golomb-coded sets and Bloom filters are probabilistic: a false positive would mark a genuine certificate REVOKED.

## 3. Speed

![latency](../bench/charts/03-latency.png)

- Per stage (median): decode **0.012 ms**, Ed25519 signature **1.131 ms**, Merkle proof **0.015 ms**. The signature is about 92% of the total; everything else is noise.
- **Start-up cost** (rebuilding the trust store from storage re-checks one signature per batch): 2.6 ms for 1 batch, 122 ms for 100, 1,250 ms for 1,000 on this laptop; about 1.25 ms per batch, and 1.2 ms per batch on your phone. A college with a few dozen batches is fine; this grows linearly, and verifying batches lazily on first use would remove it if it ever matters.
- Camera decoding is a separate cost from verification: jsQR takes about 40 to 80 ms per frame on this laptop for the 576-pixel central square. The "under 100 ms" claim is defined as payload to verdict, camera decode reported separately.

## 4. Scan reliability: SIMULATED print and photograph

**No printer was used.** `bench/scan_sim.py` renders the real 330-byte certificate payload as a QR code and passes it through a model of printing (ink spread) and photographing (code fills 25 to 65% of the frame height, perspective tilt, uneven lighting, defocus, sensor noise, JPEG compression, caption text beside the code), then decodes it with **jsQR, the decoder the app uses**, requiring a byte-exact match.
An *attempt* is six consecutive jittered frames (about half a second of video at the app's scan rate). Each cell is 12 attempts, so **differences under about 15 percentage points are sampling noise**. Only one decoder (jsQR) and one payload were tested; a real phone camera, real paper and real printers are not modelled and may differ in either direction.
### Real device: laptop screen to phone (measured on phone, **not paper**)

52 of 60 trials read and verified VALID. Only 5 trials per variant and one phone, so a variant's rate moves in steps of 20 points. A screen is backlit and has no ink spread, so these say nothing about print quality.

| Variant | Read | Median ms | Max ms |
|---|---|---|---|
| ECC L 20 mm | 5/5 | 5533 | 10252 |
| ECC L 30 mm | 5/5 | 1136 | 1817 |
| ECC L 44 mm | 5/5 | 1148 | 1618 |
| ECC L 60 mm | 5/5 | 1212 | 1893 |
| ECC M 20 mm | 2/5 | 6826 | 7450 |
| ECC M 30 mm | 5/5 | 1250 | 1496 |
| ECC M 44 mm | 5/5 | 1012 | 1180 |
| ECC M 60 mm | 5/5 | 961 | 1461 |
| ECC Q 20 mm | 0/5 | - | - |
| ECC Q 30 mm | 5/5 | 1414 | 2385 |
| ECC Q 44 mm | 5/5 | 1123 | 1259 |
| ECC Q 60 mm | 5/5 | 1024 | 1196 |

![screen to phone](../bench/charts/08-scan-screen.png)

![size and distance](../bench/charts/04-scan-size-and-distance.png)

What the simulation changed in the app: the scanner used to shrink each frame to 960 px; it now decodes the central square (where the on-screen frame points) at native resolution, alternating raw and lightly denoised copies, with the whole frame every fifth try. Averaged over all 36 size, distance and error-correction cells, a half-second attempt reads **56%** (single frame **32%**) against **50%** (22%) before. At the default (44 mm code, error correction M, filling half the frame height) the rate is **83%** (67% before); filling 65% of the frame it is **100%**.
The rule of thumb is about 4 pixels per module in the analysed image: a code needs to fill roughly half the camera frame, i.e. hold the phone about 15 to 20 cm from a 44 mm code. Codes printed at 25 mm are marginal.

![degradations](../bench/charts/05-scan-degradations.png)

With the shipped scanner (half-frame, M, 44 mm): defocus blur of sigma 2.5 px or more reads nothing (**hold steady and let the camera focus**); sensor noise sigma 10 still reads 50% (raw jsQR would read 0%); tilt up to 30 degrees is fine, 45 degrees reads 25%; ink spread of 0.15 mm or more (cheap inkjet on plain paper) drops to 33%, so **print certificates on a laser printer or at a print shop**. The flat or rising curves for JPEG quality and lighting are within sampling noise (low-quality JPEG smooths sensor noise slightly).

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
