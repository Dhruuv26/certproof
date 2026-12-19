# Final-year report map

Chapter names are a suggested outline; rename to your department's template. Every number below is generated into `docs/BENCHMARKS.md` from `bench/results/`, and `scripts/reproduce.py` re-creates them from a fresh clone.

## Chapters to artifacts
| Chapter | Content | Artifacts |
|---|---|---|
| 1. Introduction | Problem (fake degree PDFs, slow manual verification), objectives, the headline claim, scope (degree certificates, fictional college KVIT, no blockchain, no native app) | `README.md`, section "The headline claim" of `docs/BENCHMARKS.md` |
| 2. Background and related work | Digital signatures (Ed25519), Merkle trees, QR codes and error correction, Golomb-Rice coding, PWAs and service workers | Write from your own reading. Design decisions are in `spec/FORMAT.md` |
| 3. Requirements and threat model | Assets, actors, trust assumptions, non-goals | `docs/THREAT_MODEL.md` |
| 4. Design | Trust chain, canonical encoding, hashes, QR payload, key manifest and rotation, revocation list, verification order | `spec/FORMAT.md`, `spec/vectors/*.json`, README architecture section |
| 5. Implementation | Python issuer (CLI and web UI), TypeScript verifier (PWA), reference verifier, design system | `issuer/`, `verifier/`, `docs/ISSUER_UI.md`, `docs/screens/` (01 to 16 and issuer-01 to 06) |
| 6. Testing and security evaluation | Golden vectors in both languages, 37 certificate attacks, 15 data-feed attacks, 5,031 single-bit mutations, 1,500-case differential fuzz, negative controls | `docs/ATTACKS.md`, `attacks/`, `issuer/tests/`, `verifier/tests/` |
| 7. Performance evaluation | Verification latency, QR size vs batch size, revocation list size, start-up cost, scan reliability (simulated), screen-to-phone test | `docs/BENCHMARKS.md`, `bench/charts/01` to `08`, `bench/results/*` |
| 8. Reproducibility | One-command fresh-clone reproduction | `scripts/reproduce.py`, `docs/REPRODUCTION.md` |
| 9. Demonstration | 5-minute script, demo certificates | `docs/DEMO_SCRIPT.md`, `issuer/tools/make_demo.py` |
| 10. Limitations and future work | See the "must not claim" list; lazy batch verification; real-paper scan test; iOS; marksheets; non-Latin names on PDFs | `docs/THREAT_MODEL.md`, this file |

## Figures and tables
| Report item | Source |
|---|---|
| QR payload size vs batch size | `bench/charts/01-payload-size-vs-batch.png`, `bench/results/size_vs_batch.csv` |
| Revocation list sizes (Rice vs Bloom) | `bench/charts/02-revocation-sizes.png`, `bench/results/revocation_sizes.csv` |
| Verification latency | `bench/charts/03-latency.png`, `bench/results/latency_node.json`, `bench/results/latency_phone.json` |
| Scan reliability by size and distance (simulated) | `bench/charts/04-scan-size-and-distance.png` |
| Degradations (blur, noise, tilt, ink spread) | `bench/charts/05-scan-degradations.png` |
| Hash size vs scan reliability | `bench/charts/06-scan-hash-ablation.png` |
| Damage tolerance by error-correction level | `bench/charts/07-scan-damage.png` |
| Screen-to-phone scan test (real device, not paper) | `bench/charts/08-scan-screen.png`, `bench/results/scan_screen.csv` |
| Attack table | `docs/ATTACKS.md` |
| Application screens | `docs/screens/` |

## Claims you can make
- Verification takes a median of **1.23 ms** (p99 2.32 ms, slowest 19.2 ms) per certificate over all 10,000 certificates of a batch on the laptop (Node), payload to verdict, signature included. **Measured.**
- On one Android phone the self-test measured median **1.30 ms**, p99 **2.10 ms**, max 3.1 ms over 3,000 verifications (timer resolution 0.1 ms). **Measured on phone**, one device.
- The QR payload for a real signed 10,000-certificate batch is at most **337 bytes**, under the 600-byte claim. **Measured.**
- The app loads and verifies with the server stopped and the browser restarted (automated Chromium test), and you confirmed an airplane-mode run on your phone. **Measured and your report.**
- All **37** certificate attacks and **15** data-feed attacks give the expected verdict in both TypeScript and Python; no single-bit flip or truncation of 3 genuine payloads (5,031 mutations) is accepted; 1,500 random mutations agree in both languages. **Measured.**
- Revocation list of 10,000 certificates: **121 B** at 1% revoked, **382 B** at 5%. **Measured.**
- The reproduction script, run on a fresh local clone, regenerates the deterministic files byte for byte (attack corpus, size tables, revocation sizes, the 10,000-certificate fixture) and a 20-cell sample of the scan simulation matches exactly. **Measured**.
- In a screen-to-phone test (laptop screen, one phone), **52 of 60** trials read and verified VALID; all trials at 30 mm and larger read; 20 mm codes failed or were slow. **Measured on phone**, 5 trials per variant.

## Claims you must not make
- **Do not say it works on real printed paper.** No printer was used. Scan reliability figures are **simulated** (one decoder, jsQR; one payload; 12 attempts per cell, about +/-15 points of noise).
- Do not say the screen test validates the error-correction choice. A screen has no ink spread, smudging or tearing, so level L read 100% at 20 to 60 mm on screen. The choice of **M** rests on the **simulation** (L fails at 3 to 6% damage; Q is denser).
- Do not say it was tested on iOS, Safari or any browser other than Brave on one Android phone and the Linux test Chromium.
- Do not say more about the issuer web UI on Windows than this: one manual run (issued a 10-certificate batch, downloaded and opened a PDF) plus the automated tests. The browser tests (Chromium) ran on Linux only, and nothing was run on macOS.
- Do not say a copied or wrongly presented genuine certificate is detected. It verifies; a person must compare the name.
- Do not say revocations take effect instantly. They reach an offline phone only after it syncs.
- Do not say names in any script can be printed on the PDF: the PDFs print Latin-script names only.
- Do not describe the phone speed as a distribution beyond this one device, and do not state a phone figure for other phones.
- Do not say a stolen signing key is harmless: certificates forged before the theft is reported are indistinguishable.
- Do not claim protection against root key compromise or a compromised build or hosting supply chain.
