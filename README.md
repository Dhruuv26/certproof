# CertProof

Tamper-proof degree-certificate verification that works **fully offline**. A fictional college (Kaveri Valley Institute of Technology, KVIT) signs each certificate; the printed PDF carries a QR code; a phone web app (PWA) checks it with no internet.

> **Headline claim:** verifies in under 100 ms, fully offline, QR under 600 bytes for 10,000-certificate batches, all tampering detected.

| ![valid](docs/screens/06-valid.png) | ![revoked](docs/screens/07-revoked.png) | ![invalid](docs/screens/08-invalid.png) |
|---|---|---|
| VALID | REVOKED | INVALID |

## The idea
The college signs each certificate with Ed25519. Certificates are grouped into a **batch** and hashed into a Merkle tree; the signed batch record fixes the tree root. The QR on each PDF holds the certificate fields, its signature and a short Merkle proof (about 330 bytes). The phone needs only the college's published key list, batch records and revocation list, which it downloads when online and re-checks on every start. The name shown on screen comes **from the QR, never from the printed text**.

## Results (provenance stated for each)
| Claim | Result | Provenance |
|---|---|---|
| Verification under 100 ms | median **1.23 ms**, p99 **2.32 ms** over 10,000 certificates (payload to verdict); phone self-test median **1.30 ms**, p99 **2.10 ms** | measured (laptop, Node); measured on phone (one device) |
| Fully offline | works with the server stopped and the browser restarted; airplane-mode run passed on the author's phone | automated Chromium test; author's report |
| QR under 600 B at 10,000 certificates | real signed batch max **337 B** | measured |
| All tampering detected | **37** certificate attacks + **15** data-feed attacks as expected in TypeScript and Python; 5,031 bit-flip/truncation mutations never accepted; 1,500-case differential fuzz identical | measured (`docs/ATTACKS.md`) |
| Revocation list, 10,000 issued | 121 B at 1% revoked, 382 B at 5% | measured |
| Scan reliability | default (44 mm, ECC M) reads a half-second attempt 83% of the time | **simulated**, jsQR only, about +/-15 points |
| Screen to phone | 52 of 60 trials read; every 30 mm and larger code read | measured on phone, laptop screen (**not paper**), 5 trials per variant |

Full tables and charts: `docs/BENCHMARKS.md`. **No printer was used: nothing here is validated on real paper.**

## Architecture
```
  OFFLINE ROOT KEY ---signs---> KEY MANIFEST (signing keys: active / retired / compromised)
                                      |
              signing key signs  -----+----->  BATCH RECORD (Merkle root, leaf count, issued_at)
                                      |        REVOCATION LIST (Rice-coded leaf indices)
              signing key signs  -----+----->  EACH CERTIFICATE (Ed25519 over canonical bytes)

  Issuer (Python)                                    Verifier (PWA, TypeScript)
  CSV -> signed PDFs with QR -> publish files  --->  scan / paste QR
                                                     parse -> key -> batch -> signature -> proof -> root -> revocation
                                                     VALID / INVALID (reason) / REVOKED
```
Trust chain: the root public key is pinned into the verifier build (`VITE_ROOT_PUB`). Spec: `spec/FORMAT.md`; golden vectors in `spec/vectors/` run in both languages.

## Design decisions and the evidence for them
| Decision | Why | Evidence |
|---|---|---|
| No JSON canonicalization: fixed binary encoding, strict decoding | a classic bug source | golden vectors, mutation tests |
| Domain-separated signatures, explicit `S < L` | cross-protocol and malleability attacks | `signed-without-domain`, `malleated-signature` |
| 16-byte truncated hashes | smaller QR, easier to scan | hash ablation in `docs/BENCHMARKS.md` |
| Odd Merkle nodes promoted, never duplicated | avoids the second-tree flaw | `spec/FORMAT.md`, tests |
| Golomb-Rice coded revocation indices | smaller than Bloom, no false positives | 121 B vs 540 B at 1% |
| Compromised key vouches only for pinned batches | a thief could backdate | `compromised-key-backdated-batch` |
| jsQR, not `BarcodeDetector` | `BarcodeDetector` returns text and corrupts binary | design note |
| ECC level M | L fails at 3 to 6% damage, Q is too dense | simulation (screen test cannot show this) |
| `@noble/ed25519`, not WebCrypto Ed25519 | uneven browser support | design note |

## Repository layout
```
spec/        format spec and golden vectors
issuer/      Python issuer: certproof/ (canon, merkle, sign, payload, keys, manifest, revocation, pdf, pipeline, cli, refverify, web/), tools/, tests/
verifier/    TypeScript PWA: src/core, src/app, sw/, tests/
attacks/     attack corpus and fuzz corpus with generators
bench/       benchmark scripts, results/, charts/, scan_sim.py, screen_qr.html
scripts/     reproduce.py (one-command reproduction)
docs/        ATTACKS, BENCHMARKS, THREAT_MODEL, DEMO_SCRIPT, REPORT_MAP, REPRODUCTION, PHONE_TEST, SCAN_TEST, ISSUER_UI, screens/
```

## Quick start
PowerShell:
```powershell
cd issuer; python -m venv .venv; .venv\Scripts\Activate.ps1; pip install -r requirements.txt
python tools\make_demo.py C:\kvit-demo
cd ..\verifier; npm install
$env:VITE_ROOT_PUB = (Get-Content C:\kvit-demo\cases.json | ConvertFrom-Json).root_pub
$env:BUNDLE_SRC = "C:\kvit-demo\bundle-v1"
npm run build
npx vite preview --host 127.0.0.1 --port 4173 --strictPort
```
bash:
```bash
cd issuer && python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
python tools/make_demo.py /tmp/kvit-demo
cd ../verifier && npm install
export VITE_ROOT_PUB=$(python3 -c "import json;print(json.load(open('/tmp/kvit-demo/cases.json'))['root_pub'])")
export BUNDLE_SRC=/tmp/kvit-demo/bundle-v1
npm run build && npx vite preview --host 127.0.0.1 --port 4173 --strictPort
```
Issuer: `python -m certproof.cli -w <workspace> init`, then `issue`, `revoke`, `rotate`, `compromise`, or `serve` for the local web UI (`docs/ISSUER_UI.md`). Phone steps: `docs/PHONE_TEST.md`, `docs/SCAN_TEST.md`.

## Tests and reproduction
```
python scripts/reproduce.py --venv                # everything except the long scan simulation
python scripts/reproduce.py --only node,attacks   # chosen groups: env, python, node, attacks, bench, claims, browser, scan-sim
```
Writes `docs/REPRODUCTION.md`. Deterministic outputs must match the committed files exactly; timings are checked against the headline claims. The `browser` group needs Linux x86-64.

## Limitations
- No real-paper validation (no printer). Scan reliability is simulated with one decoder.
- A genuine certificate shown by the wrong person verifies; a human must compare the name on screen.
- Revocations reach an offline phone only when it syncs; data over 30 days old is flagged.
- Tested only with Brave on one Android phone and a Linux test Chromium; iOS and other browsers untested.
- Automated tests ran on Linux (all groups) and Windows (everything except the Chromium browser group, which is Linux-only). The issuer web UI got one manual run on Windows: a 10-certificate batch was issued and a PDF opened. It was not exercised on macOS. Printed PDFs support Latin-script names only. Degree certificates only (marksheets out of scope).
See `docs/THREAT_MODEL.md` for the full list.

## License
None. All rights reserved by the author: this is a final-year academic project and no permission to copy or reuse the code is granted.

## Credits
Fonts (SIL OFL): Newsreader, IBM Plex Sans, IBM Plex Mono. Libraries: `@noble/ed25519`, `@noble/hashes`, jsQR, PyNaCl, reportlab, segno, FastAPI.
