# CertProof: project handover (paste this into a new Claude chat)

**How to use:** paste this whole file as your first message and attach `certproof-week8-wip.zip` (the full project tree as of this handover). Then say what you want next; the default is the **Remaining work** list in section 10.
Anything marked **UNVERIFIED** below has not been run or confirmed. Please do not repeat it as fact.

---

## 1. Who I am and how I want you to work
- Third-year B.Tech CSE (Data Science) student. Strong in competitive programming; comfortable with Python, JavaScript and web front ends. Working **alone**, on **one laptop (Windows, PowerShell, conda installed) and one Android phone (Brave 1.101.63, Android 17)**. **No printer.**
- I prefer **concise, concrete answers**. Lead with the answer; explain only non-obvious design choices briefly.
- Process rules I set at the start (still in force):
  1. Work step by step; build in small steps, one module at a time, **each with unit tests**.
  2. **Keep scope tight. If something is not in the project list, ask before adding it.**
  3. Flag security pitfalls as you go (canonicalization, domain separation, replay, timing, key storage).
  4. Do **not** use blockchain or a native mobile app (a PWA is fine).
  5. UI must look human-designed, not AI-generated: no purple/blue gradients, glassmorphism, emoji icons, generic three-card grids, centred vague hero, everything-rounded-with-soft-shadow, Inter everywhere, filler copy ("Seamless", "Powerful"). Use one concrete concept (an official-document feel), real font files, designed states, plain specific copy, accessibility.
- Quality habits that worked in this project: run things before claiming they work; add a **negative control** (break the code on purpose and confirm the test fails); label results as *measured*, *measured on phone* or *simulated*; say plainly what was not verified.
- Environment notes for the assistant: tool calls are limited to ~300 s and **background processes die when a call ends**, so long jobs must be resumable chunks. The sandbox is Linux x86-64 with Python 3.12 and Node 22; my own machine is Windows, so give **PowerShell** commands (inline `VAR=x cmd` does not work there; use `$env:VAR = "x"`).

## 2. The project in one paragraph
**CertProof**: tamper-proof degree-certificate verification that works **fully offline**. A fictional college (**Kaveri Valley Institute of Technology, KVIT**; roll format `KV22CS0417`) signs each certificate (Ed25519) over a canonical encoding of its fields, puts a batch of certificates into a Merkle tree, and prints a **QR code** on each PDF containing the certificate data, signature and Merkle proof. A **PWA verifier ("KVIT Verify")** scans the QR and checks signature and proof against published data (key list, batch records, revocation list) cached on the phone, so no internet or phone call to the college is needed. Revocation works without a central server (signed compact list), key rotation keeps old certificates valid, and there is an attack test suite.

**Headline claim to prove with measurements:** *"Verifies in under 100 ms, fully offline, QR under 600 bytes for 10,000-certificate batches, all tampering detected."*
Scope decisions I made: degree certificates only (marksheets are a stated limitation); fictional college; GitHub Pages as intended hosting for the PWA and published files.

## 3. Status: weeks 1 to 7 complete, week 8 in progress
| Week | Delivered | Checkpoint |
|---|---|---|
| 1 | `spec/FORMAT.md`, golden test vectors, Python core (canonical bytes, Merkle tree, Ed25519 with domain separation) | 1,000-cert batch: every proof verifies, any flipped bit fails: **passed** |
| 2 | QR payload codec, TypeScript core (`verifier/src/core`) | Python-made 10,000-cert batch verifies in TypeScript: **passed** |
| 3 | Key manifest, rotation, compromise handling, batch manifests, revocation encodings | rotation test and size table at 1% / 5%: **passed** |
| 4 | Issuer pipeline: CSV to signed PDFs with QR to publish files; CLI | 100 PDFs re-read from raster through the real verifier: **passed** |
| 5 | PWA logic: scan, paste, service worker, bundle updater, persistence, offline | **Airplane-mode run passed on my phone** (I confirmed this myself) |
| 6 | Full design system, every result/error state, issuer web UI, contrast and keyboard checks | all states reachable in a real browser, AA contrast: **passed** |
| 7 | Attack suite, benchmarks and charts, simulated print-and-photograph scan matrix, phone self-test page | every attack detected, charts generated: **passed** |
| 8 | **In progress**: see section 10 | fresh-clone run reproduces all numbers |

## 4. Architecture and key design decisions (with the reason)
**Trust chain:** offline **root key** (public key pinned in the verifier build as `VITE_ROOT_PUB`) signs the **key manifest**; **signing keys** sign each **batch record** and the **revocation list**; each certificate is signed by a signing key.

**Formats** (full detail in `spec/FORMAT.md`):
- **Canonical certificate bytes:** `ver(1)=1 | key_id(4) | batch_id(2) | name | roll | degree(1) | dept(1) | year(2)`; name and roll are uvarint-length-prefixed. Names: UTF-8, NFC, whitespace collapsed, only letters/marks/space/`. - '`, max 120 bytes. Roll: ASCII uppercase `[A-Z0-9]{4,16}`. **No JSON canonicalization** (a classic bug source); decoding is strict (parse, re-encode, must be identical). `key_id` and `batch_id` are inside the signed bytes.
- **Hashes:** `leaf = SHA256(0x00 || canonical)[:16]`, `node = SHA256(0x01 || L || R)[:16]`. **16-byte truncation** (smaller QR, measurably easier to scan). Odd nodes are **promoted, never duplicated** (avoids the Bitcoin second-tree flaw). Proof skips promoted levels; leaf count comes from the signed batch record.
- **Signatures:** Ed25519 with **domain separation**: `"CVP1/cert" || 0x00 || SHA256(canonical)`, `"CVP1/keys"`, `"CVP1/batch"`, `"CVP1/revlist"` prefixes. Explicit `S < L` check so behaviour does not depend on the library.
- **QR payload (binary, one byte-mode segment):** `ver(1) key_id(4) batch_id(2) leaf_index(2) | rest-of-canonical | sig(64) | depth(1) | proof(depth x 16)`; paste form is `CVP1:` + base64url. Max 65,536 certificates per batch.
- **Envelopes** (key manifest, batch records): `{"body": <JSON text>, "sig": <hex>}`; the signature covers the exact body bytes, verified **before** parsing.
- **Key manifest:** key status `active` / `retired` / `compromised`, validity windows checked against the batch's `issued_at`. A **compromised key vouches only for pinned batch roots** (a thief could backdate any date). `seq` never decreases; same `seq` with different content is a CONFLICT.
- **Batches are immutable:** a different root for a known `batch_id` is refused. Corrections = new batch + revocations.
- **Revocation list:** exact per-batch leaf indices, **Golomb-Rice coded gaps** (smaller than Bloom/GCS/sorted hashes and no false positives); signed by a non-compromised signing key; `seq` monotonic. A vanished `revoked.bin` after one was accepted is treated as a hosting error, not "no revocations".
- **Verification order:** parse, key, batch, `batch.key == cert.key`, key trusted for this batch, signature, proof, root, revocation. Verdicts: VALID / INVALID (with a specific reason) / REVOKED. Identity shown comes **from the QR, never from printed text**.

**Verifier (PWA, TypeScript, Vite):** `@noble/ed25519` + `@noble/hashes` (not WebCrypto Ed25519: uneven browser support); `jsQR` for decoding (**not** `BarcodeDetector`: it returns text and corrupts binary). Raw signed files are kept in IndexedDB and **every signature is re-checked on each start**. Service worker caches the **app shell only**; `/bundle/` data is never cached by the SW. The freshness clock advances only when every file was reachable and accepted; data older than 30 days is flagged.
**Scanner strategy (chosen from the simulation):** central square at native resolution every tick, alternating raw and lightly denoised (5-tap binomial blur) copies, whole frame every 5th tick.
**Issuer:** Python. CLI (`init`, `issue`, `revoke`, `rotate`, `compromise`, `serve`) plus a local **FastAPI** web UI protected by a per-run token, strict Host check (DNS rebinding), no CORS, strict CSP. Key files are scrypt-encrypted secretbox files; keep `root.key` offline. Python also holds an **independent reference verifier** (`issuer/certproof/refverify.py`) used for attack-suite cross-checking.
**Design system:** paper `#F4F0E6`, ink `#1B1A17`, ink-soft `#55503F`, rule `#CBC2AA`, seal green `#1F4D3A` (brand, VALID), oxblood `#7E2530` (failures only); Newsreader (headings), IBM Plex Sans (UI), IBM Plex Mono (hashes/IDs), self-hosted woff2; 2 px radius, no shadows. VALID = round seal with check, INVALID = square double-bordered stamp with cross, REVOKED = round seal struck through; always shape plus word, never colour alone.

## 5. Repository layout (everything is in the attached zip)
```
spec/FORMAT.md, spec/vectors/*.json     format spec and golden vectors (run in both languages)
issuer/certproof/                       canon, merkle, sign, payload, keys, manifest, revocation, pdf, pipeline, cli, refverify, web/ (FastAPI UI)
issuer/tools/                           gen_vectors, make_scenario, make_bench_batch, make_e2e_site, make_demo, make_selftest_fixture, checkpoint_week4
issuer/tests/                           pytest suites
verifier/src/core/                      canon, merkle, sign, payload, verify, store, verdict, revocation
verifier/src/app/                       controller, render, scanner, denoise, updater, persist, copy, icons, ...
verifier/src/{main,boot,selftest}.ts    entry points (selftest page only with VITE_SELFTEST=1)
verifier/sw/, scripts/postbuild.mjs     service worker template and build step
verifier/tests/                         vitest suites (unit + gated real-browser suites)
attacks/                                corpus.json, fuzz.json, generators
bench/                                  benchmark scripts, results/, charts/, scan_sim.py, screen_qr.html
scripts/reproduce.py                    one-command reproduction (week 8)
docs/                                   ATTACKS.md, BENCHMARKS.md, PHONE_TEST.md, SCAN_TEST.md, ISSUER_UI.md, screens/, this file
```

## 6. How to run (Windows PowerShell)
```powershell
# issuer
cd issuer; python -m venv .venv; .venv\Scripts\Activate.ps1; pip install -r requirements.txt
python -m certproof.cli -w C:\kvit-issuer init
python -m certproof.cli -w C:\kvit-issuer serve          # prints http://127.0.0.1:8765/#token=...
# demo college + all demo certificates (valid, revoked, tampered, forged, swapped, not-yet-downloaded)
python tools\make_demo.py C:\kvit-demo                    # PDFs in pdfs\, bundle-v1\, bundle-v2\, demo-codes.txt (paste backups)
# verifier
cd ..\verifier; npm install
$env:VITE_ROOT_PUB = (Get-Content C:\kvit-demo\cases.json | ConvertFrom-Json).root_pub
$env:BUNDLE_SRC = "C:\kvit-demo\bundle-v1"
npm run build
npx vite preview --host 127.0.0.1 --port 4173 --strictPort
adb reverse tcp:4173 tcp:4173                             # phone Brave: http://localhost:4173
```
Phone offline test: load until the status says **"Ready for offline use"** (reload twice after a rebuild), then stop the server, `adb reverse --remove-all`, airplane mode, force-close Brave, reopen `http://localhost:4173`. Always use the same address (`localhost` and `127.0.0.1` are different origins). More in `docs/PHONE_TEST.md`, `docs/SCAN_TEST.md`, `docs/ISSUER_UI.md`.

## 7. Results and provenance
| Claim | Result | Provenance |
|---|---|---|
| < 100 ms | median **1.23 ms**, p99 **2.32 ms**, slowest 19.2 ms over all 10,000 certs of a batch (payload to verdict, signature = 92% of it) | **measured**, laptop (Node) |
| (phone) | app showed 2 to 5 ms per result in week 5 | **measured on phone** (single results) |
| fully offline | works with the server killed and the browser fully restarted; airplane mode passed on my phone | automated Chromium test + **my report** |
| QR < 600 B at 10,000 | real signed batch max **337 B**; modelled 333 B (19-char name) / 374 B (60-char); with 32-byte hashes 557 to 598 B (denser QR, harder to scan) | measured / computed from real encoder |
| tampering detected | **37 certificate attacks + 15 data-feed attacks** all give the expected verdict in both languages; **5,031** single-bit-flip/truncation mutations never accepted; **1,500-case differential fuzz** TS vs Python identical; negative controls fail as they should | measured (`docs/ATTACKS.md`) |
| revocation list size, 10,000 issued | **121 B at 1%**, **382 B at 5%** revoked (Rice-coded indices); Bloom at 1e-9 FP is 540 / 2,696 B | measured |
| start-up cost | rebuilding the trust store re-checks one signature per batch: about **1.2 ms per batch** (100 batches ~120 ms, 1,000 ~1.25 s on laptop) | measured, laptop |
| scan reliability | **SIMULATED** (no printer): shipped scanner reads a half-second attempt **83%** at the default (44 mm, ECC M, filling half the frame height); mean over 36 size/distance/ECC cells **56%** vs **50%** for the earlier scanner; sensor noise sigma 10 reads 50% (0% raw); tilt <= 30 degrees fine; ink spread >= 0.15 mm hurts (use laser/print shop); ECC **M** chosen (L fails at 3 to 6% damage, Q too dense) | **simulated**, 12 attempts/cell so about +/-15 points noise, jsQR only |

## 8. Tests (as of this handover)
Python **192 passed**. Node plain run **127 passed, 0 failed** (38 skipped = gated suites that need setup: `browser`, `cold-start`, `states`, `selftest`, `issuer-ui`, `demo-pdfs`, `e2e_pdf`, `bench`; all passed when enabled in the last full run, e.g. 157 + 3 demo). Run commands are in `scripts/reproduce.py` and the test file headers.

## 9. Bugs and gotchas already solved (do not re-learn them)
- Windows `WinError 5` renaming a folder with open files: the pipeline now writes in place and never renames directories.
- `vite preview` binds IPv6 on Windows, `adb reverse` uses IPv4: serve with `--host 127.0.0.1`.
- Service worker **`Vary: Origin`** bug: `caches.match` missed CORS-mode script/CSS requests, only visible on an offline **cold start**; fixed with `ignoreVary: true` and covered by `tests/cold-start.test.ts` (real `vite preview`, browser fully restarted, server stopped).
- Tests that read files at collection time break even when skipped: read lazily in `beforeAll` (happened twice).
- A regex `\bnull\b` missed "null" glued to other text; use substring checks. Always do a negative control.
- pip conflicts with a global streamlit: use a venv; Pillow pinned `<13`.
- `qrcode` library crashed on binary payloads: use `segno` (forces one byte-mode segment and exact ECC).

## 10. Remaining work (week 8) and acceptance criteria
Already created in week 8: `issuer/tools/make_demo.py` (all demo certificates, checked against the Python verifier, with `demo-codes.txt` paste backups) and its tests; `scripts/reproduce.py`.
1. **UNVERIFIED: `scripts/reproduce.py`.** Only groups `env` and `attacks` were run (both PASS). Still to run and fix if needed: `python`, `node`, `bench`, `claims`, `browser` (Linux only), `scan-sim` (use `--scan-sim-sample 20` for a fast determinism check). **Acceptance: from a genuine fresh `git clone` (new venv), `python scripts/reproduce.py --venv` ends with ALL CHECKS PASSED**; deterministic outputs byte-identical to committed files; timings checked against the claims; it writes `docs/REPRODUCTION.md`. Remember the 300 s tool limit: run groups separately with `--only`.
2. **`README.md`** (root): problem and idea, headline results table with provenance, screenshots from `docs/screens/`, architecture diagram (ASCII), trust chain, design decisions with evidence, repo layout, quick start (PowerShell and bash), tests, limitations, credits (fonts SIL OFL; noble, jsQR, PyNaCl, reportlab, segno, FastAPI). License is **not chosen yet** (ask me).
3. **`docs/THREAT_MODEL.md`**: assets, actors (forger, tamperer, revoked holder, malicious host or network on the update path, stolen signing key, hostile website attacking the issuer UI, phone thief), trust assumptions (root key offline, root key pinned at build, first-load trust via HTTPS, honest verifier phone), threat -> defence -> evidence (attack ids in `docs/ATTACKS.md`) -> residual risk, non-goals (a **genuine certificate shown by the wrong person** is not detectable: the verifier shows the name from the QR so a human must compare; revocation latency while offline, always shown as "data N days old"; compromise of the root key; supply chain of the verifier build; privacy: QR holds name and roll in clear, revocation list holds indices only).
4. **`docs/DEMO_SCRIPT.md`**: a 5-minute script with timings and exact words/actions: hook; how it works (diagram); live offline scans (valid old key, valid new key = rotation, revoked); attacks (tampered, forged, swapped-QR = shows the name from the code); online update (not-downloaded-yet becomes VALID; revoked-later becomes REVOKED); the numbers slide; limits. Include a T-30-minute checklist, a fallback plan (camera trouble: paste codes from `demo-codes.txt`; phone dead: laptop browser), and ~12 likely examiner questions with short answers (why not blockchain, stolen key, copied QR, offline revocation lag, why 16-byte hashes, why Ed25519, scale, privacy, first-load trust, how it was tested).
5. **`docs/REPORT_MAP.md`**: map from final-year-report chapters to artifacts, figures and tables, plus a list of **claims I can make** and **claims I must not make** (for example: no real-paper validation; scan reliability is simulated).
6. **Final zip** of the tree plus a short summary of what was verified and what was not.
7. When I supply my phone files: save as `bench/results/latency_phone.json` and `bench/results/scan_screen.csv`, then run `python bench/scan_screen_summary.py`, `python bench/make_charts.py`, `python bench/make_report.py` (the report picks the phone data up automatically) and describe what they show.

## 11. Open items to ask me at the start
- **Phone result files:** I ran the speed test and the 12-variant screen-to-phone scan test but have **not yet shared** `latency_phone.json` or `scan_screen.csv`. Ask me to paste them (JSON/CSV text is fine) before finalising `BENCHMARKS.md`.
- **License** for the repository.
- Optional improvement I was offered and have **not** requested: verify batch records lazily on first use so start-up no longer scales with the number of batches. Do not add it unless I say yes.

## 12. Honesty ledger: do not overclaim
- **Never measured on real paper** (no printer). All scan-reliability numbers except my screen-to-phone test are simulated with one decoder (jsQR) and one payload.
- Phone speed so far is single results from the UI, not a distribution, until the self-test JSON is processed.
- The issuer web UI (`certproof.cli serve`) was only tested by the assistant on Linux; confirm it on Windows. The demo-site tool and the verifier build were run on my Windows machine.
- iOS/Safari and other browsers are untested; the bundled test Chromium is Linux-only, so browser suites skip on Windows.
- Certificate PDFs can only print **Latin-script names** (font coverage); the signed format itself allows any script.
- Known limit by design: a genuine certificate in the wrong hands verifies; the screen shows the name from the QR for a human to check.
