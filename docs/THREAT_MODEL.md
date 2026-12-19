# Threat model

Scope: degree certificates of one fictional college (KVIT), verified offline by a PWA on a phone. Attack ids refer to `docs/ATTACKS.md`; "TS = Python" means the TypeScript verifier and the independent Python reference verifier give the same verdict.

## Assets
| Asset | Why it matters |
|---|---|
| Root private key | Can mint any signing-key list. Kept offline (`root.key`, scrypt-encrypted; file mode 0600 is enforced on Linux/macOS only, not on Windows). |
| Signing private keys | Can sign certificates, batch records and revocation lists. |
| Pinned root public key (`VITE_ROOT_PUB`) | Anchor of trust inside the verifier build. |
| Published files (`keys.json`, `batches.json`, `revoked.bin`) | What a phone downloads to verify offline. Integrity comes from signatures, not from the host. |
| The verifier's verdict | The thing a person relies on. A wrong VALID is the worst failure. |
| Holder's name and roll number | Personal data in the QR. |

## Trust assumptions (if one is false, the guarantees below do not hold)
1. The root key stays offline and is never exposed.
2. The root public key is pinned when the verifier is built.
3. The first load of the app comes over HTTPS from the real host (first-load trust). After that, the service worker serves the cached shell.
4. The phone and browser doing the verification are honest.
5. The person checking compares the name shown on screen with the person or an ID.

## Actors, defences, evidence, residual risk
| Actor | What they try | Defence | Evidence | Residual risk |
|---|---|---|---|---|
| **Forger** | Make up a certificate | Ed25519 signature over canonical bytes, domain separation (`CVP1/cert`, `/keys`, `/batch`, `/revlist`), explicit `S < L` check, key must be in the root-signed manifest | `forged-attacker-key`, `forged-unknown-key-id`, `forged-random-signature`, `forged-zero-signature`, `malleated-signature`, `signed-without-domain`, `batch-signature-as-certificate-signature`, `replayed-draft-root` | None known beyond the primitives (Ed25519, SHA-256). |
| **Tamperer** | Edit a genuine certificate (name, roll, year, department) or its proof | Signature covers canonical bytes; Merkle proof must reach the signed batch root; exact length and strict re-encoding | `changed-*` (5 attacks), `swapped-signature`, `swapped-proof`, `wrong-leaf-index`, `proof-bit-flip`, `truncated-*`, `extended-proof`, `empty-proof`, `moved-to-other-batch-*`, `key-substitution`, `trailing-byte`; every single-bit flip and truncation of 3 genuine payloads (5,031 mutations) rejected; 1,500-case TS = Python differential fuzz | None found by the suite. A fuzz run is evidence, not proof. |
| **Revoked holder** | Keep using a revoked certificate | Signed revocation list of exact leaf indices; `seq` monotonic; a vanished list is a hosting error, not "none revoked" | `control-revoked`, `revocation-rollback`, `revocation-conflict`, `revocation-tampered`, `revocation-truncated` | **Offline lag:** a phone that has not synced still says VALID. Every result shows how old the data is; data older than 30 days is flagged. |
| **Malicious host or network on the update path** | Serve old, forged or conflicting data; hide revocations | Everything is signed and verified before parsing; `seq` never decreases; same `seq` with different content is a CONFLICT; batches are immutable; freshness clock advances only when every file was reachable and accepted | `rollback-key-manifest`, `forged-key-manifest`, `tampered-key-manifest`, `key-manifest-conflict`, `batch-root-conflict`, `batch-signed-by-attacker`, `revocation-*` (6 data-feed attacks) | Can **withhold** updates (denial or staleness). Cannot make a forgery verify. |
| **Stolen signing key** | Sign fake certificates, backdate batches, revoke everyone | Key status `compromised`; a compromised key vouches only for batches whose roots the college pinned; withdrawn keys cannot publish revocations; validity windows | `compromised-key-backdated-batch`, `compromise-after-acceptance`, `revocation-from-withdrawn-key`, `retired-key-late-batch`, `revocation-outside-key-window` | Certificates forged **before** the college reports the theft are indistinguishable from genuine ones until the key is withdrawn. |
| **Hostile website attacking the issuer UI** | Use the local issuer server from a web page (CSRF, DNS rebinding, path traversal) | Per-run token, strict Host check, no CORS, strict CSP, upload size limit, cookie allows downloads but never writes | `issuer/tests/test_web.py`: token, wrong Host, no CORS and no preflight, cookie never writes, path traversal, oversized upload, security headers | Automated tests on Linux and Windows; one manual run on Windows (see README limitations). The issuer machine itself is assumed uncompromised. |
| **Phone thief** | Read or alter the verifier's data | Nothing secret is stored; signed files are re-checked on every start, so edited storage is rejected | Re-check on start is by design; **no dedicated attack id** | Browser storage can be deleted (the phone then needs to re-download). Not a confidentiality asset. |

## Non-goals (stated limits)
- **A genuine certificate shown by the wrong person** cannot be detected (`swapped-qr` verifies). The verifier displays the name and roll from inside the QR, never from the printed text, so a human must compare.
- **Revocation latency while offline**: always shown as "data N days old".
- **Compromise of the root key**: out of scope. Recovery would mean issuing a new root and rebuilding the verifier.
- **Supply chain of the verifier build** (npm packages, the build machine, the host that serves the app): not defended. Dependencies are few (`@noble/ed25519`, `@noble/hashes`, `jsQR`).
- **Privacy**: the QR holds name and roll in clear, so anyone who photographs the code reads them. The revocation list holds leaf indices only (no names).
- **Marksheets**, non-Latin-script names on the printed PDF (the signed format allows any script), iOS/Safari and other browsers: not covered or not tested.
