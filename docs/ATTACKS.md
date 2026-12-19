# Attack test suite

Generated from `attacks/corpus.json`; do not edit by hand. Every row is a test in **both** languages: `issuer/tests/test_attacks.py` (Python reference verifier)
and `verifier/tests/attacks.test.ts` (the real verifier). Expected results were written by hand before running; the generator also checks each one against the Python reference.

**37 certificate attacks, 15 data-feed attacks**, plus exhaustive mutation tests and a 1,500-case differential fuzz.

## Certificate attacks (a QR code presented to a phone)

| id | what the attacker does | result |
|---|---|---|
| `control-valid-old-key` | Control: genuine certificate, first signing key. A certificate signed by the retired key. | **VALID, shows KV21CS0000** |
| `control-valid-new-key` | Control: genuine certificate, rotated key. A certificate signed by the current key. | **VALID, shows KV22CS0007** |
| `control-revoked` | Control: genuine but revoked. Revoked in the current list. | **REVOKED, shows KV21CS0003** |
| `changed-name-same-length` | Changed name, same length. One letter of the name edited directly in the QR bytes. | **INVALID (BAD_SIGNATURE)** |
| `changed-name-longer` | Changed name, different length. Name re-encoded as a longer name; original signature and proof kept. | **INVALID (BAD_SIGNATURE)** |
| `changed-roll` | Changed roll number. Roll number swapped for another student's. | **INVALID (BAD_SIGNATURE)** |
| `changed-year` | Changed graduation year. Year changed from 2025 to 2026. | **INVALID (BAD_SIGNATURE)** |
| `changed-department` | Changed department. Department code changed to ECE. | **INVALID (BAD_SIGNATURE)** |
| `swapped-qr` | Swapped QR (someone else's genuine code on your paper). A genuine QR from student 4 printed on a certificate that shows another name. The code is real, so it verifies; the verifier shows the name inside the code (student 4's), so a human comparing it with the person in front of them catches the swap. This is the limit of any signed-document scheme. | **VALID, shows KV21CS0004** |
| `swapped-signature` | Signature from another certificate. Student 4's data with student 5's signature. | **INVALID (BAD_SIGNATURE)** |
| `swapped-proof` | Proof from another certificate. Student 4's data and signature with student 6's proof (same depth). | **INVALID (ROOT_MISMATCH)** |
| `replayed-draft-root` | Replayed old root (unpublished draft of a batch). A genuine certificate from a draft of batch 5 that the college never published: valid signature and a valid proof, but to a root that is not the published one. | **INVALID (ROOT_MISMATCH)** |
| `forged-attacker-key` | Forged: signed with the attacker's own key. Attacker builds a complete batch (certificate, tree, proof) claiming key 2 but signs with their own key. | **INVALID (BAD_SIGNATURE)** |
| `forged-unknown-key-id` | Forged: key id the college never published. Certificate claims key 9. | **INVALID (UNKNOWN_KEY)** |
| `forged-random-signature` | Forged: random signature. 64 random bytes in place of the signature. | **INVALID (BAD_SIGNATURE)** |
| `forged-zero-signature` | Forged: all-zero signature. 64 zero bytes. | **INVALID (BAD_SIGNATURE)** |
| `malleated-signature` | Forged: malleated signature (S + L). The classic second encoding of a valid Ed25519 signature; rejected by an explicit S < L check. | **INVALID (BAD_SIGNATURE)** |
| `signed-without-domain` | Cross-protocol: key signed the bare hash. If the issuer's key were ever tricked into signing SHA-256(certificate) with no role prefix, that signature must still not verify (domain separation). | **INVALID (BAD_SIGNATURE)** |
| `batch-signature-as-certificate-signature` | Cross-protocol: batch manifest signature reused. The real signature from a batch manifest (domain 'batch') pasted in as a certificate signature. | **INVALID (BAD_SIGNATURE)** |
| `truncated-proof-drop-last` | Truncated proof (last element dropped). Last sibling hash removed and depth byte reduced. | **INVALID (BAD_PROOF)** |
| `truncated-bytes` | Truncated QR data. The payload cut off in the middle of the proof. | **INVALID (MALFORMED)** |
| `extended-proof` | Extended proof. An extra 16 bytes appended to the proof. | **INVALID (BAD_PROOF)** |
| `empty-proof` | Empty proof in a 20-certificate batch. Depth byte 0. | **INVALID (BAD_PROOF)** |
| `wrong-leaf-index` | Wrong leaf index. Header index changed to another position whose proof has the same length. | **INVALID (ROOT_MISMATCH)** |
| `leaf-index-out-of-range` | Leaf index beyond the batch. Index 25 in a 20-certificate batch. | **INVALID (BAD_PROOF)** |
| `proof-bit-flip` | One flipped bit in a proof hash. A single bit changed in the first proof element. | **INVALID (ROOT_MISMATCH)** |
| `moved-to-other-batch-other-key` | Certificate relabelled into another batch (different key). Batch 1's certificate relabelled as batch 2, which belongs to key 2. | **INVALID (KEY_MISMATCH)** |
| `moved-to-other-batch-same-key` | Certificate relabelled into another batch (same key). Batch 2's certificate relabelled as batch 5, also key 2: the signed bytes changed, so the signature fails. | **INVALID (BAD_SIGNATURE)** |
| `key-substitution` | Key id swapped in the header. Batch 2's certificate relabelled as key 1. | **INVALID (KEY_MISMATCH)** |
| `garbage-empty` | Empty QR. No bytes. | **INVALID (MALFORMED)** |
| `garbage-url` | A URL QR code. Some other QR code entirely. | **INVALID (MALFORMED)** |
| `garbage-random` | Random bytes. 400 random bytes. | **INVALID (MALFORMED)** |
| `trailing-byte` | Genuine payload plus one byte. Exact length is enforced. | **INVALID (MALFORMED)** |
| `unknown-batch` | Certificate from a batch this phone has not downloaded. Phone has not updated since batch 2 was published. | **INVALID (UNKNOWN_BATCH)** |
| `phone-never-updated-after-rotation` | Phone that missed the key rotation. Phone still has the first key list; the certificate is signed by the second key. | **INVALID (UNKNOWN_KEY)** |
| `no-data-at-all` | Phone with no verification data. Never downloaded anything. | **INVALID (NO_KEYS)** |
| `batch-not-downloaded-but-keys-are` | Keys but no batches. Key list present, no batch list. | **INVALID (UNKNOWN_BATCH)** |

## Data-feed attacks (key lists, batch records, revocation lists)

| id | what the attacker does | steps and result |
|---|---|---|
| `rollback-key-manifest` | Replayed old key list. After the phone has key list 3, an attacker (or stale host) serves lists 2 and 1. | keys `keys_v3` → ok; keys `keys_v2` → ROLLBACK; keys `keys_v1` → ROLLBACK |
| `forged-key-manifest` | Key list signed by another root. A complete, well-formed key list signed by the wrong root key. | keys `keys_forged` → BAD_SIGNATURE; then INVALID (NO_KEYS) |
| `tampered-key-manifest` | Key list edited after signing. Sequence number changed in the signed text. | keys `keys_v2_tampered` → BAD_SIGNATURE |
| `key-manifest-conflict` | Two different key lists with the same number. Both correctly signed by the root; the phone refuses to guess. | keys `keys_v2` → ok; keys `keys_v2_conflict` → CONFLICT |
| `batch-root-conflict` | A second root for a published batch. Batch 5 is already known; a different root (even correctly signed) is refused, and draft certificates stay invalid. | keys `keys_v2` → ok; batch `batch_b5` → ok; batch `batch_b5_draft` → CONFLICT; then INVALID (ROOT_MISMATCH), VALID, shows KV22EC0001 |
| `batch-signed-by-attacker` | Batch record signed with the wrong key. Attacker claims key 2 but signs with their own. | keys `keys_v2` → ok; batch `batch_wrongkey` → BAD_SIGNATURE |
| `retired-key-late-batch` | Retired key signs a batch after its end date. Genuine key 1, but the batch is dated after key 1 retired. | keys `keys_v2` → ok; batch `batch_late` → KEY_NOT_TRUSTED |
| `compromised-key-backdated-batch` | Stolen key backdates a new batch. Key 1 was withdrawn (list 3). A batch it signs with an old date is refused: only the pinned batches stay trusted. | keys `keys_v3` → ok; batch `batch_b1` → ok; batch `batch_b9` → KEY_NOT_TRUSTED; then INVALID (UNKNOWN_BATCH), VALID, shows KV21CS0000 |
| `compromise-after-acceptance` | Forged batch already accepted, then the key is withdrawn. The forged batch was accepted before the withdrawal. Once list 3 arrives its certificates stop verifying; genuine pinned ones keep working. | keys `keys_v2` → ok; batch `batch_b1` → ok; batch `batch_b9` → ok; keys `keys_v3` → ok; then INVALID (KEY_NOT_TRUSTED), VALID, shows KV21CS0000 |
| `revocation-rollback` | Revocation list rolled back to un-revoke. Older list served after a newer one; the revoked certificate stays revoked. | keys `keys_v2` → ok; batch `batch_b1` → ok; revlist `rev_r2` → ok; revlist `rev_r1` → ROLLBACK; then REVOKED, shows KV21CS0005 |
| `revocation-conflict` | Two different revocation lists with the same number. Same sequence, different contents. | keys `keys_v2` → ok; batch `batch_b1` → ok; revlist `rev_r1` → ok; revlist `rev_r1_alt` → CONFLICT; then REVOKED, shows KV21CS0003, VALID, shows KV21CS0000 |
| `revocation-tampered` | Revocation list with one bit flipped. Signature no longer matches. | keys `keys_v2` → ok; revlist `rev_r2_flipped` → BAD_SIGNATURE |
| `revocation-truncated` | Revocation list cut short. Fewer bytes than a signature plus header. | keys `keys_v2` → ok; revlist `rev_r2_cut` → MALFORMED |
| `revocation-from-withdrawn-key` | Revocation list signed by a withdrawn key. The stolen key cannot publish revocations (it could otherwise revoke everyone). | keys `keys_v3` → ok; revlist `rev_by_compromised` → BAD_SIGNATURE |
| `revocation-outside-key-window` | Revocation list signed after its key retired. Genuine key, wrong time. | keys `keys_v2` → ok; revlist `rev_late_window` → KEY_NOT_TRUSTED |

## Exhaustive and fuzz tests

- Three genuine payloads (two valid, one revoked): **every one of their single-bit flips and every truncation is INVALID** (about 5,000 mutations, both languages).
- 1,500 random mutations (bit flips, byte edits, truncation, extension, splicing, insertion, deletion, random bytes) against five phone states: TypeScript and Python give the **same verdict and reason** on every case, and no mutated payload is ever accepted.

## What no signed-document scheme can stop

- **A genuine certificate shown by the wrong person** (`swapped-qr`): the code is real, so it verifies, and the verifier displays the name and roll number *from inside the code*. A human must compare them with the person or an ID.
- **A revocation the phone has not heard of yet**: a certificate revoked yesterday verifies offline until the phone syncs. Every result shows how old the phone's data is.
- **A stolen signing key used before it is reported**: certificates signed in that window are indistinguishable from genuine ones until the college withdraws the key; the withdrawal then invalidates everything it signed except the batches the college pins.
