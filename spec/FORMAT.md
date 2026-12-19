# CertProof format v1 (week 1 scope)

Single source of truth. Python and TypeScript implementations must both pass `spec/vectors/*.json`.
All integers are big-endian. `||` is concatenation.

## 1. Canonical certificate bytes

```
ver(1)=0x01 || key_id(4) || batch_id(2) || name || roll || degree(1) || dept(1) || year(2)
name, roll = uvarint(byte_length) || bytes
```

- **name**: UTF-8, NFC, whitespace trimmed and collapsed to single spaces. Allowed: Unicode letters (L*), combining marks (M*), space, `.`, `-`, ASCII `'`. At most 120 bytes. Typographic apostrophes and zero-width characters are rejected, not converted.
- **roll**: ASCII only, uppercased, `[A-Z0-9]{4,16}`.
- **degree, dept**: codes defined in the key manifest (week 3).
- **year**: 2000-2100.
- `key_id` and `batch_id` are inside the signed bytes.
- **Decoding is strict.** A decoder parses the bytes, rebuilds them, and rejects the input if they differ (non-minimal varints, NFD names, trailing bytes). The verifier hashes the bytes exactly as received and never re-normalizes.

## 2. Hashes (domain separated)

```
leaf = SHA256(0x00 || canonical)[:16]
node = SHA256(0x01 || left || right)[:16]
```

## 3. Merkle tree

- Leaves are in issuer order; leaf index = position in the batch.
- An odd node at any level is **promoted unchanged**. It is never duplicated.
- A proof lists sibling hashes from the leaf upward, **skipping levels where the node is promoted**.
- Direction comes from the index: an odd index at a level means the sibling is on the left.
- The verifier needs `leaf_count` (from the signed batch manifest). It rejects a proof whose length differs from `proof_length(index, leaf_count)`.

## 4. Signatures (Ed25519, RFC 8032)

```
cert     : "CVP1/cert"     || 0x00 || SHA256(canonical)
keys     : "CVP1/keys"     || 0x00 || body     (root key)
batch    : "CVP1/batch"    || 0x00 || body     (signing key)
revlist  : "CVP1/revlist"  || 0x00 || body     (signing key)
```

- Verifiers reject any signature with `S >= L` (malleable form), regardless of library behaviour.
- Public keys must be 32 bytes and signatures 64 bytes.

## 5. QR payload

```
ver(1) || key_id(4) || batch_id(2) || leaf_index(2) || rest || sig(64) || depth(1) || proof(depth*16)
```
`rest` = canonical bytes after their first 7 bytes (ver, key_id, batch_id are shared with the header), so
`canonical = payload[0:7] || rest`. Parsing is exact: no trailing bytes. Text form for paste: `CVP1:` + base64url.

## 6. Envelopes, key manifest, batch manifest

An envelope is `{"body": "<JSON text>", "sig": "<hex>"}`. The signature covers the exact UTF-8 bytes of `body`.
Verifiers check the signature first, then parse, so JSON never needs canonicalization.

**Key manifest** (`keys.json`, signed by the offline root key; root public key is pinned in the verifier):
`{v, seq, issued_at, college, degrees{code:name}, depts{code:name}, keys[{key_id, pub, valid_from, valid_until, status, pinned_roots?}]}`
- `status`: `active`, `retired` (normal rotation) or `compromised`.
- `active`/`retired`: the key may vouch for batches whose `issued_at` is within `[valid_from, valid_until]`.
- `compromised`: the key vouches **only** for the `pinned_roots` (batch_id + root) listed. A date cutoff would be useless because a thief can backdate `issued_at`.
- `seq` never decreases. Same seq with different content is a conflict.

**Batch manifest** (one envelope per batch, signed by the signing key named in it):
`{v, batch_id, leaf_count, root, issued_at, key_id}`. A batch_id's root is immutable: a different root for a known batch_id is rejected. Corrections are new batches plus revocations.

The verifier re-checks key status on every verification, so a later key manifest can invalidate a previously cached batch.

## 7. Revocation list (`revoked.bin`)

```
body = ver(1)=1 || key_id(4) || seq(4) || issued_at(4) || n_batches(uvarint)
       per batch, batch_id strictly increasing:
         batch_id(2) || count(uvarint, >=1) || k(1) || nbytes(uvarint) || rice data
file = body || sig(64)
```
Exact set of leaf indices per batch. Indices are sorted; gap `g = idx - prev - 1` (prev starts at -1) is Golomb-Rice coded:
unary `g >> k` as 1-bits ended by a 0-bit, then the low `k` bits. Final padding bits must be zero.
`seq` never decreases. A compromised key cannot sign a revocation list.
Measured sizes are in `bench/results/revocation_sizes.csv`.

## 8. Verification order

parse payload, decode canonical bytes, key in manifest, batch in cache, `batch.key_id == cert.key_id`, key trusted for this batch,
Ed25519 signature, fold proof, compare with batch root, revocation lookup `(batch_id, leaf_index)`.

## 9. Published files

Uploaded as static files (for example GitHub Pages). All integrity comes from signatures, not from the host.
- `keys.json`: key manifest envelope (section 6).
- `batches.json`: `{"batches": [envelope, ...]}`, one entry per batch, append-only.
- `revoked.bin`: revocation list (section 7). Absent until the first revocation.
- `roots.txt`: one line per batch with the root in 4-hex-digit groups, for humans to compare. The same grouping is printed on each certificate.

## 10. Certificate PDF

A4 landscape. Text for reading only; the verifier trusts the QR contents. The QR is one byte-mode segment, ECC level M by default,
quiet zone 4 modules, drawn as a single vector path in a 44 mm square (quiet zone included). Names must be drawable in the certificate font
(Latin script); the signed format itself allows any script, so a name the font cannot draw is rejected at issue time with its code points.

## 11. Verifier update procedure

The verifier pins the root public key at build time (`VITE_ROOT_PUB`). Data files are fetched with `cache: no-store` from `./bundle/`
and are never cached by the service worker; the app stores the raw signed files in IndexedDB and rebuilds its trust state from them
(re-checking every signature) on each start.

Order: `keys.json`, then `batches.json`, then `revoked.bin`. Each file has a size cap (256 KB, 8 MB, 2 MB) and a 10 s timeout.
- Keys: signature by the pinned root; `seq` must not decrease; same `seq` with different content is a conflict.
- Batches: each is accepted or rejected on its own. A known batch_id with a different root is a conflict.
- Revocations: signature by a non-compromised key; `seq` must not decrease; same `seq` with different content is a conflict.
  A missing `revoked.bin` is "none published" only if no list was ever accepted; otherwise it is treated as a hosting error and the old list is kept.
- The freshness clock (`checkedAt`) advances only when every file was reachable and accepted. Offline, rejected or rolled-back updates do not advance it.
- A result screen always shows the age of the revocation list; data older than 30 days is flagged as out of date.

## Not yet specified
Nothing outstanding in the data formats.
