// Revocation list decoder. Mirror of issuer/certproof/revocation.py; see spec/FORMAT.md.
import { readUvarint, CanonError } from "./canon";
import { D_REVLIST, verifyBody } from "./sign";

export class RevocationError extends Error {}
export interface RevList { keyId: number; seq: number; issuedAt: number; byBatch: Map<number, Set<number>>; }

function riceDecode(data: Uint8Array, count: number, k: number): number[] {
  let pos = 0;
  const total = data.length * 8;
  const bit = (): number => {
    if (pos >= total) throw new RevocationError("truncated rice data");
    const b = (data[pos >> 3]! >> (7 - (pos & 7))) & 1; pos++; return b;
  };
  const out: number[] = [];
  let prev = -1;
  for (let i = 0; i < count; i++) {
    let q = 0;
    while (bit()) { if (++q > 65536) throw new RevocationError("gap too large"); }
    let r = 0;
    for (let j = 0; j < k; j++) r = r * 2 + bit();
    const idx = prev + 1 + q * 2 ** k + r;
    if (idx > 65535) throw new RevocationError("index out of range");
    out.push(idx); prev = idx;
  }
  if (total - pos >= 8) throw new RevocationError("excess padding");
  while (pos < total) if (bit()) throw new RevocationError("non-zero padding");
  return out;
}

const u32 = (b: Uint8Array, o: number) => ((b[o]! << 24) >>> 0) + (b[o + 1]! << 16) + (b[o + 2]! << 8) + b[o + 3]!;

export function decodeRevBody(body: Uint8Array): RevList {
  try {
    if (body.length < 14 || body[0] !== 1) throw new RevocationError("bad version or truncated");
    const keyId = u32(body, 1), seq = u32(body, 5), issuedAt = u32(body, 9);
    let [n, pos] = readUvarint(body, 13);
    const byBatch = new Map<number, Set<number>>();
    let last = -1;
    for (let i = 0; i < n; i++) {
      if (pos + 2 > body.length) throw new RevocationError("truncated");
      const batchId = (body[pos]! << 8) + body[pos + 1]!;
      if (batchId <= last) throw new RevocationError("batch ids must be increasing");
      last = batchId;
      let count: number;
      [count, pos] = readUvarint(body, pos + 2);
      if (count < 1 || pos >= body.length) throw new RevocationError("bad count");
      const k = body[pos]!;
      if (k > 15) throw new RevocationError("bad k");
      let nbytes: number;
      [nbytes, pos] = readUvarint(body, pos + 1);
      if (pos + nbytes > body.length) throw new RevocationError("truncated");
      byBatch.set(batchId, new Set(riceDecode(body.subarray(pos, pos + nbytes), count, k)));
      pos += nbytes;
    }
    if (pos !== body.length) throw new RevocationError("trailing bytes");
    return { keyId, seq, issuedAt, byBatch };
  } catch (e) {
    if (e instanceof CanonError) throw new RevocationError(e.message);
    throw e;
  }
}

/** Peek the signer's key_id before verifying (needed to pick the key); never trust other fields yet. */
export function openRevList(blob: Uint8Array, pubFor: (keyId: number) => Uint8Array | null): RevList {
  if (blob.length < 78) throw new RevocationError("truncated");
  const body = blob.subarray(0, blob.length - 64), sig = blob.subarray(blob.length - 64);
  const pub = pubFor(u32(body, 1));
  if (!pub || !verifyBody(pub, D_REVLIST, body, sig)) throw new RevocationError("bad signature");
  return decodeRevBody(body);
}
