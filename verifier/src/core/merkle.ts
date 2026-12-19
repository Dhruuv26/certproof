import { sha256 } from "@noble/hashes/sha2.js";
export const HLEN = 16;

function h(prefix: number, ...parts: Uint8Array[]): Uint8Array {
  const total = 1 + parts.reduce((s, p) => s + p.length, 0);
  const m = new Uint8Array(total);
  m[0] = prefix;
  let o = 1;
  for (const p of parts) { m.set(p, o); o += p.length; }
  return sha256(m).subarray(0, HLEN);
}
export const leafHash = (canonical: Uint8Array) => h(0x00, canonical);
export const nodeHash = (l: Uint8Array, r: Uint8Array) => h(0x01, l, r);

export function proofLength(index: number, leafCount: number): number {
  let k = 0, i = index, n = leafCount;
  while (n > 1) {
    if (i % 2 === 1 || i + 1 < n) k++;
    i = Math.floor(i / 2);
    n = Math.floor((n + 1) / 2);
  }
  return k;
}

/** Fold a proof to a root. Throws on any structural mismatch. */
export function rootFromProof(leaf: Uint8Array, index: number, leafCount: number, proof: Uint8Array[]): Uint8Array {
  if (!Number.isInteger(index) || index < 0 || index >= leafCount) throw new Error("index out of range");
  if (leaf.length !== HLEN || proof.some((p) => p.length !== HLEN)) throw new Error("bad hash length");
  if (proof.length !== proofLength(index, leafCount)) throw new Error("wrong proof length");
  let cur = leaf, i = index, n = leafCount, k = 0;
  while (n > 1) {
    if (i % 2 === 1) cur = nodeHash(proof[k++]!, cur);
    else if (i + 1 < n) cur = nodeHash(cur, proof[k++]!);
    i = Math.floor(i / 2);
    n = Math.floor((n + 1) / 2);
  }
  return cur;
}
