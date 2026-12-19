import { HLEN } from "./merkle";
import { readUvarint, VER } from "./canon";

export const PREFIX = "CVP1:";
export class PayloadError extends Error {}

export interface Payload { canonical: Uint8Array; signature: Uint8Array; leafIndex: number; proof: Uint8Array[]; }

export function decodePayload(buf: Uint8Array): Payload {
  if (buf.length < 9 || buf[0] !== VER) throw new PayloadError("bad version or truncated");
  const leafIndex = (buf[7]! << 8) + buf[8]!;
  let pos = 9;
  try {
    for (let k = 0; k < 2; k++) { const [n, p] = readUvarint(buf, pos); pos = p + n; }
  } catch { throw new PayloadError("bad field length"); }
  const endRest = pos + 4;
  if (buf.length < endRest + 65) throw new PayloadError("truncated");
  const signature = buf.slice(endRest, endRest + 64);
  const depth = buf[endRest + 64]!;
  const ps = endRest + 65;
  if (buf.length !== ps + depth * HLEN) throw new PayloadError("bad proof length");
  const proof: Uint8Array[] = [];
  for (let i = 0; i < depth; i++) proof.push(buf.slice(ps + i * HLEN, ps + (i + 1) * HLEN));
  const canonical = new Uint8Array(7 + (endRest - 9));
  canonical.set(buf.subarray(0, 7)); canonical.set(buf.subarray(9, endRest), 7);
  return { canonical, signature, leafIndex, proof };
}

export function fromText(s: string): Uint8Array {
  s = s.replace(/\s+/g, "");
  if (!s.startsWith(PREFIX)) throw new PayloadError("missing CVP1: prefix");
  let b = s.slice(PREFIX.length).replace(/-/g, "+").replace(/_/g, "/");
  if (!/^[A-Za-z0-9+/]*$/.test(b)) throw new PayloadError("bad base64");
  b += "=".repeat((4 - (b.length % 4)) % 4);
  try { return Uint8Array.from(atob(b), (c) => c.charCodeAt(0)); } catch { throw new PayloadError("bad base64"); }
}
