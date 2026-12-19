import * as ed from "@noble/ed25519";
import { sha256, sha512 } from "@noble/hashes/sha2.js";

ed.hashes.sha512 = sha512;

const L = 2n ** 252n + 27742317777372353535851937790883648493n;
const enc = new TextEncoder();
export const D_CERT = "CVP1/cert", D_KEYS = "CVP1/keys", D_BATCH = "CVP1/batch", D_REVLIST = "CVP1/revlist";

function msg(domain: string, body: Uint8Array): Uint8Array {
  const d = enc.encode(domain);
  const m = new Uint8Array(d.length + 1 + body.length);
  m.set(d); m[d.length] = 0; m.set(body, d.length + 1);
  return m;
}

function verify(pub: Uint8Array, m: Uint8Array, sig: Uint8Array): boolean {
  if (pub.length !== 32 || sig.length !== 64) return false;
  let s = 0n;
  for (let i = 63; i >= 32; i--) s = (s << 8n) | BigInt(sig[i]!);
  if (s >= L) return false; // reject malleable S, independent of library behaviour
  try { return ed.verify(sig, m, pub, { zip215: false }); } catch { return false; }
}

export const verifyCert = (pub: Uint8Array, canonical: Uint8Array, sig: Uint8Array) =>
  verify(pub, msg(D_CERT, sha256(canonical)), sig);
export const verifyBody = (pub: Uint8Array, domain: string, body: Uint8Array, sig: Uint8Array) =>
  verify(pub, msg(domain, body), sig);
