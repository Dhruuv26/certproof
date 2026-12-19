// Minimal core verdict (week 2): decode -> signature -> proof -> root. Manifests, key validity
// dates and revocation are layered on in week 3.
import { CanonError, decodeCanonical, type Cert } from "./canon";
import { leafHash, rootFromProof } from "./merkle";
import { decodePayload, PayloadError } from "./payload";
import { verifyCert } from "./sign";

export type CoreResult =
  | { ok: true; cert: Cert }
  | { ok: false; reason: "MALFORMED" | "BAD_SIGNATURE" | "BAD_PROOF" | "ROOT_MISMATCH" };

export function verifyCore(raw: Uint8Array, pub: Uint8Array, leafCount: number, root: Uint8Array): CoreResult {
  let p, cert: Cert;
  try { p = decodePayload(raw); cert = decodeCanonical(p.canonical); }
  catch (e) { if (e instanceof CanonError || e instanceof PayloadError) return { ok: false, reason: "MALFORMED" }; throw e; }
  if (!verifyCert(pub, p.canonical, p.signature)) return { ok: false, reason: "BAD_SIGNATURE" };
  let r: Uint8Array;
  try { r = rootFromProof(leafHash(p.canonical), p.leafIndex, leafCount, p.proof); }
  catch { return { ok: false, reason: "BAD_PROOF" }; }
  if (r.length !== root.length || r.some((b, i) => b !== root[i])) return { ok: false, reason: "ROOT_MISMATCH" };
  return { ok: true, cert };
}
