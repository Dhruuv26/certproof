// Full verdict. Order: parse -> key -> batch -> key trusted for this batch -> signature -> proof -> root -> revocation.
import { bytesToHex } from "@noble/hashes/utils.js";
import { CanonError, decodeCanonical, type Cert } from "./canon";
import { leafHash, rootFromProof } from "./merkle";
import { decodePayload, PayloadError } from "./payload";
import { verifyCert } from "./sign";
import type { Store } from "./store";

export type Reason = "MALFORMED" | "NO_KEYS" | "UNKNOWN_KEY" | "UNKNOWN_BATCH" | "KEY_MISMATCH" | "KEY_NOT_TRUSTED"
  | "BAD_SIGNATURE" | "BAD_PROOF" | "ROOT_MISMATCH";

export type Verdict =
  | { verdict: "VALID"; cert: Cert; keyId: number; batchId: number; leafIndex: number; revocationsAsOf: number | null; rootHex: string }
  | { verdict: "REVOKED"; cert: Cert; keyId: number; batchId: number; leafIndex: number; revocationsAsOf: number; rootHex: string }
  | { verdict: "INVALID"; reason: Reason };

const bad = (reason: Reason): Verdict => ({ verdict: "INVALID", reason });

export function verifyCertificate(store: Store, raw: Uint8Array): Verdict {
  let p, cert: Cert;
  try { p = decodePayload(raw); cert = decodeCanonical(p.canonical); }
  catch (e) { if (e instanceof CanonError || e instanceof PayloadError) return bad("MALFORMED"); throw e; }
  if (!store.keys) return bad("NO_KEYS");
  const key = store.keys.keys.get(cert.keyId);
  if (!key) return bad("UNKNOWN_KEY");
  const batch = store.batches.get(cert.batchId);
  if (!batch) return bad("UNKNOWN_BATCH");
  if (batch.keyId !== cert.keyId) return bad("KEY_MISMATCH");
  // Re-evaluated on every check: a later key manifest may have marked the key compromised.
  if (!store.keyTrusted(batch.keyId, batch.issuedAt, { batchId: batch.batchId, rootHex: bytesToHex(batch.root) })) return bad("KEY_NOT_TRUSTED");
  if (!verifyCert(key.pub, p.canonical, p.signature)) return bad("BAD_SIGNATURE");
  let root: Uint8Array;
  try { root = rootFromProof(leafHash(p.canonical), p.leafIndex, batch.leafCount, p.proof); } catch { return bad("BAD_PROOF"); }
  if (bytesToHex(root) !== bytesToHex(batch.root)) return bad("ROOT_MISMATCH");
  const rev = store.revocations;
  const base = { cert, keyId: cert.keyId, batchId: cert.batchId, leafIndex: p.leafIndex };
  if (rev?.byBatch.get(cert.batchId)?.has(p.leafIndex)) return { verdict: "REVOKED", ...base, revocationsAsOf: rev.issuedAt, rootHex: bytesToHex(root) };
  return { verdict: "VALID", ...base, revocationsAsOf: rev ? rev.issuedAt : null, rootHex: bytesToHex(root) };
}
