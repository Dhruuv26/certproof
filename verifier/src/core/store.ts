// Verifier trust store: key manifest (root-signed), batch manifests, revocation list.
// Rules: root key is pinned; key manifest seq may never go down; a batch_id's root never changes;
// compromised keys only vouch for the roots pinned in the key manifest.
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { D_BATCH, D_KEYS, verifyBody } from "./sign";
import { openRevList, RevocationError, type RevList } from "./revocation";

export interface Envelope { body: string; sig: string; }
export type Status = "active" | "retired" | "compromised";
export interface KeyEntry {
  keyId: number; pub: Uint8Array; validFrom: number; validUntil: number; status: Status;
  pinned: Map<number, string>; // batch_id -> root hex (compromised keys only)
}
export interface KeyManifest {
  seq: number; issuedAt: number; college: string;
  degrees: Record<string, string>; depts: Record<string, string>; keys: Map<number, KeyEntry>;
}
export interface BatchInfo { batchId: number; leafCount: number; root: Uint8Array; issuedAt: number; keyId: number; }

export type Reject = "MALFORMED" | "BAD_SIGNATURE" | "ROLLBACK" | "CONFLICT" | "UNKNOWN_KEY" | "KEY_NOT_TRUSTED";
export type Accepted = { ok: true } | { ok: false; reason: Reject };
const no = (reason: Reject): Accepted => ({ ok: false, reason });
const enc = new TextEncoder();

const isInt = (v: unknown): v is number => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;
const isHex = (v: unknown, bytes: number): v is string => typeof v === "string" && v.length === bytes * 2 && /^[0-9a-f]+$/.test(v);
const isRec = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

function parseKeyManifest(body: string): KeyManifest {
  const o: unknown = JSON.parse(body);
  if (!isRec(o) || o.v !== 1 || !isInt(o.seq) || !isInt(o.issued_at) || typeof o.college !== "string"
      || !isRec(o.degrees) || !isRec(o.depts) || !Array.isArray(o.keys)) throw new Error("schema");
  const keys = new Map<number, KeyEntry>();
  for (const k of o.keys) {
    if (!isRec(k) || !isInt(k.key_id) || !isHex(k.pub, 32) || !isInt(k.valid_from) || !isInt(k.valid_until)
        || (k.status !== "active" && k.status !== "retired" && k.status !== "compromised") || keys.has(k.key_id)) throw new Error("schema");
    const pinned = new Map<number, string>();
    if (k.status === "compromised") {
      if (!Array.isArray(k.pinned_roots)) throw new Error("schema");
      for (const p of k.pinned_roots) {
        if (!isRec(p) || !isInt(p.batch_id) || !isHex(p.root, 16)) throw new Error("schema");
        pinned.set(p.batch_id, p.root);
      }
    }
    keys.set(k.key_id, { keyId: k.key_id, pub: hexToBytes(k.pub), validFrom: k.valid_from, validUntil: k.valid_until,
      status: k.status, pinned });
  }
  return { seq: o.seq, issuedAt: o.issued_at, college: o.college,
    degrees: o.degrees as Record<string, string>, depts: o.depts as Record<string, string>, keys };
}

function parseBatch(body: string): BatchInfo {
  const o: unknown = JSON.parse(body);
  if (!isRec(o) || o.v !== 1 || !isInt(o.batch_id) || o.batch_id > 65535 || !isInt(o.leaf_count) || o.leaf_count < 1
      || o.leaf_count > 65536 || !isHex(o.root, 16) || !isInt(o.issued_at) || !isInt(o.key_id)) throw new Error("schema");
  return { batchId: o.batch_id, leafCount: o.leaf_count, root: hexToBytes(o.root), issuedAt: o.issued_at, keyId: o.key_id };
}

export class Store {
  keys: KeyManifest | null = null;
  private keysBody = "";
  batches = new Map<number, BatchInfo>();
  revocations: RevList | null = null;
  private revBlobHex = "";
  constructor(readonly rootPub: Uint8Array) {}

  acceptKeyManifest(env: Envelope): Accepted {
    let km: KeyManifest;
    try {
      if (!verifyBody(this.rootPub, D_KEYS, enc.encode(env.body), hexToBytes(env.sig))) return no("BAD_SIGNATURE");
      km = parseKeyManifest(env.body);
    } catch { return no("MALFORMED"); }
    if (this.keys) {
      if (km.seq < this.keys.seq) return no("ROLLBACK");
      if (km.seq === this.keys.seq && env.body !== this.keysBody) return no("CONFLICT");
    }
    this.keys = km; this.keysBody = env.body;
    return { ok: true };
  }

  /** Is `keyId` allowed to vouch for this batch (root hex given) / this issue time? */
  keyTrusted(keyId: number, issuedAt: number, batch?: { batchId: number; rootHex: string }): boolean {
    const k = this.keys?.keys.get(keyId);
    if (!k) return false;
    if (k.status === "compromised") return !!batch && k.pinned.get(batch.batchId) === batch.rootHex;
    return issuedAt >= k.validFrom && issuedAt <= k.validUntil;
  }

  acceptBatch(env: Envelope): Accepted {
    if (!this.keys) return no("UNKNOWN_KEY");
    let b: BatchInfo;
    try { b = parseBatch(env.body); } catch { return no("MALFORMED"); }
    const key = this.keys.keys.get(b.keyId);
    if (!key) return no("UNKNOWN_KEY");
    try { if (!verifyBody(key.pub, D_BATCH, enc.encode(env.body), hexToBytes(env.sig))) return no("BAD_SIGNATURE"); }
    catch { return no("MALFORMED"); }
    if (!this.keyTrusted(b.keyId, b.issuedAt, { batchId: b.batchId, rootHex: bytesToHex(b.root) })) return no("KEY_NOT_TRUSTED");
    const old = this.batches.get(b.batchId);
    if (old && bytesToHex(old.root) !== bytesToHex(b.root)) return no("CONFLICT"); // batches are immutable
    this.batches.set(b.batchId, b);
    return { ok: true };
  }

  acceptRevocations(blob: Uint8Array): Accepted {
    if (!this.keys) return no("UNKNOWN_KEY");
    let rl: RevList;
    try {
      rl = openRevList(blob, (id) => {
        const k = this.keys!.keys.get(id);
        return k && k.status !== "compromised" ? k.pub : null; // compromised keys can never sign revocations
      });
    } catch (e) {
      if (e instanceof RevocationError) return no(e.message === "bad signature" ? "BAD_SIGNATURE" : "MALFORMED");
      throw e;
    }
    if (!this.keyTrusted(rl.keyId, rl.issuedAt)) return no("KEY_NOT_TRUSTED");
    const hex = bytesToHex(blob);
    if (this.revocations && rl.seq < this.revocations.seq) return no("ROLLBACK");
    if (this.revocations && rl.seq === this.revocations.seq && hex !== this.revBlobHex) return no("CONFLICT");
    this.revocations = rl; this.revBlobHex = hex;
    return { ok: true };
  }
}
