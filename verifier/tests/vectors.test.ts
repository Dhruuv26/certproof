import { describe, expect, it } from "vitest";
import { bytesToHex } from "@noble/hashes/utils.js";
import { CanonError, decodeCanonical, encodeCanonical } from "../src/core/canon";
import { leafHash, rootFromProof } from "../src/core/merkle";
import { D_BATCH, D_REVLIST, verifyBody, verifyCert } from "../src/core/sign";
import { decodePayload, fromText } from "../src/core/payload";
import { verifyCore } from "../src/core/verify";
import { hex, vec } from "./helpers";

describe("canon vectors", () => {
  const v = vec("canon.json");
  it("valid canonical bytes decode, and re-encode identically", () => {
    for (const e of v.valid) {
      const c = decodeCanonical(hex(e.canonical_hex));
      expect(c.name).toBe(e.normalized.name);
      expect(c.roll).toBe(e.normalized.roll);
      expect(bytesToHex(encodeCanonical(c))).toBe(e.canonical_hex);
    }
  });
  it("invalid canonical bytes are rejected", () => {
    for (const [why, h] of Object.entries<string>(v.invalid_canonical_bytes))
      expect(() => decodeCanonical(hex(h)), why).toThrow(CanonError);
  });
  it("names the issuer would reject are also rejected when encoding", () => {
    for (const d of v.invalid_inputs)
      expect(() => encodeCanonical({ keyId: d.key_id, batchId: d.batch_id, name: d.name, roll: d.roll,
        degree: d.degree, dept: d.dept, year: d.year }), JSON.stringify(d)).toThrow(CanonError);
  });
});

describe("merkle vectors", () => {
  it("every proof folds to the root", () => {
    for (const t of vec("merkle.json").trees)
      for (const p of t.proofs) {
        const leaf = leafHash(hex(t.leaf_preimages_hex[p.index]));
        const r = rootFromProof(leaf, p.index, t.leaf_count, p.proof.map(hex));
        expect(bytesToHex(r)).toBe(t.root);
      }
  });
});

describe("sign vectors", () => {
  const v = vec("sign.json");
  const pub = hex(v.public_key_hex);
  it("accepts the genuine signature", () => {
    expect(verifyCert(pub, hex(v.cert.canonical_hex), hex(v.cert.signature_hex))).toBe(true);
  });
  it("rejects every negative vector (flip, malleated S, truncated)", () => {
    for (const n of v.cert_negative) expect(verifyCert(pub, hex(n.canonical_hex), hex(n.signature_hex)), n.why).toBe(false);
  });
  it("domain separation holds", () => {
    const body = hex(v.batch.body_hex), sig = hex(v.batch.signature_hex);
    expect(verifyBody(pub, D_BATCH, body, sig)).toBe(true);
    expect(verifyBody(pub, D_REVLIST, body, sig)).toBe(false);
    expect(verifyBody(pub, D_REVLIST, body, hex(v.revlist.signature_hex))).toBe(true);
  });
});

describe("payload vectors", () => {
  const v = vec("payload.json");
  const pub = hex(v.public_key_hex), root = hex(v.root);
  it("decode, text form, and full core verification", () => {
    for (const it of v.items) {
      const raw = hex(it.payload_hex);
      expect(bytesToHex(fromText(it.text))).toBe(it.payload_hex);
      const p = decodePayload(raw);
      expect(bytesToHex(p.canonical)).toBe(it.canonical_hex);
      const r = verifyCore(raw, pub, v.leaf_count, root);
      expect(r.ok).toBe(true);
    }
  });
  it("malformed payloads give MALFORMED, never a throw", () => {
    for (const h of Object.values<string>(v.invalid_payload_hex)) {
      const r = verifyCore(hex(h), pub, v.leaf_count, root);
      expect(r).toEqual({ ok: false, reason: "MALFORMED" });
    }
  });
});
