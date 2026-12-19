import { describe, expect, it } from "vitest";
import { Store } from "../src/core/store";
import { verifyCertificate, type Verdict } from "../src/core/verdict";
import { hex, vec } from "./helpers";

const S = vec("scenario.json");
const fresh = () => new Store(hex(S.root_pub));
const check = (st: Store, hx: string): Verdict => verifyCertificate(st, hex(hx));
const reason = (v: Verdict) => (v.verdict === "INVALID" ? v.reason : v.verdict);

function loaded(keysVer: "v1" | "v2" | "v3", batches: string[] = ["b7"], rev?: string): Store {
  const st = fresh();
  expect(st.acceptKeyManifest(S.keys[keysVer]).ok).toBe(true);
  for (const b of batches) expect(st.acceptBatch(S.batches[b].env), b).toEqual({ ok: true });
  if (rev) expect(st.acceptRevocations(hex(S.revlists[rev])).ok).toBe(true);
  return st;
}

describe("basic verdicts", () => {
  it("genuine certificates verify", () => {
    const st = loaded("v1");
    for (const p of S.batches.b7.payloads) expect(check(st, p).verdict).toBe("VALID");
  });
  it("no keys loaded -> INVALID NO_KEYS, never a crash", () => {
    expect(reason(check(fresh(), S.batches.b7.payloads[0]))).toBe("NO_KEYS");
  });
  it("batch missing from the cache -> UNKNOWN_BATCH", () => {
    expect(reason(check(loaded("v2", ["b7"]), S.batches.b8.payloads[0]))).toBe("UNKNOWN_BATCH");
  });
  it("key manifest signed by another root is rejected", () => {
    expect(fresh().acceptKeyManifest(S.keys.forged)).toEqual({ ok: false, reason: "BAD_SIGNATURE" });
  });
});

describe("key rotation", () => {
  it("after rotation, old certificates (retired key) and new ones both verify", () => {
    const st = loaded("v2", ["b7", "b8"]);
    for (const p of S.batches.b7.payloads) expect(check(st, p).verdict).toBe("VALID");
    for (const p of S.batches.b8.payloads) expect(check(st, p).verdict).toBe("VALID");
  });
  it("a batch accepted under v1 stays valid when v2 arrives", () => {
    const st = loaded("v1");
    expect(st.acceptKeyManifest(S.keys.v2).ok).toBe(true);
    expect(check(st, S.batches.b7.payloads[0]).verdict).toBe("VALID");
  });
  it("retired key cannot vouch for a batch issued after its end date", () => {
    expect(loaded("v2").acceptBatch(S.batches.b10.env)).toEqual({ ok: false, reason: "KEY_NOT_TRUSTED" });
  });
  it("the same batch issued in window is fine under the active key manifest v1", () => {
    expect(loaded("v1").acceptBatch(S.batches.b10.env).ok).toBe(true);
  });
});

describe("key compromise", () => {
  it("v3 pins b7: old certificates still valid", () => {
    const st = loaded("v3", ["b7"]);
    expect(check(st, S.batches.b7.payloads[0]).verdict).toBe("VALID");
  });
  it("backdated batch from the stolen key is rejected once v3 is known", () => {
    expect(loaded("v3").acceptBatch(S.batches.b9.env)).toEqual({ ok: false, reason: "KEY_NOT_TRUSTED" });
  });
  it("a batch accepted earlier from the stolen key is re-checked and fails after v3 arrives", () => {
    const st = loaded("v2", ["b7", "b9"]);
    expect(check(st, S.batches.b9.payloads[0]).verdict).toBe("VALID"); // before the manifest update
    expect(st.acceptKeyManifest(S.keys.v3).ok).toBe(true);
    expect(reason(check(st, S.batches.b9.payloads[0]))).toBe("KEY_NOT_TRUSTED");
    expect(check(st, S.batches.b7.payloads[0]).verdict).toBe("VALID");
  });
  it("compromised key cannot sign revocation lists", () => {
    const st = loaded("v3");
    expect(st.acceptRevocations(hex(S.revlists.by_compromised))).toEqual({ ok: false, reason: "BAD_SIGNATURE" });
  });
});

describe("rollback and replay", () => {
  it("older key manifest is rejected", () => {
    const st = loaded("v3");
    expect(st.acceptKeyManifest(S.keys.v2)).toEqual({ ok: false, reason: "ROLLBACK" });
    expect(st.acceptKeyManifest(S.keys.v1)).toEqual({ ok: false, reason: "ROLLBACK" });
  });
  it("same key manifest again is accepted (idempotent)", () => {
    const st = loaded("v2");
    expect(st.acceptKeyManifest(S.keys.v2).ok).toBe(true);
  });
  it("older revocation list is rejected, so a revoked certificate cannot be un-revoked by replay", () => {
    const st = loaded("v2", ["b7", "b8"], "r2");
    expect(st.acceptRevocations(hex(S.revlists.r1))).toEqual({ ok: false, reason: "ROLLBACK" });
    expect(check(st, S.batches.b7.payloads[5]).verdict).toBe("REVOKED");
  });
  it("same revocation seq with different content is a CONFLICT", () => {
    const st = loaded("v2", ["b7", "b8"], "r1");
    expect(st.acceptRevocations(hex(S.revlists.r1)).ok).toBe(true); // identical re-accept
    expect(st.acceptRevocations(hex(S.revlists.r1_alt))).toEqual({ ok: false, reason: "CONFLICT" });
    expect(check(st, S.batches.b7.payloads[3]).verdict).toBe("REVOKED");
  });
  it("a different root for an already-known batch_id is a CONFLICT, and the original stays in force", () => {
    const st = loaded("v2", ["b7", "b8"]);
    expect(st.acceptBatch(S.batches.b7_alt.env)).toEqual({ ok: false, reason: "CONFLICT" });
    expect(check(st, S.batches.b7.payloads[0]).verdict).toBe("VALID");
  });
  it("re-accepting an identical batch is fine", () => {
    expect(loaded("v2", ["b7", "b8"]).acceptBatch(S.batches.b8.env).ok).toBe(true);
  });
});

describe("revocation", () => {
  it("revoked certs are REVOKED, others in the same batch stay VALID", () => {
    const st = loaded("v2", ["b7", "b8"], "r1");
    expect(check(st, S.batches.b7.payloads[3]).verdict).toBe("REVOKED");
    expect(check(st, S.batches.b7.payloads[2]).verdict).toBe("VALID");
    expect(check(st, S.batches.b8.payloads[1]).verdict).toBe("REVOKED");
    expect(check(st, S.batches.b8.payloads[0]).verdict).toBe("VALID");
  });
  it("newer list adds revocations", () => {
    const st = loaded("v2", ["b7", "b8"], "r1");
    expect(check(st, S.batches.b7.payloads[5]).verdict).toBe("VALID");
    expect(st.acceptRevocations(hex(S.revlists.r2)).ok).toBe(true);
    expect(check(st, S.batches.b7.payloads[5]).verdict).toBe("REVOKED");
  });
  it("without a list the result says so (revocationsAsOf is null)", () => {
    const v = check(loaded("v2", ["b7", "b8"]), S.batches.b8.payloads[0]);
    expect(v.verdict === "VALID" && v.revocationsAsOf).toBeNull();
  });
  it("tampered revocation list is rejected", () => {
    const st = loaded("v2", ["b7", "b8"]);
    const b = hex(S.revlists.r1); b[20]! ^= 1;
    expect(st.acceptRevocations(b).ok).toBe(false);
    expect(st.revocations).toBeNull();
  });
});
