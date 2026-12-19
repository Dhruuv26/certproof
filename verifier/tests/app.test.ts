import "fake-indexeddb/auto";
import { describe, expect, it } from "vitest";
import { bytesToHex } from "@noble/hashes/utils.js";
import { Controller } from "../src/app/controller";
import { emptySaved, IdbPersist, MemPersist } from "../src/app/persist";
import { buildStore, updateBundle, type Fetcher } from "../src/app/updater";
import { verifyCertificate } from "../src/core/verdict";
import { hex, vec } from "./helpers";

const S = vec("scenario.json");
const ROOT = hex(S.root_pub);
const T = Date.UTC(2026, 11, 11);

type Files = { keys?: unknown; batches?: unknown[]; rev?: string | null; revStatus?: number };
function server(f: Files, opts: { offline?: boolean; bigKeys?: boolean } = {}): Fetcher {
  return async (url) => {
    if (opts.offline) throw new TypeError("network down");
    const name = url.split("/").pop();
    const mk = (b: BodyInit, status = 200, h: Record<string, string> = {}) => new Response(b, { status, headers: h });
    if (name === "keys.json") return opts.bigKeys ? mk("{}", 200, { "content-length": String(10 * 1024 * 1024) }) : mk(JSON.stringify(f.keys));
    if (name === "batches.json") return mk(JSON.stringify({ batches: f.batches ?? [] }));
    if (name === "revoked.bin") return f.rev ? mk(hex(S.revlists[f.rev])) : mk("", f.revStatus ?? 404);
    return mk("", 404);
  };
}
const full = (keys = S.keys.v2, rev: string | null = "r1"): Files =>
  ({ keys, batches: [S.batches.b7.env, S.batches.b8.env], rev });
const payload = (b: string, i: number) => hex(S.batches[b].payloads[i]);

describe("updater", () => {
  it("first run downloads, accepts, and marks the data as freshly checked", async () => {
    const st = buildStore(ROOT, emptySaved());
    const { saved, report } = await updateBundle(st, emptySaved(), server(full()), "./bundle/", T);
    expect(report).toMatchObject({ reachable: true, keys: "updated", batches: { added: 2, rejected: 0 }, revocations: "updated", complete: true });
    expect(saved.checkedAt).toBe(T);
    expect(verifyCertificate(st, payload("b7", 0)).verdict).toBe("VALID");
    expect(verifyCertificate(st, payload("b7", 3)).verdict).toBe("REVOKED");
  });

  it("second run with the same files reports unchanged", async () => {
    const st = buildStore(ROOT, emptySaved());
    const a = await updateBundle(st, emptySaved(), server(full()), "./bundle/", T);
    const b = await updateBundle(st, a.saved, server(full()), "./bundle/", T + 1000);
    expect(b.report).toMatchObject({ keys: "unchanged", revocations: "unchanged", batches: { added: 0, rejected: 0 }, complete: true });
    expect(b.saved.batches.length).toBe(2);
  });

  it("offline: nothing changes, freshness clock does not advance, old data still verifies", async () => {
    const st = buildStore(ROOT, emptySaved());
    const a = await updateBundle(st, emptySaved(), server(full()), "./bundle/", T);
    const b = await updateBundle(st, a.saved, server({}, { offline: true }), "./bundle/", T + 99_999);
    expect(b.report.reachable).toBe(false);
    expect(b.saved).toEqual(a.saved);
    expect(verifyCertificate(st, payload("b8", 0)).verdict).toBe("VALID");
  });

  it("a stale host serving an older key manifest is rejected and does not refresh the clock", async () => {
    const st = buildStore(ROOT, emptySaved());
    const a = await updateBundle(st, emptySaved(), server(full(S.keys.v3)), "./bundle/", T);
    const b = await updateBundle(st, a.saved, server(full(S.keys.v2)), "./bundle/", T + 5000);
    expect(b.report.keys).toBe("rejected");
    expect(b.report.complete).toBe(false);
    expect(b.saved.checkedAt).toBe(T);
    expect(b.saved.keys!.body).toBe(S.keys.v3.body);
  });

  it("an older revocation list is rejected, so a revoked certificate stays revoked", async () => {
    const st = buildStore(ROOT, emptySaved());
    const a = await updateBundle(st, emptySaved(), server(full(S.keys.v2, "r2")), "./bundle/", T);
    const b = await updateBundle(st, a.saved, server(full(S.keys.v2, "r1")), "./bundle/", T + 1);
    expect(b.report.revocations).toBe("rejected");
    expect(verifyCertificate(st, payload("b7", 5)).verdict).toBe("REVOKED");
  });

  it("revoked.bin disappearing after we had one is treated as an attack/error, not as 'no revocations'", async () => {
    const st = buildStore(ROOT, emptySaved());
    const a = await updateBundle(st, emptySaved(), server(full()), "./bundle/", T);
    const b = await updateBundle(st, a.saved, server(full(S.keys.v2, null)), "./bundle/", T + 1);
    expect(b.report.revocations).toBe("rejected");
    expect(b.report.complete).toBe(false);
    expect(verifyCertificate(st, payload("b7", 3)).verdict).toBe("REVOKED");
  });

  it("no revoked.bin ever published is fine ('none') and complete", async () => {
    const st = buildStore(ROOT, emptySaved());
    const { report } = await updateBundle(st, emptySaved(), server(full(S.keys.v2, null)), "./bundle/", T);
    expect(report.revocations).toBe("none");
    expect(report.complete).toBe(true);
  });

  it("oversized responses are refused without parsing", async () => {
    const st = buildStore(ROOT, emptySaved());
    const { report } = await updateBundle(st, emptySaved(), server(full(), { bigKeys: true }), "./bundle/", T);
    expect(report.reachable).toBe(false);
  });

  it("a tampered batch is rejected individually; the good batch still lands", async () => {
    const bad = { ...S.batches.b8.env, body: S.batches.b8.env.body.replace('"leaf_count":4', '"leaf_count":5') };
    const st = buildStore(ROOT, emptySaved());
    const { report } = await updateBundle(st, emptySaved(), server({ ...full(), batches: [S.batches.b7.env, bad] }), "./bundle/", T);
    expect(report.batches).toEqual({ added: 1, rejected: 1 });
    expect(report.complete).toBe(false);
  });

  it("a key manifest from another root is rejected", async () => {
    const st = buildStore(ROOT, emptySaved());
    const { report } = await updateBundle(st, emptySaved(), server(full(S.keys.forged)), "./bundle/", T);
    expect(report.keys).toBe("rejected");
    expect(st.keys).toBeNull();
  });
});

describe("persistence", () => {
  it("IndexedDB round trip keeps bytes intact and a rebuilt store gives identical verdicts", async () => {
    const st = buildStore(ROOT, emptySaved());
    const { saved } = await updateBundle(st, emptySaved(), server(full()), "./bundle/", T);
    const p = new IdbPersist();
    await p.save(saved);
    const loaded = await new IdbPersist().load();
    expect(bytesToHex(loaded.revocations!)).toBe(bytesToHex(saved.revocations!));
    const st2 = buildStore(ROOT, loaded);
    for (const [b, i] of [["b7", 0], ["b7", 3], ["b8", 2]] as const)
      expect(verifyCertificate(st2, payload(b, i)).verdict).toBe(verifyCertificate(st, payload(b, i)).verdict);
  });
  it("empty database loads as empty", async () => {
    expect((await new IdbPersist(new (await import("fake-indexeddb")).IDBFactory()).load()).keys).toBeNull();
  });
  it("rebuild drops a stored batch whose key was later compromised", async () => {
    const saved = emptySaved();
    saved.keys = S.keys.v3; saved.batches = [S.batches.b7.env, S.batches.b9.env];
    const st = buildStore(ROOT, saved);
    expect([...st.batches.keys()]).toEqual([7]);
  });
  it("tampered data on disk is not trusted: signatures are re-checked on load", () => {
    const saved = emptySaved();
    saved.keys = { ...S.keys.v2, body: S.keys.v2.body.replace('"seq":2', '"seq":3') };
    expect(buildStore(ROOT, saved).keys).toBeNull();
  });
});

const b64u = (b: Uint8Array) => btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
function ctl(files: Files, o: { offline?: boolean; now?: number } = {}) {
  const persist = new MemPersist();
  let now = o.now ?? T;
  const c = new Controller({ rootPubHex: S.root_pub, persist, fetcher: server(files, { offline: o.offline }), base: "./bundle/",
    now: () => now, online: () => !o.offline });
  return { c, persist, setNow: (n: number) => { now = n; } };
}

describe("controller", () => {
  it("verifying before any data exists gives NO_BUNDLE, never a verdict", async () => {
    const { c } = ctl({}, { offline: true });
    await c.init();
    c.submitBytes(payload("b7", 0));
    expect(c.view).toMatchObject({ kind: "error", code: "NO_BUNDLE" });
  });
  it("paste flow: VALID with details from the signed data, REVOKED, tampered text INVALID", async () => {
    const { c } = ctl(full());
    await c.init(); await c.refresh();
    c.submitText("  CVP1:" + b64u(payload("b7", 1)).replace(/(.{20})/g, "$1\n"));
    expect(c.view.kind === "result" && c.view.verdict.verdict).toBe("VALID");
    if (c.view.kind === "result") expect(c.view.details).toMatchObject({ name: "Mohammed Irfan S", roll: "KV22CS0001", dept: "Computer Science and Engineering" });
    c.submitText("CVP1:" + b64u(payload("b7", 3)));
    expect(c.view.kind === "result" && c.view.verdict.verdict).toBe("REVOKED");
    const t = payload("b7", 1); t[20]! ^= 4;
    c.submitText("CVP1:" + b64u(t));
    expect(c.view.kind === "result" && c.view.verdict.verdict).toBe("INVALID");
  });
  it("text without the CVP1: prefix is a user error, not an INVALID certificate", async () => {
    const { c } = ctl(full()); await c.init(); await c.refresh();
    c.submitText("https://example.com/hello");
    expect(c.view).toMatchObject({ kind: "error", code: "NOT_CVP" });
  });
  it("a non-KVIT QR scanned from the camera is INVALID/MALFORMED", async () => {
    const { c } = ctl(full()); await c.init(); await c.refresh();
    c.submitBytes(new TextEncoder().encode("https://example.com/hello"));
    expect(c.view.kind === "result" && c.view.verdict).toMatchObject({ verdict: "INVALID", reason: "MALFORMED" });
  });
  it("restart offline: state comes back from storage and verification still works", async () => {
    const a = ctl(full()); await a.c.init(); await a.c.refresh();
    const c2 = new Controller({ rootPubHex: S.root_pub, persist: a.persist, fetcher: server({}, { offline: true }), base: "./bundle/", now: () => T + 3 * 86_400_000, online: () => false });
    await c2.init();
    const s = c2.status();
    expect(s).toMatchObject({ hasData: true, batchCount: 2, online: false, stale: false });
    expect(s.ageDays).toBeCloseTo(3, 5);
    c2.submitBytes(payload("b8", 0));
    expect(c2.view.kind === "result" && c2.view.verdict.verdict).toBe("VALID");
  });
  it("data older than 30 days is flagged stale; never-confirmed data is stale too", async () => {
    const a = ctl(full()); await a.c.init(); await a.c.refresh();
    a.setNow(T + 41 * 86_400_000);
    expect(a.c.status()).toMatchObject({ stale: true });
    expect(Math.round(a.c.status().ageDays!)).toBe(41);
    const empty = ctl({}, { offline: true }); await empty.c.init();
    expect(empty.c.status()).toMatchObject({ hasData: false, stale: true, ageDays: null });
  });
  it("attacker-controlled names are plain strings (the UI renders with textContent)", async () => {
    const { c } = ctl(full()); await c.init(); await c.refresh();
    c.submitBytes(payload("b7", 0));
    expect(typeof (c.view as { details: { name: string } }).details.name).toBe("string");
  });
});
