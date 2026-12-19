// Latency benchmark (Node, on this machine). Writes JSON when BENCH_OUT is set.
//   python issuer/tools/make_bench_batch.py 10000 verifier/tests/fixtures/batch10k.json
//   BENCH_OUT=../bench/results/latency_node.json npx vitest run tests/bench.test.ts
import * as ed from "@noble/ed25519";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { cpus } from "node:os";
import { describe, expect, it } from "vitest";
import { buildStore } from "../src/app/updater";
import { emptySaved } from "../src/app/persist";
import { decodeCanonical } from "../src/core/canon";
import { leafHash, rootFromProof } from "../src/core/merkle";
import { decodePayload } from "../src/core/payload";
import { D_BATCH, D_KEYS, verifyCert } from "../src/core/sign";
import { Store } from "../src/core/store";
import { verifyCertificate } from "../src/core/verdict";
import { hex } from "./helpers";

const FX = new URL("./fixtures/batch10k.json", import.meta.url);
const OUT = process.env.BENCH_OUT;
const pct = (a: number[], p: number) => { const s = [...a].sort((x, y) => x - y); return s[Math.min(s.length - 1, Math.floor(p * s.length))]!; };
const stats = (a: number[]) => ({ n: a.length, mean_ms: a.reduce((x, y) => x + y, 0) / a.length, p50_ms: pct(a, 0.5), p95_ms: pct(a, 0.95), p99_ms: pct(a, 0.99), max_ms: Math.max(...a) });
const msg = (domain: string, body: Uint8Array) => { const d = new TextEncoder().encode(domain); const m = new Uint8Array(d.length + 1 + body.length); m.set(d); m.set(body, d.length + 1); return m; };

describe.skipIf(!OUT || !existsSync(FX))("latency benchmark", () => {
  const fx = JSON.parse(readFileSync(FX, "utf-8"));
  const payloads: Uint8Array[] = fx.payload_hex.map(hex);
  const store = new Store(hex(fx.issuer_root_pub));
  const result: Record<string, unknown> = { machine: `${cpus()[0]!.model} x${cpus().length}`, node: process.version, batch_size: fx.leaf_count };

  it("full verdict (decode + key + batch + signature + proof + revocation) over every certificate of a 10,000 batch", () => {
    expect(store.acceptKeyManifest(fx.keys_env).ok).toBe(true);
    expect(store.acceptBatch(fx.batch_env).ok).toBe(true);
    for (let i = 0; i < 800; i++) verifyCertificate(store, payloads[i % payloads.length]!);        // warm-up
    const t: number[] = [];
    for (const p of payloads) { const a = performance.now(); const v = verifyCertificate(store, p); t.push(performance.now() - a); if (v.verdict !== "VALID") throw new Error("not valid"); }
    result.verdict = stats(t);
    console.log("full verdict", JSON.stringify(result.verdict));
    expect((result.verdict as { p99_ms: number }).p99_ms).toBeLessThan(100);
  }, 120_000);

  it("where the time goes (per stage)", () => {
    const stages = { decode: [] as number[], signature: [] as number[], merkle: [] as number[] };
    for (const p of payloads.slice(0, 3000)) {
      let a = performance.now(); const d = decodePayload(p); decodeCanonical(d.canonical); stages.decode.push(performance.now() - a);
      a = performance.now(); verifyCert(hex(fx.public_key_hex), d.canonical, d.signature); stages.signature.push(performance.now() - a);
      a = performance.now(); rootFromProof(leafHash(d.canonical), d.leafIndex, fx.leaf_count, d.proof); stages.merkle.push(performance.now() - a);
    }
    result.stages = Object.fromEntries(Object.entries(stages).map(([k, v]) => [k, stats(v)]));
    console.log("stages p50 ms", JSON.stringify(Object.fromEntries(Object.entries(stages).map(([k, v]) => [k, +pct(v, 0.5).toFixed(4)]))));
}, 60_000);

  it("start-up: rebuilding the trust store from storage grows with the number of batches", () => {
    const rootSk = ed.utils.randomSecretKey(), keySk = ed.utils.randomSecretKey();
    const rootPub = ed.getPublicKey(rootSk), keyPub = ed.getPublicKey(keySk), enc = new TextEncoder();
    const keysBody = JSON.stringify({ v: 1, seq: 1, issued_at: 1, college: "x", degrees: {}, depts: {}, keys: [{ key_id: 1, pub: bytesToHex(keyPub), valid_from: 0, valid_until: 4e9, status: "active" }] });
    const keys = { body: keysBody, sig: bytesToHex(ed.sign(msg(D_KEYS, enc.encode(keysBody)), rootSk)) };
    const rows: { batches: number; ms: number }[] = [];
    for (const N of [1, 10, 50, 100, 500, 1000]) {
      const saved = emptySaved(); saved.keys = keys;
      for (let i = 1; i <= N; i++) { const body = JSON.stringify({ v: 1, batch_id: i, leaf_count: 10000, root: bytesToHex(sha256(enc.encode(String(i))).slice(0, 16)), issued_at: 100, key_id: 1 });
        saved.batches.push({ body, sig: bytesToHex(ed.sign(msg(D_BATCH, enc.encode(body)), keySk)) }); }
      const times: number[] = [];
      for (let r = 0; r < 5; r++) { const a = performance.now(); const st = buildStore(rootPub, saved); times.push(performance.now() - a); expect(st.batches.size).toBe(N); }
      rows.push({ batches: N, ms: pct(times, 0.5) });
    }
    result.startup = rows;
    console.log("startup", JSON.stringify(rows));
    writeFileSync(OUT!, JSON.stringify(result, null, 1));
  }, 120_000);
});
