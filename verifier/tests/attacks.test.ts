// Attack suite, TypeScript side: the real verifier against attacks/corpus.json, plus a differential fuzz against the Python reference.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { Store, type Envelope } from "../src/core/store";
import { verifyCertificate } from "../src/core/verdict";
import { hex } from "./helpers";

const load = (n: string) => JSON.parse(readFileSync(new URL(`../../attacks/${n}`, import.meta.url), "utf-8"));
const C = load("corpus.json"), F = load("fuzz.json");
type Op = { op: string; file: string; expect: string };
type Expect = { verdict: string; reason?: string; roll?: string };

function apply(st: Store, op: Op, files: Record<string, { data?: Envelope; hex?: string }>): string {
  const f = files[op.file]!;
  const r = op.op === "keys" ? st.acceptKeyManifest(f.data!) : op.op === "batch" ? st.acceptBatch(f.data!) : st.acceptRevocations(hex(f.hex!));
  return r.ok ? "ok" : r.reason;
}
const build = (ops: Op[], files = C.files) => { const st = new Store(hex(C.root_pub)); for (const o of ops) expect(apply(st, o, files), JSON.stringify(o)).toBe("ok"); return st; };
function check(st: Store, payloadHex: string, e: Expect) {
  const v = verifyCertificate(st, hex(payloadHex));
  expect(v.verdict).toBe(e.verdict);
  if (e.reason) expect(v.verdict === "INVALID" ? v.reason : undefined).toBe(e.reason);
  if (e.roll) expect(v.verdict === "INVALID" ? undefined : v.cert.roll).toBe(e.roll);
}

describe("payload attacks", () => {
  for (const a of C.payload_attacks) it(`${a.id}: ${a.title}`, () => check(build(C.stores[a.store]), a.payload_hex, a.expect));
});
describe("bundle attacks (key lists, batches, revocation lists)", () => {
  for (const b of C.bundle_attacks) it(`${b.id}: ${b.title}`, () => {
    const st = new Store(hex(C.root_pub));
    for (const s of b.steps) expect(apply(st, s, C.files), JSON.stringify(s)).toBe(s.expect);
    for (const t of b.then) check(st, t.payload_hex, t.expect);
  });
});
describe("exhaustive: nothing a single change can do makes a genuine certificate pass", () => {
  C.exhaustive.forEach((e: { store: string; payload_hex: string }, i: number) => it(`payload ${i}: every bit flip and every truncation is INVALID`, () => {
    const st = build(C.stores[e.store]), base = hex(e.payload_hex);
    for (let bit = 0; bit < base.length * 8; bit++) { const m = base.slice(); m[bit >> 3]! ^= 1 << (bit & 7); expect(verifyCertificate(st, m).verdict, `bit ${bit}`).toBe("INVALID"); }
    for (let n = 0; n < base.length; n++) expect(verifyCertificate(st, base.slice(0, n)).verdict, `cut ${n}`).toBe("INVALID");
  }));
});
describe("differential fuzz: TypeScript and Python agree on every case", () => {
  it(`${F.cases.length} mutated payloads give identical verdict and reason`, () => {
    const stores: Record<string, Store> = {}; for (const n of Object.keys(F.stores)) stores[n] = build(F.stores[n], F.files);
    const diffs: string[] = [];
    for (const c of F.cases) {
      const v = verifyCertificate(stores[c.store]!, hex(c.payload_hex));
      const reason = v.verdict === "INVALID" ? v.reason : null;
      if (v.verdict !== c.verdict || reason !== c.reason) diffs.push(`${c.store} ${c.payload_hex.slice(0, 24)}…: ts=${v.verdict}/${reason} py=${c.verdict}/${c.reason}`);
    }
    expect(diffs.slice(0, 5)).toEqual([]);
  });
});
