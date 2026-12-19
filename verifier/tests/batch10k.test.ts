// Week 2 checkpoint: a Python-generated 10,000-certificate batch verifies in TypeScript.
// Generate fixture: python issuer/tools/make_bench_batch.py 10000 verifier/tests/fixtures/batch10k.json
import { existsSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { verifyCore } from "../src/core/verify";
import { hex } from "./helpers";

const path = new URL("./fixtures/batch10k.json", import.meta.url);
describe.skipIf(!existsSync(path))("10k batch from Python", () => {
  const b = JSON.parse(readFileSync(path, "utf-8"));
  const pub = hex(b.public_key_hex), root = hex(b.root);
  it("every certificate verifies", () => {
    let bad = 0;
    for (const h of b.payload_hex) if (!verifyCore(hex(h), pub, b.leaf_count, root).ok) bad++;
    expect(bad).toBe(0);
  }, 120_000);
  it("random single-bit flips are always detected", () => {
    let seed = 12345;
    const rnd = (n: number) => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) % n;
    for (let t = 0; t < 2000; t++) {
      const raw = hex(b.payload_hex[rnd(b.payload_hex.length)]);
      raw[rnd(raw.length)]! ^= 1 << rnd(8);
      expect(verifyCore(raw, pub, b.leaf_count, root).ok).toBe(false);
    }
  }, 120_000);
});
