// Week 4 checkpoint: PDFs from the Python issuer -> raster -> jsQR -> TS verifier.
// Needs: E2E_DIR (issuer workspace), E2E_PNG (rasterized pages). See issuer/tools/checkpoint_week4.py
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { beforeAll, describe, expect, it } from "vitest";
import jsQR from "jsqr";
import { PNG } from "pngjs";
import { hexToBytes } from "@noble/hashes/utils.js";
import { Store } from "../src/core/store";
import { verifyCertificate } from "../src/core/verdict";

const dir = process.env.E2E_DIR, pngDir = process.env.E2E_PNG;
describe.skipIf(!dir || !pngDir || !existsSync(dir))("PDF -> QR -> verifier", () => {
  const ws = dir ?? "", pubDir = `${ws}/publish`;
  let store: Store;
  let roster: Map<string, string>;
  beforeAll(() => {
    const state = JSON.parse(readFileSync(`${ws}/state.json`, "utf-8"));
    store = new Store(hexToBytes(state.root_pub));
    roster = new Map<string, string>(
      readFileSync(`${ws}/out/B001/roster.csv`, "utf-8").trim().split("\n").slice(1).map((l) => { const [r, n] = l.split(","); return [r!, n!]; }));
  });
  it("loads the published files", () => {
    expect(store.acceptKeyManifest(JSON.parse(readFileSync(`${pubDir}/keys.json`, "utf-8"))).ok).toBe(true);
    for (const e of JSON.parse(readFileSync(`${pubDir}/batches.json`, "utf-8")).batches) expect(store.acceptBatch(e)).toEqual({ ok: true });
    expect(store.acceptRevocations(new Uint8Array(readFileSync(`${pubDir}/revoked.bin`))).ok).toBe(true);
  });
  const revoked = new Set(["KV22CS0000", "KV22EC0031", "KV22CE0094"]);
  it("every PDF's QR decodes and verifies as the right person", () => {
    const files = readdirSync(pngDir!).filter((f) => f.endsWith(".png"));
    expect(files.length).toBe(100);
    const t0 = performance.now();
    let scanMs = 0, verifyMs = 0;
    for (const f of files) {
      const roll = f.replace(".png", "");
      const img = PNG.sync.read(readFileSync(`${pngDir}/${f}`));
      const s0 = performance.now();
      const code = jsQR(new Uint8ClampedArray(img.data), img.width, img.height, { inversionAttempts: "dontInvert" });
      scanMs += performance.now() - s0;
      expect(code, `${roll}: QR not found`).not.toBeNull();
      const v0 = performance.now();
      const v = verifyCertificate(store, Uint8Array.from(code!.binaryData));
      verifyMs += performance.now() - v0;
      expect(v.verdict, roll).toBe(revoked.has(roll) ? "REVOKED" : "VALID");
      if (v.verdict === "VALID" || v.verdict === "REVOKED") {
        expect(v.cert.roll).toBe(roll);
        expect(v.cert.name).toBe(roster.get(roll));
      }
    }
    console.log(`100 pages: jsQR ${(scanMs / 100).toFixed(0)} ms/page (full A4 raster), verify ${(verifyMs / 100).toFixed(2)} ms/cert, total ${((performance.now() - t0) / 1000).toFixed(1)} s`);
  }, 600_000);
});
