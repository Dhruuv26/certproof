// The demo certificates end to end: PDF -> raster -> jsQR -> the real verifier, with bundle v1 and then bundle v2.
// Setup: python issuer/tools/make_demo.py /tmp/demo ; run: DEMO_DIR=/tmp/demo npx vitest run tests/demo-pdfs.test.ts
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import jsQR from "jsqr";
import { PNG } from "pngjs";
import { beforeAll, describe, expect, it } from "vitest";
import { hexToBytes } from "@noble/hashes/utils.js";
import { Store } from "../src/core/store";
import { verifyCertificate } from "../src/core/verdict";

const DIR = process.env.DEMO_DIR;
describe.skipIf(!DIR || !existsSync(join(DIR ?? "", "png")))("demo certificates", () => {
  let info: { root_pub: string; cases: Record<string, any> };
  beforeAll(() => { info = JSON.parse(readFileSync(join(DIR!, "cases.json"), "utf-8")); });          // read lazily: skipped suites must not touch the files
  const load = (store: Store, bundle: string) => {
    const b = join(DIR!, bundle);
    expect(store.acceptKeyManifest(JSON.parse(readFileSync(join(b, "keys.json"), "utf-8"))).ok).toBe(true);
    for (const e of JSON.parse(readFileSync(join(b, "batches.json"), "utf-8")).batches) expect(store.acceptBatch(e).ok).toBe(true);
    expect(store.acceptRevocations(new Uint8Array(readFileSync(join(b, "revoked.bin")))).ok).toBe(true);
  };
  const scan = (name: string) => {
    const png = PNG.sync.read(readFileSync(join(DIR!, "png", name.replace(".pdf", ".png"))));
    const code = jsQR(new Uint8ClampedArray(png.data), png.width, png.height, { inversionAttempts: "dontInvert" });
    expect(code, `${name}: QR not found`).not.toBeNull();
    return Uint8Array.from(code!.binaryData);
  };
  const check = (store: Store, ver: "v1" | "v2") => {
    for (const [file, c] of Object.entries<any>(info.cases)) {
      const v = verifyCertificate(store, scan(file));
      expect(v.verdict, `${file} with ${ver}`).toBe(c[ver].verdict);
      if (c[ver].reason) expect(v.verdict === "INVALID" ? v.reason : null, `${file} reason`).toBe(c[ver].reason);
      if (v.verdict !== "INVALID" && file !== "6-tampered.pdf") expect(v.cert.roll).toBe(file === "8-swapped-qr.pdf" ? c.roll : c.roll);   // identity always comes from the code
    }
  };
  it("before the update (bundle v1) every PDF gives the expected result", () => { const s = new Store(hexToBytes(info.root_pub)); load(s, "bundle-v1"); check(s, "v1"); });
  it("after the update (bundle v2) the new batch verifies and the later revocation shows", () => {
    const s = new Store(hexToBytes(info.root_pub)); load(s, "bundle-v1"); load(s, "bundle-v2"); check(s, "v2");
  });
  it("the swapped QR shows the NAME FROM THE CODE, not the name printed on the paper", () => {
    const s = new Store(hexToBytes(info.root_pub)); load(s, "bundle-v2");
    const v = verifyCertificate(s, scan("8-swapped-qr.pdf"));
    expect(v.verdict === "VALID" && v.cert.name).toBe("Surya Prakash"); expect(v.verdict === "VALID" && v.cert.name).not.toBe("Rahul Nair");
  });
});
