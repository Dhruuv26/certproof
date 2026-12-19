// Decodes every image of a scan_sim manifest with jsQR (the decoder the app uses). Usage: node scripts/decode-dir.mjs manifest.json decoded.json
import { readFileSync, writeFileSync } from "node:fs";
import jsQR from "jsqr";
import { PNG } from "pngjs";
const [, , manifest, out] = process.argv;
const cells = JSON.parse(readFileSync(manifest, "utf-8")), res = {};
let done = 0;
for (const c of cells) {
  res[c.id] = c.trials.map((files) => files.map((f) => {          // one attempt = several consecutive frames
    const img = PNG.sync.read(readFileSync(f));
    const t0 = performance.now();
    const code = jsQR(new Uint8ClampedArray(img.data), img.width, img.height, { inversionAttempts: "dontInvert" });
    const ms = performance.now() - t0;
    const ok = !!code && Buffer.from(code.binaryData).toString("hex") === c.payload_hex;       // must be byte-exact, not just "something was read"
    return { ok, ms };
  }));
  if (++done % 10 === 0) process.stderr.write(`${done}/${cells.length} cells\n`);
}
writeFileSync(out, JSON.stringify(res));
