// After `vite build`: copy the college bundle into dist/bundle and generate dist/sw.js with a precache list.
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { join, relative, sep } from "node:path";

const dist = "dist";
const src = process.env.BUNDLE_SRC;
if (src) {
  if (!existsSync(src)) throw new Error(`BUNDLE_SRC ${src} does not exist`);
  mkdirSync(join(dist, "bundle"), { recursive: true });
  for (const f of ["keys.json", "batches.json", "revoked.bin", "roots.txt"])
    if (existsSync(join(src, f))) cpSync(join(src, f), join(dist, "bundle", f));
}
const files = [];
(function walk(d) {
  for (const n of readdirSync(d)) {
    const p = join(d, n);
    if (statSync(p).isDirectory()) { if (n !== "bundle") walk(p); } else files.push(p);
  }
})(dist);
const list = files.map((p) => relative(dist, p).split(sep).join("/")).filter((f) => f !== "sw.js" && !/\.txt$/.test(f)).sort();
const h = createHash("sha256");
for (const f of list) { h.update(f); h.update(readFileSync(join(dist, f))); }
const build = h.digest("hex").slice(0, 12);
const precache = ["./", ...list.map((f) => "./" + f)];
const tpl = readFileSync("sw/sw.template.js", "utf-8");
const out = tpl.replace("__BUILD__", () => build).replace("__PRECACHE__", () => JSON.stringify(precache, null, 1));
if (/__BUILD__|__PRECACHE__/.test(out)) throw new Error("service worker placeholders were not all replaced");
writeFileSync(join(dist, "sw.js"), out);
console.log(`sw.js: build ${build}, ${precache.length} precached files`);
