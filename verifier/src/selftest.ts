// Real-device measurements: how fast does THIS phone verify, and how fast does it read a QR shown on another screen?
// Built only with VITE_SELFTEST=1. It uses a self-contained fixture (its own test root key), never the college's data.
import "./tokens.css";
import "./style.css";
import fixtureUrl from "../selftest/fixture.json?url";
import { h } from "./app/dom";
import { startScanner } from "./app/scanner";
import { Store } from "./core/store";
import { verifyCertificate } from "./core/verdict";
import { hexToBytes } from "@noble/hashes/utils.js";

const root = document.getElementById("app")!;
const pct = (a: number[], p: number) => { const s = [...a].sort((x, y) => x - y); return s[Math.min(s.length - 1, Math.floor(p * s.length))]!; };
const f2 = (n: number) => n.toFixed(2);
type Fixture = { issuer_root_pub: string; keys_env: { body: string; sig: string }; batch_env: { body: string; sig: string }; leaf_count: number; payload_hex: string[]; scan_payload_hex: string };

async function main() {
  const fx: Fixture = await (await fetch(fixtureUrl)).json();
  const mk = () => { const s = new Store(hexToBytes(fx.issuer_root_pub)); s.acceptKeyManifest(fx.keys_env); return s; };
  const store = mk();
  if (!store.acceptBatch(fx.batch_env).ok) throw new Error("fixture batch rejected");
  const payloads = fx.payload_hex.map(hexToBytes);
  const info = () => ({ userAgent: navigator.userAgent, platform: navigator.platform, cores: navigator.hardwareConcurrency, memoryGB: (navigator as unknown as { deviceMemory?: number }).deviceMemory ?? null,
    online: navigator.onLine, secureContext: window.isSecureContext, build: __BUILD_ID__ });

  // ---------- speed ----------
  const speedOut = h("pre", { id: "speed-out", class: "mono small" });
  const runBtn = h("button", { id: "run-speed", type: "button", class: "btn primary" }, "Run speed test");
  runBtn.addEventListener("click", async () => {
    runBtn.setAttribute("disabled", ""); speedOut.textContent = "Running…";
    await new Promise((r) => setTimeout(r, 50));
    for (let i = 0; i < 400; i++) verifyCertificate(store, payloads[i % payloads.length]!);          // warm-up so the JIT has compiled
    const N = 3000, t: number[] = [];
    const t0 = performance.now();
    for (let i = 0; i < N; i++) { const a = performance.now(); const v = verifyCertificate(store, payloads[i % payloads.length]!); t.push(performance.now() - a); if (v.verdict !== "VALID") throw new Error("unexpected verdict " + v.verdict); }
    const total = performance.now() - t0;
    let res = Infinity; for (let i = 0; i < 2000; i++) { const a = performance.now(), b = performance.now(); if (b > a) res = Math.min(res, b - a); }
    const acc: number[] = [];
    for (let i = 0; i < 25; i++) { const s = mk(); const a = performance.now(); s.acceptBatch(fx.batch_env); acc.push(performance.now() - a); }
    const r = { kind: "speed", when: new Date().toISOString(), n: N, batch_size: fx.leaf_count, mean_ms_total_over_n: total / N, mean_ms: t.reduce((x, y) => x + y, 0) / N, p50_ms: pct(t, 0.5), p95_ms: pct(t, 0.95), p99_ms: pct(t, 0.99), max_ms: Math.max(...t),
      timer_resolution_ms: Number.isFinite(res) ? res : null, accept_batch_ms_median: pct(acc, 0.5), ...info() };
    speedOut.textContent = `Verification of a certificate from a ${fx.leaf_count.toLocaleString("en-IN")}-certificate batch (QR payload to verdict)\n` +
      `  runs: ${N}   mean: ${f2(r.mean_ms_total_over_n)} ms   median: ${f2(r.p50_ms)} ms\n  p95: ${f2(r.p95_ms)} ms   p99: ${f2(r.p99_ms)} ms   slowest: ${f2(r.max_ms)} ms\n` +
      `  timer resolution: ${r.timer_resolution_ms === null ? "coarse" : f2(r.timer_resolution_ms) + " ms"}\n  one batch record check (start-up cost per batch): ${f2(r.accept_batch_ms_median)} ms\n\n` + JSON.stringify(r, null, 1);
    runBtn.removeAttribute("disabled"); (window as unknown as { __speed: unknown }).__speed = r;
  });
  const copySpeed = h("button", { id: "copy-speed", type: "button", class: "btn secondary" }, "Copy results");
  copySpeed.addEventListener("click", () => { const r = (window as unknown as { __speed?: unknown }).__speed; if (r) void navigator.clipboard?.writeText(JSON.stringify(r, null, 1)); });   // JSON only, ready to save as latency_phone.json

  // ---------- scan timing ----------
  const ECC = ["L", "M", "Q"], SIZES = [20, 30, 44, 60];
  const sel = h("select", { id: "variant", "aria-label": "Variant shown on the laptop screen" });
  for (const e of ECC) for (const s of SIZES) sel.append(h("option", { value: `ECC ${e} ${s} mm` }, `ECC ${e}, ${s} mm`));
  sel.value = "ECC M 44 mm";
  const log: { variant: string; result: string; ms: number }[] = [];
  const tbody = h("tbody", { id: "scan-log" });
  const video = h("video", { id: "cam", playsinline: "", muted: "", class: "selftest-video" });
  const status = h("p", { id: "scan-status", role: "status", class: "small" }, "Camera is off.");
  let armedAt: number | null = null, stop: (() => void) | null = null;
  const addRow = (result: string, ms: number) => {
    log.push({ variant: sel.value, result, ms }); tbody.append(h("tr", {}, h("td", {}, String(log.length)), h("td", {}, sel.value), h("td", {}, result), h("td", { class: "mono" }, ms.toFixed(0))));
  };
  const camBtn = h("button", { id: "cam-on", type: "button", class: "btn secondary" }, "Open camera");
  camBtn.addEventListener("click", async () => {
    if (stop) { stop(); stop = null; camBtn.textContent = "Open camera"; status.textContent = "Camera is off."; return; }
    try {
      stop = await startScanner(video, (b) => {
        if (armedAt === null) return;
        const ms = performance.now() - armedAt; armedAt = null;
        const v = verifyCertificate(store, b);
        addRow(v.verdict === "VALID" ? "read + VALID" : `read, ${v.verdict}`, ms); status.textContent = `Read in ${ms.toFixed(0)} ms (${v.verdict}).`;
      }, { once: false });
      camBtn.textContent = "Close camera"; status.textContent = "Camera is on. Choose the variant, tap Arm, then show the code.";
    } catch (e) { status.textContent = "Camera problem: " + (e as Error).message; }
  });
  const arm = h("button", { id: "arm", type: "button", class: "btn primary" }, "Arm timer");
  arm.addEventListener("click", () => { armedAt = performance.now(); status.textContent = "Timer running: show the code now."; });
  const fail = h("button", { id: "mark-fail", type: "button", class: "btn secondary" }, "Could not read it");
  fail.addEventListener("click", () => { if (armedAt === null) return; addRow("FAILED", performance.now() - armedAt); armedAt = null; status.textContent = "Logged as failed."; });
  const copyCsv = h("button", { id: "copy-csv", type: "button", class: "btn secondary" }, "Copy as CSV");
  copyCsv.addEventListener("click", () => void navigator.clipboard?.writeText("trial,variant,result,ms_to_read\n" + log.map((r, i) => `${i + 1},${r.variant},${r.result},${r.ms.toFixed(0)}`).join("\n")));

  root.replaceChildren(h("div", { class: "app" }, h("header", { class: "bar" }, h("span", { class: "brand" }, "KVIT Verify · self-test")),
    h("main", { class: "screen" }, h("h1", { tabindex: "-1" }, "Speed and scan test"),
      h("p", { class: "lede" }, "Two measurements on this device. Nothing here uses the college's real data."),
      h("section", { id: "speed" }, h("h2", {}, "1. Verification speed"), h("p", { class: "small" }, "Times 3,000 full verifications, signature included."), runBtn, speedOut, copySpeed),
      h("section", { id: "scan", class: "panel" }, h("h2", {}, "2. Reading a QR from another screen"),
        h("p", { class: "small" }, "Open bench/screen_qr.html on the laptop and calibrate it. Open the camera here, pick the variant the laptop is showing, tap Arm, then point the phone at it from about 25 cm. If it does not read within a few seconds, tap \"Could not read it\"."),
        camBtn, video, status, h("label", { for: "variant", class: "eyebrow" }, "Variant on the laptop"), sel, arm, fail,
        h("table", {}, h("thead", {}, h("tr", {}, ...["#", "Variant", "Result", "ms"].map((x) => h("th", {}, x)))), tbody), copyCsv))));
}
main().catch((e) => { root.textContent = "Self-test could not start: " + (e as Error).message; });
