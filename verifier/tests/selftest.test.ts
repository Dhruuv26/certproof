// The phone self-test page, exercised in Chromium with a fake camera that shows the fixture's QR.
import { existsSync, readFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { extname, join, normalize } from "node:path";
import chromium from "@sparticuz/chromium";
import puppeteer, { type Browser } from "puppeteer-core";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const SITE = process.env.E2E_SITE, DIR = process.env.E2E_DIR;
const MIME: Record<string, string> = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".json": "application/json", ".woff2": "font/woff2", ".png": "image/png" };
describe.skipIf(!SITE || !DIR || !existsSync(join(SITE, "selftest.html")) || !existsSync(join(DIR, "selftest.mjpeg")))("phone self-test page", () => {
  let server: Server, browser: Browser, base = "";
  beforeAll(async () => {
    server = createServer((req, res) => { const p = normalize(decodeURIComponent((req.url ?? "/").split("?")[0]!)).replace(/^(\.\.[/\\])+/, ""); const f = join(SITE!, p);
      if (!existsSync(f) || p.endsWith("/")) { res.writeHead(404).end(); return; } res.writeHead(200, { "content-type": MIME[extname(f)] ?? "application/octet-stream" }); res.end(readFileSync(f)); });
    await new Promise<void>((r) => server.listen(0, "localhost", r)); base = `http://localhost:${(server.address() as { port: number }).port}/`;
    browser = await puppeteer.launch({ executablePath: await chromium.executablePath(), headless: "shell", args: [...chromium.args.filter((a) => !a.startsWith("--single-process")), "--no-sandbox",
      "--use-fake-device-for-media-stream", "--use-fake-ui-for-media-stream", `--use-file-for-fake-video-capture=${join(DIR!, "selftest.mjpeg")}`] });
  }, 60_000);
  afterAll(async () => { await browser?.close(); server?.close(); });

  it("speed test reports all statistics and meets the 100 ms claim", async () => {
    const page = await browser.newPage(); await page.setViewport({ width: 360, height: 740, deviceScaleFactor: 2, isMobile: true });
    await page.goto(base + "selftest.html", { waitUntil: "domcontentloaded" });
    await page.waitForSelector("#run-speed"); await page.click("#run-speed");
    await page.waitForFunction(() => document.querySelector("#speed-out")?.textContent?.includes("p99"), { timeout: 60_000 });
    const r = await page.evaluate(() => (window as unknown as { __speed: Record<string, number> }).__speed);
    expect(r.n).toBe(3000); expect(r.batch_size).toBe(10000);
    for (const k of ["mean_ms", "p50_ms", "p95_ms", "p99_ms", "max_ms", "accept_batch_ms_median"]) expect(r[k], k).toBeGreaterThan(0);
    expect(r.p99_ms).toBeLessThan(100); expect(r.p50_ms).toBeLessThan(25);
    await page.close();
  }, 90_000);

  it("scan timing: arm, show the QR, the page logs a read and a VALID verdict", async () => {
    const page = await browser.newPage(); await page.setViewport({ width: 360, height: 740, deviceScaleFactor: 2, isMobile: true });
    await page.goto(base + "selftest.html", { waitUntil: "domcontentloaded" });
    await page.waitForSelector("#cam-on"); await page.click("#cam-on");
    await page.waitForFunction(() => document.querySelector("#scan-status")?.textContent?.includes("Camera is on"), { timeout: 15_000 });
    await page.click("#arm");
    await page.waitForSelector("#scan-log tr", { timeout: 15_000 });
    const row = await page.$eval("#scan-log tr", (e) => e.textContent ?? "");
    expect(row).toContain("read + VALID"); expect(row).toContain("ECC M 44 mm");
    expect(Number(row.match(/(\d+)$/)![1])).toBeLessThan(5000);
    await page.close();
  }, 60_000);
});
