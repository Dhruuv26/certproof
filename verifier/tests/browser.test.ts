// Real Chromium test of the built PWA: service worker, offline reload, camera path, update and rollback.
// Setup: python issuer/tools/make_e2e_site.py /tmp/e2e ; build with VITE_ROOT_PUB and BUNDLE_SRC=/tmp/e2e/bundle ;
// run:   E2E_SITE=dist E2E_DIR=/tmp/e2e npx vitest run tests/browser.test.ts
import { createServer, type Server } from "node:http";
import { existsSync, readFileSync } from "node:fs";
import { extname, join, normalize } from "node:path";
import chromium from "@sparticuz/chromium";
import puppeteer, { type Browser, type Page } from "puppeteer-core";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const SITE = process.env.E2E_SITE, DIR = process.env.E2E_DIR;
const MIME: Record<string, string> = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".png": "image/png",
  ".json": "application/json", ".webmanifest": "application/manifest+json" };

describe.skipIf(!SITE || !DIR || !existsSync(SITE))("PWA in real Chromium", () => {
  let server: Server, browser: Browser, page: Page, base = "";
  let serveV2 = false;
  const cases = DIR ? JSON.parse(readFileSync(join(DIR, "cases.json"), "utf-8")) : {};
  const msSeen: number[] = [];

  beforeAll(async () => {
    server = createServer((req, res) => {
      const path = normalize(decodeURIComponent((req.url ?? "/").split("?")[0]!)).replace(/^(\.\.[/\\])+/, "");
      let file = join(SITE!, path === "/" ? "index.html" : path);
      if (path === "/bundle/revoked.bin" && serveV2) file = join(DIR!, "revoked-v2.bin");
      if (!existsSync(file) || file.endsWith("/")) { res.writeHead(404).end(); return; }
      res.writeHead(200, { "content-type": MIME[extname(file)] ?? "application/octet-stream", "cache-control": "max-age=3600", vary: "Origin" });   // vite preview sends Vary: Origin; the SW must cope
      
      res.end(readFileSync(file));
    });
    await new Promise<void>((r) => server.listen(0, "localhost", r));
    base = `http://localhost:${(server.address() as { port: number }).port}/`;
    browser = await puppeteer.launch({
      executablePath: await chromium.executablePath(), headless: "shell",
      args: [...chromium.args.filter((a) => !a.startsWith("--single-process")), "--no-sandbox",
        "--use-fake-device-for-media-stream", "--use-fake-ui-for-media-stream",
        `--use-file-for-fake-video-capture=${join(DIR!, "qr.mjpeg")}`],
    });
    page = await browser.newPage();
  }, 60_000);
  afterAll(async () => { await browser?.close(); server?.close();
    if (msSeen.length) console.log(`in-browser verify time: median ${[...msSeen].sort((a, b) => a - b)[msSeen.length >> 1]} ms, max ${Math.max(...msSeen)} ms over ${msSeen.length} checks`); });

  const status = () => page.$eval("#status", (e) => e.textContent ?? "");
  const verdict = async () => ({
    v: await page.$eval("#result", (e) => e.getAttribute("data-verdict")),
    roll: await page.$eval("#r-roll", (e) => e.textContent).catch(() => null),
    ms: Number((await page.$eval("#ms", (e) => e.textContent ?? "")).replace(/\D/g, "")),
  });
  async function paste(text: string) {
    await page.waitForSelector("#open-paste", { timeout: 10_000 });
    await page.evaluate((t) => {
      (document.querySelector("#open-paste") as HTMLButtonElement).click();                    // rendering is synchronous
      (document.querySelector("#paste") as HTMLTextAreaElement).value = t;
      (document.querySelector("#verify-paste") as HTMLButtonElement).click();
    }, text);
    await page.waitForSelector("#result", { timeout: 10_000 });
    const r = await verdict(); msSeen.push(r.ms);
    // result -> "Scan another" -> Cancel, in one synchronous step: rendering is synchronous, so we are back home
    // before the camera (which may still be pointed at a QR) can start and re-read it.
    await page.evaluate(() => { (document.querySelector("#again") as HTMLButtonElement).click(); (document.querySelector("#cancel") as HTMLButtonElement).click(); });
    return r;
  }
  const backHome = async () => { await page.evaluate(() => (document.querySelector("#back,#cancel") as HTMLButtonElement | null)?.click()); };

  it("first visit online: downloads the bundle and the service worker takes control", async () => {
    await page.goto(base, { waitUntil: "networkidle0" });
    await page.waitForFunction(() => document.querySelector("#status")?.textContent?.includes("Data checked today"), { timeout: 15_000 });
    await page.waitForFunction(() => !!navigator.serviceWorker.controller, { timeout: 15_000 });
    await page.waitForFunction(() => document.querySelector("#status")?.textContent?.includes("Ready for offline use"), { timeout: 15_000 });
    expect(await page.$eval("#build", (e) => e.textContent)).toMatch(/^Build \d{4}-\d{2}-\d{2}/);
    const cacheKeys = await page.evaluate(async () => (await Promise.all((await caches.keys()).map(async (k) => (await (await caches.open(k)).keys()).map((r) => r.url)))).flat());
    expect(cacheKeys.length).toBeGreaterThanOrEqual(6);
    expect(cacheKeys.some((u) => u.includes("/bundle/"))).toBe(false);   // college data never sits in the SW cache
    expect(await page.$eval("#conn", (e) => e.textContent)).toContain("Online");
  }, 60_000);

  it("verdicts online: old key VALID, new key VALID, revoked REVOKED, tampered INVALID", async () => {
    await backHome();
    expect(await paste(cases.valid_old_key.text)).toMatchObject({ v: "VALID", roll: cases.valid_old_key.roll });
    expect(await paste(cases.valid_new_key.text)).toMatchObject({ v: "VALID", roll: cases.valid_new_key.roll });
    expect(await paste(cases.revoked.text)).toMatchObject({ v: "REVOKED", roll: cases.revoked.roll });
    expect((await paste(cases.tampered)).v).toBe("INVALID");
  });

  it("airplane mode: reload works from the service worker, stored data is used, verdicts unchanged", async () => {
    await page.setOfflineMode(true);
    await page.reload({ waitUntil: "domcontentloaded" });
    await page.waitForSelector("#scan", { timeout: 15_000 });
    expect(await page.$eval("#conn", (e) => e.textContent)).toContain("Offline");
    expect(await status()).toContain("Data checked");
    expect(await paste(cases.valid_old_key.text)).toMatchObject({ v: "VALID", roll: cases.valid_old_key.roll });
    expect(await paste(cases.valid_new_key.text)).toMatchObject({ v: "VALID" });
    expect((await paste(cases.revoked.text)).v).toBe("REVOKED");
    expect((await paste(cases.tampered)).v).toBe("INVALID");
    expect((await paste(cases.becomes_revoked.text)).v).toBe("VALID");   // not revoked yet in the list this phone has
  }, 40_000);

  it("airplane mode: camera path reads a real certificate QR and verifies it", async () => {
    await page.click("#scan");
    await page.waitForSelector("#result", { timeout: 25_000 });
    const r = await verdict();
    expect(r).toMatchObject({ v: "VALID", roll: cases.camera.roll });
    expect(await page.$eval("#r-name", (e) => e.textContent)).toBe(cases.camera.name);
    msSeen.push(r.ms);
  }, 40_000);

  it("back online: 'Check for updates' downloads the newer revocation list", async () => {
    await page.setOfflineMode(false);
    await page.reload({ waitUntil: "networkidle0" });
    await page.waitForFunction(() => document.querySelector("#conn")?.textContent?.includes("Online"));
    serveV2 = true;
    await page.waitForSelector("#refresh");
    await page.click("#refresh");
    let r = "";
    for (let i = 0; i < 20 && r !== "REVOKED"; i++) { await new Promise((s) => setTimeout(s, 250)); r = (await paste(cases.becomes_revoked.text)).v ?? ""; }
    expect(r).toBe("REVOKED");
  }, 30_000);

  it("rollback: the host serves the older revocation list again; it is refused and the certificate stays REVOKED", async () => {
    serveV2 = false;
    await page.waitForSelector("#refresh");
    await page.click("#refresh");
    await page.waitForFunction(() => document.querySelector("#status")?.textContent?.includes("Update problem"), { timeout: 10_000 });
    expect(await status()).toContain("ROLLBACK");
    expect((await paste(cases.becomes_revoked.text)).v).toBe("REVOKED");
  }, 30_000);

  it("hung browser storage never leaves a blank page: the app starts and says storage is unavailable", async () => {
    const ctx = await browser.createBrowserContext();
    const p2 = await ctx.newPage();
    await p2.evaluateOnNewDocument(() => {
      // IndexedDB.open() that never answers, as on a browser with broken or blocked storage
      (indexedDB as unknown as { open: () => unknown }).open = () => ({ onsuccess: null, onerror: null, onupgradeneeded: null });
    });
    await p2.goto(base, { waitUntil: "domcontentloaded" });
    await p2.waitForSelector("#scan", { timeout: 15_000 });
    const st = await p2.$eval("#status", (e) => e.textContent ?? "");
    expect(st).toContain("Storage unavailable");
    await ctx.close();
  }, 30_000);

  it("if the app script throws on load, the page says so and shows the error", async () => {
    const ctx = await browser.createBrowserContext();
    const p3 = await ctx.newPage();
    await p3.setRequestInterception(true);
    p3.on("request", (r) => {
      if (r.url().includes("/assets/") && r.url().endsWith(".js")) void r.respond({ status: 200, contentType: "text/javascript", body: "throw new Error('simulated start-up failure');" });
      else void r.continue();
    });
    await p3.goto(base, { waitUntil: "domcontentloaded" });
    expect(await p3.$eval("#app", (e) => e.textContent ?? "")).toContain("Loading KVIT Verify");
    await p3.waitForFunction(() => document.querySelector("#loading")?.textContent?.includes("did not start"), { timeout: 12_000 });
    const t = await p3.$eval("#loading", (e) => e.textContent ?? "");
    expect(t).toContain("simulated start-up failure");
    expect(t).toContain("App script");
    expect(t).toContain("Browser: ");
    await ctx.close();
  }, 30_000);

  it("if the app script file is missing, the page reports the failed load and the HTTP status", async () => {
    const ctx = await browser.createBrowserContext();
    const p4 = await ctx.newPage();
    await p4.setRequestInterception(true);
    p4.on("request", (r) => {
      if (r.url().includes("/assets/") && r.url().endsWith(".js")) void r.respond({ status: 404, body: "" });
      else void r.continue();
    });
    await p4.goto(base, { waitUntil: "domcontentloaded" });
    await p4.waitForFunction(() => document.querySelector("#loading")?.textContent?.includes("did not start"), { timeout: 12_000 });
    const t = await p4.$eval("#loading", (e) => e.textContent ?? "");
    expect(t).toMatch(/failed to load .*\/assets\/.*\.js/);
    expect(t).toContain("HTTP 404");
    await ctx.close();
  }, 30_000);
});
