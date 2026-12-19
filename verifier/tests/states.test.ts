// Week 6 checkpoint: every state of the verifier is reachable in the real app, on a phone-sized screen, and meets basic
// accessibility rules (one h1 with focus, 44px+ targets, no sideways scroll, keyboard order, Escape).
// Screenshots go to SHOTS_DIR when it is set.
import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { extname, join, normalize } from "node:path";
import chromium from "@sparticuz/chromium";
import puppeteer, { type Browser, type BrowserContext, type Page } from "puppeteer-core";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const SITE = process.env.E2E_SITE, DIR = process.env.E2E_DIR, SHOTS = process.env.SHOTS_DIR;
const MIME: Record<string, string> = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".png": "image/png",
  ".json": "application/json", ".webmanifest": "application/manifest+json", ".woff2": "font/woff2" };
const VIEWPORT = { width: 360, height: 740, deviceScaleFactor: 2, isMobile: true, hasTouch: true };

describe.skipIf(!SITE || !DIR || !existsSync(SITE))("verifier states", () => {
  let server: Server, browserCam: Browser, browserBlank: Browser, base = "", blockBundle = false;
  const cases = DIR ? JSON.parse(readFileSync(join(DIR, "cases.json"), "utf-8")) : {};
  const args = (feed: string) => [...chromium.args.filter((a) => !a.startsWith("--single-process")), "--no-sandbox", "--use-fake-device-for-media-stream",
    "--use-fake-ui-for-media-stream", `--use-file-for-fake-video-capture=${join(DIR!, feed)}`];

  beforeAll(async () => {
    server = createServer((req, res) => {
      const path = normalize(decodeURIComponent((req.url ?? "/").split("?")[0]!)).replace(/^(\.\.[/\\])+/, "");
      if (blockBundle && path.startsWith("/bundle/")) { res.writeHead(503).end(); return; }
      const file = join(SITE!, path === "/" ? "index.html" : path);
      if (!existsSync(file)) { res.writeHead(404).end(); return; }
      res.writeHead(200, { "content-type": MIME[extname(file)] ?? "application/octet-stream", vary: "Origin" });
      res.end(readFileSync(file));
    });
    await new Promise<void>((r) => server.listen(0, "localhost", r));
    base = `http://localhost:${(server.address() as { port: number }).port}/`;
    const exe = await chromium.executablePath();
    browserCam = await puppeteer.launch({ executablePath: exe, headless: "shell", args: args("qr.mjpeg") });
    browserBlank = await puppeteer.launch({ executablePath: exe, headless: "shell", args: args("blank.mjpeg") });
    if (SHOTS) mkdirSync(SHOTS, { recursive: true });
  }, 60_000);
  afterAll(async () => { await browserCam?.close(); await browserBlank?.close(); server?.close(); });

  async function open(browser: Browser, pre?: () => void, opts: { waitData?: boolean } = {}): Promise<{ page: Page; ctx: BrowserContext }> {
    const ctx = await browser.createBrowserContext();
    const page = await ctx.newPage();
    await page.setViewport(VIEWPORT);
    if (pre) await page.evaluateOnNewDocument(pre);
    await page.goto(base, { waitUntil: "domcontentloaded" });
    await page.waitForSelector("#open-paste", { timeout: 15_000 });
    if (opts.waitData !== false) await page.waitForFunction(() => document.querySelector("#status")?.textContent?.includes("Data checked today"), { timeout: 15_000 });
    return { page, ctx };
  }
  const click = (page: Page, sel: string) => page.evaluate((s) => (document.querySelector(s) as HTMLElement).click(), sel);
  const pasteCode = async (page: Page, text: string) => {
    await click(page, "#open-paste");
    await page.evaluate((t) => { (document.querySelector("#paste") as HTMLTextAreaElement).value = t; (document.querySelector("#verify-paste") as HTMLButtonElement).click(); }, text);
  };
  async function shot(page: Page, name: string) { if (SHOTS) await page.screenshot({ path: join(SHOTS, `${name}.png`) }); }

  /** Rules every screen must meet. */
  async function audit(page: Page, label: string, opts: { scanning?: boolean } = {}) {
    const r = await page.evaluate(() => {
      const btns = [...document.querySelectorAll("button")].map((b) => { const q = b.getBoundingClientRect(); return { id: b.id, h: q.height, w: q.width, name: (b.textContent ?? "").trim() }; });
      return { h1: document.querySelectorAll("h1").length, active: document.activeElement?.tagName ?? "", activeIsH1: document.activeElement?.tagName === "H1",
        overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth, lang: document.documentElement.lang, btns };
    });
    expect(r.overflow, `${label}: sideways scroll`).toBeLessThanOrEqual(0);
    expect(r.lang).toBe("en");
    for (const b of r.btns) { expect(b.name.length, `${label}: unnamed button ${b.id}`).toBeGreaterThan(0); expect(b.h, `${label}: ${b.id} too short`).toBeGreaterThanOrEqual(44); expect(b.w).toBeGreaterThanOrEqual(44); }
    if (!opts.scanning) { expect(r.h1, `${label}: exactly one h1`).toBe(1); expect(r.activeIsH1, `${label}: heading should have focus`).toBe(true); }
  }

  it("home with data, keyboard order, Escape from paste", async () => {
    const { page, ctx } = await open(browserCam);
    await audit(page, "home");
    await shot(page, "02-home");
    const order: string[] = [];
    for (let i = 0; i < 3; i++) { await page.keyboard.press("Tab"); order.push(await page.evaluate(() => document.activeElement?.id ?? "")); }
    expect(order).toEqual(["scan", "open-paste", "refresh"]);
    await click(page, "#open-paste");
    await audit(page, "paste");
    await shot(page, "04-paste");
    await page.keyboard.press("Escape");
    await page.waitForSelector("#scan");
    await ctx.close();
  }, 60_000);

  it("home with no data: scanning disabled, reason shown", async () => {
    blockBundle = true;
    const { page, ctx } = await open(browserCam, undefined, { waitData: false });
    expect(await page.$eval("#scan", (e) => (e as HTMLButtonElement).disabled)).toBe(true);
    expect(await page.$eval("#scan-help", (e) => e.textContent)).toContain("Connect to the internet once");
    await audit(page, "home-no-data");
    await shot(page, "01-home-no-data");
    await pasteCode(page, cases.valid_old_key.text);
    await page.waitForSelector("#error[data-code=NO_BUNDLE]");
    await audit(page, "no-bundle");
    await shot(page, "16-no-bundle");
    await ctx.close(); blockBundle = false;
  }, 60_000);

  it("stale data warning on home and on the result", async () => {
    const { page, ctx } = await open(browserCam);
    await page.evaluate(() => { const o = Date.now; Date.now = () => o() + 41 * 86_400_000; });
    await click(page, "#open-paste"); await click(page, "#back");
    expect(await page.$eval("#status", (e) => e.textContent)).toContain("Out of date. Last checked 41 days ago");
    await shot(page, "03-home-stale");
    await pasteCode(page, cases.valid_old_key.text);
    await page.waitForSelector("#result");
    expect(await page.$eval(".notice", (e) => e.textContent)).toContain("41 days ago");
    await audit(page, "valid-stale");
    await shot(page, "06b-valid-stale");
    await ctx.close();
  }, 60_000);

  it("VALID, REVOKED, INVALID and not-a-KVIT-code results", async () => {
    const { page, ctx } = await open(browserCam);
    const go = async (text: string) => { await pasteCode(page, text); await page.waitForSelector("#result"); };
    await go(cases.valid_new_key.text);
    expect(await page.$eval("#result", (e) => e.getAttribute("data-verdict"))).toBe("VALID");
    expect(await page.$eval("#verdict-word", (e) => e.textContent)).toBe("VALID");
    expect(await page.$eval("svg.stamp-valid", (e) => e.getAttribute("aria-label"))).toContain("valid");
    expect(await page.$eval("#root", (e) => e.textContent!.replace(/\s/g, ""))).toMatch(/^[0-9a-f]{32}$/);
    expect(await page.$eval("#facts", (e) => e.textContent)).toContain("B2-0001");
    await audit(page, "valid"); await shot(page, "06-valid");
    await click(page, "#again"); await click(page, "#cancel");
    await go(cases.revoked.text);
    expect(await page.$eval("#result", (e) => e.getAttribute("data-verdict"))).toBe("REVOKED");
    expect(await page.$eval("#r-roll", (e) => e.textContent)).toBe(cases.revoked.roll);       // details stay visible
    expect(await page.$eval("svg.stamp-revoked", (e) => e.getAttribute("aria-label"))).toContain("revoked");
    await audit(page, "revoked"); await shot(page, "07-revoked");
    await click(page, "#again"); await click(page, "#cancel");
    await go(cases.tampered);
    expect(await page.$eval("#result", (e) => e.getAttribute("data-verdict"))).toBe("INVALID");
    expect(await page.$$("#r-name")).toHaveLength(0);                                          // no identity shown for an untrusted code
    expect(await page.$eval("svg.stamp-invalid", (e) => e.getAttribute("aria-label"))).toContain("invalid");
    await audit(page, "invalid"); await shot(page, "08-invalid");
    await click(page, "#again"); await click(page, "#cancel");
    await go("CVP1:AAAAAAAAAAAAAAAAAAAA");
    expect(await page.$eval("#result", (e) => e.getAttribute("data-reason"))).toBe("MALFORMED");
    expect(await page.$eval("#why", (e) => e.textContent)).toContain("not a KVIT certificate");
    await audit(page, "bad-qr"); await shot(page, "09-bad-qr");
    await ctx.close();
  }, 90_000);

  it("scanning screen", async () => {
    const { page, ctx } = await open(browserBlank);
    await click(page, "#scan");
    await page.waitForSelector("#cam");
    await new Promise((r) => setTimeout(r, 1200));
    expect(await page.$eval("#scan-hint", (e) => e.textContent)).toContain("Hold the QR code inside the frame");
    await audit(page, "scanning", { scanning: true });
    await shot(page, "05-scanning");
    await page.keyboard.press("Escape");
    await page.waitForSelector("#scan");
    await ctx.close();
  }, 60_000);

  const errorCases: [string, string, () => void, string][] = [
    ["CAMERA_DENIED", "10-camera-denied", () => { navigator.mediaDevices.getUserMedia = () => Promise.reject(new DOMException("denied", "NotAllowedError")); }, "scan"],
    ["NO_CAMERA", "11-no-camera", () => { navigator.mediaDevices.getUserMedia = () => Promise.reject(new DOMException("none", "NotFoundError")); }, "scan"],
    ["NO_CAMERA_API", "12-no-camera-api", () => { Object.defineProperty(navigator, "mediaDevices", { value: undefined }); }, "scan"],
    ["INSECURE_CONTEXT", "13-insecure-context", () => { Object.defineProperty(window, "isSecureContext", { value: false }); }, "scan"],
  ];
  for (const [code, file, pre, via] of errorCases) {
    it(`camera problem: ${code}`, async () => {
      const { page, ctx } = await open(browserCam, pre, { waitData: true });
      if (via === "scan") await page.evaluate(() => (document.querySelector("#scan") as HTMLButtonElement).click());
      await page.waitForSelector(`#error[data-code=${code}]`, { timeout: 10_000 });
      expect(await page.$eval("#error .lede", (e) => e.textContent!.length)).toBeGreaterThan(30);
      expect(await page.$$("#open-paste")).toHaveLength(1);                                      // paste is always offered as the way out
      await audit(page, code); await shot(page, file);
      await ctx.close();
    }, 60_000);
  }

  it("text that is not a certificate code", async () => {
    const { page, ctx } = await open(browserCam);
    await pasteCode(page, "https://example.com/not-a-code");
    await page.waitForSelector("#error[data-code=NOT_CVP]");
    await audit(page, "not-cvp"); await shot(page, "15-bad-code");
    await ctx.close();
  }, 60_000);

  it("unsupported browser: says what is missing instead of a blank page", async () => {
    const ctx = await browserCam.createBrowserContext();
    const page = await ctx.newPage();
    await page.setViewport(VIEWPORT);
    await page.evaluateOnNewDocument(() => { delete (window as unknown as Record<string, unknown>).TextDecoder; });
    await page.goto(base, { waitUntil: "domcontentloaded" });
    await page.waitForSelector("#error[data-code=UNSUPPORTED]", { timeout: 10_000 });
    expect(await page.$eval("#error", (e) => e.textContent)).toContain("Missing: TextDecoder");
    await shot(page, "14-unsupported");
    await ctx.close();
  }, 30_000);
});
