// Drives the real issuer web server (python -m certproof.cli serve) in Chromium at desktop size.
// Run: ISSUER_DIR=../issuer E2E_ISSUER=1 [SHOTS_DIR=../docs/screens] npx vitest run tests/issuer-ui.test.ts
import { execFileSync, spawn, type ChildProcess } from "node:child_process";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import chromium from "@sparticuz/chromium";
import puppeteer, { type Browser, type Page } from "puppeteer-core";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

const ISSUER = process.env.ISSUER_DIR, SHOTS = process.env.SHOTS_DIR, PORT = 8791;
const NAMES = ["Aarthi Venkataraman", "Mohammed Irfan S", "Karthik Subramanian", "Divya Raghavan", "Surya Prakash"];

describe.skipIf(!ISSUER || !process.env.E2E_ISSUER)("issuer web UI", () => {
  let server: ChildProcess, browser: Browser, page: Page, url = "", tmp = "";
  const env = { ...process.env, CERTPROOF_ROOT_PASS: "root-pw", CERTPROOF_SIGN_PASS: "sign-pw", PYTHONUNBUFFERED: "1" };
  const csv = (name: string, rows: string[][]) => { const p = join(tmp, name); writeFileSync(p, [["roll", "name", "degree", "dept", "year"], ...rows].map((r) => r.join(",")).join("\n")); return p; };
  const good = (n: number, start = 0) => Array.from({ length: n }, (_, i) => [`KV22CS${String(start + i).padStart(4, "0")}`, NAMES[(start + i) % 5]!, "B.Tech", "CSE", "2026"]);
  const shot = async (name: string) => { if (SHOTS) { mkdirSync(SHOTS, { recursive: true }); await page.screenshot({ path: join(SHOTS, `${name}.png`) }); } };
  const text = (sel: string) => page.$eval(sel, (e) => e.textContent ?? "");

  beforeAll(async () => {
    tmp = mkdtempSync(join(tmpdir(), "issuer-ui-"));
    execFileSync("python3", ["-m", "certproof.cli", "-w", join(tmp, "ws"), "init"], { cwd: ISSUER, env });
    server = spawn("python3", ["-m", "certproof.cli", "-w", join(tmp, "ws"), "serve", "--port", String(PORT), "--no-browser"], { cwd: ISSUER, env });
    url = await new Promise<string>((res, rej) => {
      let buf = ""; const t = setTimeout(() => rej(new Error("server did not start: " + buf)), 20_000);
      server.stdout!.on("data", (d) => { buf += d; const m = buf.match(/(http:\/\/127\.0\.0\.1:\d+\/#token=[\w-]+)/); if (m) { clearTimeout(t); res(m[1]!); } });
      server.stderr!.on("data", (d) => { buf += d; });
    });
    browser = await puppeteer.launch({ executablePath: await chromium.executablePath(), headless: "shell", args: [...chromium.args.filter((a) => !a.startsWith("--single-process")), "--no-sandbox"] });
    page = await browser.newPage();
    await page.setViewport({ width: 1280, height: 800 });
  }, 60_000);
  afterAll(async () => { await browser?.close(); server?.kill(); rmSync(tmp, { recursive: true, force: true }); });

  it("opens from the terminal link, removes the token from the address bar, and shows the empty state", async () => {
    await page.goto(url, { waitUntil: "networkidle0" });
    await page.waitForSelector("#title");
    expect(page.url()).not.toContain("token");
    expect(await text("#title")).toBe("Batch B-1");
    expect(await text("main")).not.toMatch(/null|undefined|NaN|false/);          // no stray JavaScript values printed on the page
    expect(await text("#review-status")).toContain("Waiting for a CSV");
    expect(await text("main")).toContain("No batches yet");
    expect(await page.$eval("#generate", (e) => (e as HTMLButtonElement).disabled)).toBe(true);
    await shot("issuer-01-start");
  });

  it("a page opened without the token explains what to do", async () => {
    const p2 = await browser.newPage();
    await p2.goto(url.split("#")[0]!, { waitUntil: "networkidle0" });
    expect(await p2.$eval("main", (e) => e.textContent)).toContain("Open from the terminal link");
    await p2.close();
  });

  it("a CSV with problems lists them by row and blocks generation", async () => {
    const rows = good(4); rows[1]![3] = "AERO"; rows[2]![1] = "Asha<b>K</b>"; rows.push(rows[0]!);
    await (await page.$("input#csv"))!.uploadFile(csv("bad.csv", rows));
    await page.waitForFunction(() => document.querySelector("#review-status")?.textContent?.includes("problem"));
    const t = await text("main");
    expect(t).toContain("row 3: unknown department"); expect(t).toContain("row 4: character not allowed"); expect(t).toContain("duplicate roll");
    expect(await page.$eval("#generate", (e) => (e as HTMLButtonElement).disabled)).toBe(true);
    expect(await page.$$("main b")).toHaveLength(0);                                   // names are text, never markup
    await shot("issuer-02-errors");
  });

  it("a good CSV is reviewed, signed with the passphrase, and the publish files appear", async () => {
    await (await page.$("input#csv"))!.uploadFile(csv("good.csv", good(30)));
    await page.waitForFunction(() => document.querySelector("#review-status")?.textContent?.includes("30 rows"));
    expect(await page.$$eval(".tablewrap tbody tr", (r) => r.length)).toBe(30);
    await shot("issuer-03-review");
    await page.type("#sign-pass", "wrong-pass");
    await page.click("#generate");
    await page.waitForSelector(".notice.error");
    expect(await text(".notice.error")).toContain("passphrase");
    expect(await text("#title")).toBe("Batch B-1");                                    // nothing was issued
    await page.$eval("#sign-pass", (e) => ((e as HTMLInputElement).value = ""));
    await page.type("#sign-pass", "sign-pw");
    await page.click("#generate");
    await page.waitForSelector("#issued-summary", { timeout: 60_000 });
    expect(await text("#issued-summary")).toContain("30 certificates");
    expect(await text("#issued-root")).toMatch(/^([0-9a-f]{4} ){7}[0-9a-f]{4}$/);
    expect(await text("#publish-files")).toContain("keys.json"); expect(await text("#publish-files")).toContain("batches.json");
    expect(await text("#title")).toBe("Batch B-2");
    expect(await text("#batch-table")).toContain("B-1");
    await shot("issuer-04-published");
    const zip = await page.evaluate(async () => { const r = await fetch("/api/batches/1/certificates.zip"); return { status: r.status, size: (await r.arrayBuffer()).byteLength }; });
    expect(zip.status).toBe(200); expect(zip.size).toBeGreaterThan(30 * 20_000);       // 30 PDFs of roughly 55 KB; the session cookie authorises the download
  }, 90_000);

  it("revocations: revoke by roll, see name and certificate number", async () => {
    await page.click('.rail button[data-view="revocations"]');
    await page.waitForSelector("#revoke-form");
    expect(await text("main")).toContain("Nothing revoked yet");
    expect(await text("main")).not.toMatch(/null|undefined|NaN|false/);
    await page.type("#rev-rolls", "kv22cs0003\nKV22CS0007");
    await page.type("#rev-pass", "sign-pw");
    await page.click("#revoke-form button[type=submit]");
    await page.waitForSelector("#revoked-table");
    const t = await text("#revoked-table");
    expect(t).toContain("KV22CS0003"); expect(t).toContain("Divya Raghavan"); expect(t).toContain("B1-0004");
    expect(await text(".notice")).toContain("Revocation list number 1");
    expect(await page.$("#dl-revoked")).not.toBeNull();
    await shot("issuer-05-revocations");
  }, 30_000);

  it("keys: root key shown, wrong root passphrase refused, rotation works", async () => {
    await page.click('.rail button[data-view="keys"]');
    await page.waitForSelector("#rotate-form");
    expect(await text("main")).not.toMatch(/null|undefined|NaN|false/);
    expect(await text("#root-pub")).toMatch(/^([0-9a-f]{8} ){7}[0-9a-f]{8}$/);
    await page.type("#rot-root", "wrong"); await page.type("#rot-new", "sign-pw-2");
    await page.click("#rotate-form button[type=submit]");
    await page.waitForSelector(".notice.error");
    expect(await text("#key-table")).not.toContain("retired");
    await page.$eval("#rot-root", (e) => ((e as HTMLInputElement).value = "")); await page.$eval("#rot-new", (e) => ((e as HTMLInputElement).value = ""));
    await page.type("#rot-root", "root-pw"); await page.type("#rot-new", "sign-pw-2");
    await page.click("#rotate-form button[type=submit]");
    await page.waitForFunction(() => document.querySelector("#key-table")?.textContent?.includes("retired"));
    expect(await page.$$eval("#key-table tbody tr", (r) => r.length)).toBe(2);
    expect(await text(".notice")).toContain("Key 2 is now active");
    await shot("issuer-06-keys");
  }, 30_000);

  it("keyboard: the rail and the first form are reachable with Tab, and every control has a name", async () => {
    await page.click('.rail button[data-view="batches"]');
    await page.waitForSelector("#csv");
    const bad = await page.$$eval("button, input, select, textarea", (els) => els.filter((e) => {
      const el = e as HTMLInputElement; const lab = el.id && document.querySelector(`label[for="${el.id}"]`);
      return !((el.textContent ?? "").trim() || el.getAttribute("aria-label") || el.getAttribute("aria-describedby") || lab);
    }).map((e) => e.outerHTML.slice(0, 80)));
    expect(bad).toEqual([]);
    await page.focus(".rail li:first-child button");
    const seen: string[] = [];
    for (let i = 0; i < 4; i++) { await page.keyboard.press("Tab"); seen.push(await page.evaluate(() => document.activeElement?.getAttribute("data-view") ?? document.activeElement?.id ?? "")); }
    expect(seen.slice(0, 2)).toEqual(["keys", "revocations"]);
    expect(seen).toContain("csv");
  }, 30_000);
});
