// The phone sequence: load online with the REAL `vite preview` server -> close the browser completely ->
// stop the server -> reopen the browser with the same profile. The app must still start and verify.
// (Regression test: vite preview sends `Vary: Origin`; Cache.match() then refused to match the stored script/CSS
//  for the page's CORS-mode requests, which only showed up on a cold start with the server gone.)
import { spawn, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import chromium from "@sparticuz/chromium";
import puppeteer, { type Page } from "puppeteer-core";
import { describe, expect, it } from "vitest";

const SITE = process.env.E2E_SITE, DIR = process.env.E2E_DIR;
const PORT = 4199, BASE = `http://localhost:${PORT}/`;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

describe.skipIf(!SITE || !DIR || !existsSync(SITE))("cold start after the server is gone", () => {
  it("app starts from the service worker cache and gives correct verdicts", async () => {
    const cases = JSON.parse(readFileSync(join(DIR!, "cases.json"), "utf-8"));
    const profile = mkdtempSync(join(tmpdir(), "cp-profile-"));
    const exe = await chromium.executablePath();
    const launch = () => puppeteer.launch({ executablePath: exe, headless: "shell", userDataDir: profile,
      args: [...chromium.args.filter((a) => !a.startsWith("--single-process")), "--no-sandbox"] });
    let srv: ChildProcess | null = spawn(process.execPath, ["node_modules/vite/bin/vite.js", "preview", "--outDir", SITE!,
      "--host", "127.0.0.1", "--port", String(PORT), "--strictPort"], { stdio: "ignore", detached: true });
    const stopServer = () => { if (srv?.pid) { try { process.kill(-srv.pid); } catch { /* already gone */ } srv = null; } };
    try {
      for (let i = 0; i < 40; i++) { try { if ((await fetch(BASE)).ok) break; } catch { /* not up yet */ } await sleep(250); }

      let b = await launch();
      let p = await b.newPage();
      await p.goto(BASE, { waitUntil: "networkidle0" });
      await p.waitForFunction(() => document.querySelector("#status")?.textContent?.includes("Ready for offline use"), { timeout: 20_000 });
      await b.close();

      stopServer(); await sleep(1500);
      await expect(fetch(BASE)).rejects.toBeTruthy();            // really gone

      b = await launch();
      p = await b.newPage();
      const failed: string[] = [];
      p.on("requestfailed", (r) => failed.push(r.url()));
      await p.goto(BASE, { waitUntil: "domcontentloaded" }).catch(() => {});
      await p.waitForSelector("#scan", { timeout: 12_000 });
      expect(failed.filter((u) => /\/assets\//.test(u))).toEqual([]);
      expect(await p.$eval("#status", (e) => e.textContent)).toContain("Data checked");
      const verdictOf = async (page: Page, text: string) => {
        await page.evaluate((t) => {
          (document.querySelector("#open-paste") as HTMLButtonElement).click();
          (document.querySelector("#paste") as HTMLTextAreaElement).value = t;
          (document.querySelector("#verify-paste") as HTMLButtonElement).click();
        }, text);
        await page.waitForSelector("#result");
        const v = await page.$eval("#result", (e) => e.getAttribute("data-verdict"));
        await page.evaluate(() => { (document.querySelector("#again") as HTMLButtonElement).click(); (document.querySelector("#cancel") as HTMLButtonElement).click(); });
        return v;
      };
      expect(await verdictOf(p, cases.valid_old_key.text)).toBe("VALID");
      expect(await verdictOf(p, cases.valid_new_key.text)).toBe("VALID");
      expect(await verdictOf(p, cases.revoked.text)).toBe("REVOKED");
      await b.close();
    } finally { stopServer(); rmSync(profile, { recursive: true, force: true }); }
  }, 120_000);
});
