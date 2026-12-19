// UI-independent app logic: boot, update, verify, and the view state the UI renders.
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import type { Cert } from "../core/canon";
import { fromText, PayloadError } from "../core/payload";
import type { Store } from "../core/store";
import { verifyCertificate, type Verdict } from "../core/verdict";
import { emptySaved, withTimeout, type Persist, type Saved } from "./persist";
import { buildStore, updateBundle, type Fetcher, type UpdateReport } from "./updater";
import type { ErrorCode } from "./copy";

export type View =
  | { kind: "home" }
  | { kind: "scanning" }
  | { kind: "paste" }
  | { kind: "result"; verdict: Verdict; ms: number; details: CertDetails | null }
  | { kind: "error"; code: ErrorCode; detail?: string };

export interface CertDetails { name: string; roll: string; degree: string; dept: string; year: number; keyId: number; batchId: number; }
export interface Status {
  hasData: boolean; keysSeq: number | null; batchCount: number;
  revocationsAsOf: number | null; checkedAt: number | null; ageDays: number | null; stale: boolean;
  online: boolean; durable: boolean; updating: boolean; report: UpdateReport | null;
  college: string | null; revAgeDays: number | null;
  offlineReady: boolean | null; // service worker in control and app shell cached; null = not checked yet
}
export interface Deps {
  rootPubHex: string; persist: Persist; fetcher: Fetcher; base: string;
  now: () => number; online: () => boolean; staleAfterDays?: number;
}

export class Controller {
  view: View = { kind: "home" };
  private store: Store;
  private saved: Saved = emptySaved();
  private updating = false;
  private report: UpdateReport | null = null;
  private offlineReady: boolean | null = null;
  private subs = new Set<() => void>();
  constructor(private d: Deps) { this.store = buildStore(hexToBytes(d.rootPubHex), emptySaved()); }

  subscribe(fn: () => void) { this.subs.add(fn); return () => this.subs.delete(fn); }
  private emit() { this.subs.forEach((f) => f()); }
  private set(v: View) { this.view = v; this.emit(); }

  async init(): Promise<void> {
    try { this.saved = await withTimeout(this.d.persist.load(), 4000); } catch { this.saved = emptySaved(); }
    this.store = buildStore(hexToBytes(this.d.rootPubHex), this.saved);
    this.emit();
  }

  async refresh(): Promise<UpdateReport | null> {
    if (this.updating) return null;
    this.updating = true; this.emit();
    try {
      const { saved, report } = await updateBundle(this.store, this.saved, this.d.fetcher, this.d.base, this.d.now());
      this.saved = saved; this.report = report;
      try { await withTimeout(this.d.persist.save(saved), 4000); } catch { /* storage full or blocked: keep working from memory */ }
      return report;
    } finally { this.updating = false; this.emit(); }
  }

  status(): Status {
    const km = this.store.keys, rev = this.store.revocations, at = this.saved.checkedAt;
    const age = at === null ? null : Math.max(0, (this.d.now() - at) / 86_400_000);
    const limit = this.d.staleAfterDays ?? 30;
    return {
      hasData: !!km, keysSeq: km?.seq ?? null, batchCount: this.store.batches.size,
      revocationsAsOf: rev ? rev.issuedAt : null, checkedAt: at, ageDays: age,
      stale: age === null || age > limit, online: this.d.online(), durable: this.d.persist.durable,
      updating: this.updating, report: this.report, offlineReady: this.offlineReady,
      college: km?.college ?? null,
      revAgeDays: rev ? Math.max(0, (this.d.now() - rev.issuedAt * 1000) / 86_400_000) : null,
    };
  }

  describe(c: Cert): CertDetails {
    const km = this.store.keys;
    return { name: c.name, roll: c.roll, degree: km?.degrees[String(c.degree)] ?? `code ${c.degree}`,
      dept: km?.depts[String(c.dept)] ?? `code ${c.dept}`, year: c.year, keyId: c.keyId, batchId: c.batchId };
  }

  submitBytes(raw: Uint8Array): void {
    if (!this.store.keys) { this.set({ kind: "error", code: "NO_BUNDLE" }); return; }
    const t0 = performance.now();
    const verdict = verifyCertificate(this.store, raw);
    this.finish(verdict, performance.now() - t0);
  }

  submitText(text: string): void {
    if (!this.store.keys) { this.set({ kind: "error", code: "NO_BUNDLE" }); return; }
    const t0 = performance.now();
    let raw: Uint8Array;
    try { raw = fromText(text); } catch (e) { if (e instanceof PayloadError) { this.set({ kind: "error", code: "NOT_CVP" }); return; } throw e; }
    const verdict = verifyCertificate(this.store, raw);
    this.finish(verdict, performance.now() - t0);
  }

  private finish(verdict: Verdict, ms: number) {
    const details = verdict.verdict === "INVALID" ? null : this.describe(verdict.cert);
    this.set({ kind: "result", verdict, ms, details });
  }

  setOfflineReady(v: boolean) { this.offlineReady = v; this.emit(); }
  openPaste() { this.set({ kind: "paste" }); }
  startScan() { this.set({ kind: "scanning" }); }
  fail(code: ErrorCode, detail?: string) { this.set({ kind: "error", code, detail }); }
  home() { this.set({ kind: "home" }); }
  rootHex(v: Verdict): string | null { return v.verdict === "VALID" ? v.rootHex : null; }
  static hex(b: Uint8Array) { return bytesToHex(b); }
}
