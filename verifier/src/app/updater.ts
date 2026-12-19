// Fetch the published files and feed them through the Store's rules. The service worker never caches
// these (it passes /bundle/ through), so this is the only place bundle data enters the app.
import { Store, type Envelope } from "../core/store";
import type { Saved } from "./persist";

export type Fetcher = (url: string, init: RequestInit) => Promise<Response>;
export type Outcome = "updated" | "unchanged" | "rejected" | "unavailable";
export interface UpdateReport {
  reachable: boolean;
  keys: Outcome;
  batches: { added: number; rejected: number } | "unavailable";
  revocations: Outcome | "none";
  detail: string[];
  complete: boolean; // every file reachable and accepted -> freshness clock advanced
}

const LIMITS = { keys: 256 * 1024, batches: 8 * 1024 * 1024, rev: 2 * 1024 * 1024 };
const TIMEOUT_MS = 10_000;

export function buildStore(rootPub: Uint8Array, saved: Saved): Store {
  const st = new Store(rootPub);
  if (saved.keys) st.acceptKeyManifest(saved.keys);
  for (const e of saved.batches) st.acceptBatch(e);
  if (saved.revocations) st.acceptRevocations(saved.revocations);
  return st;
}

async function get(f: Fetcher, url: string, limit: number): Promise<{ status: number; bytes: Uint8Array } | null> {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), TIMEOUT_MS);
  try {
    const r = await f(url, { cache: "no-store", signal: ctl.signal });
    const len = Number(r.headers.get("content-length") ?? 0);
    if (len > limit) return null;
    const bytes = new Uint8Array(await r.arrayBuffer());
    if (bytes.length > limit) return null;
    return { status: r.status, bytes };
  } catch { return null; } finally { clearTimeout(timer); }
}

const isEnv = (v: unknown): v is Envelope =>
  typeof v === "object" && v !== null && typeof (v as Envelope).body === "string" && typeof (v as Envelope).sig === "string";

export async function updateBundle(store: Store, saved: Saved, f: Fetcher, base: string, now: number): Promise<{ saved: Saved; report: UpdateReport }> {
  const next: Saved = { ...saved, batches: [...saved.batches] };
  const rep: UpdateReport = { reachable: true, keys: "unavailable", batches: "unavailable", revocations: "unavailable", detail: [], complete: false };
  const dec = new TextDecoder();

  const k = await get(f, base + "keys.json", LIMITS.keys);
  if (!k || k.status !== 200) { rep.reachable = false; return { saved, report: rep }; }
  try {
    const env: unknown = JSON.parse(dec.decode(k.bytes));
    if (!isEnv(env)) throw new Error("shape");
    const r = store.acceptKeyManifest(env);
    if (r.ok) { rep.keys = env.body === saved.keys?.body ? "unchanged" : "updated"; next.keys = env; }
    else { rep.keys = "rejected"; rep.detail.push(`key manifest: ${r.reason}`); }
  } catch { rep.keys = "rejected"; rep.detail.push("key manifest: MALFORMED"); }

  const b = await get(f, base + "batches.json", LIMITS.batches);
  if (b && b.status === 200) {
    try {
      const o: unknown = JSON.parse(dec.decode(b.bytes));
      const list = (o as { batches?: unknown }).batches;
      if (!Array.isArray(list)) throw new Error("shape");
      let added = 0, rejected = 0;
      const have = new Set(saved.batches.map((e) => e.body));
      for (const e of list) {
        if (!isEnv(e)) { rejected++; continue; }
        const before = store.batches.size;
        const r = store.acceptBatch(e);
        if (!r.ok) { rejected++; rep.detail.push(`batch: ${r.reason}`); continue; }
        if (store.batches.size > before) added++;
        if (!have.has(e.body)) { next.batches.push(e); have.add(e.body); }
      }
      rep.batches = { added, rejected };
    } catch { rep.batches = { added: 0, rejected: 1 }; rep.detail.push("batches: MALFORMED"); }
  }

  const r = await get(f, base + "revoked.bin", LIMITS.rev);
  if (r && r.status === 404) {
    if (store.revocations) { rep.revocations = "rejected"; rep.detail.push("revocations: file vanished, keeping the list we have"); }
    else rep.revocations = "none";
  } else if (r && r.status === 200) {
    const prev = saved.revocations;
    const a = store.acceptRevocations(r.bytes);
    if (a.ok) {
      rep.revocations = prev && prev.length === r.bytes.length && prev.every((x, i) => x === r.bytes[i]) ? "unchanged" : "updated";
      next.revocations = r.bytes;
    } else { rep.revocations = "rejected"; rep.detail.push(`revocations: ${a.reason}`); }
  }

  const fine = (o: string) => o === "updated" || o === "unchanged" || o === "none";
  rep.complete = fine(rep.keys) && rep.batches !== "unavailable" && rep.batches.rejected === 0 && fine(rep.revocations);
  if (rep.complete) next.checkedAt = now;
  return { saved: next, report: rep };
}
