// Persistent trust data: the raw signed artefacts as fetched. The Store is rebuilt (and every signature
// re-checked) from these on each start, so nothing parsed or derived is ever trusted from disk.
import type { Envelope } from "../core/store";

export interface Saved {
  keys: Envelope | null;
  batches: Envelope[];
  revocations: Uint8Array | null;
  checkedAt: number | null; // ms epoch of the last update where every file was reachable and accepted
}
export const emptySaved = (): Saved => ({ keys: null, batches: [], revocations: null, checkedAt: null });

export interface Persist { readonly durable: boolean; load(): Promise<Saved>; save(s: Saved): Promise<void>; }

export class MemPersist implements Persist {
  readonly durable = false;
  private s: Saved = emptySaved();
  async load() { return structuredClone(this.s); }
  async save(s: Saved) { this.s = structuredClone(s); }
}

const DB = "certproof", STORE = "kv", KEY = "saved";

export class IdbPersist implements Persist {
  readonly durable = true;
  constructor(private idb: IDBFactory = indexedDB) {}
  private open(): Promise<IDBDatabase> {
    return new Promise((res, rej) => {
      const r = this.idb.open(DB, 1);
      r.onupgradeneeded = () => r.result.createObjectStore(STORE);
      r.onsuccess = () => res(r.result);
      r.onerror = () => rej(r.error);
    });
  }
  async load(): Promise<Saved> {
    const db = await this.open();
    try {
      const v = await new Promise<unknown>((res, rej) => {
        const q = db.transaction(STORE).objectStore(STORE).get(KEY);
        q.onsuccess = () => res(q.result); q.onerror = () => rej(q.error);
      });
      return isSaved(v) ? v : emptySaved();
    } finally { db.close(); }
  }
  async save(s: Saved): Promise<void> {
    const db = await this.open();
    try {
      await new Promise<void>((res, rej) => {
        const t = db.transaction(STORE, "readwrite");
        t.objectStore(STORE).put(s, KEY);
        t.oncomplete = () => res(); t.onerror = () => rej(t.error); t.onabort = () => rej(t.error);
      });
    } finally { db.close(); }
  }
}

function isSaved(v: unknown): v is Saved {
  if (typeof v !== "object" || v === null) return false;
  const o = v as Record<string, unknown>;
  return (o.keys === null || (typeof o.keys === "object")) && Array.isArray(o.batches)
    && (o.revocations === null || o.revocations instanceof Uint8Array) && (o.checkedAt === null || typeof o.checkedAt === "number");
}

export function withTimeout<T>(p: Promise<T>, ms: number): Promise<T> {
  return new Promise((res, rej) => {
    const t = setTimeout(() => rej(new Error("storage timeout")), ms);
    p.then((v) => { clearTimeout(t); res(v); }, (e) => { clearTimeout(t); rej(e); });
  });
}

/** Open IndexedDB, or fall back to memory (private mode, blocked or hung storage). */
export async function openPersist(): Promise<Persist> {
  try { const p = new IdbPersist(); await withTimeout(p.load(), 3000); return p; } catch { return new MemPersist(); }
}
