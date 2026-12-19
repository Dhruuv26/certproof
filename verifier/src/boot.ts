import { Controller } from "./app/controller";
import { openPersist } from "./app/persist";
import { mount } from "./app/render";

const rootPubHex = import.meta.env.VITE_ROOT_PUB as string | undefined;
let mounted = false;

function fatal(root: HTMLElement, msg: string) {
  if (mounted) return;
  const p = document.createElement("p");
  p.id = "fatal"; p.setAttribute("role", "alert");
  p.textContent = `KVIT Verify could not start: ${msg}. Build ${__BUILD_ID__}.`;
  root.replaceChildren(p);
}

async function checkOffline(c: Controller) {
  if (!("serviceWorker" in navigator) || !window.isSecureContext) { c.setOfflineReady(false); return; }
  try {
    await navigator.serviceWorker.ready;
    const shell = await caches.match("./index.html", { ignoreVary: true });
    c.setOfflineReady(!!shell && !!navigator.serviceWorker.controller);
  } catch { c.setOfflineReady(false); }
}

export async function boot(root: HTMLElement): Promise<void> {
  window.addEventListener("error", (e) => fatal(root, e.message));
  window.addEventListener("unhandledrejection", (e) => fatal(root, String((e.reason as Error)?.message ?? e.reason)));
  if (!rootPubHex || !/^[0-9a-f]{64}$/.test(rootPubHex)) { fatal(root, "this build has no college root key configured"); return; }
  const c = new Controller({
    rootPubHex, persist: await openPersist(), fetcher: (u, i) => fetch(u, i),
    base: (import.meta.env.VITE_BUNDLE_BASE as string | undefined) ?? "./bundle/",
    now: () => Date.now(), online: () => navigator.onLine,
  });
  await c.init();
  mount(root, c);
  mounted = true;
  void c.refresh();
  window.addEventListener("online", () => void c.refresh());
  window.addEventListener("offline", () => c.setOfflineReady(c.status().offlineReady ?? false));   // re-render the connection label
  document.addEventListener("visibilitychange", () => { if (document.visibilityState === "visible" && navigator.onLine) void c.refresh(); });
  if ("serviceWorker" in navigator && window.isSecureContext) {
    navigator.serviceWorker.register("./sw.js").catch(() => { /* still works online */ });
    navigator.serviceWorker.addEventListener("controllerchange", () => void checkOffline(c));
  }
  void checkOffline(c);
}
