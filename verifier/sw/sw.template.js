/* KVIT Verify service worker. The build id and precache list below are injected by scripts/postbuild.mjs.
   It caches the app shell only. Everything under /bundle/ goes straight to the network: the app
   fetches those files itself and keeps them in IndexedDB, so the SW can never serve stale college data. */
const CACHE = "certproof-__BUILD__";
const PRECACHE = __PRECACHE__;
const INDEX = new URL("./index.html", self.registration.scope).href;

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE)
    .then((c) => c.addAll(PRECACHE.map((u) => new Request(u, { cache: "reload" }))))
    .then(() => self.skipWaiting()));
});
self.addEventListener("activate", (e) => {
  e.waitUntil(caches.keys()
    .then((ks) => Promise.all(ks.filter((k) => k.startsWith("certproof-") && k !== CACHE).map((k) => caches.delete(k))))
    .then(() => self.clients.claim()));
});
self.addEventListener("fetch", (e) => {
  const req = e.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin || url.pathname.includes("/bundle/")) return;
  e.respondWith((async () => {
    // ignoreVary: the static host sends `Vary: Origin`. The page's own CORS-mode <script>/<link crossorigin> requests carry an
    // Origin header that the precache request did not, so a Vary-aware lookup MISSES them. They only worked while the server
    // was reachable (network fallback) and failed on an offline cold start. These files are our own fixed assets: Vary is irrelevant.
    const hit = await caches.match(req, { ignoreSearch: req.mode === "navigate", ignoreVary: true });
    if (hit) return hit;
    if (req.mode === "navigate") { const shell = await caches.match(INDEX, { ignoreVary: true }); if (shell) return shell; }
    return fetch(req);
  })());
});
