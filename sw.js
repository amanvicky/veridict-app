// Copyright (c) 2026 Aman Elugam. All rights reserved. Proprietary — see LICENSE.
// Veridict offline cache v4.3.2, self-healing: same-origin app shell only,
// no document data cached. Install never fails on one missing asset, code
// is network-first with a timeout so a slow/low-end connection falls back
// to the cached shell instead of hanging, and old caches are purged.
const CACHE = "veridict-v75-4.3.2";
const ASSETS = ["./", "index.html", "core.js?v=4.3.2", "heal.js?v=4.3.2",
  "app.js?v=4.3.2", "logo.svg?v=4.3.2", "favicon.svg?v=4.3.2", "manifest.webmanifest?v=4.3.2", "pricing.html", "pricing.js?v=4.3.2"];
self.addEventListener("install", e => {
  e.waitUntil(caches.open(CACHE)
    .then(c => Promise.allSettled(ASSETS.map(a =>
      fetch(a, { cache: "no-cache" }).then(r => { if (r.ok) return c.put(a, r); }))))
    .then(() => self.skipWaiting())
    .catch(() => self.skipWaiting()));
});
self.addEventListener("activate", e => {
  e.waitUntil(caches.keys()
    .then(keys => Promise.all(keys.filter(k => k !== CACHE)
      .map(k => caches.delete(k).catch(() => false))))
    .then(() => self.clients.claim())
    .catch(() => self.clients.claim()));
});
self.addEventListener("message", e => {
  if (!e.data) return;
  if (e.data.type === "SKIP_WAITING") self.skipWaiting();
  if (e.data.type === "CLEAR_CACHES")
    e.waitUntil(caches.keys().then(keys =>
      Promise.all(keys.map(k => caches.delete(k).catch(() => false)))));
});
self.addEventListener("fetch", e => {
  const url = new URL(e.request.url);
  if (e.request.method !== "GET" || url.origin !== self.location.origin) return;
  // Heavy OCR engine assets: cache-first (they only change with a release,
  // and re-downloading ~8 MB on every scan kills real-time use).
  if (url.pathname.includes("/ocr/") || url.pathname.endsWith("logo.svg")) {
    e.respondWith(caches.match(e.request, { ignoreSearch: true }).then(hit => hit ||
      fetch(e.request).then(res => {
        if (res.ok) { const copy = res.clone();
          caches.open(CACHE).then(c => c.put(e.request, copy)).catch(() => {}); }
        return res;
      })));
    return;
  }
  const network = fetch(e.request, { cache: "no-cache" }).then(res => {
    if (res.ok) {
      const copy = res.clone();
      caches.open(CACHE).then(c => c.put(e.request, copy)).catch(() => {});
    }
    return res;
  });
  const timed = Promise.race([network,
    new Promise((_, reject) => setTimeout(() => reject(new Error("slow")), 4000))]);
  e.respondWith(timed.catch(() =>
    caches.match(e.request, { ignoreSearch: true })
      .then(hit => hit || caches.match("index.html", { ignoreSearch: true }))
      .then(hit => hit || network) // last resort: wait for the network
  ));
});
