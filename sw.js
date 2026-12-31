// Copyright (c) 2026 Aman Elugam. All rights reserved. Proprietary — see LICENSE.
// Veridict offline cache v3.1.0. Same-origin app shell only; no document
// data is cached. Code is network-first with no-cache revalidation so a
// stale verdict-logic version never silently runs a check; the cache is
// the offline fallback only. Versioned asset URLs bust CDN/browser caches.
const CACHE = "veridict-v17-3.1.0";
const ASSETS = ["./", "index.html", "core.js?v=3.1.0", "app.js?v=3.1.0",
  "logo.svg?v=3.1.0", "manifest.webmanifest?v=3.1.0"];
self.addEventListener("install", e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(ASSETS)).then(() => self.skipWaiting()));
});
self.addEventListener("activate", e => {
  e.waitUntil(caches.keys()
    .then(keys => Promise.all(keys.filter(k => k !== CACHE).map(k => caches.delete(k))))
    .then(() => self.clients.claim()));
});
self.addEventListener("fetch", e => {
  const url = new URL(e.request.url);
  if (e.request.method !== "GET" || url.origin !== self.location.origin) return;
  e.respondWith(
    fetch(e.request, { cache: "no-cache" }).then(res => {
      if (res.ok) {
        const copy = res.clone();
        caches.open(CACHE).then(c => c.put(e.request, copy));
      }
      return res;
    }).catch(() => caches.match(e.request, { ignoreSearch: true })
      .then(hit => hit || caches.match("index.html")))
  );
});
