// Copyright (c) 2026 Aman Elugam. All rights reserved. Proprietary — see LICENSE.
// Veridict self-healing layer: install, health, safe storage, repair.
// Loaded before app.js. It never sees candidate documents; it only keeps
// the shell, settings and licence storage working on any PC, low or high
// end, and recovers instead of failing: corrupt values are quarantined,
// full storage is pruned and retried, errors show a repair path instead
// of a dead page, and updates never reload away a loaded candidate pack.
(function () {
  "use strict";
  // Clickjacking guard (GitHub Pages cannot set X-Frame-Options):
  // never render the checker/pricing inside another site's frame.
  const frameGuard = () => { try { return window.top !== window.self; } catch { return true; } };
  if (frameGuard()) {
    document.documentElement.style.display = "none";
    try { window.top.location = window.self.location.href; } catch { /* stay hidden */ }
  }
  const VERSION = "4.3.4";
  const memory = new Map(); // fallback when storage is blocked/full
  let storageOk = null;

  function probeStorage() {
    if (storageOk !== null) return storageOk;
    try {
      const k = "veridict.probe";
      localStorage.setItem(k, "1"); localStorage.removeItem(k);
      storageOk = true;
    } catch { storageOk = false; }
    return storageOk;
  }
  // Drop only our own junk (quarantined corrupt values, old probes) so a
  // quota-full browser can save settings/licence again. Real settings and
  // licence keys are never pruned.
  function pruneJunk() {
    if (!probeStorage()) return 0;
    let removed = 0;
    try {
      for (let i = localStorage.length - 1; i >= 0; i--) {
        const k = localStorage.key(i) || "";
        if (k.startsWith("veridict.") && (k.includes(".corrupt.") || k === "veridict.probe")) {
          localStorage.removeItem(k); removed++;
        }
      }
    } catch { /* storage vanished mid-prune: memory fallback covers us */ }
    return removed;
  }
  function safeGet(key) {
    if (memory.has(key)) return memory.get(key);
    if (!probeStorage()) return null;
    try { return localStorage.getItem(key); } catch { return null; }
  }
  // Parse JSON; a corrupt value is quarantined (kept aside, never used)
  // and the caller gets null so defaults take over — no crash, no loop.
  function safeGetJSON(key) {
    const raw = safeGet(key);
    if (raw == null || raw === "") return null;
    try { return JSON.parse(raw); } catch {
      try {
        if (probeStorage()) {
          localStorage.setItem(key + ".corrupt." + Date.now(), String(raw).slice(0, 4096));
          localStorage.removeItem(key);
        }
      } catch { /* quarantine is best-effort */ }
      memory.delete(key);
      return null;
    }
  }
  // Save with healing: prune junk and retry once on quota errors, then
  // fall back to memory for this session. Returns "saved" | "session".
  function safeSet(key, value) {
    memory.set(key, value);
    if (!probeStorage()) return "session";
    try { localStorage.setItem(key, value); return "saved"; }
    catch {
      pruneJunk();
      try { localStorage.setItem(key, value); return "saved"; }
      catch { return "session"; } // private mode / hard quota: session only
    }
  }
  function safeRemove(key) {
    memory.delete(key);
    try { if (probeStorage()) localStorage.removeItem(key); } catch { /* gone anyway */ }
  }
  const withTimeout = (promise, ms, fallback) => Promise.race([
    Promise.resolve(promise).catch(() => fallback),
    new Promise(res => setTimeout(() => res(fallback), ms))
  ]);
  const lowEnd = () => {
    const cores = navigator.hardwareConcurrency || 4;
    const mem = navigator.deviceMemory || 4;
    const saveData = !!(navigator.connection && navigator.connection.saveData);
    return cores <= 2 || mem <= 2 || saveData;
  };
  const platform = () => {
    const ua = navigator.userAgent || "";
    if (/Windows/i.test(ua)) return "windows";
    if (/Macintosh|Mac OS/i.test(ua)) return "mac";
    if (/Linux|X11/i.test(ua)) return "linux";
    if (/Android/i.test(ua)) return "android";
    if (/iPhone|iPad/i.test(ua)) return "ios";
    return "other";
  };

  // ---- error boundary: a fault shows repair, never a silent dead page --
  let bannerShown = false;
  function showBanner(text, actions) {
    try { showBannerInner(text, actions); } catch { /* banner is best-effort */ }
  }
  function showBannerInner(text, actions) {
    let bar = document.getElementById("healBanner");
    if (!bar) {
      bar = document.createElement("div");
      bar.id = "healBanner"; bar.className = "card noprint";
      bar.setAttribute("role", "alert");
      const main = document.querySelector("main") || document.body;
      main.insertBefore(bar, main.firstChild);
    }
    bar.innerHTML = "";
    const p = document.createElement("p");
    p.textContent = text; bar.appendChild(p);
    for (const [label, fn] of actions || []) {
      const b = document.createElement("button");
      b.type = "button"; b.className = "ghost"; b.textContent = label;
      b.addEventListener("click", fn); bar.appendChild(b);
    }
    bannerShown = true;
  }
  function onFault(kind) {
    // No candidate data in the log: kind + time only.
    try {
      const log = JSON.parse(sessionStorage.getItem("veridict.faults") || "[]");
      log.push({ kind, at: new Date().toISOString(), v: VERSION });
      sessionStorage.setItem("veridict.faults", JSON.stringify(log.slice(-10)));
    } catch { /* session storage optional */ }
    window.dispatchEvent(new CustomEvent("veridict:fault", { detail: { kind } }));
    if (!bannerShown) showBanner(
      "Something hiccuped and Veridict recovered. Your documents never left this device. " +
      "If anything looks stuck, repair clears the cached copy and reloads — settings and licence are kept.",
      [["Repair and reload", repair], ["Dismiss", () => {
        const bar = document.getElementById("healBanner");
        if (bar) bar.remove(); bannerShown = false;
      }]]);
  }
  // Banner only on real recovery: checker logic missing, a script
  // load failure, or repeated faults. A single handled-elsewhere
  // rejection (e.g. a render helper) must not alarm after a normal run.
  let faultCount = 0;
  function maybeFault(kind, fatal) {
    faultCount++;
    const logicGone = typeof window.DocTrust !== "object" || !window.DocTrust;
    if (fatal || logicGone || faultCount >= 3) onFault(kind);
    else {
      try {
        const log = JSON.parse(sessionStorage.getItem("veridict.faults") || "[]");
        log.push({ kind, at: new Date().toISOString(), v: VERSION, banner: false });
        sessionStorage.setItem("veridict.faults", JSON.stringify(log.slice(-10)));
      } catch { /* session storage optional */ }
      window.dispatchEvent(new CustomEvent("veridict:fault", { detail: { kind } }));
    }
  }
  window.addEventListener("error", e => {
    const t = e && e.target;
    maybeFault("error", !!(t && t.tagName === "SCRIPT"));
  }, true);
  window.addEventListener("unhandledrejection", () => maybeFault("rejection", false));

  // ---- repair: fresh shell, keep settings + licence --------------------
  async function repair() {
    pruneJunk();
    try {
      if ("caches" in window) {
        const keys = await caches.keys();
        await Promise.all(keys.filter(k => k.startsWith("veridict-"))
          .map(k => caches.delete(k).catch(() => false)));
      }
    } catch { /* cache API optional */ }
    try {
      if ("serviceWorker" in navigator) {
        const regs = await navigator.serviceWorker.getRegistrations();
        await Promise.all(regs.map(r => r.unregister().catch(() => false)));
      }
    } catch { /* registration optional */ }
    try { sessionStorage.removeItem("veridict.swReload"); } catch { /* ok */ }
    location.replace(location.pathname + "?v=" + VERSION + "&repair=" + Date.now());
  }

  // ---- install ----------------------------------------------------------
  let installPrompt = null;
  window.addEventListener("beforeinstallprompt", e => {
    e.preventDefault(); installPrompt = e; paintInstall();
  });
  window.addEventListener("appinstalled", () => { installPrompt = null; paintInstall(); });
  const installed = () =>
    matchMedia("(display-mode: standalone)").matches || navigator.standalone === true;
  const installHint = () => ({
    windows: "In Edge or Chrome: menu (⋯) → Apps → Install Veridict. Or run install/windows/Install-Veridict.bat from the download.",
    mac: "In Chrome: address-bar install icon, or File → Add to Dock in Safari. Or run install/mac/install-mac.command.",
    linux: "In Chrome/Chromium: address-bar install icon → Install. Or run install/linux/install-linux.sh.",
    android: "Browser menu → Add to Home screen / Install app.",
    ios: "Share button → Add to Home Screen.",
    other: "Use your browser menu: Install app / Add to Home screen."
  }[platform()]);
  async function install() {
    if (installPrompt) {
      try {
        installPrompt.prompt();
        const choice = await installPrompt.userChoice.catch(() => null);
        if (choice && choice.outcome === "accepted") installPrompt = null;
      } catch { /* prompt spent: hint below still works */ }
      paintInstall(); return;
    }
    const el = document.getElementById("installHint");
    if (el) el.textContent = installHint();
  }
  function paintInstall() {
    const btn = document.getElementById("installBtn");
    const hint = document.getElementById("installHint");
    if (!btn) return;
    if (installed()) {
      btn.disabled = true; btn.textContent = "Installed on this device";
      if (hint) hint.textContent = "Opens like an app and works offline after the first load.";
    } else {
      btn.disabled = false;
      btn.textContent = installPrompt ? "Install Veridict" : "How to install";
      if (hint && !hint.textContent) hint.textContent =
        "Free, no account. Works on Windows, Mac and Linux, low-end PCs included.";
    }
  }

  // ---- health check -------------------------------------------------------
  async function health() {
    const rows = [];
    const coreOk = typeof window.DocTrust === "object" && !!window.DocTrust;
    rows.push(["Checker logic", coreOk ? "loaded v" + window.DocTrust.VERSION : "NOT loaded — repair"]);
    const shell = (document.querySelector('meta[name="veridict-version"]') || {}).content;
    rows.push(["Page / logic version", shell && coreOk && shell === window.DocTrust.VERSION
      ? "match (" + shell + ")" : "mismatch — repair reloads a matched pair"]);
    rows.push(["Storage (settings/licence)", probeStorage()
      ? "writable" : "blocked — session-only, still works"]);
    let cacheState = "not supported";
    try {
      if ("caches" in window) {
        const keys = await caches.keys();
        cacheState = keys.some(k => k.startsWith("veridict-"))
          ? "offline copy ready" : "no offline copy yet — reload once online";
      }
    } catch { cacheState = "unavailable"; }
    rows.push(["Offline", cacheState]);
    let swState = "not supported";
    try {
      if ("serviceWorker" in navigator) {
        const reg = await navigator.serviceWorker.getRegistration();
        swState = reg ? "active, auto-updates" : "registers on load (https/localhost)";
      }
    } catch { swState = "unavailable"; }
    rows.push(["Auto-update", swState]);
    rows.push(["Connection", navigator.onLine ? "online" : "offline — checks still run"]);
    rows.push(["Photo/scan reading (OCR)", "bundled engine reads scans on this device" + ("TextDetector" in window ? " (browser OCR fast path available)" : "")]);
    rows.push(["Barcode reading", "BarcodeDetector" in window ? "available" : "not in this browser"]);
    rows.push(["Licence verification", window.crypto && crypto.subtle
      ? "WebCrypto available" : "no WebCrypto — premium cannot verify here"]);
    rows.push(["This PC", (lowEnd() ? "low-end profile: lighter OCR passes" : "standard profile") +
      " · " + platform()]);
    try {
      if (navigator.storage && navigator.storage.estimate) {
        const est = await navigator.storage.estimate();
        if (est && est.quota) rows.push(["Browser storage room",
          Math.max(0, Math.round((est.quota - (est.usage || 0)) / 1048576)) + " MB free"]);
      }
    } catch { /* estimate optional */ }
    return rows;
  }
  async function paintHealth() {
    const out = document.getElementById("healthOut");
    if (!out) return;
    const rows = await health();
    out.innerHTML = rows.map(([k, v]) =>
      "<div class=\"finding\"><b>" + k + "</b> — " +
      String(v).replace(/[&<>"]/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c])) +
      "</div>").join("");
  }

  // ---- service worker: register, update, never reload a loaded pack ----
  function registerSW() {
    if (!("serviceWorker" in navigator) || !location.protocol.startsWith("http")) return;
    navigator.serviceWorker.register("sw.js", { updateViaCache: "none" })
      .then(reg => {
        const check = () => reg.update().catch(() => {});
        check();
        setInterval(check, 60 * 60 * 1000); // hourly while open
        document.addEventListener("visibilitychange", () => {
          if (document.visibilityState === "visible") check();
        });
        window.addEventListener("online", check);
      }).catch(() => { /* offline cache is a bonus, never a blocker */ });
    let reloading = false;
    navigator.serviceWorker.addEventListener("controllerchange", () => {
      if (reloading) return;
      let already = false;
      try { already = !!sessionStorage.getItem("veridict.swReload"); } catch { /* ok */ }
      if (already) return;
      if (window.__veridictBusy) { // a pack is loaded: never yank the page
        showBanner("A Veridict update is ready. Finish this candidate, then reload to use it.",
          [["Reload now", () => location.reload()]]);
        return;
      }
      reloading = true;
      try { sessionStorage.setItem("veridict.swReload", "1"); } catch { /* ok */ }
      location.reload();
    });
  }

  function wire() {
    paintInstall();
    const installBtn = document.getElementById("installBtn");
    if (installBtn) installBtn.addEventListener("click", install);
    const repairBtn = document.getElementById("repairBtn");
    if (repairBtn) repairBtn.addEventListener("click", repair);
    const healthBtn = document.getElementById("healthBtn");
    if (healthBtn) healthBtn.addEventListener("click", paintHealth);
    registerSW();
    // If the checker logic failed to load, say so with a repair path
    // instead of leaving dead buttons.
    setTimeout(() => {
      if (typeof window.DocTrust !== "object" || !window.DocTrust)
        showBanner("The checker did not load. Repair clears the cached copy and reloads.",
          [["Repair and reload", repair]]);
    }, 2500);
  }
  if (document.readyState === "loading")
    document.addEventListener("DOMContentLoaded", wire);
  else wire();

  window.VeridictHeal = {
    VERSION, safeGet, safeGetJSON, safeSet, safeRemove, pruneJunk,
    probeStorage, withTimeout, lowEnd, platform, repair, health, install
  };
})();
