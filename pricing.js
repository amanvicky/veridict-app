// Copyright (c) 2026 Aman Elugam. All rights reserved. Proprietary — see LICENSE.
// Veridict premium page: checkout + licence activation. The front page
// carries no checkout; this page is reached from the unlock modal at
// the free limit or by direct URL. Documents/OCR never leave the
// device; only licence activation/heartbeat contacts the licence
// server (key stored server-side only as a SHA-256 hash).
(() => {
  "use strict";
  const $ = id => document.getElementById(id);
  const val = id => ($(id) ? $(id).value.trim() : "");
  const LICENCE_KEY = "veridict.licence.v1";
  const LICENCE_ENDPOINT =
    "https://gxmlrcowdrmdjloyovlv.supabase.co/functions/v1/verify-license";
  const DEVICE_ID_KEY = "veridict_device_id";
  const GRACE_KEY = "veridict_license_grace";
  const OFFLINE_GRACE_MS = 7 * 24 * 60 * 60 * 1000;
  const Heal = window.VeridictHeal || null;

  function deviceId() {
    try {
      const existing = localStorage.getItem(DEVICE_ID_KEY);
      if (existing) return existing;
      const id = crypto.randomUUID ? crypto.randomUUID()
        : "dev-" + Date.now() + "-" + Math.random().toString(36).slice(2);
      localStorage.setItem(DEVICE_ID_KEY, id);
      return id;
    } catch { return "dev-session-" + Math.random().toString(36).slice(2); }
  }
  async function checkOnline(stored) {
    if (!DocTrust.licenceKeyFormatOk(stored.key))
      return { status: "error", error: "invalid_key_format" };
    try {
      const res = await fetch(LICENCE_ENDPOINT, { method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ license_key: stored.key,
          device_id: deviceId(), buyer: stored.buyer || null,
          company: stored.company || null }) });
      let data = {}; try { data = await res.json(); } catch { /* empty */ }
      if (res.status === 403 || data.status === "blocked" ||
          data.status === "revoked" || data.status === "expired") {
        // Blocked/revoked/expired is final: clear grace so the offline
        // fallback can never resurrect this key.
        try { localStorage.removeItem(GRACE_KEY); } catch { /* ok */ }
        return { status: data.status === "revoked" ||
            data.error === "license_revoked" ? "revoked"
            : data.status === "expired" ||
              data.error === "license_expired" ? "expired" : "blocked",
          error: data.error || "" };
      }
      if (data.status === "activated" || data.status === "verified") {
        try { localStorage.setItem(GRACE_KEY,
          JSON.stringify({ key: stored.key, at: Date.now() })); } catch { /* ok */ }
        return { status: data.status };
      }
      return { status: "error" };
    } catch {
      let grace = null;
      try { grace = JSON.parse(localStorage.getItem(GRACE_KEY) || "null"); }
      catch { /* ok */ }
      return grace && grace.key === stored.key &&
          Date.now() - grace.at < OFFLINE_GRACE_MS
        ? { status: "OFFLINE_GRACE",
            graceDays: (grace.at + OFFLINE_GRACE_MS - Date.now()) / 86400000 }
        : { status: "error" };
    }
  }
  function storedLicence() {
    const v = Heal ? Heal.safeGetJSON(LICENCE_KEY) : null;
    return v && v.key ? v : null;
  }
  async function renderStatus() {
    const el = $("licStatus"); if (!el) return;
    const stored = storedLicence();
    if (!stored) { el.textContent = "Free plan active."; return; }
    const v = await DocTrust.verifyLicence(stored.key,
      { buyer: stored.buyer || "", company: stored.company || "" });
    el.textContent = v.ok
      ? `Premium active — ${v.plan} plan, ${v.seats} seat(s), licensed to ${v.payload.buyer} (${v.payload.company}).`
      : v.reason + " Premium features are locked.";
  }
  async function activate() {
    const key = val("lic_key"), buyer = val("lic_buyer"), company = val("lic_company");
    const v = await DocTrust.verifyLicence(key, { buyer, company });
    if (!v.ok) { $("licStatus").textContent = v.reason; return; }
    const online = await checkOnline({ key, buyer, company });
    if (!DocTrust.licenceOnlineDecision(online.status, online.error).allow) {
      if (Heal) Heal.safeRemove(LICENCE_KEY);
      $("licStatus").textContent =
        DocTrust.licenceOnlineDecision(online.status, online.error).label;
      return;
    }
    const how = Heal ? Heal.safeSet(LICENCE_KEY,
      JSON.stringify({ key, buyer, company })) : "session";
    await renderStatus();
    if (how !== "saved")
      $("licStatus").textContent = "Licence verified for this session. Browser storage is full or blocked, so paste the key again next visit.";
    else $("licStatus").textContent += " Return to the checker to continue.";
  }
  if ($("licActivate")) $("licActivate").addEventListener("click", activate);
  if ($("licRemove")) $("licRemove").addEventListener("click", async () => {
    if (Heal) Heal.safeRemove(LICENCE_KEY);
    try { localStorage.removeItem(GRACE_KEY); } catch { /* ok */ }
    if ($("lic_key")) $("lic_key").value = "";
    await renderStatus();
  });
  // Paste-and-done: activation runs by itself once key + names present.
  let timer = null;
  for (const id of ["lic_key", "lic_buyer", "lic_company"]) {
    const el = $(id); if (!el) continue;
    el.addEventListener("input", () => {
      clearTimeout(timer);
      timer = setTimeout(() => {
        if (/^VRD1\./.test(val("lic_key")) && val("lic_buyer") && val("lic_company"))
          activate();
      }, 700);
    });
  }
  // Copyable UPI ID only when a verified VPA is configured.
  (() => {
    const fb = DocTrust.upiFallback(), row = $("upiIdRow");
    if (row && fb.configured) {
      row.hidden = false;
      const code = $("upiIdText"); if (code) code.textContent = fb.vpa;
      const btn = $("upiIdCopy");
      if (btn) btn.addEventListener("click", () => {
        if (navigator.clipboard) navigator.clipboard.writeText(fb.vpa).catch(() => {});
        btn.textContent = "Copied";
      });
    }
  })();
  (() => { const img = document.querySelector('img[alt="UPI payment QR code"]');
    const fb = $("qrFallback"); if (!img || !fb) return;
    const show = () => { fb.hidden = false; };
    img.addEventListener("error", show);
    if (img.complete && img.naturalWidth === 0) show(); })();
  const stored = storedLicence();
  if (stored) {
    if ($("lic_buyer")) $("lic_buyer").value = stored.buyer || "";
    if ($("lic_company")) $("lic_company").value = stored.company || "";
    if ($("lic_key")) $("lic_key").value = stored.key || "";
  }
  renderStatus();
})();
