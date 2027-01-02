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
  
  // Plan selector: amount, QR, deep-link and instructions move together
  // so a bundle buyer can never pay the single-seat amount by mistake.
  const PLANS = { 1: { amount: 4999, label: "Single recruiter seat · one-time", qr: "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAN4AAADeAQAAAAB6HIMaAAABk0lEQVR42u1YwW0DMQwTqgE8klf3SB7AgEqRviKf9tMC5SPG5aCLPwxDUTxHfb9OvDd/t7kDK2udUREz94wusOb5iB/Wf2wC7QRqoCX2qSLx2aZoRSmgooixADV3pDfapDRwhyT80d4CAu5HX7Slv77ogYdhV93SE/Z8vXw9QQtMjr53l5HttghT3bYMyDAf6bfpivYMdBZIhtMu1pMm5qoEtlgLeOA+ZWJg2JTbCFyEemGDYVO0HLvyLrmuLLdclYDmUkI4NATVrqnmZjBwG0+q6cxgqtseBHCDpOUefoNHV90uRi/lmcUkJlsz5bY9YTDicpYdhkbfLhO9YrhtoYearYMVjetGhRZwK8F1li1G8XUTggTMX2HqCaOo1TsU+ts2h2k7efWykOKZvWabE+4rJFuMY6LDmHNiTM0IjWDWx9YTFBrpXa0BRRrvnECtLg3i9J1l9523NBfqcmvbZSSzJSG5lrNuX0+W1G40W9tTu0eo69qCBFzlfMaozkqi5dFNeZ/VxBe9ZNjYb9/n8X+/+QmXjoh0YQ52fgAAAABJRU5ErkJggg==" },
    5: { amount: 19999, label: "5 seats · individually-named keys · one-time", qr: "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAN4AAADeAQAAAAB6HIMaAAABjElEQVR42u1YyW0EMQwT4gJcklt3SVOAAa1IamdfyWcDhAHWmIfH/hAySR2R368Tn8v3Lq+oNTJH7og1rhUzcRTrfMUP6y8uC+1KQk2gDW7qN+vcEy1Div2JCuxGnK8Y3mgLnr4z/wFasJg4b/C+vC1sVNag+Ix5S0940kCfrydoVYTJWCFvezPlbfDpb1tInXjGFo8+ITEJ7ZC9pirLrSwmzLc5VIQ9VVaAz9yHabeQF+D6NUWrwM5WGx0MyE0djAgPrUCGQN5uVwcDDegGRC7eMtqufosCbNBysSeTXVW2iG2rxEVUeXhcVSZ9AXAliAliONcJsFm57iwaqAALW95CYkhhwaiStyp03TsdpjMammtVg3en35ISKnRZLZjGFn1uuwGTLxRn7GAp9kZ3ZN5+SwcICa37X1u/Ve+gtAtKhEqaMO7LmHmfKus+3bnnlcfKx6i7tJ7VIOdmmPP2NasJpTOZre3UrtGqvOk2Z9t26N0+UGJqygg+nWc1HCupJu/CzNdvP/P43798ABrGi8vTvyxyAAAAAElFTkSuQmCC" },
    10: { amount: 34999, label: "10 seats · individually-named keys · one-time", qr: "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAN4AAADeAQAAAAB6HIMaAAABjUlEQVR42u1Ywa1DIQyLygBvJFZnJAZASmMbWv3D76WV6kMRqgpcrDzHThL5/1rxe3zvcUatlqN2RG+zx5W4ir5u8WJ947HQ9kLdsIdg61j3nmgZUvxfUYEdQD6jWaN97nX5oy0OpHDu4zTmLX6ZZUw+Y95SE+YfMvhqghbpuqhdjDPlzZS3JG08ZCH3jWVs8dGvUYFNJtoie02zDC4GwMQMTRDmirAn2ko0xFaqW+B5tEWr2D4suG4Wj568VYqRwDQF8Ha4Klh9dNQz9fVpE1AJKYNnbElayiwdTdsUrTxXpVcq12KbhaXzyrkAuFwYwjt86wSVXsy1gppTBVi4MiHkC6cUh/ymCl3XqqYps2RnR9A8YyvzgilcLA+CNAjf3kGM3YUuCWyrYFIAZZbaSWu9FU7Sde3+11VvT++g7owu3GW+vn0ZAIsJXaXj8nXeXczk6XxzdlveaoBwOjJv3j6nH7tulNhGeM/BWN/mbnOGbYd+Gpzk6ANo96DJfFaDFrKzqglrvf3N4z//eAcx44y1bkm6JgAAAABJRU5ErkJggg==" },
    20: { amount: 59999, label: "20 seats · individually-named keys · one-time", qr: "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAN4AAADeAQAAAAB6HIMaAAABiUlEQVR42u1YQWoEMQwTzQPmSf56npQHBFJb8kx7aS8tVIUNw8JMLkIry7Jxvj4br8ufXS7kGWfmA8RYgevUJ8R+wzfnLy4TbSTqUdCnYPfrMkUrSjewkcQmyWcsDGu0IEjCvv4B2hIqcTb4Zazb/BVOFp+xbukJ1MDz+HqCTnFbShDytjdT3VaJbb7SFk5/ca2yfc0ktvi8EnbIHzzRtiHcniDMybCrJ8ymNJFnC15Iqk3RZsO95lNcasGJ3NTBmljIuNiCQwnHFW3Ru+lmrVs6g6ffjvrrqQRq+CzJw7TKFG5Hww593K5VdhRuFWnKeKdzvu12QAHLfgnb1sHUwkBWqVsFXcsMJpuVd1U7Y2ZwTTUKM1KsMFMGtlNkzbnziYvJLS5fB0tgyo2yBY69vmgPR0io0D7NaMazg9puMOGEbM13LqugGHeV9ZxuPPNCUzk3Nqq7472r0RTprduP7QeNV96FsN3a3csZqNwUd20ndHVelZiGMq3F3Hc1dAamGlj77Wsf//uX74Pegrn415O8AAAAAElFTkSuQmCC" } };
  const inr = n => "₹" + n.toLocaleString("en-IN");
  function applyPlan(seats) {
    const plan = PLANS[seats]; if (!plan) return;
    const set = (id, fn) => { const el = $(id); if (el) fn(el); };
    set("planPrice", el => el.textContent = inr(plan.amount));
    set("planLabel", el => el.textContent = plan.label);
    set("qrAmount", el => el.textContent = inr(plan.amount));
    set("payTitle", el => el.textContent = "Pay " + inr(plan.amount) + " to Veridict by UPI");
    set("payStep", el => el.textContent = "Pay " + inr(plan.amount) + " by UPI (QR or button above) for " + seats + " seat(s).");
    set("payQr", el => el.src = plan.qr);
    set("payAppBtn", el => el.href = "upi://pay?pa=shop9912@ybl&pn=Veridict&am=" + plan.amount + "&cu=INR");
  }
  document.querySelectorAll('input[name="plan"]').forEach(r =>
    r.addEventListener("change", () => applyPlan(r.value)));
  applyPlan("1");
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
