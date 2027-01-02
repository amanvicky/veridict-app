// Copyright (c) 2026 Aman Elugam. All rights reserved. Proprietary — see LICENSE.
// Veridict page wiring. All checks live in core.js; this file only moves
// values between the form and the verdict. Only options and checker/vendor
// names persist in localStorage; premium history summaries persist only
// when the user presses save. Candidate documents/numbers never do.
(function () {
  "use strict";
  const $ = id => document.getElementById(id);
  const val = id => $(id).value.trim();
  // Local calendar date, not UTC: at 5 AM IST the UTC date is still
  // yesterday, which would judge expiry against the wrong day.
  const today = () => { const n = new Date();
    return n.getFullYear() + "-" + String(n.getMonth() + 1).padStart(2, "0") +
      "-" + String(n.getDate()).padStart(2, "0"); };
  const esc = s => String(s ?? "").replace(/[&<>"]/g,
    c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));


  const SETTINGS_KEY = "veridict.settings.v1";
  const Heal = window.VeridictHeal || null;
  let settings = DocTrust.normalizeSettings();
  try {
    const saved = (Heal && Heal.safeGetJSON(SETTINGS_KEY)) || {};
    settings = DocTrust.normalizeSettings(saved.settings || saved);
    if (saved.checker) $("meta_checker").value = saved.checker;
    if (saved.vendor) $("meta_vendor").value = saved.vendor;
    // Low-end PC: lighter OCR passes by default unless the user chose.
    if (!saved.settings && Heal && Heal.lowEnd()) settings.ocrMode = "standard";
  } catch { /* corrupt value quarantined by heal.js; defaults still work */ }
  function saveSettings() {
    const how = Heal ? Heal.safeSet(SETTINGS_KEY, JSON.stringify({
      settings, checker: val("meta_checker"), vendor: val("meta_vendor")
    })) : "session";
    $("optionsStatus").textContent = how === "saved" ? "Saved."
      : "Applied for this session (browser storage is full or blocked).";
  }
  function applySettings() {
    $("opt_ocrMode").value = settings.ocrMode;
    for (const k of ["pdfPacket", "autoAudit", "dropFirst", "requireCheckerVendor", "showTerms"])
      $("opt_" + k).checked = !!settings[k];
    $("termsCard").hidden = !settings.showTerms;
    const step = $("step1"), dropZone = $("drop"), fields = $("optionalWrap");
    if (settings.dropFirst) step.insertBefore(dropZone, step.querySelector(".drop-caption") || fields);
    else step.insertBefore(fields, dropZone);
    for (const id of ["meta_checker", "meta_vendor"]) {
      $(id).required = settings.requireCheckerVendor;
      $(id).setAttribute("aria-required", String(settings.requireCheckerVendor));
    }
    const reqWord = settings.requireCheckerVendor ? "required" : "optional";
    if ($("checkerLabel")) $("checkerLabel").textContent =
      "Checked by (remembered — fill once, " + reqWord + ")";
    if ($("vendorLabel")) $("vendorLabel").textContent =
      "Vendor / agency (remembered — fill once, " + reqWord + ")";
    const ow = $("ocrWarn");
    if (ow) ow.textContent = settings.ocrMode === "off"
      ? "⚠ OCR is OFF — dropped photos/scans will not be read. Tap here to turn OCR on."
      : "";
    $("packetBtn").textContent = settings.pdfPacket
      ? "Download client packet (.pdf)" : "Download client packet (.md)";
  }
  for (const id of ["opt_ocrMode", "opt_pdfPacket", "opt_autoAudit", "opt_dropFirst",
                    "opt_requireCheckerVendor", "opt_showTerms"]) {
    $(id).addEventListener("change", () => {
      settings = DocTrust.normalizeSettings({
        ocrMode: $("opt_ocrMode").value,
        pdfPacket: $("opt_pdfPacket").checked,
        autoAudit: $("opt_autoAudit").checked,
        dropFirst: $("opt_dropFirst").checked,
        requireCheckerVendor: $("opt_requireCheckerVendor").checked,
        showTerms: $("opt_showTerms").checked
      });
      applySettings(); saveSettings();
    });
  }
  for (const id of ["meta_checker", "meta_vendor"])
    $(id).addEventListener("change", saveSettings);
  applySettings();
  $("ocrWarn").addEventListener("click", () => {
    if (settings.ocrMode !== "off") return;
    settings = DocTrust.normalizeSettings({ ...settings, ocrMode: "enhanced" });
    applySettings(); saveSettings();
    $("status").textContent = "OCR turned on. Drop the documents again — reading starts automatically.";
  });
  function packetIdentityReady() {
    if (!settings.requireCheckerVendor) return true;
    const missing = !val("meta_checker") ? "meta_checker" : !val("meta_vendor") ? "meta_vendor" : "";
    if (!missing) return true;
    $("packetHint").textContent = "Fill checker and vendor above, then download.";
    $("packetCard").scrollIntoView({ block: "center" });
    $(missing).focus();
    return false;
  }


  // ---- Signed licence / premium gate ----
  // The stored value is only the key + licensed name. Premium is never a
  // stored boolean: every gated action re-verifies the ECDSA signature and
  // buyer/company binding from storage, so editing localStorage to
  // {"premium":true} or swapping plan/seats in the payload unlocks nothing.
  const LICENCE_KEY = "veridict.licence.v1";
  // ---- Online licence activation / heartbeat (v4.2.1) ----
  // Disclosure: documents and OCR stay 100% local. Only licence
  // activation/heartbeat sends the licence key (stored server-side
  // only as a SHA-256 hash), a random device id, and the licensed
  // buyer/company names to the licence server, so one single-seat key
  // cannot be shared across devices. No candidate data is ever sent.
  const LICENCE_ENDPOINT =
    "https://gxmlrcowdrmdjloyovlv.supabase.co/functions/v1/verify-license";
  const DEVICE_ID_KEY = "veridict_device_id";
  const GRACE_KEY = "veridict_license_grace";
  const OFFLINE_GRACE_MS = 7 * 24 * 60 * 60 * 1000;
  let onlineLicence = { status: "pending", key: "" };
  let lastOnlineCheck = 0;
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
  async function licenceFingerprint(key) {
    try {
      const buf = await crypto.subtle.digest("SHA-256",
        new TextEncoder().encode(key));
      return [...new Uint8Array(buf)].map(b =>
        b.toString(16).padStart(2, "0")).join("").slice(0, 12);
    } catch { return ""; }
  }
  async function checkLicenceOnline(stored, force) {
    if (!stored || !stored.key) return onlineLicence;
    if (!DocTrust.licenceKeyFormatOk(stored.key)) {
      onlineLicence = { status: "error", error: "invalid_key_format",
        key: stored.key };
      return onlineLicence;
    }
    if (!force && Date.now() - lastOnlineCheck < 5 * 60 * 1000 &&
        onlineLicence.key === stored.key) return onlineLicence;
    lastOnlineCheck = Date.now();
    let result;
    try {
      const res = await fetch(LICENCE_ENDPOINT, { method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ license_key: stored.key,
          device_id: deviceId(), buyer: stored.buyer || null,
          company: stored.company || null }) });
      let data = {}; try { data = await res.json(); } catch { /* empty */ }
      if (res.status === 403 || data.status === "blocked" ||
          data.status === "revoked" || data.status === "expired") {
        // Blocked/revoked is final: clear grace so offline fallback
        // can never resurrect this key.
        try { localStorage.removeItem(GRACE_KEY); } catch { /* ok */ }
        result = { status: data.status === "revoked" ||
            data.error === "license_revoked" ? "revoked"
            : data.status === "expired" ||
              data.error === "license_expired" ? "expired" : "blocked",
          error: data.error || "", key: stored.key };
      } else if (data.status === "activated" || data.status === "verified") {
        try { localStorage.setItem(GRACE_KEY,
          JSON.stringify({ key: stored.key, at: Date.now() })); } catch { /* ok */ }
        result = { status: data.status, key: stored.key };
      } else result = { status: "error", key: stored.key };
    } catch {
      let grace = null;
      try { grace = JSON.parse(localStorage.getItem(GRACE_KEY) || "null"); }
      catch { /* ok */ }
      result = grace && grace.key === stored.key &&
          Date.now() - grace.at < OFFLINE_GRACE_MS
        ? { status: "OFFLINE_GRACE", key: stored.key,
            graceDays: (grace.at + OFFLINE_GRACE_MS - Date.now()) / 86400000 }
        : { status: "error", key: stored.key };
    }
    onlineLicence = result;
    return result;
  }

  let sessionLicence = null; // kept in memory if storage is full/blocked
  function storedLicence() {
    if (sessionLicence) return sessionLicence;
    const v = Heal ? Heal.safeGetJSON(LICENCE_KEY) : null; // corrupt = quarantined
    return v && v.key ? v : null;
  }
  async function verifiedLicence() {
    const stored = storedLicence();
    if (!stored || !stored.key) return { ok: false, reason: "Free plan active." };
    try {
      const v = await DocTrust.verifyLicence(stored.key,
        { buyer: stored.buyer || "", company: stored.company || "" });
      // Tamper lock: edited/forged/revoked stored licence is wiped and
      // premium stays locked; candidate data is untouched. Buyer/company
      // mismatch (typo) and no-WebCrypto do not wipe.
      if (!v.ok && /signature|integrity|revoked|edited or forged/i.test(v.reason || "")) {
        sessionLicence = null;
        if (Heal) Heal.safeRemove(LICENCE_KEY);
        return { ok: false, tampered: true,
          reason: "Tampered licence removed. Premium is locked and exports are blocked until a valid licence is activated. Your candidate data was not touched." };
      }
      if (v.ok && onlineLicence.key === stored.key &&
          !DocTrust.licenceOnlineDecision(onlineLicence.status, onlineLicence.error, onlineLicence).allow)
        return { ok: false, blocked: true,
          reason: DocTrust.licenceOnlineDecision(onlineLicence.status, onlineLicence.error, onlineLicence).label };
      return v;
    } catch { return { ok: false, reason: "Licence could not be verified in this browser." }; }
  }
  async function renderLicenceStatus() {
    const v = await verifiedLicence();
    $("licStatus").textContent = v.ok
      ? `Premium active — ${v.plan} plan, ${v.seats} seat(s), licensed to ${v.payload.buyer} (${v.payload.company}). ` +
        DocTrust.licenceOnlineDecision(onlineLicence.status, onlineLicence.error, onlineLicence).label
      : v.reason + " Premium features are locked.";
    return v;
  }
  // Stamp exports with the verified licence identity (or honest free
  // label via core) so packets/audit/print carry the audit stamp.
  async function stampLicenceIntoIntake() {
    const v = await verifiedLicence();
    const stored = storedLicence();
    if (intake) intake = { ...intake,
      licence: v.ok ? { buyer: v.payload.buyer, company: v.payload.company,
        fingerprint: stored ? await licenceFingerprint(stored.key) : "" } : null };
    return v;
  }
  // Price stays hidden during free use. It appears only when a premium
  // limit is reached, or when the user opens Pricing to buy directly.
  function revealPrice(reason) {
    const row = $("priceRow"), pay = $("payLine"), btn = $("priceReveal"), note = $("priceGateNote");
    if (row) row.hidden = false;
    if (pay) pay.hidden = false;
    if (btn) btn.hidden = true;
    if (note) {
      note.hidden = false;
      note.textContent = reason === "limit"
        ? "You have reached the free-check limit. Premium pricing:"
        : reason === "feature" ? "This is a premium feature. Premium pricing:"
        : "Direct purchase — premium pricing:";
    }
  }
  if ($("priceReveal")) $("priceReveal").addEventListener("click", () => revealPrice("direct"));
  async function requirePremium(feature) {
    const v = await verifiedLicence(); // fresh signature check on every use
    if (DocTrust.licenceAllows(v, feature)) return true;
    revealPrice("feature"); // premium feature — only now show price
    await renderLicenceStatus();
    $("licenceCard").scrollIntoView({ block: "center" });
    $("lic_key").focus();
    return false;
  }
  // ---- Free limit: first checks free in full, then core locks ----
  // One count per candidate (candidateEpoch): adding documents, editing
  // fields and recording government evidence for the same candidate never
  // count again. Clear candidate starts the next counted check. Only the
  // sealed count persists locally — no candidate data, no identifiers.
  const FREE_KEY = "veridict.freeChecks.v1";
  let countedEpoch = -1;
  function freeState() {
    return DocTrust.freeLimitState(Heal ? Heal.safeGetJSON(FREE_KEY) : null);
  }
  async function renderFreeStatus() {
    const el = $("freeStatus"); if (!el) return;
    const v = await verifiedLicence();
    if (DocTrust.licenceAllows(v, "unlimitedChecks")) {
      el.textContent = "Premium active — unlimited candidate checks.";
      return;
    }
    const s = freeState();
    el.textContent = s.tampered
      ? "Free-check record was edited, so verification is locked until a valid premium licence is activated. Your candidate data was not touched."
      : s.reached
        ? "Free limit reached: " + s.used + " of " + s.limit + " free candidate checks used. Premium unlocks unlimited verification."
        : "Free checks: " + s.used + " of " + s.limit + " used \u00b7 " + s.remaining +
          " left. Each free check is the full verification. Premium unlocks unlimited checks.";
  }
  // Gate before reading a NEW candidate. Same candidate already counted
  // (or premium) passes; at the limit the price appears only now.
  async function canVerifyNewCandidate() {
    if (countedEpoch === candidateEpoch) return true;
    const v = await verifiedLicence();
    if (DocTrust.licenceAllows(v, "unlimitedChecks")) return true;
    const s = freeState();
    if (!s.reached) return true;
    revealPrice("limit");
    await renderLicenceStatus(); await renderFreeStatus(); renderHistory();
    $("status").textContent = s.tampered
      ? "Verification locked: the free-check record was edited. Activate a valid premium licence below to continue."
      : "Free limit reached (" + s.limit + " candidate checks). Premium unlocks unlimited verification — pricing is shown below.";
    $("licenceCard").scrollIntoView({ block: "center" });
    return false;
  }
  async function countFreeCheck() {
    if (countedEpoch === candidateEpoch) return;
    countedEpoch = candidateEpoch;
    const v = await verifiedLicence();
    if (DocTrust.licenceAllows(v, "unlimitedChecks")) { await renderFreeStatus(); return; }
    const s = freeState();
    if (Heal) Heal.safeSet(FREE_KEY, JSON.stringify(DocTrust.sealFreeRecord(s.used + 1)));
    await renderFreeStatus();
  }
  (async () => {
    const stored = storedLicence();
    if (stored) {
      $("lic_buyer").value = stored.buyer || "";
      $("lic_company").value = stored.company || "";
      $("lic_key").value = stored.key || "";
      // Licensed names fill checker/vendor by themselves — type once, ever.
      if (!$("meta_checker").value && stored.buyer) $("meta_checker").value = stored.buyer;
      if (!$("meta_vendor").value && stored.company) $("meta_vendor").value = stored.company;
    }
    if (stored) await checkLicenceOnline(stored, true);
    const v = await renderLicenceStatus(); await renderFreeStatus(); renderHistory();
    // Already at the free limit on load: pricing shows immediately,
    // no click needed and no copy contradicting the counter.
    if (!DocTrust.licenceAllows(v, "unlimitedChecks") && freeState().reached) revealPrice("limit");
  })();
  // bfcache restore / tab return / SW controller change: counter may have
  // reached the limit elsewhere — pricing and status must not go stale.
  async function refreshPricingOnReturn() {
    const stored = storedLicence();
    if (stored) { await checkLicenceOnline(stored, false);
      await renderLicenceStatus(); }
    const v = await verifiedLicence();
    await renderFreeStatus();
    if (!DocTrust.licenceAllows(v, "unlimitedChecks") && freeState().reached) revealPrice("limit");
  }
  window.addEventListener("pageshow", refreshPricingOnReturn);
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible") refreshPricingOnReturn();
  });
  $("licActivate").addEventListener("click", async () => {
    const key = val("lic_key"), buyer = val("lic_buyer"), company = val("lic_company");
    const v = await DocTrust.verifyLicence(key, { buyer, company });
    if (!v.ok) { $("licStatus").textContent = v.reason; return; }
    const online = await checkLicenceOnline({ key, buyer, company }, true);
    if (!DocTrust.licenceOnlineDecision(online.status, online.error).allow) {
      sessionLicence = null;
      if (Heal) Heal.safeRemove(LICENCE_KEY);
      $("licStatus").textContent =
        DocTrust.licenceOnlineDecision(online.status, online.error).label;
      await renderFreeStatus(); renderHistory(); return;
    }
    sessionLicence = { key, buyer, company };
    const how = Heal ? Heal.safeSet(LICENCE_KEY, JSON.stringify(sessionLicence)) : "session";
    if (how !== "saved")
      $("licStatus").textContent = "Licence verified for this session. Browser storage is full or blocked, so paste the key again next visit.";
    await renderLicenceStatus(); await renderFreeStatus(); renderHistory();
  });
  // Paste-and-done licence: activation runs by itself once key + names
  // are present; checker/vendor names pre-fill buyer/company.
  let licTimer = null;
  for (const id of ["lic_key", "lic_buyer", "lic_company"])
    $(id).addEventListener("input", () => {
      if (!$("lic_buyer").value && $("meta_checker").value) $("lic_buyer").value = $("meta_checker").value;
      if (!$("lic_company").value && $("meta_vendor").value) $("lic_company").value = $("meta_vendor").value;
      clearTimeout(licTimer);
      licTimer = setTimeout(() => {
        if (/^VRD1\./.test(val("lic_key")) && val("lic_buyer") && val("lic_company"))
          $("licActivate").click();
      }, 700);
    });
  $("licRemove").addEventListener("click", async () => {
    sessionLicence = null; onlineLicence = { status: "pending", key: "" };
    if (Heal) Heal.safeRemove(LICENCE_KEY);
    $("lic_key").value = "";
    await renderLicenceStatus(); await renderFreeStatus(); renderHistory();
  });

  let fileFindings = [];
  let intake = null;      // last drop: classified files + missing list
  let connectingDocs = {}; // connecting docs from the drop (I-129/LCA/I-140/...), kept across re-runs
  let lastDocs = null, lastResult = null, candidateEpoch = 0, packetEpoch = -1;
  // v4.0: sandbox (synthetic, never counts), forensic stage, diagnostics.
  let sandboxRun = false, sandboxActive = false, sandboxOpts = null;
  let uscisViaApi = false, stageDoc = 0;
  const lastFiles = new Map(), rotateDeg = new Map();
  let lastOrientation = 0; // chosen OCR angle for the file just read

  function collect() {
    return {
      ...connectingDocs,
      recruiterAttested: $("consent").checked || sandboxActive, consent: $("consent").checked || sandboxActive,
      packetGenerated: packetEpoch === candidateEpoch,
      meta: { checker: val("meta_checker"), vendor: val("meta_vendor"),
        checkedAt: new Date().toISOString() },
      basis: val("basisPick"),
      candidate: { name: val("c_name"), dob: val("c_dob"), assignmentEnd: val("c_end"),
        submittingEmployer: val("c_employer") },
      passport: { name: val("p_name"), dob: val("p_dob"), number: val("p_number"),
        expiry: val("p_expiry"), mrz: val("p_mrz"), issuing: val("p_issuing") },
      visa: { name: val("v_name"), class: val("v_class"), expiry: val("v_expiry"), passportNo: val("v_passport") },
      i94: { name: val("i_name"), class: val("i_class"), admitUntil: val("i_until"),
        passportNo: val("i_passport"), admissionNo: val("i_admission") },
      freshI94: { name: val("f_name"), dob: val("f_dob"), class: val("f_class"), admitUntil: val("f_until"), passportNo: val("f_passport"),
        admissionNo: val("f_admission"), retrievedOn: val("f_on") },
      i797: { name: val("n_name"), class: val("n_class"), validFrom: val("n_from"),
        validTo: val("n_to"), receipt: val("n_receipt"), employer: val("n_employer") },
      ead: { name: val("e_name"), category: val("e_cat"), validFrom: val("e_from"),
        validTo: val("e_to"), cardNo: val("e_card"), aNumber: val("e_anumber"),
        receipt: val("e_receipt") },
      greenCard: { name: val("gc_name"), dob: val("gc_dob"), aNumber: val("gc_anumber"),
        category: val("gc_category"), residentSince: val("gc_since"),
        cardExpires: val("gc_expires"), mrz: val("gc_mrz"), extensionReceipt: val("gc_ext") },
      usCitizen: { name: val("uc_name"), dob: val("uc_dob"), docType: val("uc_type"),
        number: val("uc_number"), expiry: val("uc_expiry"), placeOfBirth: val("uc_place"),
        certificateNo: val("uc_cert"), naturalizationDate: val("uc_natdate") },
      stateId: { name: val("s_name"), dob: val("s_dob"), expiry: val("s_expiry"), number: val("s_number") },
      signOff: (() => { const reason = val("signoff_reason");
        return reason ? { checker: val("signoff_checker") || val("meta_checker"),
          reasonCode: reason, date: new Date().toISOString(),
          confirmed: !!($("signoff_confirm") && $("signoff_confirm").checked) } : null; })(),
      gov: { uscisStatus: val("g_uscis"), ceacStatus: val("g_ceac"), uscisViaApi,
        uscisReceipt: val("g_uscis_receipt"), ceacId: val("g_ceac_id") },
      barcodeText: val("barcode_text"),
      fileFindings,
      classified: intake ? intake.classified : [],
      presentTypes: intake ? intake.present : []
    };
  }
  function set(id, v) { $(id).value = v || ""; }
  function fillForm(s) {
    s = { candidate: {}, passport: {}, visa: {}, i94: {}, freshI94: {}, i797: {}, ead: {}, gov: {}, ...s };
    // Do NOT clear the attestation here: it was explicitly ticked before
    // this pack was read and must stay ticked for the gov-evidence step
    // of the same candidate. Clear candidate resets it for the next one.
    // (v4.1.2: unchecking here silently blocked gov paste/screenshot and
    // flipped refreshes to an attestation hold.)
    set("basisPick", s.basis || "");
    set("c_name", s.candidate.name); set("c_dob", s.candidate.dob); set("c_end", s.candidate.assignmentEnd);
    set("c_employer", s.candidate.submittingEmployer);
    set("p_name", s.passport.name); set("p_dob", s.passport.dob);
    set("p_number", s.passport.number); set("p_expiry", s.passport.expiry); set("p_mrz", s.passport.mrz);
    set("p_issuing", s.passport.issuing);
    set("v_name", s.visa.name); set("v_class", s.visa.class);
    set("v_expiry", s.visa.expiry); set("v_passport", s.visa.passportNo);
    set("i_name", s.i94.name); set("i_class", s.i94.class); set("i_until", s.i94.admitUntil);
    set("i_passport", s.i94.passportNo); set("i_admission", s.i94.admissionNo);
    set("f_name", s.freshI94.name); set("f_dob", s.freshI94.dob);
    set("f_class", s.freshI94.class); set("f_until", s.freshI94.admitUntil);
    set("f_passport", s.freshI94.passportNo); set("f_admission", s.freshI94.admissionNo);
    set("f_on", s.freshI94.retrievedOn);
    set("n_name", s.i797.name); set("n_class", s.i797.class);
    set("n_from", s.i797.validFrom); set("n_to", s.i797.validTo); set("n_receipt", s.i797.receipt);
    set("n_employer", s.i797.employer);
    set("e_name", s.ead.name); set("e_cat", s.ead.category);
    set("e_from", s.ead.validFrom); set("e_to", s.ead.validTo); set("e_card", s.ead.cardNo);
    set("e_anumber", s.ead.aNumber); set("e_receipt", s.ead.receipt);
    const gc = s.greenCard || {};
    set("gc_name", gc.name); set("gc_dob", gc.dob); set("gc_anumber", gc.aNumber);
    set("gc_category", gc.category); set("gc_since", gc.residentSince);
    set("gc_expires", gc.cardExpires); set("gc_mrz", gc.mrz); set("gc_ext", gc.extensionReceipt);
    const uc = s.usCitizen || {};
    set("uc_name", uc.name); set("uc_dob", uc.dob); set("uc_type", uc.docType);
    set("uc_number", uc.number); set("uc_expiry", uc.expiry); set("uc_place", uc.placeOfBirth);
    set("uc_cert", uc.certificateNo); set("uc_natdate", uc.naturalizationDate);
    const sid = s.stateId || {};
    set("s_name", sid.name); set("s_dob", sid.dob); set("s_expiry", sid.expiry); set("s_number", sid.number);
    set("g_uscis", s.gov.uscisStatus); set("g_ceac", s.gov.ceacStatus);
    set("g_uscis_receipt", s.gov.uscisReceipt); set("g_ceac_id", s.gov.ceacId);
    set("barcode_text", s.barcodeText || "");
    // Automatic details: basis, class, employer and USCIS receipt fill
    // themselves from the documents — the recruiter types none of them.
    // Detected basis drives the class picker only. Writing it into
    // basisPick locked it as a user choice, so added documents / the
    // next candidate could never re-detect (EAD stuck as Green Card).
    const detectedBasis = DocTrust.authBasis ? DocTrust.authBasis(s) : "";
    const detCls = String((s.freshI94.class || s.i94.class || s.i797.class || s.visa.class || ""))
      .toUpperCase().replace(/^(H|L|O|E|TN|F|B|J)-?(\d)([AB])?$/, "$1-$2$3");
    const clsOpt = [...$("classPick").options].find(o => o.value.toUpperCase() === detCls || o.text.toUpperCase() === detCls);
    if (clsOpt) $("classPick").value = clsOpt.value;
    else if ((val("basisPick") || detectedBasis) === "green-card") $("classPick").value = "Green Card";
    else if ((val("basisPick") || detectedBasis) === "us-citizen") $("classPick").value = "US Citizen";
    if (!val("c_employer") && s.i797.employer) set("c_employer", s.i797.employer);
    const rcpt = s.i797.receipt || s.ead.receipt || "";
    if (rcpt) set("uscis_receipt", rcpt);
  }

  const VERDICT_TEXT = {
    ready: ["FINAL CONCLUSION: RIGHT — documents verified", "Documents agree and required government evidence matches. Verification only."],
    review: ["FINAL CONCLUSION: INSUFFICIENT EVIDENCE — verification incomplete", "Cannot conclude right or wrong yet: missing, unreadable, or government evidence not recorded. Complete items below, re-run."],
    hold: ["FINAL CONCLUSION: WRONG — verification failed", "Material problem: contradiction, expired, denied, or government mismatch. Verification failed; get fresh/original copies and re-run."]
  };
  function render(docs, result) {
    lastDocs = docs; lastResult = result;
    const card = $("resultCard");
    card.hidden = false;
    const v = $("verdict");
    v.className = "verdict " + result.verdict;
    const who = [docs.candidate.name,
      intake ? intake.detectedClass : (docs.visa.class || docs.i94.class || "")]
      .filter(x => x && x !== "Not detected").join(" · ");
    // Simple direct answer first: Real / Fake-Wrong / Not proven yet.
    const bin0 = result.binary || (DocTrust.binaryVerdict
      ? DocTrust.binaryVerdict(docs, result, intake || {}) : null);
    const NEXT = {
      ready: "Next: download the report, or clear candidate for the next pack.",
      hold: "Next: get fresh/original copies for the red reasons below, then re-run.",
      review: "Next: finish the amber item below — the verdict re-runs itself."
    };
    const sv = $("simpleVerdict");
    if (sv) { sv.className = "simple-verdict " + result.verdict;
      sv.innerHTML = "<small>" + esc(NEXT[result.verdict] || NEXT.review) + "</small>"; }
    const srb = $("simpleReportBtn"); if (srb) { srb.disabled = false; srb.removeAttribute("title"); }
    const srr = $("simpleReportReason"); if (srr) srr.textContent =
      "Report ready — premium packet/audit/print unlock with a licence.";
    v.innerHTML = (who ? esc(who) : "Candidate pack") +
      "<small>" + esc((bin0 && bin0.reason) ||
        (result.conclusion && result.conclusion.detail) || "") + "</small>";

    const n = sev => result.findings.filter(f => f.sev === sev).length;
    const nMiss = intake ? intake.missing.length : 0;
    $("summaryOut").innerHTML =
      `<span class="c-hold">${n("hold")} hold</span>` +
      `<span class="c-review">${n("review")} review</span>` +
      `<span class="c-ok">${n("ok")} passed</span>` +
      (nMiss ? `<span class="c-review">${nMiss} missing</span>` : "");

    try { renderGovFlow(docs); } catch {}
    try { renderStage(docs, result); } catch {}
    try { renderPullTray(docs); } catch {}
    try { const bb = $("binaryBadge");
      if (bb && DocTrust.binaryVerdict) {
        const bin = result.binary || DocTrust.binaryVerdict(docs, result, intake || {});
        bb.className = "binary-badge " + bin.badge.toLowerCase().replace(/[^a-z]+/g, "-");
        bb.innerHTML = "<b>" + esc(bin.badge) + "</b><p>" + esc(bin.reason) + "</p>" +
          (bin.hardBlock ? "<p class='hard-block'>" + esc(bin.hardBlock) + "</p>" : "");
      } } catch {}
    try { renderSignOffState(result); } catch {}
    try { const cv = DocTrust.completeVerification(docs, result);
      $("completeOut").innerHTML = "<h3>Veridict Complete Verification — " + cv.percent + "% (" + cv.doneCount + "/" + cv.totalCount + " stages)</h3>" +
        "<p class='small'><b>" + esc(cv.tagline) + "</b> " + esc(cv.humanStep) + "</p>" +
        cv.stages.map(s => `<div class="finding ${s.state === "done" ? "ok" : s.state === "failed" ? "hold" : "review"}"><b>${esc(s.state)} · ${esc(s.label)}</b><br>${esc(s.detail)}</div>`).join("") +
        "<p class='small'><b>Next action:</b> " + esc(cv.nextAction) + "</p>";
    } catch {}
    try { const vo = result.verificationOrder || DocTrust.verificationOrder(docs, result, intake || {});
      $("orderOut").innerHTML = "<h3>Verification order \u2014 given documents first, fetched documents second</h3>" +
        vo.phases.map(ph => `<div class="finding ${ph.state === "done" ? "ok" : "review"}"><b>${esc(ph.label)}</b><br>${esc(ph.detail)}</div>`).join("") +
        vo.given.map(g => `<div class="finding ${g.score >= 65 ? "ok" : g.score >= 35 ? "review" : "hold"}"><b>Phase 1 \u00b7 step ${g.step}: ${esc(g.label)} \u2014 ${g.score}/100 \u00b7 ${esc(g.plain)}</b><br>Verified first, on its own evidence.</div>`).join("") +
        vo.fetched.map(x => `<div class="finding ${x.state === "fetched-already-supplied-verify" ? "ok" : x.state === "no-lawful-fetch-closed" ? "" : "review"}"><b>Phase 2 \u00b7 step ${x.step}: ${esc(x.fromLabel)} \u2192 ${esc(x.targetLabel)}</b><br>${esc(x.state)}${x.score != null ? " \u2014 already supplied, own score " + x.score + "/100" : " \u2014 fetch it, then it is verified the same way on arrival"}.</div>`).join("") +
        `<p class="small">${esc(vo.note)}</p>`;
    } catch {}
    try { const dt = result.detailTabs || DocTrust.detailTabs(docs, result, intake || {});
      $("detailTabsOut").innerHTML = dt.tabs.length
        ? "<h3>Detail tabs \u2014 details available on each given document, and what each can fetch</h3>" +
          `<p class='small'>Keeping tabs on every detail: <b>${dt.counts.available}/${dt.counts.details} details available</b> across ${dt.counts.tabs} document(s), ${dt.counts.fetchableDetails} detail(s) can fetch now, ${dt.counts.blockingDetails} not read yet and blocking a fetch, ${dt.counts.repeatedAgree} repeated detail(s) agree within their document, ${dt.counts.repeatedDisagree} disagree.` +
          (dt.nextRead ? ` <b>Next detail to read:</b> ${esc(dt.nextRead.label)} on the ${esc(dt.nextRead.fromLabel)} \u2014 unlocks ${esc(dt.nextRead.unlocks)}.` : "") + "</p>" +
          `<div class="detail-tabs" role="tablist">` + dt.tabs.map((tab, i) =>
            `<button type="button" role="tab" class="ghost detail-tab" data-tab="${i}" aria-selected="${i === 0}">${esc(tab.label)} \u00b7 ${tab.counts.available}/${tab.counts.total}</button>`).join("") + "</div>" +
          dt.tabs.map((tab, i) =>
            `<div class="detail-panel" data-panel="${i}"${i ? " hidden" : ""}>` +
            tab.details.map(x =>
              `<div class="finding ${x.repeated && !x.repeated.agree ? "hold" : x.status === "fetchable" ? "ok" : x.available ? "" : "review"}">` +
              `<b>${x.available ? "Available" : "Not read yet"} \u00b7 ${esc(x.label)}${x.value ? ": " + esc(x.value) : ""}</b><br>` +
              `${esc(x.plain)}. Can fetch: ${esc(x.unlocks)}.` +
              (x.repeated ? `<br><span class="small"><b>${x.repeated.agree ? "Repeated \u00d7" + x.repeated.count + " \u2014 all agree" : "Repeated \u00d7" + x.repeated.count + " \u2014 DISAGREE"}</b> (${esc(x.repeated.values.join(" vs "))}, via ${esc(x.repeated.sources.join(" + "))})</span>` : "") +
              (x.routes.length ? `<br><span class="small">Routes: ${x.routes.map(r => esc(r.targetLabel) + " [" + esc(r.status) + "]").join("; ")}</span>` : "") +
              "</div>").join("") + "</div>").join("") +
          `<p class="small">${esc(dt.note)}</p>`
        : "";
    } catch {}
    try { const gen = DocTrust.documentGenuineness(docs, result, intake || {});
      $("genuinenessOut").innerHTML = gen.documents.length
        ? "<h3>Per-document genuineness — each given document, judged by various ways</h3>" +
          gen.documents.map(g =>
            `<div class="finding ${g.score >= 65 ? "ok" : g.score >= 35 ? "review" : "hold"}">` +
            `<b>${esc(g.label)} · ${g.score}/100 — ${esc(g.plain)}</b><br>${esc(g.band)}<br>` +
            g.methods.map(m => `${esc(m.label)}: <b>${m.score}/${m.max}</b> (${esc(m.state)}) — ${esc(m.detail)}`).join("<br>") +
            (g.caps.length ? `<br><span class="small">Caps: ${esc(g.caps.join("; "))}</span>` : "") +
            `<br><span class="small">Next: ${esc(g.nextAction)}</span></div>`).join("") +
          `<p class="small">${esc(gen.note)}</p>`
        : "";
    } catch {}
    try { const rf = result.relatedFetch || DocTrust.relatedFetchChain(docs);
      $("fetchOut").innerHTML = rf.items.length
        ? "<h3>One document fetches the rest — related documents, in fetch order</h3>" +
          `<p class='small'>From the document(s) given, Veridict tries every related fetch: <b>${rf.counts.fetchableNow} government fetch(es) open now</b>, ${rf.counts.askNow} to ask for now, ${rf.counts.needsRead} waiting on a clearer read, ${rf.counts.inPack} already in the pack, ${rf.counts.ignored} cannot be fetched lawfully (ignored, not chased).</p>` +
          rf.items.map(x =>
            `<div class="finding ${x.status === "fetchable-now" || x.status === "in-pack" ? "ok" : x.status === "ignore" ? "" : "review"}">` +
            `<b>${esc(x.status)} · ${esc(x.fromLabel)}${x.alsoFrom && x.alsoFrom.length ? " (also " + esc(x.alsoFrom.join(", ")) + ")" : ""} → ${esc(x.targetLabel)}</b><br>` +
            `Via ${esc(x.via)}${x.identifier ? " (" + esc(x.identifier) + ")" : ""}. ${esc(x.action)}` +
            (x.missingDetails && x.missingDetails.length ? ` <b>Missing detail: ${esc(x.missingDetails.join(" + "))}.</b>` : "") +
            (x.unlocks && x.unlocks.length ? ` Then unlocks: ${esc(x.unlocks.join(", "))}.` : "") +
            (x.url && x.status === "fetchable-now" ? ` <a href="${esc(x.url)}" target="_blank" rel="noopener">Fetch on official site</a>.` : "") +
            "</div>").join("") +
          `<p class="small">${esc(rf.note)}</p>`
        : "";
    } catch {}
    const bg = result.bgOfficer || { confirmed: [], unconfirmed: [], genuineness: "" };
    const bgList = (title, items, cls) => `<h3>${title}</h3>` + (items.length
      ? items.map(x => `<div class="finding ${cls}">${esc(x)}</div>`).join("")
      : `<div class="finding">Nothing ${cls === "ok" ? "confirmed" : "unconfirmed"} yet.</div>`);
    $("bgOut").innerHTML = "<h3>Background-verification officer view — only the given documents</h3>" +
      bgList("Confirmed", bg.confirmed, "ok") + bgList("Unconfirmed", bg.unconfirmed, "review") +
      `<p class="small">${esc(bg.genuineness)}</p>`;
    const miss = intake ? intake.missing.map(m =>
      `<div class="finding review"><b>missing</b> ${esc(m.label)} — ask for it before verification can complete.</div>`) : [];
    const opt = intake && result.verdict !== "ready" ? intake.recommended : [];
    const baselineNow = intake && intake.baseline;
    $("missingOut").innerHTML =
      (baselineNow && baselineNow.isBaseline
        ? "<h3>3-doc baseline — valid starting pack</h3><p class='small'>" + esc(baselineNow.message) + "</p>" +
          (baselineNow.secondary.length ? baselineNow.secondary.map(x =>
            `<div class="finding review"><b>pull next</b> ${esc(x.label)} — ${esc(x.why)} <a href="${esc(x.url)}" target="_blank" rel="noopener">${esc(x.portal)}</a></div>`).join("") : "")
        : "") +
      (miss.length ? "<h3>" + (baselineNow && baselineNow.isBaseline ? "Secondary documents still to pull" : "Missing documents") + "</h3>" + miss.join("") : "") +
      (opt.length ? "<details><summary>Optional supporting documents</summary>" +
        opt.map(m => `<div class="finding"><b>optional</b> ${esc(m.label)}.</div>`).join("") +
        "</details>" : "");
    const missTypes = new Set(intake ? intake.missing.map(m => m.type) : []);
    const alts = result.verdict === "ready" ? []
      : (result.alternatives || []).filter(a => !intake || missTypes.has(a.type));
    $("alternativesOut").innerHTML = alts.length
      ? "<details><summary>Alternatives for missing documents</summary>" + alts.map(a =>
          `<div class="finding review"><b>missing · ${esc(a.missing)}</b>` +
          (a.note ? `<br>${esc(a.note)}` : "") +
          (a.alternatives.length
            ? "<ul>" + a.alternatives.map(x =>
                `<li><b>${esc(x.doc)}</b> — proves: ${esc(x.proves)}. Limits: ${esc(x.limits)}. ` +
                `Effect: ${esc(x.effect)}.` +
                (x.url ? ` <a href="${esc(x.url)}" target="_blank" rel="noopener">Official</a>` : "") +
                "</li>").join("") + "</ul>"
            : "<br><b>No substitute.</b> This evidence is required.") +
          "</div>").join("") + "</details>"
      : "";

    const order = { hold: 0, review: 1, ok: 2 };
    const sorted = [...result.findings].sort((a, b) => order[a.sev] - order[b.sev]);
    const line = f => `<div class="finding ${f.sev}"><b>${esc(f.sev)} · ${esc(f.area)}</b><br>${esc(f.msg)}</div>`;
    const flagged = sorted.filter(f => f.sev !== "ok");
    $("findings").innerHTML = flagged.length ? flagged.map(line).join("")
      : "<p class='small'>No hold or review items.</p>";
    $("passed").innerHTML = sorted.filter(f => f.sev === "ok").map(line).join("") ||
      "<p class='small'>Nothing passed yet.</p>";

    $("mismatch").innerHTML =
      "<tr><th>Field</th><th>Left</th><th>Right</th><th>Status</th></tr>" +
      DocTrust.mismatchTable(docs).map(r =>
        `<tr><td>${esc(r.field)}</td><td>${esc(r.left)}</td><td>${esc(r.right)}</td>` +
        `<td><span class="pill ${r.status}">${esc(r.status)}</span></td></tr>`).join("");
    $("chainOut").innerHTML = (result.chain || []).map(st =>
      `<div class="finding ${st.status === "done" ? "ok" : st.status === "needed" ? "review" : ""}">` +
      `<b>${esc(st.status)} · from ${esc(st.from)}${st.identifier ? " (" + esc(st.identifier) + ")" : ""}</b><br>` +
      `${esc(st.action)}` +
      (st.url ? ` <a href="${esc(st.url)}" target="_blank" rel="noopener">Official site</a>.` : "") +
      `<br><span class="small">Compare on return: ${esc(st.compare.join(", "))}. ${esc(st.note || "")}</span></div>`).join("") ||
      "<p class='small'>No chain steps yet.</p>";
    const graph = result.chainGraph || DocTrust.documentChainGraph(docs);
    $("chainGraphOut").innerHTML = graph.edges.length
      ? "<h3>Chain graph</h3><p class='small'>Candidate → supplied documents → next official checks. Identifiers masked.</p><ul>" +
        graph.edges.map(ed => `<li>${esc(ed.from)} → ${esc(ed.to)} <span class="small">(${esc(ed.label)}, ${esc(ed.status)})</span></li>`).join("") + "</ul>"
      : "";
    $("timeline").innerHTML =
      "<tr><th>Date</th><th>What</th><th>Days from today</th></tr>" +
      result.timeline.map(t =>
        `<tr><td>${esc(t.date)}</td><td>${esc(t.label)}</td><td>${t.daysFromToday < 0 ? "expired " + Math.abs(t.daysFromToday) + " days ago" : "in " + t.daysFromToday + " days"}</td></tr>`).join("");
    for (const id of ["packetBtn","printBtn","auditBtn","watchBtn","missingBtn"]) $(id).disabled = false;
    $("packetHint").textContent = ((result.binary && result.binary.badge) || result.verdict.toUpperCase()) +
      " · Packet + audit log carry checker, vendor, version, and hash. Premium packet/audit/print/batch unlock with a licence.";
    renderChecklist(); try { renderExecCard(); } catch {}
  }
  function renderChecklist() {
    const cls = val("classPick") ||
      (val("basisPick") === "green-card" ? "Green Card" : val("basisPick") === "us-citizen" ? "US Citizen" : "") ||
      (lastDocs && (lastDocs.visa.class || lastDocs.i94.class)) || "";
    const list = DocTrust.checklistFor(cls);
    $("checklistOut").innerHTML =
      `<h3>Standard set — ${esc(list.class)}</h3><ul>` +
      list.items.map(x => `<li>${esc(x)}</li>`).join("") + "</ul>";
  }
  $("classPick").addEventListener("change", () => { renderChecklist(); if (lastDocs && !processing) refresh(); });
  $("basisPick").addEventListener("change", () => { renderChecklist(); if (lastDocs && !processing) refresh(); });
  renderChecklist();

  const scrollToResult = () => $("resultCard").scrollIntoView({
    behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "auto" : "smooth",
    block: "start" });
  function refresh() {
    // Re-collect and re-check from the current form. Packet/audit/watchlist
    // must never ship a stale verdict or blank checker/vendor filled in
    // after the verdict rendered.
    const docs = collect();
    if (intake) {
      const miss = DocTrust.missingDocuments(docs, intake.present);
      intake = { ...intake, docs, missing: miss.missing,
        recommended: miss.recommended, detectedClass: miss.class,
        meta: docs.meta };
    }
    let result;
    try { result = DocTrust.check(docs, today()); }
    catch {
      result = { verdict: "review", conclusion: { code: "insufficient-evidence", label: "FINAL CONCLUSION: INSUFFICIENT EVIDENCE — verification incomplete", detail: "Check fault recovered safely; re-run for a right/wrong conclusion." }, timeline: [], chain: [], alternatives: [],
        findings: [{ sev: "review", area: "Check",
          msg: "The check hit a fault and recovered safely. Verdict is REVIEW, never ready, until a clean re-run. Drop the pack again or use Repair under Install & health." }] };
    }
    try { render(docs, result); scanFinish(docs, result, true); }
    catch {
      lastDocs = docs; lastResult = result;
      $("resultCard").hidden = false;
      $("verdict").className = "verdict review";
      $("verdict").textContent = "FINAL CONCLUSION: INSUFFICIENT EVIDENCE — verification incomplete";
      $("status").textContent = "Display recovered. Re-run, or Repair under Install & health.";
    }
    return docs;
  }
  function run() { refresh(); scrollToResult(); } // conclusion updates automatically; no button
  // Real-time: editing any verify field updates the conclusion by itself
  // (debounced), so the screen never shows a stale verdict.
  let editTimer = null;
  document.addEventListener("input", e => {
    const t = e.target;
    if (!lastDocs || !t || !t.id || t.id.startsWith("lic_") || t.id.startsWith("opt_") ||
        t.id.startsWith("uscis_") || t.id === "govPaste" || t.id === "pasteBox" ||
        t.id === "meta_checker" || t.id === "meta_vendor") return;
    clearTimeout(editTimer);
    editTimer = setTimeout(() => { if (lastDocs && !processing) refresh(); }, 150);
  });

  document.addEventListener("change", e => {
    const t = e.target;
    if (!lastDocs || !t || !t.id || t.id.startsWith("lic_") || t.id.startsWith("opt_")) return;
    clearTimeout(editTimer);
    if (!processing) refresh(); // date/select corrections update verdict at once, never stale
  });
  // Paste extraction fills only fields the pasted text actually states.
  $("pasteBtn").addEventListener("click", async () => {
    if (!$("consent").checked) { $("pasteOut").textContent = "Tick \u201cReceived for verification\u201d first \u2014 pasted text is not read until you tick."; return; }
    const x = DocTrust.extractPaste($("pasteBox").value);
    if (x.found.length && !(await canVerifyNewCandidate())) {
      $("pasteOut").textContent = "Free limit reached — premium unlocks unlimited verification. Pricing is shown in the Pricing section below.";
      return;
    }
    const put = (id, v) => { if (v) set(id, v); };
    put("c_name", x.candidate.name); put("c_dob", x.candidate.dob);
    put("p_name", x.passport.name); put("p_dob", x.passport.dob);
    put("p_number", x.passport.number); put("p_expiry", x.passport.expiry);
    put("p_mrz", x.passport.mrz); put("p_issuing", x.passport.issuing);
    put("v_name", x.visa.name); put("v_class", x.visa.class);
    put("v_expiry", x.visa.expiry); put("v_passport", x.visa.passportNo);
    put("i_name", x.i94.name); put("i_class", x.i94.class);
    put("i_until", x.i94.admitUntil); put("i_passport", x.i94.passportNo);
    put("i_admission", x.i94.admissionNo);
    put("n_name", x.i797.name); put("n_class", x.i797.class);
    put("n_from", x.i797.validFrom); put("n_to", x.i797.validTo);
    put("n_receipt", x.i797.receipt); put("n_employer", x.i797.employer);
    if (x.i797.receipt) put("uscis_receipt", x.i797.receipt);
    put("e_name", x.ead.name); put("e_cat", x.ead.category);
    put("e_from", x.ead.validFrom); put("e_to", x.ead.validTo);
    put("e_anumber", x.ead.aNumber); put("e_receipt", x.ead.receipt);
    put("s_name", x.stateId && x.stateId.name); put("s_dob", x.stateId && x.stateId.dob);
    put("s_expiry", x.stateId && x.stateId.expiry); put("s_number", x.stateId && x.stateId.number);
    put("c_employer", x.candidate.submittingEmployer || x.i797.employer);
    put("gc_name", x.greenCard.name); put("gc_dob", x.greenCard.dob);
    put("gc_anumber", x.greenCard.aNumber); put("gc_category", x.greenCard.category);
    put("gc_since", x.greenCard.residentSince); put("gc_expires", x.greenCard.cardExpires);
    put("gc_mrz", x.greenCard.mrz); put("uc_type", x.usCitizen.docType);
    put("uc_cert", x.usCitizen.certificateNo);
    if (x.barcodeText) set("barcode_text", x.barcodeText);
    $("pasteOut").textContent = x.found.length
      ? "Extracted: " + x.found.join(", ") + ". Verify every field against the document, then re-run." +
        (x.passport.numberOnly ? " Passport number only: verdict stays review until the copy is seen." : "")
      : "Nothing recognized. Check the paste, or type the fields.";
    if (x.found.length) { refresh(); if (x.found.length >= 2) countFreeCheck(); }
  });
  // Paste-and-done: extraction runs by itself, no button.
  let pasteTimer = null;
  $("pasteBox").addEventListener("input", () => {
    clearTimeout(pasteTimer);
    if ($("pasteBox").value.trim()) $("pasteOut").textContent = $("consent").checked ? "Extracting automatically…" : "Tick \u201cReceived for verification\u201d first \u2014 nothing is read until you tick.";
    pasteTimer = setTimeout(() => { if ($("pasteBox").value.trim()) $("pasteBtn").click(); }, 250);
  });

  // On-device OCR only, multi-pass. Fast path: browser TextDetector where it
  // exists. Otherwise the bundled Tesseract engine (ocr/, Apache-2.0, loaded
  // from this site only when a scan needs reading) reads the scan in a local
  // worker. No third-party CDN, and no image leaves the device.
  // Passes: original, upscaled grayscale contrast, threshold. Lines from all
  // passes are merged and de-duplicated; core cleanup fixes number/date
  // confusions. BarcodeDetector reads PDF417/QR payloads the same way.
  function rotatedCanvas(bmp, deg) {
    const c = document.createElement("canvas");
    const swap = deg === 90 || deg === 270;
    c.width = swap ? bmp.height : bmp.width;
    c.height = swap ? bmp.width : bmp.height;
    const x = c.getContext("2d");
    x.translate(c.width / 2, c.height / 2); x.rotate(deg * Math.PI / 180);
    x.drawImage(bmp, -bmp.width / 2, -bmp.height / 2);
    return c;
  }
  async function ocrOnce(source) {
    if (!("TextDetector" in window) || !source) return "";
    try {
      const blocks = await new TextDetector().detect(source);
      return blocks.map(b => b.rawValue).join("\n");
    } catch { return ""; }
  }
  function preprocess(bmp, mode, region, target) {
    const sx = region ? region[0] * bmp.width : 0, sy = region ? region[1] * bmp.height : 0;
    const sw = region ? region[2] * bmp.width : bmp.width;
    const sh = region ? region[3] * bmp.height : bmp.height;
    const scale = Math.min(3.5, Math.max(1, (target || 1600) / Math.max(sw, sh)));
    const w = Math.round(sw * scale), h = Math.round(sh * scale);
    const canvas = document.createElement("canvas");
    canvas.width = w; canvas.height = h;
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    ctx.drawImage(bmp, sx, sy, sw, sh, 0, 0, w, h);
    if (mode === "raw") return canvas; // untouched pixels read best on clean scans
    const img = ctx.getImageData(0, 0, w, h), px = img.data;
    if (mode === "glare" || mode === "adaptive") {
      // Glare tackle: specular glare adds white to every channel, so the
      // darkest channel keeps the most text; a highlight soft-knee then
      // compresses blown-out whites, and CLAHE (tile local contrast)
      // re-separates faded print near the glare patch. Fully saturated
      // pixels hold no text — this recovers the partial-glare edges.
      const gray = new Float32Array(w * h);
      for (let i = 0, k = 0; i < gray.length; i++, k += 4) {
        let g = Math.min(px[k], px[k + 1], px[k + 2]);
        if (g > 190) g = 190 + (g - 190) * 0.35;
        gray[i] = g;
      }
      if (mode === "adaptive") {
        // Local-mean threshold: print under a glare gradient survives
        // where a single global threshold wipes it.
        const win = Math.max(15, Math.round(Math.min(w, h) / 24) | 1), half = win >> 1;
        const integ = new Float64Array((w + 1) * (h + 1));
        for (let y = 0; y < h; y++) { let row = 0;
          for (let x = 0; x < w; x++) { row += gray[y * w + x];
            integ[(y + 1) * (w + 1) + x + 1] = integ[y * (w + 1) + x + 1] + row; } }
        for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
          const x0 = Math.max(0, x - half), x1 = Math.min(w - 1, x + half);
          const y0 = Math.max(0, y - half), y1 = Math.min(h - 1, y + half);
          const sum = integ[(y1 + 1) * (w + 1) + x1 + 1] - integ[y0 * (w + 1) + x1 + 1]
            - integ[(y1 + 1) * (w + 1) + x0] + integ[y0 * (w + 1) + x0];
          const mean = sum / ((x1 - x0 + 1) * (y1 - y0 + 1));
          const v = gray[y * w + x] < mean - 14 ? 0 : 255, k = (y * w + x) * 4;
          px[k] = px[k + 1] = px[k + 2] = v;
        }
      } else {
        const tilesX = 8, tilesY = 8, clip = 3;
        const maps = [];
        for (let ty = 0; ty < tilesY; ty++) { maps.push([]);
          for (let tx = 0; tx < tilesX; tx++) {
            const hist = new Float64Array(256);
            const x0 = Math.floor(tx * w / tilesX), x1 = Math.floor((tx + 1) * w / tilesX);
            const y0 = Math.floor(ty * h / tilesY), y1 = Math.floor((ty + 1) * h / tilesY);
            for (let y = y0; y < y1; y++) for (let x = x0; x < x1; x++) hist[Math.round(gray[y * w + x])]++;
            const limit = clip * (x1 - x0) * (y1 - y0) / 256; let excess = 0;
            for (let i = 0; i < 256; i++) if (hist[i] > limit) { excess += hist[i] - limit; hist[i] = limit; }
            for (let i = 0; i < 256; i++) hist[i] += excess / 256;
            const map = new Uint8Array(256); let cdf = 0;
            const total = Math.max(1, (x1 - x0) * (y1 - y0));
            for (let i = 0; i < 256; i++) { cdf += hist[i]; map[i] = Math.round(255 * cdf / total); }
            maps[ty].push(map);
          } }
        for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
          const fx = Math.min(tilesX - 1.001, Math.max(0, x * tilesX / w - 0.5));
          const fy = Math.min(tilesY - 1.001, Math.max(0, y * tilesY / h - 0.5));
          const tx = Math.floor(fx), ty = Math.floor(fy), ax = fx - tx, ay = fy - ty;
          const g = Math.round(gray[y * w + x]);
          const v = Math.round(
            maps[ty][tx][g] * (1 - ax) * (1 - ay) + maps[ty][tx + 1][g] * ax * (1 - ay) +
            maps[ty + 1][tx][g] * (1 - ax) * ay + maps[ty + 1][tx + 1][g] * ax * ay);
          const k = (y * w + x) * 4; px[k] = px[k + 1] = px[k + 2] = v;
        }
      }
      ctx.putImageData(img, 0, 0);
      return canvas;
    }
    for (let k = 0; k < px.length; k += 4) {
      let g = 0.299 * px[k] + 0.587 * px[k + 1] + 0.114 * px[k + 2];
      g = mode === "threshold" ? (g > 165 ? 255 : 0)
        : mode === "invert" ? 255 - g
        : mode === "gamma" ? 255 * Math.pow(g / 255, 1.8)
        : Math.max(0, Math.min(255, (g - 128) * 1.45 + 128));
      px[k] = px[k + 1] = px[k + 2] = g;
    }
    ctx.putImageData(img, 0, 0);
    return canvas;
  }

  // Bundled OCR (Tesseract.js + English traineddata, vendored under ocr/).
  // Loaded lazily on the first unreadable scan: ~8 MB from this site, then
  // cached by the service worker for offline use. Documents never upload.
  let bundledOcrPromise = null, bundledOcrFailed = false;
  function loadBundledOcr() {
    if (bundledOcrFailed) return Promise.reject(new Error("OCR engine unavailable"));
    if (bundledOcrPromise) return bundledOcrPromise;
    bundledOcrPromise = (async () => {
      const base = new URL("ocr/", location.href).href;
      if (!window.Tesseract) await new Promise((resolve, reject) => {
        const s = document.createElement("script");
        s.src = base + "tesseract.min.js"; s.onload = resolve; s.onerror = reject;
        document.head.appendChild(s);
      });
      const b64 = await (await fetch(base + "eng-data.b64")).text();
      const bin = atob(b64.trim()), data = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) data[i] = bin.charCodeAt(i);
      $("status").textContent = "Loading the on-device OCR engine…";
      let lastPct = -1;
      let rejectCreate;
      const createFailed = new Promise((_, reject) => { rejectCreate = reject; });
      const created = window.Tesseract.createWorker([{ code: "eng", data }], 1, {
        workerPath: base + "worker.min.js", corePath: base.replace(/\/$/, ""),
        cacheMethod: "none", gzip: true, workerBlobURL: false,
        logger: m => { const pct = Math.round((m.progress || 0) * 100);
          if (pct !== lastPct && m.status) { lastPct = pct;
            $("status").textContent = "OCR engine: " + m.status + " " + pct + "% (on this device)…"; } },
        errorHandler: e => { bundledOcrFailed = true;
          rejectCreate(new Error("OCR engine failed: " + (e && e.message || e))); }
      });
      return Promise.race([created, createFailed, new Promise((_, reject) =>
        setTimeout(() => reject(new Error("OCR engine load timed out")), 30000))]);
    })().catch(e => { bundledOcrFailed = true; bundledOcrPromise = null; throw e; });
    return bundledOcrPromise;
  }
  // Crop to the non-white content box (a card photographed on a page reads
  // far better cropped + upscaled than as a full page).
  function contentCrop(bmp, target) {
    try {
      const scale = Math.min(1, 1200 / Math.max(bmp.width, bmp.height));
      const w = Math.max(1, Math.round(bmp.width * scale)), h = Math.max(1, Math.round(bmp.height * scale));
      const c = document.createElement("canvas"); c.width = w; c.height = h;
      const x = c.getContext("2d", { willReadFrequently: true });
      x.drawImage(bmp, 0, 0, w, h);
      const px = x.getImageData(0, 0, w, h).data;
      let x0 = w, y0 = h, x1 = 0, y1 = 0;
      for (let j = 0; j < h; j++) for (let i = 0; i < w; i++) {
        const k = (j * w + i) * 4;
        if (px[k] < 238 || px[k + 1] < 238 || px[k + 2] < 238) {
          if (i < x0) x0 = i; if (i > x1) x1 = i; if (j < y0) y0 = j; if (j > y1) y1 = j;
        }
      }
      if (x1 <= x0 || y1 <= y0) return null;
      const pad = 0.02;
      const rx = Math.max(0, x0 / w - pad), ry = Math.max(0, y0 / h - pad);
      const rw = Math.min(1 - rx, (x1 - x0) / w + pad * 2), rh = Math.min(1 - ry, (y1 - y0) / h + pad * 2);
      if (rw > 0.97 && rh > 0.97) return null; // already fills the frame
      return preprocess(bmp, "contrast", [rx, ry, rw, rh], target);
    } catch { return null; }
  }
  async function recognizeTimed(worker, src, ms) {
    let timer;
    try {
      return await Promise.race([worker.recognize(src),
        new Promise((_, reject) => { timer = setTimeout(() =>
          reject(new Error("OCR pass timed out")), ms); })]);
    } catch (e) {
      if (/timed out/.test(e.message || "")) {
        // Kill the stuck job; next scan gets a fresh worker.
        try { await worker.terminate(); } catch {}
        bundledOcrPromise = null;
      }
      throw e;
    } finally { clearTimeout(timer); }
  }
  async function bundledOcrText(bmp, hintType, budgetMs) {
    try {
      const worker = await loadBundledOcr();
      const seen = new Set(), lines = [];
      const add = t => { for (const line of String(t || "").split(/\r?\n/)) {
        const key = line.trim().toUpperCase().replace(/\s+/g, " ");
        if (key && !seen.has(key)) { seen.add(key); lines.push(line.trim()); } } };
      // Glare check: sampled saturated-white share. A glare photo reads
      // best glare-first; a clean scan keeps the fast contrast pass.
      let glareShare = 0;
      try {
        const c = document.createElement("canvas"); c.width = 160;
        c.height = Math.max(1, Math.round(160 * bmp.height / bmp.width));
        const x = c.getContext("2d", { willReadFrequently: true });
        x.drawImage(bmp, 0, 0, c.width, c.height);
        const px = x.getImageData(0, 0, c.width, c.height).data;
        let sat = 0;
        for (let k = 0; k < px.length; k += 4)
          if (px[k] > 242 && px[k + 1] > 242 && px[k + 2] > 242) sat++;
        glareShare = sat / (px.length / 4);
      } catch {}
      const budget = budgetMs || (settings.ocrMode === "standard" ? 45000 : 90000);
      const hardDeadline = Date.now() + budget;
      const first = await recognizeTimed(worker,
        preprocess(bmp, glareShare > 0.35 ? "glare" : "raw"),
        Math.min(settings.ocrMode === "standard" ? 30000 : 45000, budget));
      add(first && first.data && first.data.text);
      emitStage("local-ocr", "Local OCR \u00b7 checking 0\u00b0 pass\u2026");
      emitStage("rotation-done-0", "Local OCR \u00b7 0\u00b0 pass complete");
      // Original cards/IDs often read only a few hundred chars on the first
      // pass (glare, small print, white-on-colour text). Keep trying other
      // passes until enough text is read — stopping early was leaving
      // genuine documents unread and scoring them low.
      const deadline = hardDeadline;
      const enough = () => DocTrust.ocrEnough(lines.join("\n"), hintType, settings.ocrMode)
        || Date.now() > deadline;
      const pass = async (makeSrc, n) => { $("status").textContent =
        "Reading the scan on this device… OCR pass " + n + " (nothing uploads).";
        const left = hardDeadline - Date.now(); if (left < 3000) return;
        try { const r = await recognizeTimed(worker, makeSrc(), Math.min(25000, left));
          const t = (r && r.data && r.data.text) || ""; add(t); return t;
        } catch { return ""; /* keep partial lines */ } };
      // Rotated page: first pass reads gibberish with zero anchors.
      // Try sideways/upside-down NOW, before spending the budget on
      // contrast/glare/threshold passes of a sideways image.
      lastOrientation = 0;
      if (DocTrust.anchorScore(lines.join("\n")) === 0 && Date.now() < deadline) {
        // Deterministic 0 -> 90 -> 180 -> 270; pick highest-scoring
        // valid pass and keep only its text (gibberish never merged in).
        const passes = [{ angle: 0, text: lines.join("\n") }];
        let rn = 2;
        for (const deg of [90, 180, 270]) {
          if (Date.now() > deadline) break;
          emitStage("rotation-checking-" + deg, "Rotation sweep \u00b7 checking " + deg + "\u00b0 pass\u2026");
          const t = await pass(() => preprocess(rotatedCanvas(bmp, deg), "contrast"), rn++);
          emitStage("rotation-done-" + deg, "Rotation sweep \u00b7 " + deg + "\u00b0 pass complete");
          passes.push({ angle: deg, text: t || "" });
          if (DocTrust.orientationPick(passes, hintType).anchors >= 3) break;
        }
        const best = DocTrust.orientationPick(passes, hintType);
        if (best.anchors > 0) {
          lastOrientation = best.angle;
          lines.length = 0; seen.clear(); add(best.text);
          emitStage("orientation-locked", "Orientation " + best.angle + "\u00b0 locked");
          $("status").textContent = "Orientation " + best.angle +
            "\u00b0 chosen \u2014 document words read. Verifying\u2026";
        }
      }
      if (!enough()) await pass(() => contentCrop(bmp) || preprocess(bmp, "contrast"), 2);
      if (!enough()) await pass(() => preprocess(bmp, "contrast"), 3);
      // Standard (low-end default) stops after two passes; enhanced
      // continues only until fields read or the deadline — never a stall.
      if (settings.ocrMode !== "standard") {
        if (!enough()) await pass(() => preprocess(bmp, "glare"), 4);
        if (!enough()) await pass(() => preprocess(bmp, "threshold"), 5);
      }
      // Sparse-text pass: card layouts (EAD/DL/visa foil) scatter small
      // label/value blocks that page-segmentation mode 3 merges into
      // furniture. PSM 11 + a 2400px upscale reads those blocks; this
      // was the difference between 0 and several fields on real cards.
      if (!enough()) {
        try { await worker.setParameters({ tessedit_pageseg_mode: "11" }); } catch {}
        await pass(() => contentCrop(bmp, 2400) || preprocess(bmp, "contrast", null, 2400), 44);
        try { await worker.setParameters({ tessedit_pageseg_mode: "3" }); } catch {}
      }
      // Adaptive-binarized uniform-block pass: composite card scans
      // (front + back on one page, guilloche backgrounds) read their
      // anchors/receipt/MRZ here when contrast passes garble them.
      if (!enough()) {
        try { await worker.setParameters({ tessedit_pageseg_mode: "6" }); } catch {}
        await pass(() => preprocess(bmp, "adaptive", null, 2400), 45);
        try { await worker.setParameters({ tessedit_pageseg_mode: "3" }); } catch {}
      }
      // Region passes: composite card scans (front + back on one page)
      // and small-print cards read per-half / MRZ-strip far better than
      // as one page; gamma darkens mid-grey guilloche backgrounds so
      // print separates. Budget-guarded like every other pass.
      if (!enough()) {
        try { await worker.setParameters({ tessedit_pageseg_mode: "11" }); } catch {}
        if (!enough()) await pass(() => preprocess(bmp, "contrast", [0, 0, 1, 0.55], 2400), 46);
        if (!enough()) await pass(() => preprocess(bmp, "contrast", [0, 0.45, 1, 0.55], 2400), 47);
        if (!enough()) await pass(() => preprocess(bmp, "gamma", null, 2400), 48);
        try { await worker.setParameters({ tessedit_pageseg_mode: "6" }); } catch {}
        if (!enough()) await pass(() => preprocess(bmp, "adaptive", [0, 0.7, 1, 0.3], 2400), 49);
        try { await worker.setParameters({ tessedit_pageseg_mode: "3" }); } catch {}
      }
      // Low-DPI retry: small/messenger-compressed images get one extra
      // adaptive-binarized pass (local-mean threshold) before scoring.
      if (!enough() && DocTrust.lowDpiRetry(bmp.width, bmp.height,
            DocTrust.anchorScore(lines.join("\n")))) {
        await pass(() => preprocess(bmp, "adaptive"), 55);
      }
      // v4.0 rotation fallback in the bundled engine too (previously only
      // the browser TextDetector path tried sideways photos, so a rotated
      // scan in Chrome/Firefox read 0 fields). Budget-guarded by pass().
      if (!enough() && DocTrust.anchorScore(lines.join("\n")) === 0) {
        let n = 6;
        for (const deg of [90, 180, 270]) {
          if (enough()) break;
          await pass(() => preprocess(rotatedCanvas(bmp, deg), "contrast"), n++);
        }
      }
      return lines.join("\n");
    } catch { bundledOcrFailed = true; return ""; }
  }
  async function ocrTextRaw(bmp, hintType, budgetMs) {
    if (!bmp || settings.ocrMode === "off") return "";
    const seen = new Set(), lines = [];
    const makers = !("TextDetector" in window) ? []
      : settings.ocrMode === "standard" ? [() => bmp]
      : [() => bmp, () => preprocess(bmp, "contrast")];
    for (const make of makers) { const source = make();
      for (const line of (await ocrOnce(source)).split(/\r?\n/)) {
        const key = line.trim().toUpperCase().replace(/\s+/g, " ");
        if (key && !seen.has(key)) { seen.add(key); lines.push(line.trim()); }
      }
      if (lines.join(" ").length > 900) break; // enough text; skip extra passes
    }
    if ("TextDetector" in window && lines.join(" ").length < 40) {
      // Sideways/upside-down phone photo: rotated passes before giving up.
      for (const deg of [90, 180, 270]) {
        const c = document.createElement("canvas");
        c.width = bmp.height; c.height = bmp.width;
        const x = c.getContext("2d");
        x.translate(c.width / 2, c.height / 2); x.rotate(deg * Math.PI / 180);
        x.drawImage(bmp, -bmp.width / 2, -bmp.height / 2);
        for (const line of (await ocrOnce(c)).split(/\r?\n/)) {
          const key = line.trim().toUpperCase().replace(/\s+/g, " ");
          if (key && !seen.has(key)) { seen.add(key); lines.push(line.trim()); }
        }
        if (lines.join(" ").length >= 40) break;
      }
    }
    if (lines.join(" ").length < 900) {
      // Browser OCR absent or read too little: bundled engine reads the scan.
      const bt = await bundledOcrText(bmp, hintType, budgetMs);
      for (const line of bt.split(/\r?\n/)) {
        const key = line.trim().toUpperCase().replace(/\s+/g, " ");
        if (key && !seen.has(key)) { seen.add(key); lines.push(line.trim()); }
      }
    }
    return DocTrust.normalizeOcrText(lines.join("\n"));
  }
  async function barcodeTextRaw(bmp) {
    if (settings.ocrMode === "off" || !("BarcodeDetector" in window) || !bmp) return "";
    try {
      const codes = await new BarcodeDetector(
        { formats: ["pdf417", "qr_code", "code_128", "data_matrix"] }).detect(bmp);
      return codes.map(c => c.rawValue).join("\n");
    } catch { return ""; }
  }
  const ocrText = (bmp, hint, budgetMs) => Heal ? Heal.withTimeout(ocrTextRaw(bmp, hint, budgetMs), (budgetMs || 90000) + 15000, "") : ocrTextRaw(bmp, hint, budgetMs);
  const barcodeText = bmp => Heal ? Heal.withTimeout(barcodeTextRaw(bmp), 6000, "") : barcodeTextRaw(bmp);
  // Scanned PDFs are image-only: pull the embedded JPEG page images out and
  // OCR those, instead of returning no fields for the commonest real pack.
  async function inflatePdf(data) {
    if (!("DecompressionStream" in window)) return null;
    for (const fmt of ["deflate", "deflate-raw"]) {
      try {
        const stream = new Blob([data]).stream()
          .pipeThrough(new DecompressionStream(fmt));
        return new Uint8Array(await new Response(stream).arrayBuffer());
      } catch { /* try next framing */ }
    }
    return null;
  }
  function rawImageCanvas(img, raw) {
    const { width: w, height: h } = img;
    let comp = img.gray ? 1 : 3;
    if (raw.length === w * h * 4) comp = 4;
    else if (raw.length === w * h) comp = 1;
    else if (raw.length !== w * h * comp) {
      // PNG-predictor rows: 1 filter byte per row.
      const stride = 1 + w * comp;
      if (raw.length !== h * stride) return null;
      const out = new Uint8Array(w * h * comp);
      for (let y = 0; y < h; y++) {
        const f = raw[y * stride], row = raw.subarray(y * stride + 1, (y + 1) * stride);
        const prev = y ? out.subarray((y - 1) * w * comp, y * w * comp) : null;
        const cur = out.subarray(y * w * comp, (y + 1) * w * comp);
        for (let i = 0; i < row.length; i++) {
          const a = i >= comp ? cur[i - comp] : 0, b = prev ? prev[i] : 0;
          const c = prev && i >= comp ? prev[i - comp] : 0;
          let v = row[i];
          if (f === 1) v += a; else if (f === 2) v += b;
          else if (f === 3) v += (a + b) >> 1;
          else if (f === 4) { const p = a + b - c, pa = Math.abs(p - a),
            pb = Math.abs(p - b), pc = Math.abs(p - c);
            v += pa <= pb && pa <= pc ? a : pb <= pc ? b : c; }
          cur[i] = v & 255;
        }
      }
      raw = out;
    }
    const scale = Math.min(1, 2000 / Math.max(w, h));
    const cw = Math.max(1, Math.round(w * scale)), ch = Math.max(1, Math.round(h * scale));
    const full = document.createElement("canvas"); full.width = w; full.height = h;
    const fx = full.getContext("2d"), id = fx.createImageData(w, h);
    for (let i = 0, j = 0; i < w * h; i++, j += 4) {
      const k = i * comp;
      id.data[j] = raw[k]; id.data[j + 1] = comp > 1 ? raw[k + 1] : raw[k];
      id.data[j + 2] = comp > 2 ? raw[k + 2] : raw[k];
      id.data[j + 3] = comp > 3 ? raw[k + 3] : 255;
    }
    fx.putImageData(id, 0, 0);
    if (scale === 1) return full;
    const c = document.createElement("canvas"); c.width = cw; c.height = ch;
    c.getContext("2d").drawImage(full, 0, 0, cw, ch);
    return c;
  }

  // Outlined-text PDF rasterizer: CBP I-94 printouts saved through some
  // browsers carry every glyph as a filled vector path — no text layer,
  // only a header-strip image. Image-only OCR read 0 fields on those.
  // Inflate the content streams, replay path/colour operators onto a
  // canvas at OCR scale, and let the normal OCR pipeline read it.
  async function pdfVectorCanvas(bytes) {
    const texts = [];
    const s = Array.from(bytes, b => String.fromCharCode(b)).join("");
    let idx = 0;
    while (texts.length < 24) {
      const at = s.indexOf("stream", idx); if (at < 0) break;
      let start = at + 6;
      if (s[start] === "\r") start++;
      if (s[start] === "\n") start++;
      const end = s.indexOf("endstream", start); if (end < 0) break;
      idx = end + 9;
      let stop = end;
      while (stop > start && (bytes[stop - 1] === 10 || bytes[stop - 1] === 13)) stop--;
      const inflated = await inflatePdf(bytes.subarray(start, stop));
      if (!inflated || inflated.length < 200) continue;
      let ascii = 0;
      for (let i = 0; i < inflated.length; i += 7)
        if (inflated[i] === 9 || inflated[i] === 10 || inflated[i] === 13 ||
            (inflated[i] >= 32 && inflated[i] < 127)) ascii++;
      if (ascii / Math.ceil(inflated.length / 7) < 0.92) continue; // image data
      texts.push(new TextDecoder("latin1").decode(inflated));
    }
    if (!DocTrust.pdfVectorWorth(texts)) return null;
    const box = DocTrust.pdfMediaBox(bytes);
    const scale = Math.min(3, 1700 / Math.max(box.width, box.height));
    const canvas = document.createElement("canvas");
    canvas.width = Math.round(box.width * scale);
    canvas.height = Math.round(box.height * scale);
    const ctx = canvas.getContext("2d");
    ctx.fillStyle = "#ffffff"; ctx.fillRect(0, 0, canvas.width, canvas.height);
    // CTM as [a b c d e f]; canvas point = scale * flipY(page) * CTM * p.
    const mul = (m, n) => [m[0]*n[0] + m[2]*n[1], m[1]*n[0] + m[3]*n[1],
      m[0]*n[2] + m[2]*n[3], m[1]*n[2] + m[3]*n[3],
      m[0]*n[4] + m[2]*n[5] + m[4], m[1]*n[4] + m[3]*n[5] + m[5]];
    let ctm = [1, 0, 0, 1, 0, 0], fill = "#000000", stroke = "#000000";
    const stack = [];
    let path = new Path2D(), cur = null;
    const pt = (x, y) => [scale * (ctm[0]*x + ctm[2]*y + ctm[4]),
      scale * (box.height - (ctm[1]*x + ctm[3]*y + ctm[5]))];
    const rgb = (r, g, b) => "rgb(" + [r, g, b].map(v =>
      Math.max(0, Math.min(255, Math.round(v * 255)))).join(",") + ")";
    let drawn = 0;
    for (const text of texts) {
      for (const [op, args] of DocTrust.pdfPathOps(text)) {
        const a = args.filter(v => typeof v === "number");
        if (op === "q") stack.push([ctm, fill, stroke]);
        else if (op === "Q") { const v = stack.pop(); if (v) [ctm, fill, stroke] = v; }
        else if (op === "cm" && a.length >= 6) ctm = mul(ctm, a.slice(0, 6));
        else if (op === "rg" && a.length >= 3) fill = rgb(a[0], a[1], a[2]);
        else if (op === "RG" && a.length >= 3) stroke = rgb(a[0], a[1], a[2]);
        else if (op === "g" && a.length >= 1) fill = rgb(a[0], a[0], a[0]);
        else if (op === "G" && a.length >= 1) stroke = rgb(a[0], a[0], a[0]);
        else if (op === "k" && a.length >= 4)
          fill = rgb(1 - Math.min(1, a[0] + a[3]), 1 - Math.min(1, a[1] + a[3]),
            1 - Math.min(1, a[2] + a[3]));
        else if (op === "m" && a.length >= 2) { cur = pt(a[0], a[1]); path.moveTo(cur[0], cur[1]); }
        else if (op === "l" && a.length >= 2) { cur = pt(a[0], a[1]); path.lineTo(cur[0], cur[1]); }
        else if (op === "c" && a.length >= 6) {
          const p1 = pt(a[0], a[1]), p2 = pt(a[2], a[3]), p3 = pt(a[4], a[5]);
          path.bezierCurveTo(p1[0], p1[1], p2[0], p2[1], p3[0], p3[1]); cur = p3;
        } else if (op === "v" && a.length >= 4 && cur) {
          const p2 = pt(a[0], a[1]), p3 = pt(a[2], a[3]);
          path.bezierCurveTo(cur[0], cur[1], p2[0], p2[1], p3[0], p3[1]); cur = p3;
        } else if (op === "y" && a.length >= 4) {
          const p1 = pt(a[0], a[1]), p3 = pt(a[2], a[3]);
          path.bezierCurveTo(p1[0], p1[1], p3[0], p3[1], p3[0], p3[1]); cur = p3;
        } else if (op === "h") path.closePath();
        else if (op === "re" && a.length >= 4) {
          const p1 = pt(a[0], a[1]), p2 = pt(a[0] + a[2], a[1] + a[3]);
          path.rect(Math.min(p1[0], p2[0]), Math.min(p1[1], p2[1]),
            Math.abs(p2[0] - p1[0]), Math.abs(p2[1] - p1[1]));
        } else if (op === "f" || op === "f*" || op === "B" || op === "B*" || op === "b" || op === "b*") {
          ctx.fillStyle = fill;
          ctx.fill(path, op.includes("*") ? "evenodd" : "nonzero");
          if (op[0] === "B" || op[0] === "b") { ctx.strokeStyle = stroke; ctx.stroke(path); }
          path = new Path2D(); drawn++;
        } else if (op === "S" || op === "s") {
          ctx.strokeStyle = stroke; ctx.lineWidth = Math.max(1, scale * 0.75);
          ctx.stroke(path); path = new Path2D(); drawn++;
        } else if (op === "n") path = new Path2D();
        // W/W* clip and Do/Tj text/image ops: glyph outlines carry the
        // text; clips only bound header art, safe to ignore for OCR.
      }
    }
    return drawn >= 80 ? canvas : null;
  }
  async function pdfImageText(bytes, hintType) {
    const images = DocTrust.pdfImageXObjects(bytes);
    const texts = [];
    const fileDeadline = Date.now() + (settings.ocrMode === "standard" ? 60000 : 110000);
    for (const img of images.slice(0, 3)) {
      const left = fileDeadline - Date.now(); if (left < 5000) break;
      try {
        const data = bytes.subarray(img.offset, img.offset + img.length);
        let bmp = null;
        if (img.filter === "DCTDecode")
          bmp = await createImageBitmap(new Blob([data], { type: "image/jpeg" }));
        else { const raw = await inflatePdf(data); if (raw) bmp = rawImageCanvas(img, raw); }
        if (!bmp) continue;
        const t = await ocrText(bmp, hintType, left);
        if (t) texts.push(t);
        const bc = await barcodeText(bmp);
        if (bc) texts.push(bc);
        if (bmp.close) bmp.close();
        if (DocTrust.ocrEnough(texts.join("\n"), hintType, settings.ocrMode)
            && texts.join(" ").length > 500) break;
      } catch { /* undecodable page image; try next */ }
    }
    // Outlined-text page (no usable page image, or image OCR found no
    // document anchors): rasterize the vector glyph paths and OCR the
    // rendering. Only replaces image text when it reads anchors the
    // image pass missed.
    if (DocTrust.anchorScore(texts.join("\n")) === 0) {
      try {
        const page = await pdfVectorCanvas(bytes);
        if (page) {
          const vt = await ocrText(page, hintType,
            Math.max(5000, fileDeadline - Date.now()));
          if (vt && DocTrust.anchorScore(vt) > DocTrust.anchorScore(texts.join("\n")))
            return vt;
        }
      } catch { /* vector replay is best-effort; image text stands */ }
    }
    if (texts.length || images.length) return texts.join("\n");
    // Fallback only when no XObject page was found — re-OCR-ing the same
    // pages as bare JPEGs doubled the stall and read nothing new.
    const segments = [];
    for (let k = 0; k + 3 < bytes.length; k++) {
      if (bytes[k] === 0xFF && bytes[k + 1] === 0xD8 && bytes[k + 2] === 0xFF) {
        let end = -1;
        for (let j = k + 3; j + 1 < bytes.length; j++)
          if (bytes[j] === 0xFF && bytes[j + 1] === 0xD9) { end = j + 2; break; }
        if (end > k + 2000) { segments.push(bytes.subarray(k, end)); k = end; }
      }
    }
    for (const seg of segments.slice(0, 3)) {
      try {
        const bmp = await createImageBitmap(new Blob([seg], { type: "image/jpeg" }));
        const t = await ocrText(bmp, hintType);
        if (t) texts.push(t);
        if (bmp.close) bmp.close();
        if (texts.join(" ").length > 1800) break;
      } catch { /* not a decodable page image */ }
    }
    return texts.join("\n");
  }
  // Pixel forensics on the decoded image, on this device: clone blocks,
  // noise/sharpness patches, JPEG grid offset, resampling periodicity.
  function pixelFindings(bmp, filename) {
    try {
      const scale = Math.min(1, 1600 / Math.max(bmp.width, bmp.height));
      const w = Math.max(1, Math.round(bmp.width * scale));
      const h = Math.max(1, Math.round(bmp.height * scale));
      const canvas = document.createElement("canvas");
      canvas.width = w; canvas.height = h;
      const ctx = canvas.getContext("2d", { willReadFrequently: true });
      ctx.drawImage(bmp, 0, 0, w, h);
      const img = ctx.getImageData(0, 0, w, h);
      return DocTrust.analyzeImagePixels(img.data, w, h, filename).findings;
    } catch { return []; }
  }

  let pendingFiles = null, processing = false;
  let packItems = []; // documents accumulate across drops until Clear candidate
  const setBusy = v => { window.__veridictBusy = !!v; };
  window.addEventListener("veridict:fault", () => {
    processing = false; // a fault must never leave the drop zone stuck
    if (lastDocs) for (const id of ["packetBtn","printBtn","auditBtn","watchBtn","missingBtn"])
      $(id).disabled = false;
  });

  // ---- Live verification sequence (scanner) ----
  // The user watches each stage happen, in order, with real counts —
  // trust comes from seeing the work, not from a spinner. Stages map
  // to completeVerification so the live view and the final record agree.
  const SCAN_STAGES = [
    ["intake", "Reading documents (OCR)", "Scans read on this device; fields extracted, never guessed."],
    ["forensics", "File + pixel forensics", "Editor traces, re-saves, pasted patches, metadata."],
    ["identity", "Identity cross-check", "Name, birth date, passport, MRZ and barcode across documents."],
    ["status", "Status, class + dates", "Class, validity and admit-until judged against today."],
    ["chain", "Document chain + fetch routes", "Every detail maps to the next document or official check."],
    ["gov", "Government evidence", "CBP / USCIS / CEAC — guided; your CAPTCHA, automatic compare."],
    ["conclusion", "Final conclusion", "LEGIT, FAKE, NEEDS_UNMASK, or GOV CHECK PENDING — with reasons."],
    ["packet", "Report / packet", "Download the report with reasons and hash."]
  ];
  let scan = null;
  const reducedMotion = () => matchMedia("(prefers-reduced-motion: reduce)").matches
    || navigator.webdriver; // headless/test runs bypass animation
  const scanTick = () => new Promise(r => setTimeout(r, reducedMotion() ? 0 : 150));
  // Stage-driven live layer: emitted from real pipeline events only,
  // never artificial timers. Pills highlight as each pass completes.
  const stageEvents = [];
  let runToken = 0, runAbort = null;
  // Percent is always stages-done/total (renderScan derives it);
  // no separate weights that can disagree with the stage count.
  function setBar(pct, error) {
    const fill = $("scanFill"), bar = $("scanBar");
    if (fill) fill.style.width = pct + "%";
    if (bar) { bar.setAttribute("aria-valuenow", String(pct));
      bar.classList.toggle("error", !!error); }
    if ($("scanPct")) $("scanPct").textContent = pct + "%";
    if (scan) scan.percent = pct;
  }
  function emitStage(stage, detail, token) {
    if (token != null && token !== runToken) return; // stale run: no frame
    stageEvents.push({ stage, detail: detail || "", at: Date.now() });
    window.__veridictStages = stageEvents;
    const now = $("scanNow"); if (now && detail) now.textContent = detail;
    // Deterministic weights, real completions only. Rotation segment
    // 15->55 divides across executed passes; sweep completion (locked
    // or intake done) jumps to 55 even on early-exit 0-degree pass.
    if (stage === "failed") setBar(scan ? scan.percent : 0, true);
    else if (scan) renderScan(); // percent re-derived from done stages
    const pills = $("orientPills");
    if (pills && /rotation|orientation/i.test(stage)) {
      const angles = [0, 90, 180, 270];
      pills.innerHTML = angles.map(a => {
        const done = stageEvents.some(e => e.stage === "rotation-done-" + a);
        const checking = stage === "rotation-checking-" + a;
        const winner = stage === "orientation-locked" && detail.includes(a + "\u00b0");
        return `<span class="pill ${winner ? "winner" : checking ? "checking" : done ? "done" : ""}">${a}\u00b0${winner ? " \u2713" : ""}</span>`;
      }).join("");
    }
  }
  function renderScan() {
    const panel = $("scanPanel"); if (!panel || !scan) return;
    panel.hidden = false;
    panel.classList.toggle("running", scan.running);
    for (const c of ["finished-ok", "finished-bad", "finished-wait"])
      panel.classList.toggle(c, !scan.running && scan.finishKind === c.slice(9));
    const doneCount = SCAN_STAGES.filter(([id]) => (scan.stages[id] || {}).state === "done").length;
    scan.percent = Math.round(doneCount / SCAN_STAGES.length * 100);
    if ($("scanCount")) $("scanCount").textContent = doneCount + " of " + SCAN_STAGES.length + " stages";
    if ($("scanLive")) $("scanLive").textContent = scan.running ? "Live" : "Finished";
    const stamp = $("scanStamp");
    if (stamp) {
      stamp.hidden = scan.running || !scan.stamp;
      stamp.textContent = scan.stamp || "";
      stamp.className = "scan-stamp " + (scan.finishKind || "");
    }
    const fileBox = $("scanFiles");
    if (fileBox) fileBox.innerHTML = (scan.files || []).map((name, i) =>
      `<span class="${i === scan.currentFile ? "current" : i < scan.currentFile ? "done" : ""}" title="${esc(name)}">${i < scan.currentFile ? "✓ " : i === scan.currentFile ? "● " : ""}${esc(name)}</span>`).join("");
    $("scanPct").textContent = scan.percent + "%";
    $("scanFill").style.width = scan.percent + "%";
    $("scanBar").setAttribute("aria-valuenow", String(scan.percent));
    $("scanNow").textContent = scan.now;
    $("scanSteps").innerHTML = SCAN_STAGES.map(([id, label, hint], i) => {
      const st = scan.stages[id] || {};
      const state = st.state || "waiting";
      const mark = state === "done" ? "✓" : state === "failed" ? "✕" : state === "blocked" ? "!" : String(i + 1);
      return `<li class="${state}"><span class="dot">${mark}</span><span><b>${esc(label)}</b>` +
        `<small>${esc(st.detail || hint)}</small></span></li>`;
    }).join("");
    const yours = $("scanYours");
    yours.hidden = !scan.yours;
    yours.textContent = scan.yours || "";
  }
  function scanStart(now, files) {
    scan = { running: true, percent: 0, now: now || "Starting verification…", stages: {}, yours: "",
      files: files || [], currentFile: -1, stamp: "", finishKind: "" };
    scan.stages.intake = { state: "active" };
    stageEvents.length = 0; window.__veridictStages = stageEvents;
    runToken++; if (runAbort) runAbort.abort();
    runAbort = ("AbortController" in window) ? new AbortController() : null;
    const pills = $("orientPills"); if (pills) pills.innerHTML = "";
    renderScan(); setBar(0);
  }
  function scanStage(id, state, detail, percent, now) {
    if (!scan) scanStart();
    scan.stages[id] = { state, detail: detail || (scan.stages[id] || {}).detail };
    // percent argument ignored: renderScan derives done/total.
    if (now) scan.now = now;
    renderScan();
  }
  function scanWaiting(files) {
    scanStart(files + " file(s) received — waiting for your attestation tick. Nothing has been read yet.");
    scanStage("intake", "blocked", files + " file(s) received, held unread — no file was read yet.", 0);
    scan.running = false; scan.yours = "Your part: tick “Received for verification” above — reading starts automatically.";
    renderScan();
  }
  function scanFinish(docs, result, exactPercent) {
    if (!scan) scanStart();
    let cv = null;
    try { cv = DocTrust.completeVerification(docs, result); } catch {}
    if (cv) for (const s of cv.stages)
      scan.stages[s.id] = { state: s.state, detail: s.detail };
    if (!(scan.files || []).length && scan.stages.intake)
      scan.stages.intake = { state: "blocked", detail: "No file dropped — fields were pasted/typed, so nothing was received or read as a file." };
    scan.running = false;
    scan.currentFile = (scan.files || []).length;
    const verdict = String(result.verdict || "").toLowerCase();
    scan.finishKind = verdict === "ready" ? "ok" : verdict === "hold" ? "bad" : "wait";
    scan.stamp = (result.binary && result.binary.badge) || (verdict === "ready" ? "LEGIT" : verdict === "hold" ? "FAKE" : "GOV CHECK PENDING");
    // One progress number everywhere: scanner stages are exactly the
    // Complete Verification stages, so percent/count cannot disagree.
    const label = scan.stamp;
    emitStage("verdict-lock", "Verdict lock \u00b7 " + label);
    scan.now = "Verification sequence finished — " + label + " (" +
      SCAN_STAGES.filter(([id]) => (scan.stages[id] || {}).state === "done").length +
      " of " + SCAN_STAGES.length + " stages done).";
    scan.yours = cv ? ("Your part next: " + cv.nextAction) : "";
    renderScan();
  }
  function scanReset() {
    scan = null; stageEvents.length = 0; window.__veridictStages = stageEvents;
    const pills = $("orientPills"); if (pills) pills.innerHTML = "";
    const panel = $("scanPanel");
    if (panel) { panel.hidden = true; panel.classList.remove("running", "finished-ok", "finished-bad", "finished-wait"); }
  }
  function clearCandidate() {
    if (processing) { $("status").textContent = "A pack is still being read — wait for its verdict, then Clear candidate."; return; }
    candidateEpoch++; // async work for the old candidate must never repopulate this page
    intake = null; connectingDocs = {}; fileFindings = []; lastDocs = null; lastResult = null; pendingFiles = null;
    for (const x of packItems) if (x.viewUrl) try { URL.revokeObjectURL(x.viewUrl); } catch {}
    packItems = []; sandboxRun = false; sandboxActive = false; sandboxOpts = null;
    uscisViaApi = false; stageDoc = 0; lastFiles.clear(); rotateDeg.clear();
    const keep = new Set(["meta_checker","meta_vendor","consent","uscis_api_url","lic_buyer","lic_company","lic_key"]);
    document.querySelectorAll("input,textarea,select").forEach(el => {
      if (keep.has(el.id) || el.id.startsWith("opt_") || el.id.startsWith("lic_")) return; // licence survives Clear candidate
      if (el.type === "checkbox") el.checked = false; else el.value = "";
    });
    $("consent").checked = false; // attestation never carries to the next candidate
    clearTimeout(editTimer); clearTimeout(govTimer); clearTimeout(govPasteTimer); clearTimeout(pasteTimer);
    // Wipe every rendered candidate trace, not just the form: the gov
    // section sits outside the result card and its copy chips carry
    // passport/receipt values for the previous candidate.
    for (const id of ["received","verdict","simpleVerdict","summaryOut","completeOut","orderOut","detailTabsOut",
      "genuinenessOut","fetchOut","bgOut","missingOut","alternativesOut","chainOut","chainGraphOut",
      "govCompare","govPasteMsg","pasteOut","shareStatus","uscisApiMsg","stageOut","diagOut","govTags","pullTray","signoffMsg","binaryBadge"]) { const el = $(id); if (el) el.innerHTML = ""; }
    document.querySelectorAll("canvas").forEach(c => { try { c.width = 0; c.height = 0; } catch {} });
    if ($("lic_key")) $("lic_key").value = ""; // key never stays on a shared screen
    govCopyValues = []; for (const k of Object.keys(govQueue)) delete govQueue[k];
    govAwaitingReturn = false;
    try { renderGovFlow(collect()); } catch {}
    try { renderChecklist(); } catch {}
    $("resultCard").hidden = true;
    for (const id of ["packetBtn","printBtn","auditBtn","watchBtn","missingBtn","simpleReportBtn"]) { const el = $(id); if (el) el.disabled = true; }
    $("packetHint").textContent = "Run a check first. Packet carries the verdict, evidence, and a SHA-256 hash.";
    $("status").textContent = "Candidate cleared from this page. Checker, vendor and options were kept.";
    scanReset();
    $("step1").scrollIntoView({ block: "start" });
  }
  const clearBtn = $("clearBtn"); if (clearBtn) clearBtn.addEventListener("click", clearCandidate);
  const simpleReportBtn = $("simpleReportBtn");
  if (simpleReportBtn) simpleReportBtn.addEventListener("click", () => $("packetBtn").click()); // 4 · Report
  $("consent").addEventListener("change", () => {
    if (!$("consent").checked) return;
    if (pendingFiles) {
      const files = pendingFiles; pendingFiles = null; processFiles(files);
    } else if ($("pasteBox").value.trim()) $("pasteBtn").click();
  });
  async function processFiles(fileList) {
    if (processing) { $("status").textContent = "A pack is already being read. Wait for its verdict, then drop the next pack."; return; }
    let files = [...fileList];
    if (!files.length) return;
    if (!sandboxRun && !(await canVerifyNewCandidate())) return; // core locked at free limit; sandbox always runs, never gated, never burns
    // Explicit attestation: a drop never ticks the box. Files are held
    // unread until the recruiter ticks "Received for verification".
    if (!$("consent").checked && !sandboxRun) {
      pendingFiles = [...(pendingFiles || []), ...files];
      scanWaiting(pendingFiles.length);
      $("status").textContent = pendingFiles.length + " file(s) held unread. Tick \u201cReceived for verification\u201d above \u2014 reading starts then.";
      $("consent").scrollIntoView({ block: "center" }); $("consent").focus();
      return;
    }
    const MAX_FILES = 25, MAX_EACH = 25 * 1024 * 1024, MAX_TOTAL = 75 * 1024 * 1024;
    const rejected = [];
    files = files.filter(f => {
      if (!/\.(pdf|jpe?g|png|webp|heic|heif|txt|md)$/i.test(f.name)) { rejected.push(f.name + " (unsupported type)"); return false; }
      if (f.size > MAX_EACH) { rejected.push(f.name + " (over 25 MB)"); return false; }
      return true;
    });
    const room = Math.max(0, MAX_FILES - packItems.length);
    if (files.length > room) { rejected.push((files.length - room) + " extra file(s) over the 25-file pack limit (Clear candidate to start a new pack)"); files = files.slice(0, room); }
    if (files.reduce((a, f) => a + f.size, 0) > MAX_TOTAL) {
      $("status").textContent = "Pack is over 75 MB total. Drop the documents in a smaller set — nothing was read.";
      return;
    }
    if (!files.length) {
      $("status").textContent = "Nothing readable: " + rejected.join(", ") + ". Use PDF, JPG, PNG, WEBP, HEIC, TXT or MD.";
      return;
    }
    processing = true; setBusy(true);
    scanStart("Received " + files.length + " file(s). Verifying in sequence — watch each stage complete.", files.map(f => f.name));
    scanStage("intake", "active", files.length + " file(s) received; reading on this device…", 2, "Reading documents on this device…");
    await scanTick();
    for (const id of ["packetBtn","printBtn","auditBtn","watchBtn","missingBtn"]) $(id).disabled = true;
    const items = [], failed = [];
    try {
    let fileIndex = 0;
    for (const f of files) {
     fileIndex++;
     if (scan) scan.currentFile = fileIndex - 1;
     try {
      $("status").textContent = `Reading ${f.name} on this device…`;
      scanStage("intake", "active",
        "Reading file " + fileIndex + " of " + files.length + ": " + f.name,
        13 + 12 * (fileIndex - 1) / files.length,
        "Stage 2 of 8 · Reading " + f.name + " (" + fileIndex + "/" + files.length + ") — OCR on this device, nothing uploads.");
      await scanTick();
      let buf;
      try { buf = new Uint8Array(await f.arrayBuffer()); }
      catch { buf = new Uint8Array(await f.arrayBuffer()); } // one retry
      const sig = DocTrust.validateFileSignature(buf, f.name);
      if (!sig.ok) { failed.push(f.name + " (" + sig.reason + ")"); continue; }
      const isImage = /^image\//.test(f.type) || /\.(jpe?g|png|webp|heic|heif)$/i.test(f.name);
      let bmp = null;
      if (isImage && window.createImageBitmap) {
        try { bmp = await createImageBitmap(f, { imageOrientation: "from-image" }); }
        catch { try { bmp = await createImageBitmap(f); } catch { bmp = null; } }
      }
      const hintType = DocTrust.classifyDocument(f.name, "").type;
      let text = isImage ? await ocrText(bmp, hintType) : DocTrust.extractBytesText(buf, f.name);
      // v4.0: embedded text layer first; OCR page images only when the
      // layer is empty/furniture-only or yields no fields (anchor test).
      if (settings.ocrMode !== "off" && !isImage && /\.pdf$/i.test(f.name) && DocTrust.pdfTextNeedsOcr(text, hintType)) {
        const ocr = await pdfImageText(buf, hintType);
        if (ocr) text = (text ? text + "\n" : "") + ocr;
      }
      if (isImage && !bmp) failed.push(f.name + " (photo could not be decoded by this browser — share/export it as JPG)");
      const barcode = isImage ? await barcodeText(bmp) : "";
      if (barcode) text += "\n" + barcode;
      const sha256 = DocTrust.sha256Hex(buf);
      const cls = DocTrust.classifyDocument(f.name, text);
      const inspected = DocTrust.inspectBytes(buf, f.name, cls.type, { today: today() });
      const pixels = bmp ? pixelFindings(bmp, f.name) : [];
      const imgW = bmp ? bmp.width : 0;
      if (bmp && bmp.close) bmp.close();
      lastFiles.set(f.name, f);
      items.push({ name: f.name, text, sha256, size: f.size, meta: inspected.meta,
        source: /\.txt$/i.test(f.name) && sandboxRun ? "text" : "", fallbackText: !!f.__fallbackText,
        width: imgW, decodeFailed: isImage && !bmp, ocrFailed: bundledOcrFailed,
        orientation: isImage ? lastOrientation : 0,
        kind: isImage ? "image" : /\.pdf$/i.test(f.name) ? "pdf" : "text",
        viewUrl: (isImage || /\.pdf$/i.test(f.name)) ? URL.createObjectURL(f) : "",
        fileFindings: [...inspected.findings, ...pixels, ...((sandboxOpts && sandboxOpts.fileFindingsByName && sandboxOpts.fileFindingsByName[f.name]) || [])] });
     } catch { failed.push(f.name + " (could not be read)"); }
    }
    if (!items.length) {
      scanStage("intake", "failed", "No file could be read — see the message above.", scan ? scan.percent : 10,
        "Stopped at reading: nothing could be read, so no verdict was given.");
      if (scan) { scan.running = false; scan.finishKind = "wait"; scan.stamp = "GOV CHECK PENDING"; scan.currentFile = scan.files.length; renderScan(); }
      $("status").textContent = "Nothing could be read: " + [...failed, ...rejected].join(", ") + ". Re-export the files as PDF, JPG, PNG or TXT and drop them again. HEIC photos that this browser cannot decode: share them as JPG first.";
      return;
    }
    const seenSha = new Set(packItems.map(x => x.sha256));
    const freshItems = items.filter(x => !seenSha.has(x.sha256));
    const dupes = items.length - freshItems.length;
    packItems = [...packItems, ...freshItems];
    const intakeOpts = {
      recruiterAttested: $("consent").checked || sandboxRun,
      basis: val("basisPick"),
      submittingEmployer: (sandboxOpts && sandboxOpts.submittingEmployer) || val("c_employer"),
      assignmentEnd: (sandboxOpts && sandboxOpts.assignmentEnd) || val("c_end"),
      gov: { uscisStatus: val("g_uscis"), ceacStatus: val("g_ceac"), uscisViaApi, uscisReceipt: val("g_uscis_receipt"), ceacId: val("g_ceac_id") },
      meta: { checker: val("meta_checker"), vendor: val("meta_vendor"),
        checkedAt: new Date().toISOString() },
      today: today()
    };
    emitStage("orientation-locked", "Rotation sweep complete");
    scanStage("intake", "done", items.length + " file(s) read; fields extracted where readable.", 55);
    scanStage("forensics", "active", null, 13, "Stage 2 of 8 · Checking file and pixel traces…");
    await scanTick();
    try { intake = DocTrust.intakePack(packItems, intakeOpts); }
    catch {
      // Heal: retry without pixel-forensics findings; if even that fails,
      // the pack is REVIEW with a plain reason — never ready, never dead.
      try {
        intake = DocTrust.intakePack(
          packItems.map(x => ({ ...x, fileFindings: [] })), intakeOpts);
      } catch {
        packItems = packItems.filter(x => !freshItems.includes(x));
        $("status").textContent = "This pack could not be checked safely, so no verdict was given. Split it into a smaller set and drop it again.";
        return;
      }
    }
    setBusy(true);
    fileFindings = intake.docs.fileFindings;
    connectingDocs = {};
    for (const k of DocTrust.CONNECTING) connectingDocs[k] = intake.docs[k] || {};
    connectingDocs.resume = intake.docs.resume || {};
    fillForm(intake.docs);
    try { renderDiagnostics(intake); } catch {}
    $("received").innerHTML = "<h3>Received</h3>" + intake.classified.map(x =>
      `<span class="chip ${x.type === "unknown" ? "unknown" : ""}" title="${esc(x.reasons.join("; "))}">` +
      `${esc(x.label)} · ${esc(x.filename)}</span>`).join("");
    const unread = intake.classified.filter(x => !x.found.length).map(x => x.filename);
    const ocrMissing = settings.ocrMode !== "off" && bundledOcrFailed && unread.length;
    $("status").textContent =
      `${packItems.length} file(s) in this pack (${freshItems.length} added${dupes ? ", " + dupes + " duplicate(s) ignored" : ""}). Drop more documents to add them; Clear candidate starts a new pack. Fields are under “Verify fields”. ` +
      ([...rejected, ...failed].length ? "Skipped: " + [...rejected, ...failed].join(", ") + ". " : "") +
      (ocrMissing ? "The bundled OCR engine could not load, so photos/scans were not read — paste text under “Verify fields” or type the fields. "
        : unread.length ? `No fields read from: ${unread.join(", ")} — check by eye under “Verify fields”. ` : "") +
      "Verify names, dates and numbers before submitting.";
    // Reveal the finished stages in sequence with their real counts,
    // so the user sees identity → status → chain → government → conclusion.
    scanStage("forensics", "done", null, 25, "Stage 3 of 8 · Cross-checking identity across documents…");
    await scanTick();
    scanStage("identity", "active", null, 25);
    await scanTick();
    scanStage("status", "active", null, 38, "Stage 4 of 8 · Judging class, validity and dates…");
    await scanTick();
    scanStage("chain", "active", null, 50, "Stage 5 of 8 · Mapping every detail to its fetch route…");
    await scanTick();
    emitStage("mask-check", intake.maskedFields && intake.maskedFields.length ? "Mask check \u00b7 masked field found" : "Mask check \u00b7 no masked fields");
    emitStage("gov-diff", "UTC .gov diff \u00b7 comparing government evidence");
    scanStage("gov", "active", null, 63, "Stage 6 of 8 · Government evidence — what is recorded, what is yours to fetch…");
    await scanTick();
    scanStage("conclusion", "active", null, 75, "Stage 7 of 8 · Concluding…");
    await scanTick();
    render(intake.docs, intake.result);
    scanFinish(intake.docs, intake.result);
    if (!sandboxRun && DocTrust.freeCheckCountable(intake.classified)) countFreeCheck(); // sandbox never consumes a free check
    else if (!sandboxRun) $("status").textContent += " No fields could be read, so this did not use a free check — drop a clearer scan or paste text.";
    // one count per candidate; added documents are free
    try { maybeAutoUscis(); } catch {}
    scrollToResult();
    } catch {
      $("status").textContent = "The pack could not be checked. Nothing was uploaded. Drop the files again, or split the pack into a smaller set.";
      if (lastDocs) for (const id of ["packetBtn","printBtn","auditBtn","watchBtn","missingBtn"]) $(id).disabled = false;
    } finally { processing = false; setBusy(!!lastDocs); $("files").value = ""; }
  }

  const drop = $("drop");
  drop.addEventListener("click", () => $("files").click());
  drop.addEventListener("keydown", e => {
    if (e.key === "Enter" || e.key === " ") { e.preventDefault(); $("files").click(); }
  });
  $("files").addEventListener("change", e => { const files=[...e.target.files]; e.target.value=""; processFiles(files); });
  ["dragenter", "dragover"].forEach(ev =>
    drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.add("drag"); }));
  ["dragleave", "drop"].forEach(ev =>
    drop.addEventListener(ev, e => { e.preventDefault(); drop.classList.remove("drag"); }));
  drop.addEventListener("drop", e => processFiles(e.dataTransfer.files));
  // Drop anywhere on the page — no aiming at the box.
  document.addEventListener("dragover", e => { if (e.dataTransfer && [...e.dataTransfer.types].includes("Files")) e.preventDefault(); });
  document.addEventListener("drop", e => {
    if (e.target.closest && e.target.closest("#drop")) return;
    if (e.dataTransfer && e.dataTransfer.files.length) { e.preventDefault(); processFiles(e.dataTransfer.files); }
  });


  function download(name, content, type) {
    try {
      const a = document.createElement("a");
      a.href = URL.createObjectURL(new Blob([content], { type }));
      a.download = name; document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 4000);
      return true;
    } catch {
      $("status").textContent = "Download was blocked by the browser. Allow downloads for this site, or use Print.";
      return false;
    }
  }
  function downloadAudit() {
    if (!lastDocs || !lastResult) return;
    download("veridict-audit-log.json",
      DocTrust.auditLog(lastDocs, lastResult, intake || {}, today()), "application/json");
  }
  $("packetBtn").addEventListener("click", async () => {
    if (!lastDocs || !packetIdentityReady()) return;
    if (settings.pdfPacket && !(await requirePremium("pdfPacket"))) {
      $("packetHint").textContent =
        "PDF packet is premium. Activate a licence below, or turn off “PDF client packet” in Options for the free Markdown packet.";
      return;
    }
    refresh(); await stampLicenceIntoIntake();
    if (settings.pdfPacket) {
      let okPdf = false;
      try {
        okPdf = download("veridict-client-packet.pdf",
          DocTrust.packetPdf(lastDocs, lastResult, intake || {}, today()), "application/pdf");
      } catch { okPdf = false; }
      if (!okPdf) { // heal: Markdown packet instead of nothing
        download("veridict-client-packet.md",
          DocTrust.clientPacket(lastDocs, lastResult, intake || {}, today()), "text/markdown");
        $("packetHint").textContent = "PDF failed, so the Markdown packet was downloaded instead. Same verdict, same hash.";
      }
    } else
      download("veridict-client-packet.md",
        DocTrust.clientPacket(lastDocs, lastResult, intake || {}, today()), "text/markdown");
    packetEpoch = candidateEpoch; refresh(); scanFinish(lastDocs, lastResult);
    if (settings.autoAudit && DocTrust.licenceAllows(await verifiedLicence(), "auditLog"))
      setTimeout(downloadAudit, 300);
  });
  $("auditBtn").addEventListener("click", async () => {
    if (!lastDocs || !packetIdentityReady()) return;
    if (!(await requirePremium("auditLog"))) return;
    refresh(); await stampLicenceIntoIntake(); downloadAudit();
  });
  $("termsBtn").addEventListener("click", () =>
    download("veridict-terms-security-retention.md", DocTrust.termsSecuritySheet(), "text/markdown"));
  $("watchBtn").addEventListener("click", async () => {
    if (!lastDocs) return;
    if (!(await requirePremium("expiryWatchlist"))) return;
    refresh();
    const rows = DocTrust.expiryWatchlist(lastDocs, lastResult, today());
    download("veridict-expiry-watchlist.csv", DocTrust.watchlistCsv(rows), "text/csv");
    download("veridict-expiry-watchlist.ics", DocTrust.watchlistIcs(rows, today()), "text/calendar");
  });
  $("missingBtn").addEventListener("click", async () => {
    if (!lastDocs) return;
    refresh();
    const text = DocTrust.missingRequest(lastDocs, intake || {});
    try { await navigator.clipboard.writeText(text); $("status").textContent = "Missing list copied."; }
    catch { download("veridict-missing-request.txt", text, "text/plain"); }
  });
  $("printBtn").addEventListener("click", async () => {
    if (!lastDocs || !packetIdentityReady()) return;
    if (!(await requirePremium("printPacket"))) return;
    refresh(); await stampLicenceIntoIntake();
    const el = $("printLicenceStamp");
    if (el) el.textContent = DocTrust.licenceStampOf(lastDocs, intake || {});
    window.print();
  });

  // Stale-cache guard: if the page shell and the logic disagree on version,
  // reload once with a versioned URL instead of running old verdict logic.
  const shellVersion = (document.querySelector('meta[name="veridict-version"]') || {}).content;
  if (shellVersion && DocTrust.VERSION !== shellVersion &&
      !(() => { try { return sessionStorage.getItem("veridict.versionReload"); } catch { return "1"; } })()) {
    try { sessionStorage.setItem("veridict.versionReload", DocTrust.VERSION); } catch { /* ok */ }
    location.replace(location.pathname + "?v=" + DocTrust.VERSION);
  }
  // Service worker registration, update checks and repair live in heal.js.


  // Government compare + premium batch queue (in-memory only; nothing stored).
  const batchRows = [];
  function renderGovCompare(docs) {
    const el = $("govCompare"); if (!el || !DocTrust.govCompare) return;
    el.innerHTML = "<tr><th>Field</th><th>Submitted copy</th><th>Government record</th><th>Status</th></tr>" +
      DocTrust.govCompare(docs).map(r =>
        `<tr><td>${esc(r.field)}</td><td>${esc(r.submitted)}</td><td>${esc(r.fresh)}</td><td><b>${esc(r.status)}</b></td></tr>`).join("");
  }
  function renderBatch() {
    const el = $("batchOut"); if (!el) return;
    const c = DocTrust.batchCounts(batchRows);
    $("batchCsvBtn").disabled = !batchRows.length;
    if ($("batchJsonBtn")) $("batchJsonBtn").disabled = !batchRows.length;
    el.innerHTML = batchRows.length
      ? `<h3>Batch queue — ${c.total} candidate(s): ${c.ready} ready · ${c.review} review · ${c.hold} hold</h3>` +
        `<div class="scrollx"><table><tr><th>Candidate</th><th>Final conclusion</th><th>Verdict</th><th>Hold</th><th>Review</th><th>Missing</th></tr>` +
        batchRows.map(r => `<tr><td>${esc(r.candidate)}</td><td><b>${esc(r.conclusion === "right" ? "RIGHT" : r.conclusion === "wrong" ? "WRONG" : "INSUFFICIENT")}</b></td><td>${esc(r.verdict.toUpperCase())}</td><td>${r.hold}</td><td>${r.review}</td><td>${esc((r.missing || []).map(m => m.label || m).join(", ") || "—")}</td></tr>`).join("") +
        `</table></div><p class="small">Batch lives in this tab only. Download the CSV before closing. Clear candidate between packs; the batch stays.</p>`
      : "";
  }
  const _refresh = refresh;
  refresh = function () { const d = _refresh(); try { renderGovCompare(d); } catch {} return d; };
  $("batchBtn").addEventListener("click", async () => {
    if (!(await requirePremium("auditLog"))) return;
    refresh();
    if (!lastResult) return;
    const counts = { hold: 0, review: 0, passed: 0 };
    for (const f of lastResult.findings || []) counts[f.sev === "pass" ? "passed" : f.sev] =
      (counts[f.sev === "pass" ? "passed" : f.sev] || 0) + 1;
    batchRows.push({ candidate: (lastDocs && lastDocs.candidate && lastDocs.candidate.name) || ("Candidate " + (batchRows.length + 1)),
      verdict: lastResult.verdict, conclusion: lastResult.conclusion && lastResult.conclusion.code, hold: counts.hold || 0, review: counts.review || 0,
      passed: counts.passed || 0, missing: ((intake && intake.missing) || []).map(m => m.label || m), checkedOn: today() });
    renderBatch();
    $("status").textContent = "Added to batch queue (" + batchRows.length + "). Clear candidate for the next pack.";
  });
  $("batchCsvBtn").addEventListener("click", async () => {
    if (!(await requirePremium("auditLog"))) return;
    const blob = new Blob([DocTrust.batchCsv(batchRows)], { type: "text/csv" });
    const a = document.createElement("a"); a.href = URL.createObjectURL(blob);
    a.download = "veridict-batch.csv"; document.body.appendChild(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 4000);
  });
  // Enable batch button once a verdict exists (packet buttons pattern).
  new MutationObserver(() => { $("batchBtn").disabled = $("packetBtn").disabled; })
    .observe($("packetBtn"), { attributes: true, attributeFilter: ["disabled"] });

  // ---- Premium power: saved history, expiry alerts, exports ----
  // Summary only, on this device, only when the user presses save.
  const HISTORY_KEY = "veridict.premiumHistory.v1";
  const loadHistory = () => DocTrust.normalizeHistory(Heal ? Heal.safeGetJSON(HISTORY_KEY) : []);
  const storeHistory = rows => Heal ? Heal.safeSet(HISTORY_KEY, JSON.stringify(rows)) : "session";
  async function renderHistory() {
    const out = $("historyOut"), aOut = $("alertsOut"); if (!out) return;
    const rows = loadHistory();
    const alerts = DocTrust.historyAlerts(rows, today());
    for (const id of ["historyCsvBtn", "historyJsonBtn", "clearHistoryBtn"])
      if ($(id)) $(id).disabled = !rows.length;
    for (const id of ["alertsCsvBtn", "alertsIcsBtn"])
      if ($(id)) $(id).disabled = !alerts.length;
    if ($("batchJsonBtn")) $("batchJsonBtn").disabled = !batchRows.length;
    if ($("saveHistoryBtn")) $("saveHistoryBtn").disabled = !lastResult;
        if (!DocTrust.licenceAllows(await verifiedLicence(), "history")) {
      out.innerHTML = rows.length
        ? `<p class="small">Premium history is saved on this device and unlocks with a premium licence.</p>`
        : `<p class="small">Premium: save check history, expiry alerts across candidates, and CSV/JSON/calendar exports.</p>`;
      aOut.innerHTML = ""; return;
    }
    aOut.innerHTML = alerts.length
      ? `<h3>Expiry alerts — ${alerts.length}</h3><div class="scrollx"><table><tr><th>Candidate</th><th>Item</th><th>Expiry</th><th>Days</th><th>Level</th></tr>` +
        alerts.map(r => `<tr><td>${esc(r.candidate)}</td><td>${esc(r.item)}</td><td>${esc(r.date)}</td><td>${r.daysFromToday}</td><td><b>${esc(r.level.toUpperCase())}</b></td></tr>`).join("") + `</table></div>`
      : rows.length ? `<p class="small">No expiry alerts in the next 180 days.</p>` : "";
    out.innerHTML = rows.length
      ? `<h3>Saved history — ${rows.length} check(s)</h3><div class="scrollx"><table><tr><th>Checked</th><th>Candidate</th><th>Class</th><th>Conclusion</th><th>Verdict</th><th>Missing</th><th>Next expiry</th></tr>` +
        rows.map(e => `<tr><td>${esc(e.checkedOn)}</td><td>${esc(e.candidate)}</td><td>${esc(e.statusClass || "—")}</td><td><b>${esc(e.conclusion.toUpperCase())}</b></td><td>${esc(e.verdict.toUpperCase())}</td><td>${esc(e.missing.join(", ") || "—")}</td><td>${esc((e.expiries.slice().sort((a, b) => a.date.localeCompare(b.date))[0] || {}).date || "—")}</td></tr>`).join("") + `</table></div>`
      : `<p class="small">No saved checks yet. Run a verification, then Save check to history.</p>`;
  }
  const premiumGate = async feature => requirePremium(feature);
  if ($("saveHistoryBtn")) $("saveHistoryBtn").addEventListener("click", async () => {
    if (!(await premiumGate("history"))) return;
    refresh(); if (!lastDocs || !lastResult) return;
    const entry = DocTrust.historyEntry(lastDocs, lastResult, intake || {}, today());
    const rows = DocTrust.normalizeHistory([entry, ...loadHistory().filter(e => e.id !== entry.id)]);
    const how = storeHistory(rows);
    $("historyHint").textContent = how === "saved"
      ? "Saved to history on this device (" + rows.length + " check(s)). No document numbers stored."
      : "Browser storage is full or blocked, so history could not be saved.";
    renderHistory();
  });
  const exportFile = (feature, name, make, type) => async () => {
    if (!(await premiumGate(feature))) return;
    download(name, make(), type);
    $("historyHint").textContent = "Exported " + name + ".";
  };
  if ($("historyCsvBtn")) $("historyCsvBtn").addEventListener("click",
    exportFile("exports", "veridict-history.csv", () => DocTrust.historyCsv(loadHistory()), "text/csv"));
  if ($("historyJsonBtn")) $("historyJsonBtn").addEventListener("click",
    exportFile("exports", "veridict-history.json", () => DocTrust.historyJson(loadHistory(), today()), "application/json"));
  if ($("alertsCsvBtn")) $("alertsCsvBtn").addEventListener("click",
    exportFile("alerts", "veridict-expiry-alerts.csv", () => DocTrust.alertsCsv(DocTrust.historyAlerts(loadHistory(), today())), "text/csv"));
  if ($("alertsIcsBtn")) $("alertsIcsBtn").addEventListener("click",
    exportFile("alerts", "veridict-expiry-alerts.ics", () => DocTrust.alertsIcs(DocTrust.historyAlerts(loadHistory(), today()), today()), "text/calendar"));
  if ($("batchJsonBtn")) $("batchJsonBtn").addEventListener("click",
    exportFile("exports", "veridict-batch.json", () => DocTrust.batchJson(batchRows, today()), "application/json"));
  if ($("clearHistoryBtn")) $("clearHistoryBtn").addEventListener("click", async () => {
    if (!(await premiumGate("history"))) return;
    if (Heal) Heal.safeRemove(HISTORY_KEY);
    $("historyHint").textContent = "History cleared from this device.";
    renderHistory();
  });
  if ($("notifyBtn")) $("notifyBtn").addEventListener("click", async () => {
    if (!(await premiumGate("alerts"))) return;
    const alerts = DocTrust.historyAlerts(loadHistory(), today());
    if (!("Notification" in window)) {
      $("historyHint").textContent = "This browser has no notifications. Use the alerts calendar (.ics) export instead.";
      return;
    }
    const perm = Notification.permission === "granted" ? "granted" : await Notification.requestPermission();
    if (perm !== "granted") {
      $("historyHint").textContent = "Notifications are off for this site. The in-app alerts above and the .ics export still work.";
      return;
    }
    const urgent = alerts.filter(r => r.daysFromToday <= 30);
    new Notification("Veridict expiry alerts", { body: urgent.length
      ? urgent.length + " expiry item(s) due within 30 days. Open Veridict for the list."
      : "No expiry items due within 30 days." });
    $("historyHint").textContent = "Browser alerts on. Veridict checks saved history when you open it — no background tracking, nothing uploaded.";
  });
  new MutationObserver(() => { if ($("saveHistoryBtn")) $("saveHistoryBtn").disabled = $("packetBtn").disabled; })
    .observe($("packetBtn"), { attributes: true, attributeFilter: ["disabled"] });
  renderHistory();


  // One-flow government verification: guided cards, copy-ready values from
  // the pack, paste-the-result-back, conclusion updates automatically.
  let govCopyValues = [];
  function renderGovFlow(docs) {
    const el = $("govFlow"); if (!el || !DocTrust.govFlow) return;
    const flow = DocTrust.govFlow(docs || collect());
    govCopyValues = [];
    const pill = s => s === "match" ? "✓ MATCH" : s === "mismatch" ? "✗ MISMATCH"
      : s === "stale" ? "⚠ STALE — re-check" : s === "recorded" ? "✓ RECORDED" : s === "needs-read" ? "◐ NEEDS READ" : s === "not-needed" ? "NOT NEEDED" : "○ NOT RECORDED";
    el.innerHTML = `<p class="small"><b>Government verification: ${flow.doneCount}/${flow.neededCount} complete.</b> ${esc(flow.gate)}</p>` +
      flow.steps.map((s, i) => {
        const chips = s.copyFields.map(f => {
          const idx = govCopyValues.push(f.value) - 1;
          return `<button type="button" class="ghost gov-copy" data-copy-idx="${idx}" title="Copy value (masked on screen)" aria-label="Copy ${esc(f.label)}">Copy ${esc(f.label)}: <b>${esc(DocTrust.mask ? DocTrust.mask(f.value) : "••••")}</b></button>`;
        }).join(" ") + (s.copyFields.length > 1
          ? ` <button type="button" class="ghost gov-copy-all" data-step="${s.id}">Copy all values</button>` : "");
        return `<div class="gov-step ${s.state}${flow.nextStep === s.id ? " next" : ""}">
          <div class="row" style="justify-content:space-between"><b>${i + 1}. ${esc(s.label)}</b><span class="gov-pill ${s.state}">${pill(s.state)}</span></div>
          <p class="small">${esc(s.instruction)}</p>
          ${s.captcha && s.needed ? `<p class="small">🔒 ${esc(s.captcha)}</p>` : ""}
          ${s.needed && s.state !== "needs-read" ? `<div class="row noprint"><button type="button" class="${flow.nextStep === s.id ? "primary" : "ghost"} gov-start" data-step="${s.id}" data-url="${s.url}">▶ Start: copy 1st value + open official site</button> <button type="button" class="ghost gov-copy-next" data-step="${s.id}">Copy next value</button> <span class="small gov-queue" data-queue="${s.id}"></span> ${chips}</div>` : ""}
        </div>`;
      }).join("");
  }
  // CAPTCHA flow, easiest lawful way: Veridict queues every value in the
  // form's own order; the human pastes and solves the CAPTCHA once.
  const govQueue = {}; let govAwaitingReturn = false;
  async function govCopyNext(stepId, btn) {
    const flow = DocTrust.govFlow(lastDocs || collect());
    const step = flow.steps.find(x => x.id === stepId);
    if (!step || !step.copyFields.length) {
      const q0 = document.querySelector(`[data-queue="${stepId}"]`);
      if (q0) q0.textContent = "No values read from the pack yet — drop the documents first, then start this check.";
      return null;
    }
    const i = Math.min(govQueue[stepId] || 0, step.copyFields.length - 1);
    const f = step.copyFields[i];
    try { await navigator.clipboard.writeText(f.value); } catch {}
    govQueue[stepId] = i + 1 >= step.copyFields.length ? 0 : i + 1;
    const q = document.querySelector(`[data-queue="${stepId}"]`);
    if (q) q.textContent = `Value ${i + 1}/${step.copyFields.length} copied: ${f.label} — paste it, then ${i + 1 < step.copyFields.length ? "Copy next value" : "solve the CAPTCHA + submit, copy the result, come back and paste"}.`;
    return f;
  }
  document.addEventListener("click", async e => {
    const start = e.target.closest && e.target.closest(".gov-start");
    if (start) {
      govQueue[start.dataset.step] = 0;
      const copied = await govCopyNext(start.dataset.step, start);
      if (!copied) return; // nothing to paste on the gov form; stay here
      govAwaitingReturn = true;
      window.open(start.dataset.url, "_blank", "noopener");
      return;
    }

    const nxt = e.target.closest && e.target.closest(".gov-copy-next");
    if (nxt) { await govCopyNext(nxt.dataset.step, nxt); return; }
    const tabBtn = e.target.closest && e.target.closest(".detail-tab");
    if (tabBtn) {
      const wrap = $("detailTabsOut"), idx = tabBtn.dataset.tab;
      wrap.querySelectorAll(".detail-tab").forEach(x => x.setAttribute("aria-selected", String(x.dataset.tab === idx)));
      wrap.querySelectorAll(".detail-panel").forEach(x => { x.hidden = x.dataset.panel !== idx; });
      return;
    }
    const all = e.target.closest && e.target.closest(".gov-copy-all");
    if (all) {
      const flow = DocTrust.govFlow(lastDocs || collect());
      const step = flow.steps.find(x => x.id === all.dataset.step);
      const text = step ? step.copyFields.map(f => f.label + ": " + f.value).join("\n") : "";
      try { await navigator.clipboard.writeText(text); all.textContent = "All copied ✓ — paste one value per field"; }
      catch { all.textContent = text; }
      return;
    }
    const b = e.target.closest && e.target.closest(".gov-copy"); if (!b) return;
    const v = govCopyValues[Number(b.dataset.copyIdx)] || "";
    try { await navigator.clipboard.writeText(v); b.textContent = "Copied ✓"; }
    catch { b.textContent = v; }
    setTimeout(() => renderGovFlow(lastDocs || collect()), 1500);
  });
  // Typing/pasting a government result updates the conclusion by itself.
  let govTimer = null;
  for (const id of ["g_uscis","g_ceac"]) $(id).addEventListener("input", () => {
    if (id === "g_uscis") { uscisViaApi = false; if (val("g_uscis")) set("g_uscis_receipt", val("n_receipt") || val("e_receipt") || val("uscis_receipt")); }
  });
  for (const id of ["f_name","f_dob","f_class","f_until","f_passport","f_admission","f_on","g_uscis","g_ceac"]) {
    const el = $(id); if (!el) continue;
    el.addEventListener("input", () => {
      clearTimeout(govTimer);
      govTimer = setTimeout(() => { if (lastDocs) refresh(); else renderGovFlow(collect()); }, 450);
    });
  }
  // Veridict Companion bridge: origin-locked postMessage to the local
  // extension. Button stays disabled until the extension answers PING;
  // manual paste/screenshot below always works without it.
  const companionRuns = {};
  let companionReady = false;
  const companionBtn = $("companionBtn");
  window.addEventListener("message", e => {
    if (e.source !== window || e.origin !== location.origin || !e.data) return;
    if (e.data.marker === "VERIDICT-COMPANION-PONG") {
      companionReady = true;
      if (companionBtn) companionBtn.disabled = false;
      const tip = $("companionTip");
      if (tip) tip.textContent = "Companion connected: opens the official portal autofilled. You solve the CAPTCHA and click Submit; the result returns here automatically.";
      return;
    }
    if (e.data.marker === "VERIDICT-COMPANION-RESULT") {
      const runId = Object.keys(companionRuns).find(id =>
        DocTrust.companionResultCheck(id, e.data));
      if (!runId) return; // wrong/expired run token: ignore
      delete companionRuns[runId];
      const f = e.data.extractedFields || {};
      const put = (id, v) => { if (v) set(id, v); };
      put("f_name", f.name); put("f_dob", f.dob); put("f_class", f.class);
      put("f_until", f.admitUntil); put("f_passport", f.passportNo);
      put("f_admission", f.admissionNo);
      put("f_on", f.retrievedOn || today());
      put("g_uscis", f.uscisStatus); put("g_ceac", f.ceacStatus);
      refresh(); // one atomic render: badge+reason+tags+compare together
      const m = $("govPasteMsg");
      if (m) m.textContent = "Official " + e.data.portal.toUpperCase() +
        " result recorded from the portal (" + e.data.status + ").";
    }
  });
  const companionPing = () =>
    window.postMessage({ marker: "VERIDICT-COMPANION-PING" }, location.origin);
  companionPing();
  // Content script injects at document_idle, possibly after this runs:
  // re-ping briefly until the extension answers (then stop).
  const companionPingTimer = setInterval(() => {
    if (companionReady) { clearInterval(companionPingTimer); return; }
    companionPing();
  }, 700);
  setTimeout(() => clearInterval(companionPingTimer), 10000);
  if (companionBtn) companionBtn.addEventListener("click", () => {
    if (!companionReady) return;
    if (!$("consent").checked) {
      const m = $("govPasteMsg");
      if (m) m.textContent = "Tick \u201cReceived for verification\u201d first — portal fields are not sent until you tick.";
      return;
    }
    const docs = collect();
    let started = 0;
    for (const portal of Object.keys(DocTrust.COMPANION_PORTALS)) {
      const runId = (crypto.randomUUID ? crypto.randomUUID()
        : Date.now() + "-" + Math.random().toString(36).slice(2));
      const payload = DocTrust.companionPayload(docs, portal, runId, Date.now());
      if (!payload) continue;
      companionRuns[runId] = portal; started++;
      window.postMessage({ marker: "VERIDICT-COMPANION-START", payload }, location.origin);
    }
    const m = $("govPasteMsg");
    if (m) m.textContent = started
      ? "Official portal tab opening autofilled — solve the CAPTCHA and click Submit there."
      : "No portal fields extracted yet — drop the pack first, or use the paste box below.";
  });
  const govPasteBtn = $("govPasteBtn");
  // Paste anywhere on the page: if the clipboard text looks like a
  // government result, route it into the gov box and record it — the
  // recruiter never hunts for the right box after copying from CBP/USCIS.
  // Back from the government site: land straight on the paste box.
  const govReturn = () => {
    if (!govAwaitingReturn || document.hidden) return;
    govAwaitingReturn = false;
    const box = $("govPaste"); if (!box) return;
    box.scrollIntoView({ behavior: "smooth", block: "center" }); box.focus();
    const m = $("govPasteMsg");
    if (m) m.textContent = "Welcome back — checking your clipboard automatically…";
    // If the result was copied on the government site, record it with
    // zero filling; clipboard permission refusal falls back to Ctrl+V.
    if (navigator.clipboard && navigator.clipboard.readText) {
      const ep = candidateEpoch;
      navigator.clipboard.readText().then(text => {
        if (ep !== candidateEpoch) return;
        if (text && DocTrust.parseGovPaste(text).found.length) { box.value = text; if (govPasteBtn) govPasteBtn.click(); }
        else if (m) m.textContent = "Welcome back — paste the government result (Ctrl+V), a screenshot, or use Paste from clipboard.";
      }).catch(() => { if (m) m.textContent = "Welcome back — paste the government result (Ctrl+V), a screenshot, or use Paste from clipboard."; });
    }
  };
  document.addEventListener("visibilitychange", govReturn);
  window.addEventListener("focus", govReturn);
  const govClipBtn = $("govClipBtn");
  if (govClipBtn) govClipBtn.addEventListener("click", async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (text) { $("govPaste").value = text; if (govPasteBtn) govPasteBtn.click(); }
      else $("govPasteMsg").textContent = "Clipboard is empty — copy the result page first, or paste a screenshot here.";
    } catch { $("govPasteMsg").textContent = "Browser blocked clipboard read — press Ctrl+V in the box instead."; }
  });
  document.addEventListener("paste", async e => {
    const t = e.target;
    // Screenshot of the government result: OCR on-device, then record.
    const img = [...((e.clipboardData || {}).items || [])].find(x => x.type && x.type.startsWith("image/"));
    if (img && !(t && t.tagName === "INPUT")) {
      e.preventDefault();
      if (!$("consent").checked) { const m0 = $("govPasteMsg"); if (m0) m0.textContent = "Tick \u201cReceived for verification\u201d first \u2014 the screenshot is not read until you tick."; return; }
      const m = $("govPasteMsg"); if (m) m.textContent = "Reading screenshot on-device…";
      try {
        const bmp = await createImageBitmap(img.getAsFile());
        const text = await ocrTextRaw(bmp);
        if (text && DocTrust.parseGovPaste(text).found.length) {
          $("govPaste").value = text; if (govPasteBtn) govPasteBtn.click();
        } else if (text && DocTrust.extractPaste(text).found.length) {
          $("pasteBox").value = text; $("pasteBtn").click();
          if (m) m.textContent = "Screenshot read automatically and extracted.";
        } else if (m) m.textContent = "Screenshot unreadable — paste the result page text instead.";
      } catch { if (m) m.textContent = "Screenshot unreadable — paste the result page text instead."; }
      return;
    }
    if (t && (t.tagName === "INPUT" || t.tagName === "TEXTAREA")) return;
    const text = (e.clipboardData || window.clipboardData || {}).getData
      ? e.clipboardData.getData("text") : "";
    if (!text) return;
    if (DocTrust.parseGovPaste(text).found.length) {
      const box = $("govPaste"); if (!box) return;
      box.value = text;
      if (govPasteBtn) govPasteBtn.click();
      return;
    }
    // Pasted document text anywhere extracts itself into the form.
    if (DocTrust.extractPaste(text).found.length) {
      $("pasteBox").value = text; $("pasteBtn").click();
    }
  });
  let govPasteTimer = null;
  const govPasteBox = $("govPaste");
  if (govPasteBox) govPasteBox.addEventListener("input", () => {
    clearTimeout(govPasteTimer);
    if (govPasteBox.value.trim()) $("govPasteMsg").textContent = "Recording automatically…";
    govPasteTimer = setTimeout(() => {
      if (govPasteBox.value.trim() && DocTrust.parseGovPaste(govPasteBox.value).found.length
        && govPasteBtn) govPasteBtn.click();
      else if (govPasteBox.value.trim()) $("govPasteMsg").textContent = "Nothing recognized yet — paste the full government result page.";
    }, 250);
  });
  if (govPasteBtn) govPasteBtn.addEventListener("click", async () => {
    if (!$("consent").checked) { const m = $("govPasteMsg");
      m.innerHTML = "<b>Not recorded yet:</b> tick \u201cReceived for verification\u201d at the top first \u2014 then paste again. Nothing was recorded.";
      $("consent").scrollIntoView({ block: "center" }); $("consent").focus(); return; }
    const x = DocTrust.parseGovPaste($("govPaste").value);
    if (x.found.length && !(await canVerifyNewCandidate())) {
      $("govPasteMsg").textContent = "Free limit reached — premium unlocks unlimited verification. Pricing is shown in the Pricing section below.";
      return;
    }
    const put = (id, v) => { if (v) set(id, v); };
    put("f_name", x.freshI94.name); put("f_dob", x.freshI94.dob);
    put("f_class", x.freshI94.class); put("f_until", x.freshI94.admitUntil);
    put("f_passport", x.freshI94.passportNo); put("f_admission", x.freshI94.admissionNo);
    put("f_on", x.freshI94.retrievedOn || (x.found.length ? today() : "")); // retrieved-on fills itself
    put("g_uscis", x.gov.uscisStatus); put("g_ceac", x.gov.ceacStatus);
    if (x.gov.uscisStatus) set("g_uscis_receipt", val("n_receipt") || val("e_receipt") || val("uscis_receipt"));
    if (x.gov.ceacStatus) set("g_ceac_id", (lastDocs && ((lastDocs.ds160 || {}).applicationId || (lastDocs.visa || {}).applicationId)) || val("g_ceac_id"));
    $("govPasteMsg").textContent = x.found.length
      ? "Recorded automatically: " + x.found.join(", ") + ". Conclusion updated."
      : "Nothing recognized. Paste the result page text, or fill the fields.";
    if (x.found.length) { refresh(); countFreeCheck(); scrollToResult(); }
  });
  try { renderGovFlow(collect()); } catch {}

  // ---- v4.0 forensic stage, diagnostics, sandbox ----
  const REGION_BOX = { header: "left:4%;top:3%;width:92%;height:16%",
    fields: "left:4%;top:24%;width:92%;height:46%",
    mrz: "left:4%;bottom:3%;width:92%;height:15%",
    gov: "right:3%;top:24%;width:30%;height:46%",
    page: "left:1.5%;top:1.5%;width:97%;height:97%" };
  const REGION_LABEL = { header: "name/header region", fields: "field region",
    mrz: "MRZ/barcode region", gov: "government-record region", page: "whole page" };
  function renderStage(docs, result) {
    const el = $("stageOut"); if (!el || !DocTrust.evidenceChain) return;
    const chain = DocTrust.evidenceChain(docs, result, intake ? intake.classified : []);
    const items = packItems.length ? packItems
      : (intake ? intake.classified.map(x => ({ name: x.filename, kind: "text", text: "" })) : []);
    if (stageDoc >= items.length) stageDoc = 0;
    const cur = items[stageDoc] || { name: "No document dropped yet", kind: "text", text: "" };
    const viewer = cur.kind === "image" && cur.viewUrl
      ? `<img class="stage-doc" src="${cur.viewUrl}" alt="Uploaded document ${esc(cur.name)}">`
      : cur.kind === "pdf" && cur.viewUrl
      ? `<iframe class="stage-doc" src="${cur.viewUrl}" title="Uploaded document ${esc(cur.name)}"></iframe>`
      : `<pre class="stage-text">${esc((cur.text || "").slice(0, 4000) || "Drop a document — it renders here with region overlays.")}</pre>`;
    // Deduped region overlays (zones, not fake pixel boxes), worst sev wins.
    const rank = { hold: 0, review: 1, ok: 2 }, boxes = {};
    for (const st of chain.stages) for (const it of st.items) {
      const k = it.region;
      if (!boxes[k] || rank[it.sev] < rank[boxes[k].sev]) boxes[k] = it;
    }
    const overlays = Object.entries(boxes).map(([region, it]) =>
      `<button type="button" class="region ${it.sev}" data-region="${region}" style="${REGION_BOX[region]}" title="${esc(REGION_LABEL[region])}: ${esc(it.msg)}"><span>${it.sev === "review" ? "! " : ""}${esc(REGION_LABEL[region])}</span></button>`).join("");
    const V = { ready: "LEGIT", review: "GOV CHECK PENDING", hold: "FAKE" };
    const badgeNow = (result.binary && result.binary.badge) || V[result.verdict];
    const reasons = result.findings.filter(f => f.sev === (result.verdict === "ready" ? "ok" : result.verdict))
      .slice(0, 3).map(f => `<li>${esc(f.area)}: ${esc(f.msg)}</li>`).join("");
    el.innerHTML =
      `<div class="stage-verdict ${result.verdict}"><b>${esc(badgeNow)}</b>` +
      (sandboxActive ? ` <span class="pill">synthetic sample — not a real candidate</span>` : "") +
      `<ul>${reasons}</ul></div>` +
      (chain.diffs.length ? `<div class="diff-strip"><b>Before / after diff:</b> ` +
        chain.diffs.map(d => `${esc(d.field)}: submitted <s>${esc(d.submitted)}</s> → fresh government record <b>${esc(d.fresh)}</b>`).join(" · ") + `</div>` : "") +
      `<div class="gov-tags">` + chain.govTags.map(t =>
        `<span class="pill ${t.state === "VERIFIED" ? "match" : t.state === "MISMATCH" ? "mismatch" : "missing"}" title="${esc(t.url)}">${esc(t.label)}: ${esc(t.state || t.tag)} (${esc(t.tag)})</span>`).join(" ") + `</div>` +
      `<div class="stage-grid"><div class="stage-left">` +
      `<div class="row">` + items.map((x, i) =>
        `<button type="button" class="ghost stage-chip" data-doc="${i}" aria-pressed="${i === stageDoc}">${esc(x.name)}</button>`).join("") + `</div>` +
      `<div class="stage-viewer">${viewer}${overlays}</div>` +
      `<p class="stage-legend">Legend: Green = matched MRZ/barcode or cross-document fields · Amber (!) = re-save/editor trace or low-confidence read · Red = material contradiction. Boxes are honest regions, not pixel-precise OCR boxes. Click a finding on the right to highlight its region.</p></div>` +
      `<div class="stage-rail">` + chain.stages.map(st =>
        `<div class="rail-stage"><b>${esc(st.label)}</b>` + st.items.map(it =>
          `<button type="button" class="rail-item ${it.sev}" data-region="${it.region}"><b>${esc(it.sev)} · ${esc(it.area)}</b><br>${esc(it.msg)}</button>`).join("") + `</div>`).join("") +
      `</div></div>`;
    const gt = $("govTags");
    if (gt) gt.innerHTML = chain.govTags.map(t =>
      `<span class="pill ${t.state === "VERIFIED" ? "match" : t.state === "MISMATCH" ? "mismatch" : "missing"}">${esc(t.label)}: ${esc(t.state || t.tag)} (${esc(t.tag)})</span>`).join(" ");
  }
  document.addEventListener("click", e => {
    const chip = e.target.closest && e.target.closest(".stage-chip");
    if (chip) { stageDoc = Number(chip.dataset.doc) || 0;
      if (lastDocs && lastResult) renderStage(lastDocs, lastResult); return; }
    const item = e.target.closest && e.target.closest(".rail-item,.region");
    if (item) {
      document.querySelectorAll(".region").forEach(r =>
        r.classList.toggle("flash", r.dataset.region === item.dataset.region));
      const box = document.querySelector('.region[data-region="' + item.dataset.region + '"]');
      if (box) box.scrollIntoView({ block: "center", behavior: "smooth" });
    }
  });

  const manualOverrides = {};
  function renderIntakeStates(intakeNow) {
    const el = $("intakeStates"); if (!el) return;
    const all = (intakeNow && intakeNow.classified) || [];
    const ok = all.filter(x => x.status === "PARSED").length;
    const bad = all.filter(x => !x.found.length || /^FAILED/.test(x.status || "")).length;
    const low = all.filter(x => x.status === "LOW_CONFIDENCE").length;
    el.innerHTML =
      `<span class="state-chip ${ok ? "ok" : ""}">Verified / Matched: ${ok} file(s) parsed</span>` +
      `<span class="state-chip ${bad || low ? "review" : ""}">UNREADABLE \u2260 PASSED: ${bad} unreadable, ${low} low-confidence</span>` +
      (Object.keys(manualOverrides).length
        ? `<span class="state-chip review">Manual override recorded: ${Object.keys(manualOverrides).length} (audit only, verdict unchanged)</span>` : "");
  }
  async function renderExecCard() {
    const card = $("execCard"); if (!card) return;
    let lic = (intake && intake.licence) || null;
    if (!lic && typeof storedLicence === "function") {
      try { const s = storedLicence();
        if (s) lic = { buyer: s.buyer, company: s.company,
          fingerprint: typeof licenceFingerprint === "function" ? await licenceFingerprint(s.key) : "" };
      } catch {}
    }
    $("execBuyer").textContent = (lic && lic.buyer) || "Free check";
    $("execCompany").textContent = (lic && lic.company) || val("meta_vendor") || "\u2014";
    $("execFingerprint").textContent = (lic && lic.fingerprint) || "\u2014";
    $("execBuild").textContent = "v" + DocTrust.VERSION + " \u00b7 " + DocTrust.CACHE_VERSION;
    $("execTime").textContent = new Date().toISOString().replace("T", " ").slice(0, 19) + " UTC";
    if (lastDocs && lastResult) {
      const all = (intake && intake.classified) || [];
      $("execGate1").textContent = all.length
        ? all.filter(x => x.found.length).length + "/" + all.length + " file(s) read" : "Form entry";
      $("execGate2").textContent = lastResult.verdict.toUpperCase() +
        (lastResult.binary ? " \u00b7 " + lastResult.binary.badge : "");
      try { $("execGate3").textContent = DocTrust.govPortalStates(lastDocs)
        .map(g => g.label.split(" ")[0] + ": " + g.state).join(" \u00b7 "); } catch {}
      const ov=Object.values((intake&&intake.manualOverrides)||manualOverrides||{}); const eo=$("execOverride"); if(eo) eo.textContent=ov.length?ov.map(o=>o.reason).join("; "):"none";
      $("execPrintBtn").disabled = false; $("jsonReceiptBtn").disabled = false;
      const er = $("execReason"); if (er) er.textContent = "Print and JSON receipt are ready for this check.";
    }
  }
  function renderDiagnostics(intakeNow) {
    const el = $("diagOut"); if (!el) return;
    const all = intakeNow.classified || [];
    const statusHtml = all.length ? "<h3>File status</h3>" + all.map(x =>
      `<div class="finding ${/^FAILED/.test(x.status || "") ? "review" : x.status === "PARSED" ? "ok" : ""}"><b>${esc(x.status || DocTrust.fileStatus(x))}</b> · ${esc(x.filename)} · ${x.found.length} field(s) read${x.orientation ? " · orientation " + x.orientation + "\u00b0" : ""}</div>`).join("") : "";
    try { renderIntakeStates(intakeNow); } catch {}
    const lowConf = all.some(x => x.status === "LOW_CONFIDENCE");
    const caveatHtml = lowConf ? `<div class="finding review"><b>Manual review recommended.</b> Low-confidence read: Some fields on card documents (driver's licence / EAD) could not be read reliably. Check every field against the document yourself before relying on this result; paste raw text or a clearer scan to re-check.</div>` : "";
    if (all.some(x => /^FAILED/.test(x.status || ""))) emitStage("failed", "Halted \u2014 a file failed; no free check used.");
    const bad = all.filter(x => !x.found.length);
    if (!bad.length) { el.innerHTML = statusHtml + caveatHtml; return; }
    el.innerHTML = statusHtml + caveatHtml + "<h3>Could not read — why, and the fix</h3>" + bad.map(x => {
      const item = packItems.find(p => p.name === x.filename) || {};
      const d = DocTrust.intakeDiagnostic({ filename: x.filename, text: item.text || "",
        found: x.found, width: item.width, decodeFailed: item.decodeFailed,
        ocrFailed: item.ocrFailed || bundledOcrFailed });
      return `<div class="finding review"><b>${esc(d.code)}</b><br>${esc(d.msg)}` +
        `<div class="row noprint" style="margin-top:8px">` +
        `<button type="button" class="ghost diag-rotate" data-name="${esc(x.filename)}">Rotate / Re-OCR</button>` +
        `<button type="button" class="ghost diag-paste-toggle" data-name="${esc(x.filename)}">Paste raw text instead</button></div>` +
        `<div class="row noprint" style="margin-top:8px"><input class="diag-override-reason" placeholder="Manual override reason (required, recorded in audit)" aria-label="Manual override reason for ${esc(x.filename)}" style="flex:1;min-width:220px">` +
        `<button type="button" class="ghost diag-override" data-name="${esc(x.filename)}">Manual Override</button></div>` +
        `<p class="small">HOLD: 0 fields extracted — rotate or enter manual reason before stamp. An override records your reason for audit only — it never converts this file or the verdict to LEGIT/READY.</p>` +
        `<div class="diag-paste" hidden><textarea rows="5" placeholder="Paste the document text here — it feeds the exact same extraction and rule engine"></textarea>` +
        `<button type="button" class="primary diag-paste-go" data-name="${esc(x.filename)}">Use this text</button></div></div>`;
    }).join("");
  }
  document.addEventListener("click", async e => {
    const t = e.target.closest && e.target.closest(".diag-paste-toggle");
    if (t) { const box = t.closest(".finding").querySelector(".diag-paste");
      box.hidden = !box.hidden; if (!box.hidden) box.querySelector("textarea").focus(); return; }
    const go = e.target.closest && e.target.closest(".diag-paste-go");
    if (go) {
      const text = go.closest(".finding").querySelector("textarea").value.trim();
      if (!text) return;
      const base = go.dataset.name.replace(/\.[^.]+$/, "");
      const pf = new File([text], base + ".txt", { type: "text/plain" }); pf.__fallbackText = true;
      await processFiles([pf]);
      return;
    }
    const ov = e.target.closest && e.target.closest(".diag-override");
    if (ov) {
      const input = ov.closest(".finding").querySelector(".diag-override-reason");
      const reason = input ? input.value.trim() : "";
      if (reason.length < 8) { $("status").textContent =
        "Manual Override is reason-locked: type a real reason (8+ characters) first. Nothing was recorded."; if (input) input.focus(); return; }
      manualOverrides[ov.dataset.name] = { reason, at: new Date().toISOString() };
      if (intake) intake.manualOverrides = manualOverrides;
      $("status").textContent = "Manual override recorded for " + ov.dataset.name +
        " (audit only). Verdict unchanged — UNREADABLE still does not pass.";
      try { renderIntakeStates(intake); } catch {}
      return;
    }
    const rot = e.target.closest && e.target.closest(".diag-rotate");
    if (rot) {
      const f = lastFiles.get(rot.dataset.name);
      if (!f || !/^image\//.test(f.type)) {
        $("status").textContent = "Rotate / Re-OCR works on photos. For this file, use Paste raw text, or drop a clearer scan.";
        return;
      }
      const deg = ((rotateDeg.get(rot.dataset.name) || 0) + 90) % 360;
      rotateDeg.set(rot.dataset.name, deg);
      $("status").textContent = "Re-reading " + rot.dataset.name + " rotated " + deg + "° on this device…";
      try {
        const bmp = await createImageBitmap(f, { imageOrientation: "from-image" });
        const text = await ocrText(rotatedCanvas(bmp, deg),
          DocTrust.classifyDocument(rot.dataset.name, "").type);
        if (bmp.close) bmp.close();
        if (text && DocTrust.anchorScore(text) > 0) {
          const base = rot.dataset.name.replace(/\.[^.]+$/, "");
          const rf = new File([text], base + ".txt", { type: "text/plain" }); rf.__fallbackText = true;
          await processFiles([rf]);
        } else $("status").textContent = "Still no document words at " + deg +
          "°. Try Rotate / Re-OCR again for the next angle, or Paste raw text.";
      } catch { $("status").textContent = "Re-OCR failed — paste the document text instead."; }
    }
  });
  // ---- v4.1 Extracted-ID Pull Tray + All-Green sign-off ----
  function renderPullTray(docs) {
    const el = $("pullTray"); if (!el || !DocTrust.pullTray) return;
    const tray = DocTrust.pullTray(docs, intake ? intake.classified : []);
    const baseline = intake && intake.baseline;
    el.innerHTML = tray.length
      ? "<h3>Extracted-ID Pull Tray — copy into the official portals</h3>" +
        "<p class='small'>Every identifier read from this pack, unmasked on this device only. Never stored, never in share links. " +
        (baseline && baseline.isBaseline ? esc(baseline.message) : "") + "</p>" +
        tray.map((x, i) =>
          `<div class="finding"><b>${esc(x.label)}:</b> ${esc(x.value)} <span class="small">(${esc(x.source)} → <a href="${esc(x.url)}" target="_blank" rel="noopener">${esc(x.portal)}</a>)</span> ` +
          `<button type="button" class="ghost tray-copy" data-i="${i}">Copy</button></div>`).join("") +
        (baseline && baseline.secondary.length
          ? "<p class='small'><b>Pull next:</b> " + baseline.secondary.map(x => esc(x.label)).join(" · ") + "</p>" : "")
      : "";
    el.querySelectorAll(".tray-copy").forEach(btn => btn.addEventListener("click", async () => {
      try { await navigator.clipboard.writeText(tray[Number(btn.dataset.i)].value);
        btn.textContent = "Copied"; setTimeout(() => btn.textContent = "Copy", 1500); }
      catch { btn.textContent = "Copy failed — select the value"; }
    }));
  }
  function renderSignOffState(result) {
    const msg = $("signoffMsg"); if (!msg || !DocTrust.validateSignOff) return;
    const docs = collect();
    const so = DocTrust.validateSignOff(docs, result, docs.signOff);
    msg.textContent = so.ok ? so.stamp
      : so.recorded ? so.reason
      : "Optional: sign off only if you personally checked the government record or the client accepted the REVIEW items. HOLD packs can never be signed off; the automated verdict never changes.";
  }
  for (const id of ["signoff_reason", "signoff_checker", "signoff_confirm"]) {
    const el = $(id);
    if (el) el.addEventListener("change", () => { if (lastResult) renderSignOffState(lastResult); });
  }
  // Memory hygiene: revoke document URLs + clear canvases on unload.
  window.addEventListener("pagehide", () => {
    for (const x of packItems) if (x.viewUrl) try { URL.revokeObjectURL(x.viewUrl); } catch {}
    document.querySelectorAll("canvas").forEach(c => { try { c.width = 0; c.height = 0; } catch {} });
  });
  // Storage honesty: private mode / quota blocks degrade to this session.
  if (Heal && Heal.probeStorage && !Heal.probeStorage()) {
    const s = $("status");
    if (s) s.textContent = "Browser storage is blocked (private mode or full): settings, licence and free-check count work for this session only and reset when the tab closes. Verification itself is unaffected.";
  }
  // QR failure fallback (public unlock): data-URI QR, mailto fallback.
  (() => { // Copyable UPI ID only when a verified VPA is configured.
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
  const trySample = $("trySampleBtn");
  if (trySample) trySample.addEventListener("click", () => {
    const b = document.querySelector('.sandbox-btn[data-pack="clean"]'); if (b) b.click(); });
  const execPrint = $("execPrintBtn");
  if (execPrint) execPrint.addEventListener("click", () => { const b = $("printBtn"); if (b && !b.disabled) b.click(); });
  const jsonBtn = $("jsonReceiptBtn");
  if (jsonBtn) jsonBtn.addEventListener("click", async () => {
    if (!lastDocs || !lastResult) return;
    refresh(); if (typeof stampLicenceIntoIntake === "function") await stampLicenceIntoIntake();
    if (intake) intake.manualOverrides = manualOverrides;
    download("veridict-json-receipt.json",
      DocTrust.jsonReceipt(lastDocs, lastResult, intake || {}, today()), "application/json");
  });
  // Update-ready banner: only when a new service worker is waiting.
  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.getRegistration().then(reg => {
      if (!reg) return;
      const show = () => { const b = $("updateReload"); if (b) b.hidden = false; };
      if (reg.waiting && navigator.serviceWorker.controller) show();
      reg.addEventListener("updatefound", () => {
        const nw = reg.installing; if (!nw) return;
        nw.addEventListener("statechange", () => {
          if (nw.state === "installed" && navigator.serviceWorker.controller) show(); });
      });
      const rb = $("updateReload");
      if (rb) rb.addEventListener("click", () => {
        if (reg.waiting) reg.waiting.postMessage({ type: "SKIP_WAITING" });
        setTimeout(() => location.reload(), 300); });
    }).catch(() => {});
  }
  // Sandbox: synthetic packs, same engine, never consumes a free check.
  document.querySelectorAll(".sandbox-btn").forEach(btn =>
    btn.addEventListener("click", async () => {
      const pack = DocTrust.sandboxPacks().find(x => x.id === btn.dataset.pack);
      if (!pack || processing) return;
      clearCandidate();
      sandboxRun = true; sandboxActive = true; sandboxOpts = pack.opts;
      set("c_end", pack.opts.assignmentEnd); set("c_employer", pack.opts.submittingEmployer);
      set("g_uscis", pack.opts.gov.uscisStatus); set("g_ceac", pack.opts.gov.ceacStatus);
      $("status").textContent = "Synthetic sample pack: " + pack.label +
        " — fictional person, zero real data, does not use a free check.";
      try {
        await processFiles(pack.files.map(f =>
          new File([f.text], f.name, { type: "text/plain" })));
      } finally { sandboxRun = false; }
      $("status").textContent = "Synthetic sample: " + pack.label +
        " (expected " + ({ready:"LEGIT",hold:"FAKE",review:"GOV CHECK PENDING"}[pack.expect] || pack.expect.toUpperCase()) + "). Clear candidate to check a real pack.";
    }));
  const govShot = $("govShot");
  if (govShot) govShot.addEventListener("change", async () => {
    const f = govShot.files[0]; govShot.value = "";
    if (!f) return;
    if (!$("consent").checked) { $("govPasteMsg").textContent =
      "Tick “Received for verification” first — the screenshot is not read until you tick."; return; }
    $("govPasteMsg").textContent = "Reading government screenshot on-device…";
    try {
      const bmp = await createImageBitmap(f, { imageOrientation: "from-image" });
      const text = await ocrTextRaw(bmp);
      if (bmp.close) bmp.close();
      if (text && DocTrust.parseGovPaste(text).found.length) {
        $("govPaste").value = text; if (govPasteBtn) govPasteBtn.click();
      } else $("govPasteMsg").textContent =
        "Screenshot unreadable — paste the result page text instead.";
    } catch { $("govPasteMsg").textContent = "Screenshot unreadable — paste the result page text instead."; }
  });

  const shareBtn = $("shareBtn");
  if (shareBtn) shareBtn.addEventListener("click", async () => {
    const data = { title: "Veridict", text: "Verify candidate documents — free, local, nothing uploads.", url: location.href.split("#")[0] };
    try {
      if (navigator.share) await navigator.share(data);
      else { await navigator.clipboard.writeText(data.text + " " + data.url); $("shareStatus").textContent = "Share text copied."; }
    } catch { $("shareStatus").textContent = "Copy this link: " + data.url; }
  });
  // Official USCIS Case Status API via agency backend (credentials never in page)
  const ub=document.getElementById("uscisApiBtn");
  const USCIS_EP_KEY = "veridict.uscisEndpoint.v1";
  try { const ep = Heal ? Heal.safeGet(USCIS_EP_KEY) : ""; if (ep) $("uscis_api_url").value = ep; } catch {}
  const uscisAutoDone = new Set();
  function maybeAutoUscis() {
    if (!($("uscisConsent") && $("uscisConsent").checked)) return; // explicit subject-consent toggle
    const receipt = (val("uscis_receipt") || val("n_receipt") || val("e_receipt") || "").replace(/[^A-Za-z0-9]/g, "").toUpperCase();
    if (!/^https:\/\//.test(val("uscis_api_url")) || !/^[A-Z]{3}\d{10}$/.test(receipt)) return;
    if (uscisAutoDone.has(receipt)) return;
    uscisAutoDone.add(receipt);
    if (ub) ub.click(); // saved backend + receipt from documents = automatic check
  }
  let epTimer = null;
  $("uscis_api_url").addEventListener("input", () => {
    clearTimeout(epTimer);
    epTimer = setTimeout(() => {
      const ep = val("uscis_api_url");
      if (/^https:\/\//.test(ep) && Heal) Heal.safeSet(USCIS_EP_KEY, ep); // fill once, ever
      maybeAutoUscis();
    }, 800);
  });
  if(ub) ub.addEventListener("click", async()=>{
    const msg=document.getElementById("uscisApiMsg");
    const receipt=(val("uscis_receipt")||val("n_receipt")||val("e_receipt")||"").replace(/[^A-Za-z0-9]/g,"").toUpperCase();
    const url=(val("uscis_api_url")||"").trim();
    if(!/^[A-Z]{3}\d{10}$/.test(receipt)){msg.textContent="Enter a valid 13-character receipt number first.";return;}
    if(!/^https:\/\//.test(url)){msg.textContent="Paste your HTTPS backend endpoint, or use egov.uscis.gov above.";return;}
    if(!($("uscisConsent")&&$("uscisConsent").checked)){msg.textContent="Tick the subject-consent box first — the API check sends only the receipt number to your backend.";return;}
    msg.textContent="Checking USCIS…";
    const ep = candidateEpoch;
    try{
      const r=await fetch(url,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({receiptNumber:receipt})});
      const d=await r.json();
      const cs=d.case_status||d.caseStatus||d;
      const status=cs.current_case_status_text_en||cs.status||cs.caseStatusText||"";
      if (ep !== candidateEpoch) return; // candidate was cleared mid-check
      if(!r.ok||!status) throw new Error("no status");
      set("g_uscis",status); set("g_uscis_receipt",receipt); uscisViaApi = true; msg.textContent="USCIS: "+status+" — conclusion re-run.";
      refresh(); scrollToResult();
    }catch(e){msg.textContent="API check failed — use egov.uscis.gov and record the status. Nothing was concluded from this attempt.";}
  });

  // v4.2.1 trust UI: restrained reveal-on-scroll + verdict stamp.
  try {
    const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
    const els = document.querySelectorAll(".reveal");
    if (reduce || !("IntersectionObserver" in window)) els.forEach(e => e.classList.add("in"));
    else {
      const io = new IntersectionObserver(es => es.forEach(en => {
        if (en.isIntersecting) { en.target.classList.add("in"); io.unobserve(en.target); }
      }), { threshold: 0.08 });
      els.forEach(e => io.observe(e));
    }
    const badge = $("binaryBadge");
    if (badge && "MutationObserver" in window) new MutationObserver(() => {
      if (badge.textContent.trim()) { badge.classList.remove("stamped"); void badge.offsetWidth; badge.classList.add("stamped"); }
    }).observe(badge, { childList: true, characterData: true, subtree: true });
  } catch { /* motion is decoration only */ }
})();
