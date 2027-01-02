// Runs only on the official .gov portals. Autofills the form from the
// RAM-only session payload, then pauses: the human solves the CAPTCHA
// and clicks Submit. After submission it reads the result text, sends
// it back, and the background purges the payload immediately.
(() => {
  const HOST_PORTAL = { "i94.cbp.dhs.gov": "cbp", "egov.uscis.gov": "uscis",
    "ceac.state.gov": "ceac" };
  const portal = HOST_PORTAL[location.hostname];
  if (!portal) return;
  // Field matchers: label/id/name hints per payload field, per portal.
  const MATCH = {
    surname: /surname|last.?name|family.?name/i,
    givenName: /given|first.?name/i,
    dob: /birth|dob/i,
    passportNumber: /passport|document.?number/i,
    country: /country|issuing|nationality/i,
    receiptNumber: /receipt/i,
    caseNumber: /case|application.?id|ds.?160/i,
    location: /location|consular|embassy|post/i
  };
  function banner(text) {
    let el = document.getElementById("veridict-companion-banner");
    if (!el) {
      el = document.createElement("div");
      el.id = "veridict-companion-banner";
      el.style.cssText = "position:fixed;top:12px;right:12px;z-index:2147483647;" +
        "background:#111827;color:#fff;padding:12px 14px;border-radius:10px;" +
        "font:14px system-ui;max-width:340px;box-shadow:0 8px 30px rgba(0,0,0,.35)";
      document.body.appendChild(el);
    }
    el.textContent = text;
    return el;
  }
  function copyPanel(el, fields) {
    const box = document.createElement("div");
    box.style.cssText = "margin-top:8px;display:grid;gap:6px";
    for (const [k, v] of Object.entries(fields)) {
      const b = document.createElement("button");
      b.type = "button"; b.textContent = "Copy " + k;
      b.style.cssText = "padding:6px 10px;border-radius:8px;border:0;cursor:pointer";
      b.addEventListener("click", () => navigator.clipboard.writeText(v));
      box.appendChild(b);
    }
    el.appendChild(box);
  }
  function fill(fields) {
    const inputs = [...document.querySelectorAll("input,select,textarea")]
      .filter(i => i.type !== "hidden" && i.offsetParent !== null);
    const labelOf = i => {
      const lab = i.id && document.querySelector(`label[for="${CSS.escape(i.id)}"]`);
      return [i.id, i.name, i.placeholder, i.getAttribute("aria-label"),
        lab && lab.textContent].filter(Boolean).join(" ");
    };
    // Prefer the unit-tested matcher: it never touches CAPTCHA,
    // password or submit controls.
    const descriptors = inputs.map(i => ({ id: i.id, name: i.name,
      label: labelOf(i), placeholder: i.placeholder || "", type: i.type || "" }));
    const packetFields = { ...fields };
    if (packetFields.caseNumber) packetFields.applicationId = packetFields.caseNumber;
    const plan = window.VeridictAutofill
      ? window.VeridictAutofill.planFill({ site: portal, fields: packetFields }, descriptors)
      : [];
    let filled = 0; const done = new Set();
    for (const step of plan) {
      const input = inputs[step.index];
      if (!input || input.value) continue;
      input.focus(); input.value = step.value;
      input.dispatchEvent(new Event("input", { bubbles: true }));
      input.dispatchEvent(new Event("change", { bubbles: true }));
      filled++; done.add(step.field);
    }
    const missed = {};
    for (const [k, v] of Object.entries(fields)) {
      const key = k === "caseNumber" ? "applicationId" : k;
      if (done.has(key)) continue;
      const rx = MATCH[k];
      const input = rx && inputs.find(i => rx.test(labelOf(i)) && !i.value &&
        !/captcha|password/i.test(labelOf(i) + " " + i.type));
      if (!input) { missed[k] = v; continue; }
      input.focus(); input.value = v;
      input.dispatchEvent(new Event("input", { bubbles: true }));
      input.dispatchEvent(new Event("change", { bubbles: true }));
      filled++;
    }
    return { filled, missed };
  }
  function highlightSubmit() {
    const cand = [...document.querySelectorAll("button,input[type=submit],a")]
      .find(b => /submit|continue|next|search|check/i.test(b.textContent || b.value || ""));
    const captcha = document.querySelector(
      "[class*=captcha i],[id*=captcha i],iframe[src*=captcha i],iframe[src*=recaptcha i]");
    const target = captcha || cand;
    if (target) {
      target.scrollIntoView({ behavior: "smooth", block: "center" });
      target.style.outline = "3px solid #f59e0b";
    }
  }
  // Minimal result parsers (status text + key dates only).
  function parseResult(text) {
    const t = String(text || "");
    if (portal === "cbp") {
      const f = {};
      const cls = t.match(/class of admission[:\s]*([A-Za-z0-9-]+)/i);
      const until = t.match(/admit until(?: date)?[:\s]*(\d{1,2}\/\d{1,2}\/\d{4}|\d{4}-\d{2}-\d{2})/i);
      const adm = t.match(/admission number[:\s]*(\d{6,})/i);
      if (cls) f.class = cls[1].toUpperCase();
      if (until) f.admitUntil = until[1];
      if (adm) f.admissionNo = adm[1];
      return f;
    }
    if (portal === "uscis") {
      const m = [...t.matchAll(/Case Was (?:Approved|Denied|Received|Rejected|Withdrawn|Reopened|Transferred)|Request for (?:Additional )?Evidence (?:Was Sent|Received)|Notice of Intent to Deny|Case Is Being Actively Reviewed|Card Was (?:Produced|Mailed|Delivered|Returned)|Interview Was Scheduled|Biometrics Appointment Was Scheduled/gi)];
      const last = m[m.length - 1];
      return last ? { uscisStatus: last[0].replace(/\s+/g, " ")
        .replace(/\b\w/g, c => c.toUpperCase()) } : {};
    }
    const m = [...t.matchAll(/\b(Administrative Processing|Issued|Refused|Ready|No Status)\b/gi)];
    const last = m[m.length - 1];
    return last ? { ceacStatus: last[1].replace(/\b\w/g, c => c.toUpperCase()) } : {};
  }
  chrome.runtime.sendMessage({ type: "VERIDICT-GET-PAYLOAD" }, resp => {
    const p = resp && resp.payload;
    if (!p || p.portal !== portal) return; // not a Veridict run: stay silent
    const { filled, missed } = fill(p.fields || {});
    if (filled) {
      banner("Veridict autofilled fields. Solve CAPTCHA and click Submit.");
      highlightSubmit();
    } else {
      const el = banner("Autofill skipped — field changed. Copy each value:");
      copyPanel(el, p.fields || {});
    }
    if (filled && Object.keys(missed).length)
      copyPanel(document.getElementById("veridict-companion-banner"), missed);
    // Watch for the result page after the human submits.
    let sent = false;
    const check = () => {
      if (sent) return;
      const extractedFields = parseResult(document.body.innerText);
      if (!Object.keys(extractedFields).length) return;
      sent = true; observer.disconnect();
      chrome.runtime.sendMessage({ type: "VERIDICT-RESULT", result: {
        marker: "VERIDICT-COMPANION-RESULT", runId: p.runId, portal,
        status: "VERIFIED", extractedFields,
        checkedAtUtc: new Date().toISOString() } },
        () => banner("Result sent back to Veridict. You can close this tab."));
    };
    const observer = new MutationObserver(() => setTimeout(check, 800));
    observer.observe(document.body, { childList: true, subtree: true });
  });
})();
