// Copyright (c) 2026 Aman Elugam. All rights reserved. Proprietary — see ../LICENSE.
// Veridict Gov Helper content script: runs ONLY on the three official
// government sites (see manifest). Injects one small panel. On the user's
// click it reads the Veridict autofill packet from the clipboard (or a
// pasted packet), fills matching form fields, highlights them, and stops.
// It never solves a CAPTCHA, never submits, never reads the result page,
// and sends nothing anywhere.
(function () {
  "use strict";
  if (window.__veridictHelper) return; window.__veridictHelper = true;
  var panel = document.createElement("div");
  panel.setAttribute("style", "position:fixed;right:14px;bottom:14px;z-index:2147483647;background:#10233f;color:#fff;" +
    "font:14px/1.45 system-ui,sans-serif;padding:12px 14px;border-radius:12px;max-width:300px;box-shadow:0 8px 30px rgba(0,0,0,.35)");
  panel.innerHTML = "<b>Veridict Helper</b><br><span id='vh-msg'>Copy the ⚡ Autofill packet in Veridict, then click below. " +
    "Fields fill themselves — you solve the CAPTCHA and submit.</span><br>" +
    "<button id='vh-fill' style='margin-top:8px;background:#0e9f8a;color:#fff;border:0;border-radius:8px;padding:8px 12px;cursor:pointer;font-weight:600'>⚡ Autofill from Veridict packet</button>" +
    "<details style='margin-top:8px'><summary style='cursor:pointer'>Clipboard blocked? Paste packet</summary>" +
    "<textarea id='vh-paste' rows='3' style='width:100%;margin-top:6px' placeholder='Paste packet here'></textarea></details>";
  document.documentElement.appendChild(panel);
  var msg = panel.querySelector("#vh-msg");
  function descriptors(els) {
    return els.map(function (el) {
      var label = "";
      if (el.id) { var l = document.querySelector("label[for='" + CSS.escape(el.id) + "']"); if (l) label = l.textContent; }
      if (!label && el.closest("label")) label = el.closest("label").textContent;
      return { id: el.id || "", name: el.name || "", label: label || el.getAttribute("aria-label") || "",
        placeholder: el.placeholder || "", value: el.value || "", type: (el.type || el.tagName).toLowerCase(), tag: el.tagName };
    });
  }
  function setValue(el, value, field) {
    if (el.type === "radio") { el.click(); el.style.outline = "3px solid #0e9f8a"; return true; }
    if (el.tagName === "SELECT") {
      var opts = Array.prototype.map.call(el.options, function (o) { return { text: o.textContent, value: o.value }; });
      var hit = window.VeridictAutofill.matchOption(opts, value);
      if (hit < 0) return false;
      el.value = el.options[hit].value;
    } else {
      var proto = el.tagName === "TEXTAREA" ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
      var setter = Object.getOwnPropertyDescriptor(proto, "value").set;
      setter.call(el, value);
    }
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
    el.style.outline = "3px solid #0e9f8a"; el.style.outlineOffset = "1px";
    // CBP Country of Citizenship is a typeahead ("India (IND)"): typed
    // text alone may not register, so click the matching suggestion.
    // Only a listbox option whose text scores as that country; never a
    // button, never submit.
    if (field === "country" && el.tagName === "INPUT") {
      setTimeout(function () {
        var opts = Array.prototype.slice.call(document.querySelectorAll("[role='listbox'] [role='option'], [role='option']"))
          .filter(function (o) { return o.offsetParent !== null && !panel.contains(o); });
        var hit = window.VeridictAutofill.matchOption(
          opts.map(function (o) { return { text: o.textContent, value: "" }; }), value);
        if (hit >= 0) opts[hit].click();
      }, 350);
    }
    return true;
  }
  function fillFrom(text) {
    var packet = window.VeridictAutofill.parsePacket(text);
    if (!packet) { msg.textContent = "No Veridict packet found. In Veridict, click ⚡ Autofill packet on this check first."; return; }
    var els = Array.prototype.slice.call(document.querySelectorAll("input, select, textarea"))
      .filter(function (el) { return !panel.contains(el) && el.offsetParent !== null; });
    var plan = window.VeridictAutofill.planFill(packet, descriptors(els));
    var done = 0;
    plan.forEach(function (p) { if (setValue(els[p.index], p.value, p.field)) done++; });
    msg.textContent = done
      ? "✓ " + done + " field(s) filled (outlined). Check them, then solve the CAPTCHA and submit yourself — the helper never does that part."
      : "Packet read, but no matching fields on this page yet. Open the form page (accept terms first if asked), then click again.";
  }
  panel.querySelector("#vh-fill").addEventListener("click", function () {
    var pasted = panel.querySelector("#vh-paste").value.trim();
    if (pasted) { fillFrom(pasted); return; }
    if (navigator.clipboard && navigator.clipboard.readText) {
      navigator.clipboard.readText().then(fillFrom).catch(function () {
        msg.textContent = "Clipboard blocked by the browser — open 'Paste packet' below and paste it there.";
      });
    } else msg.textContent = "Open 'Paste packet' below and paste the packet there.";
  });
})();
