// Copyright (c) 2026 Aman Elugam. All rights reserved. Proprietary — see ../LICENSE.
// Veridict Gov Helper — pure matching logic (no DOM, unit-tested).
// Fills form fields from a Veridict autofill packet. It NEVER touches
// CAPTCHA fields, passwords, or submit controls: the human solves the
// CAPTCHA and submits. That line is lawful and non-negotiable.
(function (root) {
  "use strict";
  var MARKER = "VERIDICT-AUTOFILL-V1";
  var SITES = { cbp: "i94.cbp.dhs.gov", uscis: "uscis.gov", ceac: "ceac.state.gov" };
  // Label/name/id patterns per semantic field, most specific first.
  var RULES = [
    ["surname5", /surname|last.?name/i],
    ["surname", /surname|last.?name|family.?name/i],
    ["givenName", /given|first.?name/i],
    ["dob", /date.?of.?birth|birth.?date|\bdob\b/i],
    ["receiptNumber", /receipt/i],
    ["applicationId", /application.?id|ds.?160|confirmation/i],
    // CBP asks Document Type (a select/radio: Passport, Border Crossing
    // Card, A-Number) next to Document Number. Type must claim its own
    // control first, or the passport number lands in the type dropdown
    // and the real number field is never filled.
    ["documentType", /document.?type|type.?of.?document|travel.?document/i],
    ["country", /country.?(of.?(citizenship|issuance))?|citizenship|nationality/i],
    ["passportNumber", /passport.?(number|no\b)?/i],
    ["documentNumber", /document.?(number|no\b)|passport/i],
    ["location", /location|consulate|embassy|post/i]
  ];
  function parsePacket(text) {
    var t = String(text || "").trim();
    var i = t.indexOf(MARKER);
    if (i < 0) return null;
    try {
      var obj = JSON.parse(t.slice(i + MARKER.length).trim());
      if (!obj || obj.marker !== MARKER || !SITES[obj.site] || !obj.fields) return null;
      var fields = {};
      for (var k in obj.fields) if (obj.fields[k]) fields[k] = String(obj.fields[k]);
      return Object.keys(fields).length ? { site: obj.site, fields: fields } : null;
    } catch (e) { return null; }
  }
  function isForbidden(d) {
    var hay = [d.id, d.name, d.label, d.placeholder, d.type].join(" ").toLowerCase();
    return /captcha|recaptcha|hcaptcha|security.?code|verification.?code|password|submit|one.?time|otp/.test(hay)
      || d.type === "password" || d.type === "submit" || d.type === "hidden" || d.type === "checkbox" || d.type === "radio" || d.type === "file";
  }
  // descriptors: [{id,name,label,placeholder,type,tag}] -> [{index,field,value}]
  function planFill(packet, descriptors) {
    if (!packet) return [];
    var used = {}, plan = [];
    RULES.forEach(function (rule) {
      var field = rule[0], re = rule[1];
      if (!packet.fields[field]) return;
      // surname5 and surname compete for the same input: surname5 wins on CEAC.
      if (field === "surname" && packet.fields.surname5) return;
      if (field === "documentNumber" && packet.fields.passportNumber) return;
      for (var i = 0; i < descriptors.length; i++) {
        if (used[i]) continue;
        var d = descriptors[i];
        var hay = [d.id, d.name, d.label, d.placeholder].join(" ");
        // Document Type as a radio group: the one radio whose own
        // label/value is the packet type (e.g. "Passport"). Every other
        // radio/checkbox stays forbidden.
        if (field === "documentType" && d.type === "radio") {
          var want = packet.fields[field].toLowerCase();
          if ((d.label || "").trim().toLowerCase() === want || (d.value || "").toLowerCase() === want) {
            used[i] = 1; plan.push({ index: i, field: field, value: packet.fields[field] }); break;
          }
          continue;
        }
        if (isForbidden(d)) continue;
        // A number field must never claim the Document Type control,
        // and the type must never claim the number input.
        if ((field === "documentNumber" || field === "passportNumber") && /document.?type|type.?of.?document/i.test(hay)) continue;
        if (field === "documentType" && /number|\bno\b/i.test(hay)) continue;
        if (re.test(hay)) { used[i] = 1; plan.push({ index: i, field: field, value: packet.fields[field] }); break; }
      }
    });
    return plan;
  }
  // Pick the right <option> for a value like "India (IND)" or "Passport".
  // Scored, never loose substring: "INDIA" must not hit "British Indian
  // Ocean Territory", and "IND" must not hit the first option with "ind".
  function matchOption(options, value) {
    var v = String(value || "").trim().toLowerCase();
    if (!v) return -1;
    var name = v.replace(/\s*\([a-z]{2,3}\)\s*$/, "");
    var codeM = v.match(/\(([a-z]{2,3})\)\s*$/), code = codeM ? codeM[1] : "";
    var best = -1, bestScore = 0;
    (options || []).forEach(function (o, i) {
      var text = String(o.text || "").trim().toLowerCase(), val = String(o.value || "").trim().toLowerCase();
      var oName = text.replace(/\s*\([a-z]{2,3}\)\s*$/, "");
      var oCodeM = text.match(/\(([a-z]{2,3})\)\s*$/), oCode = oCodeM ? oCodeM[1] : "";
      var score = 0;
      if (text === v || val === v) score = 100;
      else if (oName && oName === name) score = 95;
      else if (code && (oCode === code || val === code)) score = 85;
      else if (name && oName.indexOf(name) === 0) score = 80;
      else if (name && new RegExp("\\b" + name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "\\b").test(text)) score = 50;
      if (score > bestScore) { bestScore = score; best = i; }
    });
    return bestScore >= 50 ? best : -1;
  }
  root.VeridictAutofill = { MARKER: MARKER, SITES: SITES, parsePacket: parsePacket, isForbidden: isForbidden, planFill: planFill, matchOption: matchOption };
})(typeof globalThis !== "undefined" ? globalThis : this);
