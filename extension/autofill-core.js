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
    ["passportNumber", /passport/i],
    ["documentNumber", /document|passport/i],
    ["country", /country|citizenship|nationality/i],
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
        if (used[i] || isForbidden(descriptors[i])) continue;
        var d = descriptors[i];
        var hay = [d.id, d.name, d.label, d.placeholder].join(" ");
        if (re.test(hay)) { used[i] = 1; plan.push({ index: i, field: field, value: packet.fields[field] }); break; }
      }
    });
    return plan;
  }
  root.VeridictAutofill = { MARKER: MARKER, SITES: SITES, parsePacket: parsePacket, isForbidden: isForbidden, planFill: planFill };
})(typeof globalThis !== "undefined" ? globalThis : this);
