// Copyright (c) 2026 Aman Elugam. All rights reserved. Proprietary — see LICENSE.
// Veridict core v4.0.0 — document verification for one recruiter, before you rely on them.
// Trust nobody: assume a document may be fake or unauthorized until independent
// traces agree. A drop creates no consent and no attestation: the recruiter
// must explicitly tick that the documents were received for verification,
// and that tick is recorded on the packet/audit log.
// Pure functions. No network, no storage. Runs in the browser and in Node (tests).
//
// Verdict contract:
//   hold   — a material problem: edited-looking mismatch against fresh government
//            evidence, expired status, denied case, no recruiter attestation.
//   review — something is missing or unproven. Resolve it, then re-run.
//   ready  — recruiter attestation recorded, standard documents for the candidate's basis
//            present and consistent. Work-visa: fresh CBP I-94 matches, stay
//            covers assignment. Green Card / US citizen: work authorization
//            does not expire with the card or passport; see check() branches.
// File-format signals (editor traces, re-saves) are review, never hold: they are
// reasons to ask for the original, not proof of a fake.
(function (root) {
  "use strict";
  const VERSION = "4.3.3";
  const RULES_REVIEWED = "2026-12-31";

  const norm = s => (s || "").toString().toUpperCase().replace(/[^A-Z0-9]/g, "");
  const nameTokens = s => (s || "").toString().toUpperCase().replace(/[^A-Z ]/g, " ").split(/\s+/).filter(Boolean);
  function mask(v, keep = 4) {
    v = (v || "").toString();
    if (!v) return "—";
    if (v.length <= keep) return "•".repeat(v.length);
    return "•".repeat(Math.max(3, v.length - keep)) + v.slice(-keep);
  }
  // Strict calendar date. "2028-02-30" is invalid, not 1 March.
  function d(s) {
    if (!s || typeof s !== "string") return null;
    const m = s.match(/^(\d{4})-(\d{2})-(\d{2})$/);
    if (!m) return null;
    const dt = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3]));
    return (dt.getUTCFullYear() === +m[1] && dt.getUTCMonth() === +m[2] - 1 && dt.getUTCDate() === +m[3]) ? dt : null;
  }
  const days = (a, b) => Math.round((b - a) / 86400000);
  const isDS = s => norm(s) === "DS"; // F-1 "duration of status" admit-until

  // ---- Passport MRZ (ICAO 9303, TD3: two lines of 44) ----
  function checkDigit(str) {
    const w = [7, 3, 1]; let sum = 0;
    for (let i = 0; i < str.length; i++) {
      const c = str[i]; let v;
      if (c >= "0" && c <= "9") v = c.charCodeAt(0) - 48;
      else if (c >= "A" && c <= "Z") v = c.charCodeAt(0) - 55;
      else if (c === "<") v = 0;
      else return null;
      sum += v * w[i % 3];
    }
    return String(sum % 10);
  }
  function parseMRZ(text) {
    const out = { ok: false, fields: {}, checks: [], findings: [] };
    let lines = (text || "").toUpperCase().split(/\r?\n/).map(x => x.replace(/\s+/g, "")).filter(Boolean);
    if (lines.length === 1 && lines[0].length === 88) lines = [lines[0].slice(0, 44), lines[0].slice(44)];
    if (lines.length < 2 || lines[0].length !== 44 || lines[1].length !== 44) {
      out.findings.push({ sev: "review", area: "MRZ", msg: "MRZ is not two 44-character lines. Paste both lines from the passport photo page, exactly as printed." });
      return out;
    }
    const [l1, l2] = lines;
    const name = l1.slice(5).split("<<");
    out.fields = {
      type: l1.slice(0, 2).replace(/</g, ""), issuing: l1.slice(2, 5).replace(/</g, ""),
      surname: (name[0] || "").replace(/</g, " ").trim(), given: (name[1] || "").replace(/</g, " ").trim(),
      passportNo: l2.slice(0, 9).replace(/</g, ""), nationality: l2.slice(10, 13).replace(/</g, ""),
      dob: l2.slice(13, 19), sex: l2[20], expiry: l2.slice(21, 27),
      personalNo: l2.slice(28, 42).replace(/</g, "")
    };
    const tests = [
      ["passport number", l2.slice(0, 9), l2[9]],
      ["date of birth", l2.slice(13, 19), l2[19]],
      ["expiry", l2.slice(21, 27), l2[27]],
      ["composite", l2.slice(0, 10) + l2.slice(13, 20) + l2.slice(21, 43), l2[43]]
    ];
    // Personal-number field is optional: all filler with a filler (or 0) check
    // character is valid ICAO usage, not an edit.
    const personal = l2.slice(28, 42);
    if (!/^<+$/.test(personal)) tests.splice(3, 0, ["personal number", personal, l2[42]]);
    else out.checks.push({ label: "personal number (unused)", pass: l2[42] === "<" || l2[42] === "0" });
    for (const [label, data, given] of tests) {
      const pass = checkDigit(data) === given;
      out.checks.push({ label, pass });
      if (!pass) out.findings.push({ sev: "hold", area: "MRZ", msg: `MRZ check digit fails for ${label}. A retyped or edited MRZ often breaks this. Ask for a fresh scan of the photo page.` });
    }
    out.ok = out.checks.every(c => c.pass);
    if (out.ok) out.findings.push({ sev: "ok", area: "MRZ", msg: "All MRZ check digits pass. That proves internal consistency only, not that the passport is genuine." });
    return out;
  }


  // ---- Card MRZ (ICAO TD1: three lines of 30) — back of a Green Card
  // (Form I-551) and of a US passport card. Same check-digit idea as TD3.
  function parseCardMRZ(text) {
    const out = { ok: false, fields: {}, checks: [], findings: [] };
    let lines = (text || "").toUpperCase().split(/\r?\n/).map(x => x.replace(/\s+/g, "")).filter(Boolean);
    if (lines.length === 1 && lines[0].length === 90)
      lines = [lines[0].slice(0, 30), lines[0].slice(30, 60), lines[0].slice(60)];
    if (lines.length < 3 || lines.some(l => l.length !== 30)) {
      out.findings.push({ sev: "review", area: "Card MRZ", msg: "Card MRZ is not three 30-character lines. Paste all three lines from the back of the card, exactly as printed." });
      return out;
    }
    const [l1, l2, l3] = lines;
    const name = l3.split("<<");
    out.fields = {
      type: l1.slice(0, 2).replace(/</g, ""), issuing: l1.slice(2, 5).replace(/</g, ""),
      cardNo: l1.slice(5, 14).replace(/</g, ""), dob: l2.slice(0, 6), sex: l2[7],
      expiry: l2.slice(8, 14), nationality: l2.slice(15, 18).replace(/</g, ""),
      surname: (name[0] || "").replace(/</g, " ").trim(), given: (name[1] || "").replace(/</g, " ").trim()
    };
    const tests = [
      ["card number", l1.slice(5, 14), l1[14]],
      ["date of birth", l2.slice(0, 6), l2[6]],
      ["expiry", l2.slice(8, 14), l2[14]],
      ["composite", l1.slice(5, 30) + l2.slice(0, 7) + l2.slice(8, 15) + l2.slice(18, 29), l2[29]]
    ];
    for (const [label, data, given] of tests) {
      const pass = checkDigit(data) === given;
      out.checks.push({ label, pass });
      if (!pass) out.findings.push({ sev: "hold", area: "Card MRZ", msg: `Card MRZ check digit fails for ${label}. A retyped or edited card back often breaks this. Ask for a fresh scan of both sides.` });
    }
    out.ok = out.checks.every(c => c.pass);
    if (out.ok) out.findings.push({ sev: "ok", area: "Card MRZ", msg: "All card MRZ check digits pass. Internal consistency only, not proof the card is genuine." });
    return out;
  }
  const findCardMRZ = t => {
    const m = (t || "").toUpperCase().match(/[A-Z][A-Z<][A-Z<]{3}[A-Z0-9<]{25}\s*\n[0-9]{6}[0-9<][MF<][0-9]{6}[0-9<][A-Z<]{3}[A-Z0-9<]{11}\s*\n[A-Z<]{30}/);
    return m ? m[0].replace(/\s*\n\s*/g, "\n") : "";
  };

  // ---- Work-authorization basis ----
  // Most candidates here are one of three kinds, and the checks differ:
  // work visa (employer-specific, expires), Green Card (unrestricted; the
  // card expires, permanent-resident status does not — conditional residence
  // is the exception), US citizen (unrestricted; citizenship does not expire
  // with a passport). Forcing a Green Card holder through visa/I-94 logic
  // produces false reviews, so the basis is detected first.
  function authBasis(docs) {
    docs = docs || {};
    const explicit = norm(docs.basis || (docs.candidate || {}).basis || "");
    if (["GREENCARD", "LPR", "PERMANENTRESIDENT", "GC"].includes(explicit)) return "green-card";
    if (["USCITIZEN", "CITIZEN", "USC", "USCITEZEN"].includes(explicit)) return "us-citizen";
    if (["WORKVISA", "VISA", "EAD", "NONIMMIGRANT"].includes(explicit)) return "work-visa";
    const gc = docs.greenCard || {}, uc = docs.usCitizen || {}, p = docs.passport || {};
    // Strong evidence only. An A-number, a generic "Category:" or a card
    // expiry also appear on an EAD — treating them as Green Card proof
    // flipped EAD holders to permanent-resident basis and dropped the
    // CBP/USCIS government checks. Place of birth alone is not citizenship.
    if (uc.docType || uc.certificateNo || uc.naturalizationDate ||
        ["USA","US","UNITEDSTATES","UNITEDSTATESOFAMERICA"].includes(norm(p.issuing)) ||
        norm(p.nationality) === "USA" ||
        /P<USA/.test((p.mrz || "").toUpperCase())) return "us-citizen";
    const present = docs.presentTypes || docs.present || [];
    const immigrantCategory = /^(EB\d|E[123]\d|CR\d|CX\d|IR\d|F[1-4]\d|DV\d|AS\d|RE\d|C5[12]|T[1-5]|U[1-5]|VA\d|VI\d|AM\d|AR\d|SI\d|SQ\d|SD\d|SK\d)$/.test(norm(gc.category));
    if (present.includes("greenCard") || gc.residentSince || gc.mrz || gc.extensionReceipt ||
        gc.noExpiry || immigrantCategory) return "green-card";
    return "work-visa";
  }
  const isConditionalCategory = cat => /^(CR|CX|C5[12])/.test(norm(cat));
  const EAD_CATEGORIES = {
    A03: "refugee", A04: "paroled as refugee", A05: "asylee (granted asylum)",
    A07: "N-8/N-9 family member", A08: "citizen of Micronesia, Marshall Islands or Palau",
    A09: "K-3/K-4", A10: "withholding of removal granted", A12: "Temporary Protected Status granted",
    A17: "spouse of E nonimmigrant (E-1S/E-2S/E-3S)", A18: "spouse of L-1 (L-2/L-2S)",
    C03: "F-1 student (OPT)", C03A: "F-1 pre-completion OPT", C03B: "F-1 post-completion OPT",
    C03C: "F-1 STEM OPT", C08: "asylum application pending",
    C09: "adjustment of status pending (I-485)", C10: "cancellation of removal / NACARA",
    C14: "deferred action", C16: "creation of record (registry)", C19: "Temporary Protected Status",
    C20: "legalization (INA 245A)", C22: "legalization (INA 210)", C24: "LIFE Act",
    C25: "T-visa family", C26: "spouse of H-1B (H-4 EAD)", C31: "VAWA self-petitioner",
    C33: "DACA deferred action", C36: "spouse/child of CNMI investor"
  };
  // Employer names differ in punctuation and suffixes, not in substance.
  function employerMatch(a, b) {
    const stop = new Set(["INC", "LLC", "CORP", "CORPORATION", "COMPANY", "CO", "LTD", "THE", "AND"]);
    const tok = s => nameTokens(s).filter(x => !stop.has(x));
    const x = tok(a), y = tok(b);
    if (!x.length || !y.length) return null;
    return x.some(t => y.includes(t)) && y.some(t => x.includes(t));
  }
  function workAuthorization(docs, todayStr) {
    const basis = authBasis(docs);
    const gc = docs.greenCard || {}, e = docs.ead || {}, n = docs.i797 || {}, i = docs.i94 || {};
    if (basis === "us-citizen")
      return { basis, unrestricted: true, employerSpecific: false, expires: "",
        label: "US citizen — authorized to work for any employer; citizenship does not expire" };
    if (basis === "green-card") {
      const cond = isConditionalCategory(gc.category);
      return { basis, unrestricted: true, employerSpecific: false,
        expires: cond ? (gc.cardExpires || "") : "",
        label: cond
          ? "Conditional permanent resident — any employer, but conditions must be removed (I-751/I-829) before the card date"
          : "Lawful permanent resident — authorized to work for any employer; status does not expire with the card" };
    }
    if (e.validTo && ["C09", "C08", "A03", "A05", "A10", "A12", "C19", "C33"].includes(normalizeCategory(e.category)))
      return { basis, unrestricted: true, employerSpecific: false, expires: e.validTo,
        label: `EAD category ${normalizeCategory(e.category)} (${EAD_CATEGORIES[normalizeCategory(e.category)] || "see card"}) — any employer until the card date` };
    const cls = (docs.visa || {}).class || i.class || n.class || (docs.freshI94 || {}).class || "";
    if (!cls && !n.receipt && !e.category && !i.admitUntil)
      return { basis, unrestricted: false, employerSpecific: false, undetected: true, expires: "",
        label: "Work authorization not detected yet — no status class or approval was read from the documents" };
    return { basis, unrestricted: false, employerSpecific: true,
      expires: (docs.freshI94 || {}).admitUntil || i.admitUntil || n.validTo || e.validTo || "",
      label: "Employer-specific status — authorized only for the petitioner/employer on the approval, until the admit-until / petition date" };
  }
  // Government evidence is bound to the identifier it was checked for.
  // Editing the receipt/application ID after recording a status makes
  // that status stale: it must never count for the new identifier.
  function govBinding(docs) {
    docs = docs || {};
    const gov = docs.gov || {}, n = docs.i797 || {}, e = docs.ead || {}, v = docs.visa || {};
    const receipt = norm(n.receipt || e.receipt || "");
    const ds160 = norm((docs.ds160 || {}).applicationId || v.applicationId || "");
    const uscisBound = norm(gov.uscisReceipt || "");
    const ceacBound = norm(gov.ceacId || gov.ceacApplicationId || "");
    const uscisStale = !!(gov.uscisStatus && uscisBound && receipt && uscisBound !== receipt);
    const ceacStale = !!(gov.ceacStatus && ceacBound && ds160 && ceacBound !== ds160);
    return { receipt, ds160, uscisStale, ceacStale,
      uscisStatus: uscisStale ? "" : (gov.uscisStatus || ""),
      ceacStatus: ceacStale ? "" : (gov.ceacStatus || "") };
  }
  // Form I-9 guidance only. The employee chooses what to present: one List A,
  // or one List B plus one List C. An employer must not specify or demand a
  // particular document, and I-9 is completed after hire, never to pre-screen.
  function i9Guidance(docs, todayStr) {
    const today = d(todayStr) || new Date();
    const unexpired = s => { const dt = d(s); return dt && dt >= today; };
    const basis = authBasis(docs);
    const p = docs.passport || {}, gc = docs.greenCard || {}, uc = docs.usCitizen || {},
      e = docs.ead || {}, sid = docs.stateId || {}, ss = docs.socialSecurity || {};
    const listA = [], listB = [], listC = [];
    // A foreign passport mislabelled docType "passport" is not a US
    // passport: an explicit non-US issuing country disqualifies it.
    const usIssued = !p.issuing || ["USA","US","UNITEDSTATES","UNITEDSTATESOFAMERICA"].includes(norm(p.issuing));
    if (basis === "us-citizen" && usIssued && (uc.docType === "passport" || uc.docType === "passportCard" || norm(p.issuing) === "USA") &&
        unexpired(uc.expiry || p.expiry))
      listA.push(uc.docType === "passportCard" ? "US passport card" : "US passport");
    if (basis === "green-card" && (unexpired(gc.cardExpires) || gcExtensionEvidence(docs) || gc.noExpiry))
      listA.push("Permanent Resident Card (Form I-551)" + (gcExtensionEvidence(docs) ? " with extension receipt" : ""));
    // An EAD not yet in force is not List A today.
    if (unexpired(e.validTo) && !(d(e.validFrom) && d(e.validFrom) > today))
      listA.push("Employment Authorization Document (Form I-766)");
    // Foreign passport + I-94 is List A only when unexpired, stay current
    // (or D/S), and the class actually authorizes work for an employer —
    // a B-2/F-2/H-4 I-94 or an expired passport/stay proves none of that.
    const i94 = docs.i94 || {}, fr = docs.freshI94 || {};
    const stay = fr.admitUntil || i94.admitUntil || "";
    const workClass = ["H1B","H1B1","L1A","L1B","L2S","TN","O1","O1A","O1B","E3","E1","E2","J1","F1"]
      .includes(norm(fr.class || i94.class || (docs.i797 || {}).class || (docs.visa || {}).class || ""));
    if (basis === "work-visa" && p.number && unexpired(p.expiry) && workClass &&
        (stay === "D/S" || unexpired(stay)))
      listA.push("Foreign passport with I-94 showing work authorization for a specific employer");
    if (unexpired(sid.expiry) && !(d(sid.issueDate) && d(sid.issueDate) > today))
      listB.push("State driver's license / ID card");
    if (uc.docType === "birthCertificate" || uc.docType === "crba")
      listC.push(uc.docType === "crba" ? "Consular Report of Birth Abroad (FS-240)" : "Original/certified US birth certificate");
    if (ss.unrestricted && !/VALID FOR WORK ONLY|NOT VALID FOR EMPLOYMENT|WITH (?:DHS|INS) AUTHORIZATION/i.test(ss.legend || ""))
      listC.push("Social Security card without a work restriction");
    const hasFiles = (docs.presentTypes || []).length > 0 || (docs.classified || []).length > 0;
    return { listA, listB, listC, textOnly: !hasFiles,
      satisfied: (listA.length > 0 || (listB.length > 0 && listC.length > 0)),
      note: "Form I-9 is after hire: the employee chooses one List A document, or one List B plus one List C. " +
        "Do not specify or demand a particular document (not a Green Card, passport, birth certificate or naturalization certificate), " +
        "and do not use I-9/E-Verify to pre-screen." };
  }


  // ---- Connecting documents ----
  // The core set proves status; connecting documents prove the story around
  // it: petition (I-129) and LCA behind an H-1B approval, I-140/I-485/I-765/
  // I-131 in a Green Card process, I-539 for dependents, I-90/I-751/I-829
  // receipts behind a card, DS-160 behind a visa, I-20/SEVIS behind F-1,
  // SSN card (List C only when unrestricted), driver-license barcode,
  // resume/offer/paystub/W-2 employer history, CBP travel history.
  // Employer differences here are review, never hold: people change jobs,
  // staffing layers differ, an offer is for the future. Amounts and SSN
  // numbers are never extracted or stored.
  const CONNECTING = ["i129","lca","i140","i485","i765","i131","i539","i90","i751","i829",
    "ds160","i20","socialSecurity","offerLetter","paystub","w2","travelHistory"];
  const CONNECTING_LABELS = { i129: "I-129 petition", lca: "LCA (ETA Form 9035)",
    i140: "I-140 immigrant petition", i485: "I-485 adjustment application",
    i765: "I-765 EAD application/receipt", i131: "I-131 advance parole / travel document",
    i539: "I-539 extension/change of status", i90: "I-90 Green Card renewal receipt",
    i751: "I-751 removal-of-conditions receipt", i829: "I-829 investor removal-of-conditions receipt",
    ds160: "DS-160 confirmation", i20: "I-20 / SEVIS record",
    socialSecurity: "Social Security card", offerLetter: "Offer letter",
    paystub: "Paystub (redacted)", w2: "W-2 (redacted)", travelHistory: "CBP travel history" };
  const gcExtensionEvidence = docs => {
    const gc = (docs || {}).greenCard || {};
    return gc.extensionReceipt || ((docs || {}).i90 || {}).receipt ||
      ((docs || {}).i751 || {}).receipt || ((docs || {}).i829 || {}).receipt || "";
  };
  function connectingFindings(docs, today, basis, clsK) {
    const F = [], c = docs.candidate || {}, n = docs.i797 || {}, e = docs.ead || {},
      gc = docs.greenCard || {}, base = nameTokens(c.name);
    const get = k => docs[k] || {};
    const present = CONNECTING.filter(k => Object.values(get(k)).some(v => v !== "" && v != null && v !== false));
    for (const k of present) {
      const doc = get(k), label = CONNECTING_LABELS[k];
      if (doc.name && base.length) {
        const t = nameTokens(doc.name), overlap = t.filter(x => base.includes(x)).length;
        if (!overlap) F.push({ sev: "hold", area: label, msg: `! Name on ${label} is "${doc.name}", sharing no part with candidate name "${c.name}". Wrong person's document or an edit.` });
        else if (!(t.length === base.length && t.every(x => base.includes(x))))
          F.push({ sev: "review", area: label, msg: `Name on ${label} is "${doc.name}", candidate name is "${c.name}". Confirm middle name / spelling.` });
      }
      if (doc.receipt && !/^[A-Z]{3}\d{10}$/.test(norm(doc.receipt)))
        F.push({ sev: "review", area: label, msg: `Receipt number "${mask(doc.receipt)}" on ${label} is not the usual 3 letters + 10 digits. Re-read it.` });
      if (doc.validFrom && doc.validTo && d(doc.validFrom) && d(doc.validTo) && d(doc.validFrom) > d(doc.validTo))
        F.push({ sev: "hold", area: label, msg: `! ${label} valid-from ${doc.validFrom} is after valid-to ${doc.validTo}. Internally impossible.` });
    }
    // Employer story: petitioner / submitting employer against every
    // connecting employer mention. Differences are questions, not holds.
    const anchor = n.employer || c.submittingEmployer || "";
    const employers = [["I-129 petitioner", get("i129").employer], ["LCA employer", get("lca").employer],
      ["I-140 petitioner", get("i140").employer], ["resume employer", (docs.resume || {}).employer],
      ["offer-letter employer", get("offerLetter").employer], ["paystub employer", get("paystub").employer],
      ["W-2 employer", get("w2").employer]].filter(x => x[1]);
    for (const [where, emp] of employers) {
      if (anchor && employerMatch(emp, anchor))
        F.push({ sev: "ok", area: "Employer chain", msg: `${where} (${emp}) matches ${n.employer ? "the I-797 petitioner" : "the submitting employer"}.` });
      else if (anchor)
        F.push({ sev: "review", area: "Employer chain", msg: `${where} is ${emp}, which does not match ${n.employer ? "I-797 petitioner " + n.employer : "submitting employer " + anchor}. Job change, staffing layer, or future offer can explain this — confirm the timeline before submitting.` });
    }
    const lca = get("lca"), i129 = get("i129");
    if (lca.caseNumber && !/^[A-Z]-\d{3}-\d{5}-\d{6}$|^\d{15}$/.test(norm(lca.caseNumber).replace(/(\w)(\d{3})(\d{5})(\d{6})/, "$1-$2-$3-$4")))
      F.push({ sev: "review", area: "LCA", msg: `LCA case number "${mask(lca.caseNumber)}" does not look like a DOL case number (for example I-200-12345-123456). Re-read it.` });
    if (lca.validTo && (i129.validFrom || n.validFrom) && d(lca.validTo) && d(i129.validFrom || n.validFrom) &&
        d(lca.validTo) < d(i129.validFrom || n.validFrom))
      F.push({ sev: "review", area: "LCA", msg: `! LCA validity ends ${lca.validTo}, before the petition period starts ${i129.validFrom || n.validFrom}. Wrong LCA, or a date was edited.` });
    if (clsK === "H1B" && present.includes("i129") && !present.includes("lca"))
      F.push({ sev: "review", area: "LCA", msg: "I-129 is in the set but no certified LCA is. An H-1B petition rests on a certified LCA for the worksite and wage; ask for it." });
    const i140 = get("i140"), i485 = get("i485"), i765 = get("i765"), i131 = get("i131");
    if (i140.priorityDate && d(i140.priorityDate) && d(i140.priorityDate) > today)
      F.push({ sev: "review", area: "I-140", msg: `! I-140 priority date ${i140.priorityDate} is in the future. A date was edited or misread.` });
    if (i140.priorityDate && i485.receivedDate && d(i140.priorityDate) && d(i485.receivedDate) &&
        d(i485.receivedDate) < d(i140.priorityDate))
      F.push({ sev: "review", area: "I-485", msg: `I-485 received ${i485.receivedDate} is before the I-140 priority date ${i140.priorityDate}. Concurrent filing and cross-chargeability can explain some cases; verify both dates.` });
    if (present.includes("i485"))
      F.push({ sev: "review", area: "I-485", msg: "I-485 adjustment is in the set. A pending I-485 alone does not authorize work or travel: work needs the C09 EAD, travel needs advance parole (I-131) or a valid visa/status route. Confirm which the candidate holds." });
    if (normalizeCategory(e.category) === "C09" && !present.includes("i485"))
      F.push({ sev: "review", area: "I-485", msg: "EAD category is C09 (adjustment pending) but no I-485 receipt is in the set. Ask for the I-485 receipt notice tying the EAD to a pending case." });
    if (i765.category && e.category && normalizeCategory(i765.category) !== normalizeCategory(e.category))
      F.push({ sev: "review", area: "I-765", msg: `! I-765 category ${normalizeCategory(i765.category)} differs from EAD card category ${normalizeCategory(e.category)}. One was misread or belongs to another filing.` });
    if (present.includes("i765") && !e.validTo)
      F.push({ sev: "review", area: "I-765", msg: "I-765 receipt is in the set but no EAD card. A receipt is not work authorization; a renewal receipt auto-extends only some categories and only with the expired card in the same category. Verify before submitting." });
    if (i131.validTo && d(i131.validTo) && d(i131.validTo) < today)
      F.push({ sev: "review", area: "I-131", msg: `Advance parole / travel document expired ${i131.validTo}. Travel on an expired AP can abandon a pending I-485; the candidate needs immigration advice before travelling.` });
    const i539 = get("i539");
    if (present.includes("i539") && ["H4","L2","L2S","O3","TD","F2"].includes(classKey(i539.class || "")))
      F.push({ sev: "review", area: "I-539", msg: `I-539 is for dependent class ${i539.class}. Dependent status alone does not authorize work (H-4 needs C26 EAD; L-2S needs the I-94 to print L-2S).` });
    for (const k of ["i90","i751","i829"]) if (present.includes(k))
      F.push({ sev: "ok", area: CONNECTING_LABELS[k], msg: `${CONNECTING_LABELS[k]} in the set${get(k).receipt ? " (receipt " + mask(get(k).receipt) + ")" : ""}. Keep it with the card; check the extension period printed on the notice.` });
    const ds = get("ds160");
    if (ds.applicationId && !/^AA[0-9A-Z]{8}$/.test(norm(ds.applicationId)))
      F.push({ sev: "review", area: "DS-160", msg: `DS-160 application ID "${mask(ds.applicationId)}" does not look like the usual AA + 8 characters. Re-read the confirmation page.` });
    else if (present.includes("ds160"))
      F.push({ sev: "ok", area: "DS-160", msg: "DS-160 confirmation in the set. It proves a visa application was submitted, not that a visa was issued or that stay is valid." });
    const i20 = get("i20");
    if (present.includes("i20") && clsK && clsK !== "F1" && basis === "work-visa")
      F.push({ sev: "review", area: "I-20", msg: `I-20/SEVIS record is in the set but the detected class is ${clsK}, not F-1. Old student record, or wrong document — confirm the current status controls.` });
    if (i20.sevisId && !/^N\d{10}$/.test(norm(i20.sevisId)))
      F.push({ sev: "review", area: "I-20", msg: `SEVIS ID "${mask(i20.sevisId)}" does not look like N + 10 digits. Re-read the I-20.` });
    if (i20.programEnd && e.validTo && normalizeCategory(e.category).startsWith("C03") &&
        d(i20.programEnd) && d(e.validTo) && d(e.validTo) < d(i20.programEnd))
      F.push({ sev: "review", area: "I-20", msg: `OPT EAD ends ${e.validTo}, before the I-20 program end ${i20.programEnd}. Confirm OPT/STEM dates with the DSO record; the EAD date controls work.` });
    const ss = get("socialSecurity");
    if (present.includes("socialSecurity")) {
      if (/NOT VALID FOR EMPLOYMENT/i.test(ss.legend || ""))
        F.push({ sev: "hold", area: "Social Security card", msg: "! Social Security card legend reads NOT VALID FOR EMPLOYMENT. It is not a Form I-9 List C document and proves no work authorization." });
      else if (/VALID FOR WORK ONLY WITH DHS AUTHORIZATION/i.test(ss.legend || ""))
        F.push({ sev: "review", area: "Social Security card", msg: "Social Security card is restricted (VALID FOR WORK ONLY WITH DHS AUTHORIZATION). It is not a List C document by itself; the DHS authorization document (for example the EAD) is what matters." });
      else if (ss.unrestricted)
        F.push({ sev: "ok", area: "Social Security card", msg: "Unrestricted Social Security card recorded: Form I-9 List C after hire, employee's choice with a List B document. Never demand it before hire." });
      else
        F.push({ sev: "review", area: "Social Security card", msg: "Social Security card in the set but its legend was not read. Only an unrestricted card is List C; restricted legends change the answer." });
    }
    for (const k of ["paystub","w2"]) {
      const doc = get(k);
      if (!present.includes(k)) continue;
      if (doc.containsSsn)
        F.push({ sev: "review", area: CONNECTING_LABELS[k], msg: `${CONNECTING_LABELS[k]} appears to carry a Social Security number. Redact it before this file goes anywhere near a client packet; Veridict does not store the number or any wage amount.` });
      else
        F.push({ sev: "ok", area: CONNECTING_LABELS[k], msg: `${CONNECTING_LABELS[k]} checked for employer/name consistency only; amounts were not extracted.` });
    }
    const w2 = get("w2");
    if (w2.taxYear && (+w2.taxYear > today.getUTCFullYear() || +w2.taxYear < 1990))
      F.push({ sev: "review", area: "W-2", msg: `! W-2 tax year ${w2.taxYear} does not fit. A digit was edited or misread.` });
    const th = get("travelHistory"), i94 = docs.i94 || {}, fr = docs.freshI94 || {};
    if (present.includes("travelHistory")) {
      const latest = th.latestEntry || "";
      if (latest && d(latest) && d(latest) > today)
        F.push({ sev: "review", area: "Travel history", msg: `! Latest travel-history entry ${latest} is in the future. A date was edited or misread.` });
      else if (latest && (fr.admitUntil || i94.admitUntil) && d(latest) && d(fr.admitUntil || i94.admitUntil) &&
          d(latest) > d(fr.admitUntil || i94.admitUntil))
        F.push({ sev: "review", area: "Travel history", msg: `Travel history shows an entry ${latest} after the I-94 admit-until ${fr.admitUntil || i94.admitUntil}. A newer admission likely controls; retrieve the fresh CBP I-94 again.` });
      else
        F.push({ sev: "ok", area: "Travel history", msg: `CBP travel history in the set${th.entries ? " (" + th.entries + " dated entries read)" : ""}. It supports entry history; the most recent I-94 still controls stay.` });
    }
    return F;
  }

  // ---- File forensics: signals only, always review ----
  // Defensive model: a careful editor can clean metadata, recalculate MRZ
  // digits and flatten an image. So no single file signal proves a fake, and
  // none is a hold on its own. What catches edits is disagreement between
  // independent traces: Info dictionary vs XMP, font set vs document type,
  // barcode vs printed fields, submitted copy vs fresh government record.
  // Strong signals are prefixed "!" so the recruiter sees them first.
  const EDITORS = ["photoshop", "illustrator", "gimp", "canva", "snapseed", "picsart", "lightroom",
    "affinity", "pixelmator", "fotor", "befunky", "ilovepdf", "smallpdf", "sejda", "pdfescape",
    "foxit pdf editor", "nitro pdf", "pdf-xchange", "master pdf", "inkscape", "photopea"];
  const GOV_DOCS = ["passport", "visa", "i94", "freshI94", "i797", "ead", "stateId", "greenCard", "usCitizen", "passportCard", "citizenDoc"];

  function latin1(bytes, cap) {
    const parts = [], end = Math.min(bytes.length, cap || bytes.length);
    for (let i = 0; i < end; i += 65536)
      parts.push(String.fromCharCode.apply(null, bytes.subarray(i, Math.min(i + 65536, end))));
    return parts.join("");
  }
  const CRC_TABLE = (() => {
    const t = new Int32Array(256);
    for (let n = 0; n < 256; n++) { let c = n; for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1; t[n] = c; }
    return t;
  })();
  function crc32(bytes, start, end) {
    let c = -1;
    for (let i = start; i < end; i++) c = (c >>> 8) ^ CRC_TABLE[(c ^ bytes[i]) & 0xff];
    return (c ^ -1) >>> 0;
  }
  // PDF date "D:20261231120000+05'30'" and XMP "2026-12-31T12:00:00+05:30".
  function parseMetaDate(s) {
    if (!s) return null;
    let m = String(s).match(/D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?/);
    if (m) {
      const dt = new Date(Date.UTC(+m[1], (+m[2] || 1) - 1, +m[3] || 1, +m[4] || 0, +m[5] || 0, +m[6] || 0));
      return isNaN(dt) ? null : dt;
    }
    m = String(s).match(/(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2}))?)?/);
    if (m) {
      const dt = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4] || 0, +m[5] || 0, +m[6] || 0));
      return isNaN(dt) ? null : dt;
    }
    m = String(s).match(/(\d{4}):(\d{2}):(\d{2})[ ](\d{2}):(\d{2}):(\d{2})/); // EXIF
    if (m) return new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]));
    return null;
  }
  const metaDay = dt => dt ? dt.toISOString().slice(0, 10) : "";

  function inspectPdf(bytes, text, filename, docType, today, findings, meta) {
    const flag = (strong, msg) => findings.push({ sev: "review", area: "File",
      msg: `${filename}: ${strong ? "! " : ""}${msg}` });
    const grab = k => { const m = text.match(new RegExp("/" + k + "\\s*\\(([^)]{0,160})\\)")); return m ? m[1] : ""; };
    meta.producer = grab("Producer"); meta.creator = grab("Creator");
    meta.created = grab("CreationDate"); meta.modified = grab("ModDate");
    meta.version = (text.match(/^%PDF-(\d\.\d)/) || [])[1] || "";
    const prefix = text.indexOf("%PDF-");
    if (prefix > 0) flag(true, `${prefix} bytes of junk before the PDF header. A normal export starts at byte 0; ask for the original.`);
    // Incremental updates: each save appends a new xref + %%EOF and links back
    // with /Prev. Signing/merging does this too, so it is a question, not proof.
    let eofs = 0, lastEof = -1;
    for (let i = 0; i + 5 <= bytes.length; i++)
      if (bytes[i] === 37 && bytes[i+1] === 37 && bytes[i+2] === 69 && bytes[i+3] === 79 && bytes[i+4] === 70) { eofs++; lastEof = i; }
    meta.eofCount = eofs;
    meta.startxrefCount = (text.match(/startxref/g) || []).length;
    meta.prevCount = (text.match(/\/Prev\s+\d+/g) || []).length;
    if (eofs === 0) flag(true, "no %%EOF marker — the PDF is truncated or spliced, so what a viewer shows may not be the whole file. Ask for a fresh copy.");
    if (meta.startxrefCount === 0) flag(true, "no startxref table — the PDF structure is incomplete/truncated. Ask for a fresh copy.");
    if (eofs > 1) flag(eofs > 2, `saved ${eofs} times (incremental updates, ${meta.prevCount} /Prev link(s)). Common after an edit, also after signing or merging. Ask what changed, or ask for the first save.`);
    if (lastEof >= 0) {
      let trailing = 0;
      for (let i = lastEof + 5; i < bytes.length; i++) if (bytes[i] > 32) trailing++;
      if (trailing > 0) flag(true, `${trailing} non-whitespace bytes after the final %%EOF. Data appended after a PDF ends is not part of the document a viewer shows.`);
    }
    // Replaced objects: the same object number defined again is how an
    // incremental edit swaps a page, font or image without touching the rest.
    const objSeen = new Map(); let replaced = 0;
    for (const m of text.matchAll(/(?:^|[\r\n])(\d+)\s+(\d+)\s+obj\b/g)) {
      if (objSeen.has(m[1])) replaced++; else objSeen.set(m[1], m[2]);
    }
    meta.objects = objSeen.size; meta.replacedObjects = replaced;
    if (replaced > 0) flag(true, `${replaced} PDF object(s) defined more than once — content was replaced after the first save. Compare against a fresh/original copy.`);
    if (/\/Linearized\b/.test(text) && eofs > 1)
      flag(false, "linearized (web-optimised) but also re-saved; the re-save is the part to ask about.");
    // Dates: Info dictionary against itself, against today, against XMP.
    const created = parseMetaDate(meta.created), modified = parseMetaDate(meta.modified);
    if (created && modified && modified < created)
      flag(true, `PDF modified date ${metaDay(modified)} is before its creation date ${metaDay(created)}. One of them was rewritten.`);
    if (modified && today && modified.getTime() > today.getTime() + 86400000)
      flag(true, `PDF modified date ${metaDay(modified)} is in the future. The file clock or the metadata was tampered with.`);
    if (meta.created && meta.modified && meta.created !== meta.modified && eofs <= 1)
      flag(false, `PDF created ${meta.created} but modified ${meta.modified}. Ask what changed.`);
    const xmp = (text.match(/<x:xmpmeta[\s\S]*?<\/x:xmpmeta>/) || [""])[0];
    if (xmp) {
      const xtag = name => (xmp.match(new RegExp("<" + name + ">([^<]{1,160})</" + name + ">")) || [])[1] ||
        (xmp.match(new RegExp(name + "=\"([^\"]{1,160})\"")) || [])[1] || "";
      meta.xmpProducer = xtag("pdf:Producer"); meta.xmpCreator = xtag("xmp:CreatorTool");
      const xCreate = parseMetaDate(xtag("xmp:CreateDate")), xModify = parseMetaDate(xtag("xmp:ModifyDate"));
      const normTool = s => (s || "").toLowerCase().replace(/[^a-z0-9]/g, "");
      if (meta.producer && meta.xmpProducer && normTool(meta.producer) !== normTool(meta.xmpProducer))
        flag(true, `producer disagrees with itself: Info dictionary says "${meta.producer}", XMP says "${meta.xmpProducer}". Metadata was rewritten by a second tool.`);
      if (created && xCreate && Math.abs(created - xCreate) > 2 * 86400000)
        flag(true, `creation date disagrees: Info ${metaDay(created)} vs XMP ${metaDay(xCreate)}.`);
      if (modified && xModify && Math.abs(modified - xModify) > 2 * 86400000)
        flag(true, `modified date disagrees: Info ${metaDay(modified)} vs XMP ${metaDay(xModify)}.`);
      if (/xmpMM:History|photoshop:History|stEvt:action/.test(xmp))
        flag(true, "XMP edit history is embedded in the file. The document passed through an editor that recorded its steps.");
      if (/xmpMM:DerivedFrom|stRef:instanceID/.test(xmp))
        flag(false, "XMP says this file was derived from another document. Ask for that source file.");
    }
    // Fonts. A government printout uses one or two families. A pasted date
    // often brings its own font, its own subset, or no embedding at all.
    const fonts = [...new Set([...text.matchAll(/\/BaseFont\s*\/([A-Za-z0-9+\-,_]+)/g)].map(m => m[1]))];
    meta.fonts = fonts;
    const families = [...new Set(fonts.map(f => f.replace(/^[A-Z]{6}\+/, "").split(/[-,]/)[0].toLowerCase()))];
    meta.fontFamilies = families;
    const hasTextOps = /\([\x20-\x7E]{2,}\)\s*(Tj|TJ)\b/.test(text) || /\]\s*TJ\b/.test(text);
    meta.hasText = hasTextOps;
    if (GOV_DOCS.includes(docType) && families.length > 4)
      flag(true, `${families.length} font families (${families.slice(0, 6).join(", ")}) in a document that should use one or two. Mixed fonts are how pasted text shows up.`);
    const subset = fonts.filter(f => /^[A-Z]{6}\+/.test(f)), full = fonts.filter(f => !/^[A-Z]{6}\+/.test(f));
    const famOf = f => f.replace(/^[A-Z]{6}\+/, "").split(/[-,]/)[0].toLowerCase();
    if (subset.some(s => full.some(f => famOf(f) === famOf(s))))
      flag(true, "the same font family appears both subset-embedded and full — two different tools wrote text into this file.");
    const embedded = (text.match(/\/FontFile[23]?\b/g) || []).length;
    if (fonts.length && hasTextOps && embedded === 0)
      flag(false, `text uses ${fonts.length} font(s) but none is embedded, so the file renders with substituted fonts. Typical of a re-typed or assembled PDF; compare letter shapes with the original.`);
    if (/\/Differences\s*\[/.test(text) && !/\/ToUnicode\b/.test(text))
      flag(false, "custom character encoding without a ToUnicode map: extracted text may not match what is printed. Verify fields by eye, not by copy-paste.");
    // Overlay tricks: invisible text, white text, tiny text, layers, transparency.
    if (/\b3\s+Tr\b/.test(text)) flag(true, "invisible text rendering mode (3 Tr) present — text exists that a viewer does not show. Extracted fields may be planted.");
    if (/\b1\s+1\s+1\s+(rg|RG)\b/.test(text) && hasTextOps) flag(true, "white text colour set in a document with text. White-on-white text can hide or fake field values for copy-paste checks.");
    const tiny = [...text.matchAll(/\/[A-Za-z0-9]+\s+(\d+(?:\.\d+)?)\s+Tf/g)].map(m => +m[1]).filter(s => s > 0 && s < 3);
    if (tiny.length) flag(false, `text set at ${Math.min(...tiny)}pt — too small to read, used to hide content or match a layout.`);
    if (/\/OCProperties\b|\/OCGs\b/.test(text)) flag(true, "optional-content layers present. A layer can show one date on screen and print another; flatten and compare, or ask for the original.");
    const alpha = [...text.matchAll(/\/(?:CA|ca)\s+(0?\.\d+)\b/g)].map(m => +m[1]).filter(a => a > 0 && a < 1);
    if (alpha.length) flag(false, "semi-transparent content (alpha < 1). Overlays use transparency to blend a patch into a scan.");
    const annots = [...new Set([...text.matchAll(/\/Subtype\s*\/([A-Za-z]+)/g)].map(m => m[1]))]
      .filter(s => ["FreeText", "Stamp", "Caret", "Ink", "Highlight", "Square", "Circle", "Redact"].includes(s));
    if (annots.length) flag(true, `markup/overlay annotations (${annots.join(", ")}). Text or shapes were placed over the original page.`);
    if (/\/AcroForm\b/.test(text) && /\/FT\s*\/(Tx|Btn|Ch)\b/.test(text))
      flag(false, "fillable form fields present. Field values can differ from the printed page; check the field layer against the scan.");
    if (/\/JavaScript\b|\/JS\s*\(|\/OpenAction\b/.test(text))
      flag(true, "embedded JavaScript / auto-open action. A document copy should not run code; do not open it outside a sandbox, ask for a plain scan.");
    if (/\/EmbeddedFiles\b/.test(text)) flag(false, "files are embedded inside this PDF. Ask why, and check them separately.");
    if (/\/Encrypt\b/.test(text)) flag(false, "PDF is encrypted/permission-locked, so parts of it cannot be inspected here. Ask for an unlocked original.");
    // Page images: a small second image next to a full-page scan is a patch.
    const images = [];
    for (const m of text.matchAll(/\/Subtype\s*\/Image([\s\S]{0,400}?)(?:stream|endobj)/g)) {
      const d = m[1];
      const num = k => +(d.match(new RegExp("/" + k + "\\s+(\\d+)")) || [])[1] || 0;
      images.push({ w: num("Width"), h: num("Height"),
        filter: (d.match(/\/Filter\s*\/?([A-Za-z0-9]+)/) || [])[1] || "",
        color: (d.match(/\/ColorSpace\s*\/?([A-Za-z0-9]+)/) || [])[1] || "",
        bits: num("BitsPerComponent") });
    }
    meta.images = images;
    if (images.length > 1) {
      const areas = images.map(i => i.w * i.h).filter(Boolean).sort((a, b) => b - a);
      if (areas.length > 1 && areas[areas.length - 1] < areas[0] * 0.05 && areas[0] > 500000)
        flag(true, `${images.length} page images, the smallest under 5% of the largest. A small image pasted onto a full-page scan is a classic patch; zoom into every date and number.`);
      const filters = [...new Set(images.map(i => i.filter).filter(Boolean))];
      if (filters.length > 1)
        flag(false, `page images use mixed compression (${filters.join(", ")}). One part of the page came from a different source than the rest.`);
      const colors = [...new Set(images.map(i => i.color).filter(Boolean))];
      if (colors.length > 1)
        flag(false, `page images use mixed colour spaces (${colors.join(", ")}). One part of the page came from a different source.`);
    }
    if (["i94", "freshI94", "i797", "ead", "visa", "greenCard", "passportCard", "citizenDoc"].includes(docType) && /\/Image/.test(text) && !hasTextOps)
      flag(false, "image-only scan, so no fields were read automatically. Paste OCR text of this document in \"Verify extracted fields\" (or type the fields), verify against the scan, then re-run.");
    if (!findings.length)
      findings.push({ sev: "ok", area: "File", msg: `${filename}: no editor trace, single save, metadata and fonts consistent. That is absence of evidence, not proof of genuineness.` });
  }

  // JPEG structure: segments, quantization tables, EXIF/XMP agreement.
  function parseJpeg(bytes, offset) {
    const out = { tables: {}, tableDefs: 0, redefined: false, width: 0, height: 0,
      components: 0, sampling: [], comments: [], appText: "", exif: {}, trailing: 0, sof: "" };
    let i = offset + 2;
    const seenTables = {};
    while (i + 4 <= bytes.length) {
      if (bytes[i] !== 0xff) break;
      let marker = bytes[i + 1];
      while (marker === 0xff && i + 2 < bytes.length) { i++; marker = bytes[i + 1]; }
      if (marker === 0xd9) { // EOI
        let trailing = 0;
        for (let j = i + 2; j < bytes.length; j++) if (bytes[j] > 32) trailing++;
        out.trailing = trailing; out.end = i + 2; return out;
      }
      if (marker === 0xda) { // SOS: entropy data follows; scan for EOI
        for (let j = i + 2; j + 1 < bytes.length; j++) {
          if (bytes[j] === 0xff && bytes[j + 1] === 0xd9) {
            let trailing = 0;
            for (let k = j + 2; k < bytes.length; k++) if (bytes[k] > 32) trailing++;
            out.trailing = trailing; out.end = j + 2; return out;
          }
          if (bytes[j] === 0xff && bytes[j + 1] !== 0x00 && !(bytes[j + 1] >= 0xd0 && bytes[j + 1] <= 0xd7)) {
            // another marker inside scan data: restart parsing there
            i = j; break;
          }
          if (j === bytes.length - 2) return out;
        }
        continue;
      }
      const len = (bytes[i + 2] << 8) | bytes[i + 3];
      if (len < 2 || i + 2 + len > bytes.length + 2) break;
      const seg = bytes.subarray(i + 4, Math.min(i + 2 + len, bytes.length));
      if (marker === 0xdb) { // DQT
        let p = 0;
        while (p < seg.length) {
          const pq = seg[p] >> 4, tq = seg[p] & 15, n = pq ? 128 : 64;
          const vals = Array.from(seg.subarray(p + 1, p + 1 + n));
          out.tableDefs++;
          const key = vals.join(",");
          if (seenTables[tq] && seenTables[tq] !== key) out.redefined = true;
          seenTables[tq] = key; out.tables[tq] = vals;
          p += 1 + n;
        }
      } else if (marker >= 0xc0 && marker <= 0xcf && marker !== 0xc4 && marker !== 0xc8 && marker !== 0xcc) {
        out.sof = "SOF" + (marker - 0xc0);
        out.height = (seg[1] << 8) | seg[2]; out.width = (seg[3] << 8) | seg[4];
        out.components = seg[5];
        out.sampling = [];
        for (let c = 0; c < out.components && 6 + c * 3 + 1 < seg.length; c++)
          out.sampling.push(seg[7 + c * 3].toString(16));
      } else if (marker === 0xfe) {
        out.comments.push(latin1(seg, 200));
      } else if (marker >= 0xe0 && marker <= 0xef) {
        const txt = latin1(seg, 60000);
        out.appText += "\n" + txt;
        if (txt.startsWith("Exif\0\0")) out.exif = parseExif(seg.subarray(6));
      }
      i += 2 + len;
    }
    return out;
  }
  function parseExif(t) {
    const out = {};
    try {
      const le = t[0] === 0x49 && t[1] === 0x49;
      const u16 = o => le ? t[o] | (t[o + 1] << 8) : (t[o] << 8) | t[o + 1];
      const u32 = o => le ? (t[o] | (t[o+1] << 8) | (t[o+2] << 16) | (t[o+3] << 24)) >>> 0
                          : ((t[o] << 24) | (t[o+1] << 16) | (t[o+2] << 8) | t[o+3]) >>> 0;
      const sizes = { 1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8 };
      const readIfd = (off, tags) => {
        if (off + 2 > t.length) return 0;
        const count = u16(off); let next = 0;
        for (let k = 0; k < count; k++) {
          const e = off + 2 + k * 12;
          if (e + 12 > t.length) break;
          const tag = u16(e), type = u16(e + 2), n = u32(e + 4);
          const size = (sizes[type] || 1) * n;
          const valOff = size <= 4 ? e + 8 : u32(e + 8);
          if (tags[tag]) {
            if (type === 2) out[tags[tag]] = latin1(t.subarray(valOff, valOff + n), 120).replace(/\0.*$/, "").trim();
            else if (type === 3) out[tags[tag]] = u16(valOff);
            else if (type === 4) out[tags[tag]] = u32(valOff);
          }
          if (tag === 0x8769) out._exifIfd = u32(e + 8);
        }
        if (off + 2 + count * 12 + 4 <= t.length) next = u32(off + 2 + count * 12);
        return next;
      };
      const ifd0 = u32(4);
      const next = readIfd(ifd0, { 0x010f: "make", 0x0110: "model", 0x0131: "software", 0x0132: "modified" });
      if (out._exifIfd) readIfd(out._exifIfd, { 0x9003: "original", 0x9004: "digitized",
        0xa002: "pixelWidth", 0xa003: "pixelHeight" });
      if (next) { const thumb = {}; const keep = { ...out };
        readIfd(next, { 0x0201: "thumbOffset", 0x0202: "thumbLength" });
        out.hasThumbnail = !!(out.thumbOffset && out.thumbLength);
        Object.assign(out, keep, { hasThumbnail: out.hasThumbnail });
      }
    } catch { /* malformed EXIF is itself only a weak signal; caller notes it */ out.malformed = true; }
    delete out._exifIfd;
    return out;
  }
  function inspectJpeg(bytes, filename, docType, today, findings, meta) {
    const flag = (strong, msg) => findings.push({ sev: "review", area: "File",
      msg: `${filename}: ${strong ? "! " : ""}${msg}` });
    const j = parseJpeg(bytes, 0);
    meta.width = j.width; meta.height = j.height; meta.components = j.components;
    meta.quantTables = Object.keys(j.tables).length; meta.exif = j.exif;
    if (!j.end) flag(true, "no JPEG end-of-image marker — the image is truncated or spliced. Ask for a fresh copy.");
    if (!j.width || !j.height) flag(true, "no JPEG frame header (dimensions unreadable) — truncated or not a real photo. Ask for a fresh copy.");
    if (j.trailing > 0) flag(true, `${j.trailing} bytes after the JPEG end-of-image marker. Appended data is not part of the picture a viewer shows.`);
    if (j.redefined) flag(true, "JPEG quantization table redefined mid-file — the image was re-encoded in pieces, not saved once.");
    const tables = Object.values(j.tables);
    if (tables.length >= 2 && tables[0].join(",") === tables[1].join(","))
      flag(false, "luma and chroma quantization tables are identical, which camera/phone encoders do not produce; an editor re-saved this image.");
    if (tables.length && tables.every(t => t.every(v => v === 1)))
      flag(false, "JPEG quality is effectively 100 (all quantization values 1). Phones do not save documents this way; an editor exported it.");
    if (j.components === 4) flag(false, "4-component (CMYK/YCCK) JPEG. Print-shop colour in a candidate photo means it passed through design software.");
    if (j.comments.length) flag(false, `JPEG comment segment present: "${j.comments[0].slice(0, 80)}".`);
    const ex = j.exif || {};
    if (ex.software) flag(true, `EXIF Software tag: "${ex.software}". The image was written by that program, not straight from a camera.`);
    const orig = parseMetaDate(ex.original), mod = parseMetaDate(ex.modified);
    if (orig && mod && mod < orig) flag(true, `EXIF modified ${metaDay(mod)} before the photo was taken ${metaDay(orig)}. Dates were rewritten.`);
    if (mod && today && mod.getTime() > today.getTime() + 86400000)
      flag(true, `EXIF modified date ${metaDay(mod)} is in the future.`);
    if (ex.pixelWidth && j.width && (+ex.pixelWidth !== j.width || +ex.pixelHeight !== j.height))
      flag(true, `EXIF says ${ex.pixelWidth}x${ex.pixelHeight} but the image is ${j.width}x${j.height} — it was resized/cropped after capture and the EXIF was not updated, or was copied from another photo.`);
    if (ex.hasThumbnail) flag(false, "EXIF thumbnail embedded. If the thumbnail shows different dates/numbers than the main image, the main image was edited after capture — compare them.");
    const xmp = j.appText || "";
    if (/xmpMM:History|photoshop:History|stEvt:action/.test(xmp))
      flag(true, "XMP edit history embedded in the image. An editor recorded its steps in the file.");
    if (/xmpMM:DerivedFrom/.test(xmp)) flag(false, "XMP says this image was derived from another file. Ask for that source.");
    const xmpTool = (xmp.match(/xmp:CreatorTool="([^"]{1,80})"/) || [])[1];
    if (xmpTool && EDITORS.some(e => xmpTool.toLowerCase().includes(e)))
      flag(true, `XMP CreatorTool: "${xmpTool}".`);
    // No EXIF at all is normal after messenger/email forwarding: not flagged.
  }
  function inspectPng(bytes, filename, docType, today, findings, meta) {
    const flag = (strong, msg) => findings.push({ sev: "review", area: "File",
      msg: `${filename}: ${strong ? "! " : ""}${msg}` });
    let i = 8; const chunks = []; let badCrc = 0, trailing = 0, textChunks = {};
    while (i + 12 <= bytes.length) {
      const len = ((bytes[i] << 24) | (bytes[i+1] << 16) | (bytes[i+2] << 8) | bytes[i+3]) >>> 0;
      const type = latin1(bytes.subarray(i + 4, i + 8));
      if (i + 12 + len > bytes.length) { flag(true, `PNG chunk ${type} claims ${len} bytes past end of file — truncated or spliced.`); break; }
      const stored = ((bytes[i+8+len] << 24) | (bytes[i+9+len] << 16) | (bytes[i+10+len] << 8) | bytes[i+11+len]) >>> 0;
      if (crc32(bytes, i + 4, i + 8 + len) !== stored) badCrc++;
      chunks.push(type);
      if (type === "IHDR" && len >= 13) {
        meta.width = ((bytes[i+8] << 24) | (bytes[i+9] << 16) | (bytes[i+10] << 8) | bytes[i+11]) >>> 0;
        meta.height = ((bytes[i+12] << 24) | (bytes[i+13] << 16) | (bytes[i+14] << 8) | bytes[i+15]) >>> 0;
        meta.bitDepth = bytes[i+16]; meta.colorType = bytes[i+17];
      }
      if (type === "tEXt" || type === "iTXt") {
        const txt = latin1(bytes.subarray(i + 8, i + 8 + Math.min(len, 2000)));
        const z = txt.indexOf("\0");
        if (z > 0) textChunks[txt.slice(0, z)] = txt.slice(z + 1).replace(/\0/g, " ").trim();
      }
      if (type === "tIME" && len >= 7) {
        const y = (bytes[i+8] << 8) | bytes[i+9];
        meta.pngTime = `${y}-${String(bytes[i+10]).padStart(2, "0")}-${String(bytes[i+11]).padStart(2, "0")}`;
        const dt = parseMetaDate(meta.pngTime);
        if (dt && today && dt.getTime() > today.getTime() + 86400000)
          flag(true, `PNG modification time ${meta.pngTime} is in the future.`);
      }
      i += 12 + len;
      if (type === "IEND") {
        for (let j = i; j < bytes.length; j++) if (bytes[j] > 32) trailing++;
        break;
      }
    }
    meta.chunks = chunks; meta.textChunks = textChunks;
    if (!chunks.includes("IHDR")) flag(true, "no PNG IHDR header — truncated or not a real PNG. Ask for a fresh copy.");
    if (!chunks.includes("IEND")) flag(true, "no PNG IEND marker — the image is truncated or spliced. Ask for a fresh copy.");
    if (badCrc) flag(true, `${badCrc} PNG chunk(s) fail CRC — bytes were changed after the file was written, or it is corrupt. Ask for a fresh copy.`);
    if (trailing) flag(true, `${trailing} bytes after PNG IEND. Appended data is not part of the picture.`);
    if (chunks.filter(c => c === "IHDR").length > 1) flag(true, "more than one PNG IHDR header — two images spliced into one file.");
    if (chunks.includes("acTL")) flag(false, "animated PNG (APNG). A document copy should be a still image; check every frame.");
    for (const [k, v] of Object.entries(textChunks)) {
      if (/software|creator|tool/i.test(k)) flag(true, `PNG ${k}: "${String(v).slice(0, 80)}".`);
      else if (/creation|modify|date/i.test(k)) {
        const dt = parseMetaDate(v);
        if (dt && today && dt.getTime() > today.getTime() + 86400000)
          flag(true, `PNG ${k} ${metaDay(dt)} is in the future.`);
      }
    }
    if (chunks.includes("eXIf")) flag(false, "PNG carries EXIF. Compare its dates/software with the picture; a mismatch means re-save.");
  }

  // Pixel-level checks on decoded RGBA. Conservative thresholds: text and
  // photo regions vary naturally, so these flag clusters, not single cells.
  function analyzeImagePixels(data, width, height, filename) {
    const findings = [], meta = { width, height };
    const name = filename || "image";
    if (!data || width < 64 || height < 64 || data.length < width * height * 4)
      return { meta, findings };
    const gray = new Float32Array(width * height);
    for (let p = 0, q = 0; p < gray.length; p++, q += 4)
      gray[p] = 0.299 * data[q] + 0.587 * data[q + 1] + 0.114 * data[q + 2];
    // Clone-stamp / copy-move: identical textured 16x16 blocks far apart.
    const B = 16, seen = new Map(); let cloneBlocks = 0;
    for (let y = 0; y + B <= height; y += B) for (let x = 0; x + B <= width; x += B) {
      let mean = 0;
      for (let yy = 0; yy < B; yy++) for (let xx = 0; xx < B; xx++) mean += gray[(y + yy) * width + x + xx];
      mean /= B * B;
      let varSum = 0; const cells = [];
      for (let cy = 0; cy < 4; cy++) for (let cx = 0; cx < 4; cx++) {
        let s = 0;
        for (let yy = 0; yy < 4; yy++) for (let xx = 0; xx < 4; xx++) {
          const v = gray[(y + cy * 4 + yy) * width + x + cx * 4 + xx];
          s += v; varSum += (v - mean) * (v - mean);
        }
        cells.push(Math.round(s / 16 / 8));
      }
      if (varSum / (B * B) < 120) continue; // flat background repeats legitimately
      const key = cells.join(",");
      const prev = seen.get(key);
      if (prev && Math.abs(prev[0] - x) + Math.abs(prev[1] - y) > 64) cloneBlocks++;
      else if (!prev) seen.set(key, [x, y]);
    }
    meta.cloneBlocks = cloneBlocks;
    if (cloneBlocks >= 3)
      findings.push({ sev: "review", area: "Image", msg: `${name}: ! ${cloneBlocks} textured blocks repeat exactly elsewhere in the image — copy-move/clone-stamp pattern. Zoom into repeated areas around dates and numbers.` });
    // Noise / sharpness inconsistency across an 8x8 grid.
    const gx = 8, gy = 8, noise = [], sharp = [];
    for (let cy = 0; cy < gy; cy++) for (let cx = 0; cx < gx; cx++) {
      const x0 = Math.floor(cx * width / gx), x1 = Math.floor((cx + 1) * width / gx);
      const y0 = Math.floor(cy * height / gy), y1 = Math.floor((cy + 1) * height / gy);
      let lap = 0, grad = 0, n = 0;
      for (let y = Math.max(1, y0); y < Math.min(height - 1, y1); y += 2)
        for (let x = Math.max(1, x0); x < Math.min(width - 1, x1); x += 2) {
          const c = gray[y * width + x];
          lap += Math.abs(4 * c - gray[y * width + x - 1] - gray[y * width + x + 1] -
            gray[(y - 1) * width + x] - gray[(y + 1) * width + x]);
          grad += Math.abs(c - gray[y * width + x - 1]) + Math.abs(c - gray[(y - 1) * width + x]);
          n++;
        }
      noise.push(n ? lap / n : 0); sharp.push(n ? grad / n : 0);
    }
    const median = a => [...a].sort((x, y) => x - y)[Math.floor(a.length / 2)] || 0;
    const medNoise = median(noise), medSharp = median(sharp);
    meta.medianNoise = Math.round(medNoise * 10) / 10;
    const noisyCells = noise.filter(v => medNoise > 1 && v > medNoise * 3 && v > 6).length;
    const quietCells = noise.filter(v => medNoise > 4 && v < medNoise * 0.25).length;
    meta.noisyCells = noisyCells; meta.quietCells = quietCells;
    if (noisyCells >= 3)
      findings.push({ sev: "review", area: "Image", msg: `${name}: ! ${noisyCells} region(s) have over 3x the image's median noise. A pasted patch keeps its source noise; check those regions against dates/numbers.` });
    if (quietCells >= 3)
      findings.push({ sev: "review", area: "Image", msg: `${name}: ! ${quietCells} region(s) are far smoother than the rest — blur/heal/smudge pattern, or a clean digital patch on a noisy scan.` });
    const sharpOut = sharp.filter(v => medSharp > 2 && v > medSharp * 3.5).length;
    if (sharpOut >= 3)
      findings.push({ sev: "review", area: "Image", msg: `${name}: ${sharpOut} region(s) are much sharper than the rest. Crisp digital text pasted onto a soft scan looks like this.` });
    // JPEG block grid: recompression after a crop shifts the 8px grid.
    const boundary = new Array(8).fill(0), counts = new Array(8).fill(0);
    for (let y = 0; y < height; y += 3) for (let x = 1; x < width; x++) {
      boundary[x % 8] += Math.abs(gray[y * width + x] - gray[y * width + x - 1]);
      counts[x % 8]++;
    }
    const scores = boundary.map((v, i) => counts[i] ? v / counts[i] : 0);
    const best = scores.indexOf(Math.max(...scores));
    const rest = scores.filter((_, i) => i !== best);
    const ratio = Math.max(...scores) / (rest.reduce((a, b) => a + b, 0) / rest.length || 1);
    meta.jpegGridOffset = best; meta.jpegGridRatio = Math.round(ratio * 100) / 100;
    if (best !== 0 && ratio > 1.18)
      findings.push({ sev: "review", area: "Image", msg: `${name}: JPEG block grid is offset by ${best}px — the image was cropped or pasted and re-saved after its first JPEG compression. Ask for the uncropped original.` });
    else if (best === 0 && ratio > 1.35)
      findings.push({ sev: "review", area: "Image", msg: `${name}: strong JPEG block boundaries — heavy recompression. Fine detail (seals, microprint, digit edges) may already be destroyed; ask for the original.` });
    // Resampling periodicity in column residuals.
    const colRes = new Float32Array(width);
    for (let x = 1; x < width - 1; x++) {
      let s = 0;
      for (let y = 0; y < height; y += 4) s += Math.abs(2 * gray[y * width + x] - gray[y * width + x - 1] - gray[y * width + x + 1]);
      colRes[x] = s;
    }
    const meanRes = colRes.reduce((a, b) => a + b, 0) / width;
    let energy = 0; for (const v of colRes) energy += (v - meanRes) * (v - meanRes);
    let peak = 0, peakLag = 0;
    if (energy > 0) for (let lag = 2; lag <= 16 && lag < width / 4; lag++) {
      let s = 0;
      for (let x = 0; x + lag < width; x++) s += (colRes[x] - meanRes) * (colRes[x + lag] - meanRes);
      const r = s / energy;
      if (r > peak) { peak = r; peakLag = lag; }
    }
    meta.resamplePeak = Math.round(peak * 100) / 100; meta.resampleLag = peakLag;
    if (peak > 0.45)
      findings.push({ sev: "review", area: "Image", msg: `${name}: periodic resampling pattern (lag ${peakLag}px) — the image was scaled after capture. Scaling alone is innocent; scaling plus any other flag means ask for the original size.` });
    return { meta, findings };
  }

  function inspectBytes(bytes, filename, docType, opts) {
    opts = opts || {};
    const findings = [];
    const meta = { filename: filename || "", size: bytes.length };
    const today = d(opts.today) || new Date();
    const head = Array.from(bytes.slice(0, 12)).map(b => b.toString(16).padStart(2, "0")).join("");
    const text = latin1(bytes, 8000000);
    // "Photoshop 3.0" + 8BIM is a generic JPEG IRB segment written by phone
    // scanners and screenshot tools. It is not evidence of editing.
    const low = text.toLowerCase().replace(/photoshop 3\.0/g, "");
    const isPdf = text.slice(0, 1024).includes("%PDF-"), isJpeg = head.startsWith("ffd8"),
      isPng = head.startsWith("89504e47"), isGif = text.startsWith("GIF8"),
      isWebp = text.startsWith("RIFF") && text.slice(8, 12) === "WEBP",
      isTiff = head.startsWith("49492a00") || head.startsWith("4d4d002a");
    meta.kind = isPdf ? "PDF" : isJpeg ? "JPEG" : isPng ? "PNG" : isGif ? "GIF" :
      isWebp ? "WebP" : isTiff ? "TIFF" : "other";
    for (const e of EDITORS)
      if (low.includes(e))
        findings.push({ sev: "review", area: "File", msg: `${filename}: ! editor trace "${e}" in the file data. Merging or compressing also leaves this, so ask for the original file before deciding.` });
    if (isPdf) inspectPdf(bytes, text, filename, docType, today, findings, meta);
    else if (isJpeg) inspectJpeg(bytes, filename, docType, today, findings, meta);
    else if (isPng) inspectPng(bytes, filename, docType, today, findings, meta);
    else if (isGif) findings.push({ sev: "review", area: "File", msg: `${filename}: GIF image. Document copies should be PDF/JPG/PNG; GIF palette reduction destroys seal and digit detail.` });
    else if (isWebp) {
      const riffSize = (bytes[4] | (bytes[5] << 8) | (bytes[6] << 16) | (bytes[7] << 24)) >>> 0;
      const wflag = msg => findings.push({ sev: "review", area: "File", msg: `${filename}: ! ${msg}` });
      if (riffSize + 8 > bytes.length) wflag("WebP RIFF header claims more bytes than the file holds — truncated. Ask for a fresh copy.");
      else if (riffSize + 8 < bytes.length) wflag(`${bytes.length - riffSize - 8} bytes after the WebP RIFF chunk. Appended data is not part of the picture.`);
      if (!/^VP8[ LX]/.test(text.slice(12, 16))) wflag("WebP has no VP8/VP8L/VP8X image chunk — not a real photo. Ask for a fresh copy.");
      if (/EXIF|XMP /.test(text.slice(0, 200000)))
        findings.push({ sev: "review", area: "File", msg: `${filename}: WebP with EXIF/XMP metadata. Compare its software/dates with the picture.` });
    } else if (isTiff) {
      if (/photoshop|gimp|affinity/i.test(low))
        findings.push({ sev: "review", area: "File", msg: `${filename}: TIFF written by an editor (see editor trace). Ask for the scanner original.` });
    } else if (!/\.(txt|md|csv|json)$/i.test(filename || "")) {
      findings.push({ sev: "review", area: "File", msg: `${filename}: unrecognized file type. Ask for a PDF or a clear photo.` });
    }
    return { meta, findings };
  }

  // ---- Dates typed or pasted by a human ----
  // US documents write MM/DD/YYYY. A first part over 12 must be DD/MM.
  function parseDate(s) {
    if (!s) return "";
    s = String(s).trim();
    if (/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}/.test(s)) return canonicalDate(s);
    if (/^d\s*\/\s*s$/i.test(s)) return "D/S";
    let cm = s.match(/\b(\d{1,2})(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)(\d{4})\b/i);
    if (cm) { const mo = "janfebmaraprmayjunjulaugsepoctnovdec".indexOf(cm[2].toLowerCase()) / 3 + 1;
      const iso = `${cm[3]}-${String(mo).padStart(2, "0")}-${cm[1].padStart(2, "0")}`; return d(iso) ? iso : ""; }
    let m = s.match(/(\d{4})[-\/.](\d{1,2})[-\/.](\d{1,2})/);
    if (m) { const iso = `${m[1]}-${m[2].padStart(2,"0")}-${m[3].padStart(2,"0")}`; return d(iso) ? iso : ""; }
    m = s.match(/(\d{1,2})[\/\-.](\d{1,2})[\/\-.](\d{4})/);
    if (m) {
      let a = +m[1], b = +m[2];
      if (a > 12 && b <= 12) [a, b] = [b, a];
      const iso = `${m[3]}-${String(a).padStart(2, "0")}-${String(b).padStart(2, "0")}`;
      return d(iso) ? iso : "";
    }
    m = s.match(/(\d{4})[\s\-](Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*[\s\-,]+(\d{1,2})/i);
    if (m) {
      const mo = "janfebmaraprmayjunjulaugsepoctnovdec".indexOf(m[2].slice(0, 3).toLowerCase()) / 3 + 1;
      const iso = `${m[1]}-${String(mo).padStart(2, "0")}-${m[3].padStart(2, "0")}`;
      return d(iso) ? iso : "";
    }
    m = s.match(/(\d{1,2})[\s\-](Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*[\s\-,]+(\d{4})/i);
    if (m) {
      const mo = "janfebmaraprmayjunjulaugsepoctnovdec".indexOf(m[2].slice(0, 3).toLowerCase()) / 3 + 1;
      const iso = `${m[3]}-${String(mo).padStart(2, "0")}-${m[1].padStart(2, "0")}`;
      return d(iso) ? iso : "";
    }
    m = s.match(/(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+(\d{1,2}),?\s+(\d{4})/i);
    if (m) {
      const mo = "janfebmaraprmayjunjulaugsepoctnovdec".indexOf(m[1].slice(0, 3).toLowerCase()) / 3 + 1;
      const iso = `${m[3]}-${String(mo).padStart(2, "0")}-${m[2].padStart(2, "0")}`;
      return d(iso) ? iso : "";
    }
    // Two-digit years only with a month name (unambiguous order):
    // 30-Sep-28 / Sep 30, 28. Pivot 70: 70-99 = 19xx, 00-69 = 20xx.
    const yy = y => (+y >= 70 ? 1900 + +y : 2000 + +y);
    m = s.match(/(\d{1,2})[\s\-](Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*[\s\-,]+(\d{2})\b/i);
    if (m) {
      const mo = "janfebmaraprmayjunjulaugsepoctnovdec".indexOf(m[2].slice(0, 3).toLowerCase()) / 3 + 1;
      const iso = `${yy(m[3])}-${String(mo).padStart(2, "0")}-${m[1].padStart(2, "0")}`;
      return d(iso) ? iso : "";
    }
    m = s.match(/(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+(\d{1,2}),?\s+(\d{2})\b/i);
    if (m) {
      const mo = "janfebmaraprmayjunjulaugsepoctnovdec".indexOf(m[1].slice(0, 3).toLowerCase()) / 3 + 1;
      const iso = `${yy(m[3])}-${String(mo).padStart(2, "0")}-${m[2].padStart(2, "0")}`;
      return d(iso) ? iso : "";
    }
    return "";
  }

  const classKey = c => {
    const k = norm(c);
    if (k === "OPT" || k === "STEMOPT" || k === "F1") return "F1";
    return k;
  };
  // Latest status controls: fresh CBP > submitted I-94 > I-797 > visa foil.
    // The visa is the oldest document; preferring it masked a later B2/F-2
    // I-94 (no work authorization) behind an old H-1B foil.
    const detectedClass = docs =>
    (docs.freshI94 || {}).class || (docs.i94 || {}).class || (docs.i797 || {}).class || (docs.visa || {}).class || "";

  // ---- Barcode payloads (AAMVA PDF417 on state IDs, MRZ, labelled text) ----
  // The barcode is a second printing of the same fields. An editor who changes
  // the visible date usually forgets the barcode, so disagreement is a hold.
  function normalizeCategory(s) {
    const m = String(s || "").toUpperCase().replace(/[()\s]/g, "").match(/^([A-Z])(\d{1,2})([A-Z])?/);
    if (!m) return "";
    return m[1] + m[2].padStart(2, "0") + (m[3] || "");
  }
  function parseBarcode(text) {
    const t = text || "", out = { fields: {}, findings: [] };
    const tags = {};
    for (const m of t.matchAll(/(?:^|[\r\n])(DCS|DAC|DAD|DBB|DBA|DBD|DAQ|DBC|DAY|DAU|DAG|DAI|DAJ|DAK|DCF|DCG|DDE|DDF|DDG|DDA|DDB)([^\r\n]*)/g))
      tags[m[1]] = m[2].trim();
    const aamvaDate = s => {
      if (!/^\d{8}$/.test(s || "")) return "";
      const canada = /CAN/i.test(tags.DCG || "");
      const iso = canada ? `${s.slice(0,4)}-${s.slice(4,6)}-${s.slice(6,8)}`
                         : `${s.slice(4,8)}-${s.slice(0,2)}-${s.slice(2,4)}`;
      return d(iso) ? iso : "";
    };
    if (Object.keys(tags).length >= 3) {
      out.kind = "AAMVA";
      out.fields = {
        surname: tags.DCS || "", given: [tags.DAC, tags.DAD].filter(Boolean).join(" "),
        name: [tags.DAC, tags.DAD, tags.DCS].filter(Boolean).join(" "),
        dob: aamvaDate(tags.DBB), expiry: aamvaDate(tags.DBA), issueDate: aamvaDate(tags.DBD),
        number: (tags.DAQ || "").replace(/\s+/g, ""), sex: tags.DBC || "",
        state: tags.DAJ || "", country: tags.DCG || "", documentDiscriminator: tags.DCF || ""
      };
      if (tags.DBB && !out.fields.dob)
        out.findings.push({ sev: "review", area: "Barcode", msg: "! Barcode date of birth is not a real calendar date. Re-scan the barcode." });
      if (tags.DBA && !out.fields.expiry)
        out.findings.push({ sev: "review", area: "Barcode", msg: "! Barcode expiry is not a real calendar date. Re-scan the barcode." });
      if (out.fields.issueDate && out.fields.expiry && out.fields.issueDate > out.fields.expiry)
        out.findings.push({ sev: "hold", area: "Barcode", msg: "! Barcode issue date is after its expiry date. The barcode payload is internally impossible." });
      return out;
    }
    const mrz = t.toUpperCase().match(/P<[A-Z<]{42}\s*\n[A-Z0-9<]{44}/);
    if (mrz) {
      const m = parseMRZ(mrz[0]);
      out.kind = "MRZ";
      out.fields = { name: (m.fields.given + " " + m.fields.surname).trim(),
        number: m.fields.passportNo, dob: "", expiry: "" };
      out.findings.push(...m.findings);
      return out;
    }
    const grab = re => { const m = t.match(re); return m ? m[1].trim() : ""; };
    out.fields = {
      name: grab(/(?:name|surname,? given names?)\s*[:\-]\s*([A-Za-z][A-Za-z .,'-]{2,60})/i),
      number: (grab(/passport\s*(?:no\.?|number|#)\s*[:\-]?\s*([A-Z0-9]{6,12})/i) || "").toUpperCase(),
      receipt: (grab(/\b([A-Z]{3}\d{10})\b/) || "").toUpperCase(),
      admissionNo: grab(/admission\s*(?:no\.?|number|#)\s*[:\-]?\s*(\d{11})/i),
      class: (grab(/(?:class|visa class)\s*[:\-]?\s*(H-?1B|H-?4|L-?1[AB]?|L-?2S?|TN|TD|O-?[13][AB]?|E-?3|STEM OPT|OPT|F-?[12]|B-?[12])/i) || "").toUpperCase(),
      category: normalizeCategory(grab(/category\s*[:\-]?\s*(\(?[A-Z]\)?\s*\(?\d{1,2}\)?(?:\s*\([A-Z]\)|[A-Z](?![A-Za-z]))?)/i)),
      dob: parseDate(grab(/(?:dob|date of birth)\s*[:\-]?\s*([0-9\/\-]{8,12})/i)),
      expiry: parseDate(grab(/(?:expiry|expires|expiration date|valid to)\s*[:\-]?\s*([0-9\/\-]{8,12})/i))
    };
    if (Object.values(out.fields).some(Boolean)) out.kind = "labelled";
    return out;
  }

  function compareField(F, area, label, a, b, sev = "hold") {
    if (!a || !b) return;
    // Names print surname-first on CBP/visa/MRZ: same tokens in any order
    // is the same name, never a government mismatch. A subset (middle
    // name/initial on one side) is review; no shared token is hold.
    if (/^Name\b/.test(label)) {
      const x = nameTokens(a), y = nameTokens(b);
      const overlap = x.filter(t => y.includes(t)).length;
      if (x.length && x.length === y.length && overlap === x.length)
        F.push({ sev: "ok", area, msg: `${label} matches.` });
      else if (overlap >= 2 || (overlap === 1 && Math.min(x.length, y.length) === 1))
        F.push({ sev: "review", area, msg: `${label} differs in middle name/order: "${a}" vs "${b}". Confirm it is the same person.` });
      else F.push({ sev, area, msg: `${label} differs: "${a}" vs "${b}".` });
      return;
    }
    if (norm(a) !== norm(b)) F.push({ sev, area, msg: `${label} differs: "${a}" vs "${b}".` });
    else F.push({ sev: "ok", area, msg: `${label} matches.` });
  }

  // docs: {consent, candidate{name,dob,assignmentEnd}, passport{name,dob,number,expiry,mrz},
  //  visa{name,class,expiry,passportNo}, i94{name,class,admitUntil,passportNo,admissionNo},
  //  freshI94{class,admitUntil,passportNo,admissionNo,retrievedOn},
  //  i797{name,class,validFrom,validTo,receipt}, ead{name,category,validFrom,validTo,cardNo},
  //  resume{name}, gov{uscisStatus,ceacStatus}, fileFindings[]}

  // ---- Accuracy layer: barcode structure, visa MRZ, template labels,
  // tamper aggregation, timeline logic. Each is a second, independent
  // printing/sequence an editor must also fake consistently. ----
  const TEMPLATES = {
    passport: ["passport", "surname", "given names", "date of birth", "date of expiry", "nationality"],
    visa: ["visa", "surname", "given names", "passport number", "expiration date", "visa type", "entries"],
    i94: ["admission", "class of admission", "admit until", "document number", "country of citizenship"],
    i797: ["notice of action", "receipt number", "notice date", "beneficiary", "petitioner"],
    ead: ["employment authorization", "card expires", "category", "uscis"],
    stateId: ["identification card|driver license|driver licence", "date of birth|dob", "expires|exp", "issued|iss"],
    greenCard: ["permanent resident", "card expires", "resident since", "category", "uscis"],
    i20: ["sevis", "program start", "program end", "school"],
    lca: ["labor condition", "case number", "wage", "employer"],
    resume: ["experience", "education", "skills"]
  };
  function templateScore(type, text) {
    const labels = TEMPLATES[type]; const t = (text || "").toLowerCase();
    if (!labels || t.length < 80) return null;
    const hit = labels.filter(l => new RegExp(l).test(t));
    return { type, present: hit.length, total: labels.length,
      missing: labels.filter(l => !hit.includes(l)).map(l => l.split("|")[0]),
      score: Math.round(100 * hit.length / labels.length) };
  }
  function parseVisaMRZ(text) {
    const lines = (text || "").toUpperCase().split(/\n/).map(s => s.replace(/\s/g, ""))
      .filter(s => /^V[A-Z<]/.test(s) || /^[A-Z0-9<]{36,44}$/.test(s));
    const l1 = lines.find(s => /^V[A-Z<]/.test(s) && (s.length === 44 || s.length === 36));
    if (!l1) return null;
    const l2 = lines.find(s => s !== l1 && s.length === l1.length);
    const out = { ok: false, fields: {}, findings: [] };
    if (!l2) { out.findings.push({ sev: "review", area: "Visa MRZ", msg: "Visa MRZ first line found but second line missing/unreadable. Re-scan the foil bottom." }); return out; }
    out.fields = { issuing: l1.slice(2, 5).replace(/</g, ""), passportNo: l2.slice(0, 9).replace(/</g, ""),
      nationality: l2.slice(10, 13).replace(/</g, ""), dobYYMMDD: l2.slice(13, 19), sex: l2[20],
      expiryYYMMDD: l2.slice(21, 27) };
    const tests = [["passport number", l2.slice(0, 9), l2[9]], ["date of birth", l2.slice(13, 19), l2[19]],
      ["expiry", l2.slice(21, 27), l2[27]]];
    out.ok = true;
    for (const [label, data, given] of tests)
      if (checkDigit(data) !== given) { out.ok = false;
        out.findings.push({ sev: "hold", area: "Visa MRZ", msg: `Visa MRZ check digit fails for ${label}. A retyped or edited foil often breaks this.` }); }
    if (out.ok) out.findings.push({ sev: "ok", area: "Visa MRZ", msg: "Visa MRZ check digits pass. Internal consistency only, not proof of issuance." });
    return out;
  }
  function accuracyChecks(docs, today) {
    const F = [], c = docs.candidate || {}, p = docs.passport || {}, v = docs.visa || {},
      i = docs.i94 || {}, fr = docs.freshI94 || {}, n = docs.i797 || {}, e = docs.ead || {},
      sid = docs.stateId || {}, gc = docs.greenCard || {};
    const add = (sev, area, msg) => F.push({ sev, area, msg });
    // Barcode structure (AAMVA): header, truncation flags, discriminator.
    const bcText = docs.barcodeText || sid.barcodeText || "";
    if (bcText) {
      const bc = parseBarcode(bcText);
      if (bc.kind === "AAMVA") {
        if (!/@\s*\n?\s*ANSI\s*\d{6}/.test(bcText) && !/ANSI\s*\d{6}/.test(bcText))
          add("review", "Barcode accuracy", "AAMVA barcode payload has no ANSI issuer header. A genuine state-ID PDF417 starts @ ANSI + issuer number; re-scan the back.");
        for (const [tag, label] of [["DDE", "family name"], ["DDF", "first name"], ["DDG", "middle name"]]) {
          const m = bcText.match(new RegExp("(?:^|[\\r\\n])" + tag + "([^\\r\\n]*)"));
          if (m && /^T/i.test(m[1].trim()))
            add("review", "Barcode accuracy", `Barcode ${label} is flagged truncated (${tag}=T). Compare the printed name letter by letter; truncation can hide a name difference.`);
        }
        const disc = bc.fields.documentDiscriminator || "";
        if (disc && bc.fields.issueDate) {
          const ymd = bc.fields.issueDate.replace(/-/g, ""), mdy = ymd.slice(4) + ymd.slice(2, 4);
          if (!disc.includes(ymd) && !disc.includes(mdy) && !disc.includes(ymd.slice(2)))
            add("review", "Barcode accuracy", "Document discriminator does not embed the barcode issue date, as most states print it. Confirm issue date against the card front.");
        }
        if (bc.fields.sex && !/^[12MF]$/i.test(bc.fields.sex))
          add("review", "Barcode accuracy", `Barcode sex code "${bc.fields.sex}" is not a valid AAMVA code (1/2/M/F). Re-scan the barcode.`);
        if (bc.fields.state && !/^[A-Z]{2}$/.test(bc.fields.state))
          add("review", "Barcode accuracy", "Barcode issuing-state code is malformed. Re-scan the barcode.");
      }
    }
    // Visa MRZ vs printed foil.
    const vmrz = parseVisaMRZ(v.mrz || docs.visaMrz || "");
    if (vmrz) { F.push(...vmrz.findings);
      if (vmrz.fields.passportNo && (v.passportNo || p.number) &&
          norm(vmrz.fields.passportNo) !== norm(v.passportNo || p.number))
        add("hold", "Visa MRZ", `Visa MRZ passport number ${mask(vmrz.fields.passportNo)} differs from printed ${mask(v.passportNo || p.number)}. Foil and MRZ disagree.`);
    }
    // Template labels from classified intake text.
    for (const x of docs.classified || []) {
      if (x.template && x.textChars >= 200 && x.template.score < 50)
        add("review", "Template accuracy", `${x.filename}: only ${x.template.present}/${x.template.total} expected ${x.label} template labels read (missing: ${x.template.missing.join(", ")}). Wrong document type, heavy crop, or a non-standard template — compare layout against a genuine ${x.label}.`);
      else if (x.template && x.textChars >= 200 && x.template.score >= 80)
        add("ok", "Template accuracy", `${x.filename}: ${x.template.present}/${x.template.total} expected ${x.label} template labels present.`);
    }
    // Tamper aggregation: several weak file/image signals together matter.
    const weak = (docs.fileFindings || []).filter(f => f.sev === "review" &&
      /editor|incremental|re-?saved|replaced|clone|noise|sharpness|resampl|metadata|font|invisible|layer|annotation/i.test(f.msg));
    if (weak.length >= 3)
      add("review", "Tamper accuracy", `${weak.length} independent tamper signals in these documents (${weak.slice(0, 3).map(f => f.area).join(", ")}…). One signal is common after scanning; several together need the first-save originals before verification can complete.`);
    // Timeline logic across documents.
    const T = (label, s) => ({ label, dt: d(s), s });
    const seq = [T("passport issue", p.issueDate), T("visa issue", v.issueDate),
      T("I-797 received", n.receivedDate), T("I-797 notice", n.noticeDate),
      T("I-797 valid from", n.validFrom), T("entry", i.entryDate || fr.entryDate),
      T("EAD valid from", e.validFrom), T("state ID issue", sid.issueDate)].filter(x => x.dt);
    const before = (a, b, msg) => { const x = seq.find(s => s.label === a), y = seq.find(s => s.label === b);
      if (x && y && x.dt > y.dt) add("review", "Timeline accuracy", msg(x, y)); };
    before("passport issue", "visa issue", (x, y) => `Visa issued ${y.s} before the passport in the documents was issued ${x.s}. Renewed passport can explain it — ask for the old passport/visa transfer evidence.`);
    before("I-797 received", "I-797 notice", (x, y) => `I-797 notice date ${y.s} is before its received date ${x.s}. Impossible sequence.`);
    before("visa issue", "entry", (x, y) => `Entry ${y.s} predates visa issue ${x.s} for this foil. Confirm this entry was on an earlier visa.`);
    if (sid.issueDate && d(sid.issueDate) && i.entryDate && d(i.entryDate) && d(sid.issueDate) < d(i.entryDate) &&
        !gc.residentSince)
      add("review", "Timeline accuracy", `State ID issued ${sid.issueDate}, before the latest entry ${i.entryDate} in the documents. Earlier stay can explain it — confirm the candidate's US timeline.`);
    if (e.validFrom && e.validTo && d(e.validFrom) && d(e.validTo) &&
        days(d(e.validFrom), d(e.validTo)) > 5 * 366)
      add("review", "Timeline accuracy", `EAD validity ${e.validFrom} to ${e.validTo} is over 5 years, longer than standard EAD periods. Verify category and dates on the card.`);
    if (n.validFrom && n.validTo && d(n.validFrom) && d(n.validTo) &&
        days(d(n.validFrom), d(n.validTo)) > 3 * 366 + 10 && /H-?1B|L-?1/i.test(n.class || ""))
      add("review", "Timeline accuracy", `Petition validity ${n.validFrom} to ${n.validTo} exceeds the standard 3-year H-1B/L-1 period plus grace. Verify against the approval notice.`);
    const dob = d(c.dob || p.dob || sid.dob);
    if (dob) for (const x of seq)
      if (x.dt < dob) add("hold", "Timeline accuracy", `${x.label} date ${x.s} is before the candidate's date of birth. Impossible — edited or wrong document.`);
    return { findings: F, template: (docs.classified || []).map(x => x.template).filter(Boolean),
      tamperSignals: weak.length, visaMrz: vmrz ? { ok: vmrz.ok, fields: { ...vmrz.fields, passportNo: mask(vmrz.fields.passportNo) } } : null };
  }

  function check(docs, todayStr) {
    const F = [...(docs.fileFindings || [])];
    const today = d(todayStr) || new Date();
    const c = docs.candidate || {}, p = docs.passport || {}, v = docs.visa || {}, i = docs.i94 || {},
      fr = docs.freshI94 || {}, n = docs.i797 || {}, e = docs.ead || {}, gov = docs.gov || {},
      sid = docs.stateId || {}, gc = docs.greenCard || {}, uc = docs.usCitizen || {};
    const cls = detectedClass(docs), clsK = classKey(cls);
    const basis = authBasis(docs);
    const isGC = basis === "green-card", isCitizen = basis === "us-citizen";
    const workAuth = workAuthorization(docs, todayStr);

    // Explicit attestation only: supplying documents is not consent and
    // never ticks the box. The recruiter attests they received the documents
    // for this submission. `consent` is kept as a legacy alias.
    if (!(docs.recruiterAttested ?? docs.consent))
      F.push({ sev: "hold", area: "Attestation", msg: "Recruiter attestation is not recorded. The recruiter must explicitly tick that these documents were received for verification — a drop never ticks it." });

    // Completeness: ready must mean the standard set for this basis is present.
    const missing = (label, hint) => F.push({ sev: "review", area: "Missing", msg: `${label} ${hint}` });
    if (!c.name) missing("Candidate name", "is not recorded.");
    if (isGC) {
      if (!gc.name) missing("Green Card front", "not read yet. Check both sides of the card.");
      if (!gc.aNumber) missing("USCIS / A-number", "not read from the Green Card front.");
      if (!gc.category) missing("Green Card category", "not read from the card front.");
      if (!gc.residentSince) missing("Resident-since date", "not read from the card front.");
      if (!gc.cardExpires && !gc.noExpiry) missing("Card expiry", "not read from the card front (older cards may have no expiry — record that instead).");
      if (!gc.mrz) missing("Green Card back", "not in the set. The back MRZ is the second printing of name, date of birth and expiry; ask for both sides.");
      if (!gc.dob && !c.dob) missing("Date of birth", "not read yet.");
    } else if (isCitizen) {
      const docType = uc.docType || (norm(p.issuing) === "USA" ? "passport" : "");
      if (!docType) missing("Citizenship document", "not identified. US passport / passport card, certified birth certificate, CRBA, or naturalization certificate.");
      if ((docType === "passport" || docType === "passportCard") && !(uc.number || p.number))
        missing("US passport number", "not read yet.");
      if ((docType === "passport" || docType === "passportCard") && !(uc.expiry || p.expiry))
        missing("US passport expiry", "not read yet.");
      if (docType === "naturalization" && !uc.certificateNo)
        missing("Naturalization certificate number", "not read yet.");
      if (docType === "birthCertificate" && !uc.placeOfBirth)
        missing("Place of birth", "not read from the birth certificate.");
      if (!uc.dob && !p.dob && !c.dob) missing("Date of birth", "not read yet.");
    } else {
      if (!c.assignmentEnd) missing("Assignment end date", "is not set, so stay coverage cannot be judged.");
      else if (!d(c.assignmentEnd)) missing("Assignment end date", `"${c.assignmentEnd}" is not a real calendar date.`);
      if (!p.number) missing("Passport number", "not read yet. Check the bio page.");
      // Candidates often send the number without the copy. A number alone
      // verifies nothing: no name spelling, DOB, expiry or edit check.
      if (p.number && (p.numberOnly || (!p.expiry && !p.name && !p.mrz)))
        F.push({ sev: "review", area: "Passport", msg: `Passport number ${mask(p.number)} was supplied without the passport copy. That cannot verify name, date of birth, expiry or edits, so this stays review until the bio page (or fresh CBP + USCIS evidence) is seen.` });
      if (!p.expiry) missing("Passport expiry", "not read yet.");
      if (!p.name) missing("Passport name", "not read yet. Ready requires the name printed on the passport, not only the candidate name.");
      if (!c.dob && !p.dob && !p.mrz) missing("Date of birth", "not read from the passport or candidate details. Ready requires a birth date that can be cross-checked.");
      if (v.class && !v.name) missing("Visa name", "not read yet.");
      if (i.admitUntil && !i.name) missing("I-94 name", "not read yet.");
      if (["H1B", "L1", "L1A", "L1B", "O1", "O1A", "O1B"].includes(clsK) && n.validTo && !n.name)
        missing("I-797 beneficiary name", "not read yet.");
      if (d(c.assignmentEnd) && d(c.assignmentEnd) < today)
        F.push({ sev: "review", area: "Assignment", msg: `Assignment end ${c.assignmentEnd} is in the past. Record the actual assignment end date before judging stay coverage.` });
      if (!cls) missing("Status class", "not detected on any document.");
      if (clsK && clsK !== "TN" && !v.class) missing("Visa foil", "not in the set. Ask for the visa page.");
      if (!i.admitUntil) missing("Submitted I-94 admit-until", "not read yet.");
      if (["H1B", "L1", "L1A", "L1B", "O1", "O1A", "O1B"].includes(clsK) && !n.validTo)
        missing("I-797 approval notice", "is required for this class and not in the set.");
      if (clsK === "F1" && !e.validTo)
        missing("EAD card", "is required for OPT/STEM work and not in the set.");
      if (clsK === "H4" && !e.validTo)
        missing("H-4 EAD card", "is required before an H-4 candidate can work.");
      if (clsK === "O3")
        F.push({ sev: "hold", area: "Status class", msg: "! O-3 dependents cannot work in the US. This class does not authorize work." });
    }
    F.push({ sev: workAuth.undetected ? "review" : "ok", area: "Work authorization", msg: workAuth.label + "." });

    // Names: same tokens in any order is the same name (surname-first is normal
    // on visas and MRZ). A subset is a middle-name question. No overlap is hold.
    const names = [["passport", p.name], ["visa", v.name], ["I-94", i.name], ["I-797", n.name], ["EAD", e.name],
      ["state ID", sid.name], ["Green Card", gc.name], ["citizenship document", uc.name]]
      .filter(x => x[1]);
    const base = nameTokens(c.name);
    for (const [doc, nm] of names) {
      const t = nameTokens(nm);
      if (!base.length || !t.length) continue;
      const same = t.length === base.length && t.every(x => base.includes(x));
      if (same) continue;
      const overlap = t.filter(x => base.includes(x)).length;
      F.push({
        sev: overlap ? "review" : "hold", area: "Name",
        msg: overlap
          ? `Name on ${doc} is "${nm}", candidate name is "${c.name}". Confirm middle name / spelling order with the candidate.`
          : `Name on ${doc} is "${nm}", which shares no part with candidate name "${c.name}". Verification failed.`
      });
    }
    if (names.length > 1 && base.length && names.every(x => {
      const t = nameTokens(x[1]);
      return t.length === base.length && t.every(y => base.includes(y));
    })) F.push({ sev: "ok", area: "Name", msg: ((docs.presentTypes || []).length || (docs.classified || []).length ? "Name is consistent on every document supplied." : "Name is consistent across the text fields entered — document copies are still needed; text alone is not supplied documents.") });

    compareField(F, "Identity", "Date of birth (candidate vs passport)", c.dob, p.dob);
    compareField(F, "Identity", "Date of birth (candidate vs Green Card)", c.dob, gc.dob);
    compareField(F, "Identity", "Date of birth (Green Card vs state ID)", gc.dob, sid.dob);
    compareField(F, "Identity", "Date of birth (candidate vs citizenship document)", c.dob, uc.dob);
    compareField(F, "Identity", "Date of birth (citizenship document vs state ID)", uc.dob, sid.dob);
    compareField(F, "Identity", "Date of birth (passport vs state ID)", p.dob, sid.dob);
    compareField(F, "Identity", "Date of birth (candidate vs state ID)", c.dob, sid.dob);
    const sidExp = d(sid.expiry);
    if (sidExp && sidExp < today)
      F.push({ sev: "review", area: "State ID", msg: `State ID expired ${sid.expiry}. Identity evidence only; ask for a current ID.` });
    else if (sid.name && sidExp)
      F.push({ sev: "ok", area: "State ID", msg: `State ID in the set, valid to ${sid.expiry}. Supports identity; it does not prove status.` });
    const petitioner = n.employer || v.employer || "";
    const submitting = c.submittingEmployer || docs.submittingEmployer || "";
    if (!isGC && !isCitizen && petitioner && submitting) {
      if (employerMatch(petitioner, submitting))
        F.push({ sev: "ok", area: "Petitioner", msg: `I-797 petitioner ${petitioner} matches the submitting employer ${submitting}.` });
      else
        F.push({ sev: "review", area: "Petitioner", msg: `! I-797 petitioner is ${petitioner}, submitting employer is ${submitting}. ${cls || "This class"} authorizes work only for that petitioner; the submitting employer must file its own petition (transfer/amended/new) before the candidate works for them. Do not present the current approval as covering this job.` });
    } else if (!isGC && !isCitizen && petitioner)
      F.push({ sev: "review", area: "Petitioner", msg: `I-797 petitioner is ${petitioner}. This class authorizes work only for that petitioner; record the submitting employer and confirm it matches, or that a transfer/amended petition will be filed.` });
    if (c.dob && d(c.dob) && d(c.dob) > today)
      F.push({ sev: "review", area: "Identity", msg: `Date of birth ${c.dob} is in the future. A field was misread.` });
    compareField(F, "Identity", "Passport number (visa vs passport)", v.passportNo, p.number);
    compareField(F, "Identity", "Passport number (I-94 vs passport)", i.passportNo, p.number);
    if (i.admissionNo && !/^\d{11}$/.test(norm(i.admissionNo)))
      F.push({ sev: "review", area: "I-94", msg: `Admission number "${mask(i.admissionNo)}" is not 11 digits. Re-read it from the I-94.` });
    if (n.receipt && !/^[A-Z]{3}\d{10}$/.test(norm(n.receipt)))
      F.push({ sev: "review", area: "I-797", msg: `Receipt number "${mask(n.receipt)}" is not the usual 3 letters + 10 digits. Re-read it.` });

    if (p.mrz) {
      const m = parseMRZ(p.mrz);
      F.push(...m.findings);
      if (m.fields.passportNo) compareField(F, "MRZ", "Passport number (MRZ vs typed)", m.fields.passportNo, p.number);
      if (m.fields.expiry && p.expiry && p.expiry.replace(/-/g, "").slice(2) !== m.fields.expiry)
        F.push({ sev: "hold", area: "MRZ", msg: `Passport expiry typed as ${p.expiry} but the MRZ says ${m.fields.expiry} (YYMMDD). One of them was edited or misread.` });
      if (m.fields.dob && p.dob && p.dob.replace(/-/g, "").slice(2) !== m.fields.dob)
        F.push({ sev: "hold", area: "MRZ", msg: `Date of birth typed as ${p.dob} but the MRZ says ${m.fields.dob} (YYMMDD). One of them was edited or misread.` });
      const mrzName = nameTokens(m.fields.given + " " + m.fields.surname);
      if (mrzName.length && base.length && !mrzName.every(x => base.includes(x)))
        F.push({ sev: "review", area: "MRZ", msg: `MRZ name reads "${m.fields.given} ${m.fields.surname}", candidate name is "${c.name}". Confirm spelling.` });
    }



    // ---- Green Card (Form I-551) ----
    if (isGC) {
      const aNum = norm(gc.aNumber);
      if (gc.aNumber && !/^A?\d{8,9}$/.test(aNum))
        F.push({ sev: "review", area: "Green Card", msg: `USCIS/A-number "${mask(gc.aNumber)}" is not the usual A + 8-9 digits. Re-read it from the card front.` });
      if (aNum && /^(A?)(\d)\2+$/.test(aNum))
        F.push({ sev: "review", area: "Green Card", msg: "! A-number is a placeholder pattern, not a real number." });
      if (e.aNumber && gc.aNumber && norm(e.aNumber).replace(/^A/, "") !== aNum.replace(/^A/, ""))
        F.push({ sev: "hold", area: "Green Card", msg: `! A-number differs: Green Card ${mask(gc.aNumber)} vs EAD ${mask(e.aNumber)}. Documents may belong to different people.` });
      else if (e.aNumber && gc.aNumber)
        F.push({ sev: "ok", area: "Green Card", msg: "A-number matches between Green Card and EAD." });
      const cat = norm(gc.category), conditional = isConditionalCategory(cat);
      if (gc.category && !/^[A-Z]{1,3}\d{1,2}$/.test(cat))
        F.push({ sev: "review", area: "Green Card", msg: `Category "${gc.category}" does not look like an immigrant category code (for example IR1, CR1, E21, DV1, AS6). Re-read it.` });
      const since = d(gc.residentSince), cardExp = d(gc.cardExpires);
      if (gc.residentSince && !since)
        F.push({ sev: "review", area: "Green Card", msg: `Resident-since "${gc.residentSince}" is not a real calendar date.` });
      if (since && since > today)
        F.push({ sev: "hold", area: "Green Card", msg: `! Resident-since ${gc.residentSince} is in the future. A date was edited or misread.` });
      if (since && dobDate0(gc, c) && since < dobDate0(gc, c))
        F.push({ sev: "hold", area: "Green Card", msg: "! Resident-since is before the candidate was born. A date was edited or misread." });
      if (since && cardExp) {
        const yrs = days(since, cardExp) / 365.25;
        if (cardExp < since)
          F.push({ sev: "hold", area: "Green Card", msg: "! Card expires before resident-since. Internally impossible." });
        else if (conditional && yrs > 2.6)
          F.push({ sev: "review", area: "Green Card", msg: `! Category ${cat} is conditional residence (2-year card) but resident-since to card expiry runs ${yrs.toFixed(1)} years. One of the dates/category was misread or edited.` });
        else if (!conditional && yrs < 8 && !gc.noExpiry)
          F.push({ sev: "review", area: "Green Card", msg: `! Resident-since to card expiry runs ${yrs.toFixed(1)} years; a standard card is 10 years, a conditional card 2. Verify category and both dates.` });
        else if (!conditional && yrs > 10.6)
          F.push({ sev: "review", area: "Green Card", msg: `! Resident-since to card expiry runs ${yrs.toFixed(1)} years, longer than a 10-year card. Verify both dates.` });
        else
          F.push({ sev: "ok", area: "Green Card", msg: `${conditional ? "Conditional" : "Standard"} card dates fit: resident since ${gc.residentSince}, card expires ${gc.cardExpires}.` });
      }
      if (cardExp && cardExp < today) {
        if (conditional && !gcExtensionEvidence(docs))
          F.push({ sev: "hold", area: "Green Card", msg: `Conditional Green Card expired ${gc.cardExpires} with no I-751/I-829 extension receipt in the set. Conditional status itself is at risk; verification cannot pass until removal-of-conditions evidence is seen.` });
        else if (conditional)
          F.push({ sev: "review", area: "Green Card", msg: `Conditional card date passed ${gc.cardExpires}; extension receipt recorded. Confirm it is unexpired and keep it with the packet.` });
        else if (gcExtensionEvidence(docs))
          F.push({ sev: "ok", area: "Green Card", msg: `Card expired ${gc.cardExpires} but an I-90 extension receipt is recorded. Permanent-resident status does not expire with the card.` });
        else
          F.push({ sev: "review", area: "Green Card", msg: `Card expired ${gc.cardExpires}. Permanent-resident status does not expire with the card, so this is not a work-authorization hold — but ask for the I-90 receipt / ADIT stamp or renewed card, because an expired card alone is weak evidence for the client and for Form I-9.` });
      } else if (cardExp && days(today, cardExp) < 180)
        F.push({ sev: "review", area: "Green Card", msg: `Card expires in ${days(today, cardExp)} days (${gc.cardExpires}). ${conditional ? "Removal of conditions must be filed in the 90 days before expiry." : "Renewal (I-90) is normally filed within 6 months of expiry."} Tell the client now.` });
      else if (gc.noExpiry)
        F.push({ sev: "ok", area: "Green Card", msg: "Older card with no expiry date recorded. Those cards remain valid evidence; confirm the photo still resembles the candidate." });
      if (gc.mrz) {
        const m = parseCardMRZ(gc.mrz);
        F.push(...m.findings);
        if (m.fields.issuing && m.fields.issuing !== "USA")
          F.push({ sev: "review", area: "Card MRZ", msg: `Card MRZ issuing country reads ${m.fields.issuing}, not USA. Re-read the back of the card.` });
        if (m.fields.expiry && gc.cardExpires && gc.cardExpires.replace(/-/g, "").slice(2) !== m.fields.expiry)
          F.push({ sev: "hold", area: "Card MRZ", msg: `! Card expiry typed as ${gc.cardExpires} but the back MRZ says ${m.fields.expiry} (YYMMDD). Front and back disagree.` });
        if (m.fields.dob && (gc.dob || c.dob) && (gc.dob || c.dob).replace(/-/g, "").slice(2) !== m.fields.dob)
          F.push({ sev: "hold", area: "Card MRZ", msg: `! Date of birth typed as ${gc.dob || c.dob} but the back MRZ says ${m.fields.dob} (YYMMDD). Front and back disagree.` });
        const mrzName = nameTokens(m.fields.given + " " + m.fields.surname);
        if (mrzName.length && base.length && !mrzName.every(x => base.includes(x)))
          F.push({ sev: "review", area: "Card MRZ", msg: `Card MRZ name reads "${m.fields.given} ${m.fields.surname}", candidate name is "${c.name}". Confirm spelling / legal name change.` });
        else if (mrzName.length && base.length)
          F.push({ sev: "ok", area: "Card MRZ", msg: "Card back MRZ name matches the candidate name." });
      }
    }
    // ---- US citizen ----
    if (isCitizen) {
      const docType = uc.docType || (norm(p.issuing) === "USA" ? "passport" : "");
      const exp = uc.expiry || p.expiry, expD = d(exp);
      if (docType === "passport" || docType === "passportCard") {
        if (expD && expD < today)
          F.push({ sev: "review", area: "US citizen", msg: `US ${docType === "passportCard" ? "passport card" : "passport"} expired ${exp}. Citizenship does not expire, so work authorization is not in doubt — but an expired passport is not a Form I-9 List A document. Ask for a renewed passport or let the employee choose List B + List C at I-9 time; do not demand a specific document.` });
        else if (expD)
          F.push({ sev: "ok", area: "US citizen", msg: `Unexpired US ${docType === "passportCard" ? "passport card" : "passport"} to ${exp}: Form I-9 List A, no sponsor, no expiry on work authorization.` });
        const issued = d(uc.issueDate || p.issueDate);
        if (issued && expD && days(issued, expD) / 365.25 > 10.6)
          F.push({ sev: "review", area: "US citizen", msg: "! US passport validity runs longer than 10 years. Verify issue and expiry dates." });
        if (p.mrz && !/^P<USA/.test(p.mrz.toUpperCase().replace(/\s+/g, "")))
          F.push({ sev: "review", area: "US citizen", msg: "Passport MRZ does not start P<USA. Confirm this is a US passport, not a foreign passport with a visa." });
        if (uc.mrz) {
          const m = parseCardMRZ(uc.mrz);
          F.push(...m.findings);
          if (m.fields.expiry && exp && exp.replace(/-/g, "").slice(2) !== m.fields.expiry)
            F.push({ sev: "hold", area: "Card MRZ", msg: `! Passport card expiry typed as ${exp} but the MRZ says ${m.fields.expiry} (YYMMDD).` });
        }
      } else if (docType === "birthCertificate" || docType === "crba") {
        F.push({ sev: "ok", area: "US citizen", msg: `${docType === "crba" ? "Consular Report of Birth Abroad" : "US birth certificate"} recorded${uc.placeOfBirth ? " (place of birth: " + uc.placeOfBirth + ")" : ""}. Citizenship does not expire. For Form I-9 this is List C only, so the employee also presents a List B identity document of their choice.` });
        if (uc.certified === false)
          F.push({ sev: "review", area: "US citizen", msg: "Birth certificate copy is not recorded as original/certified with seal. A plain photocopy is weak evidence; ask to see the certified copy." });
        if (uc.placeOfBirth && !/(AL|AK|AZ|AR|CA|CO|CT|DE|FL|GA|HI|ID|IL|IN|IA|KS|KY|LA|ME|MD|MA|MI|MN|MS|MO|MT|NE|NV|NH|NJ|NM|NY|NC|ND|OH|OK|OR|PA|RI|SC|SD|TN|TX|UT|VT|VA|WA|WV|WI|WY|DC|PR|GU|VI|AS|MP|USA|UNITED STATES)/i.test(uc.placeOfBirth))
          F.push({ sev: "review", area: "US citizen", msg: `Place of birth "${uc.placeOfBirth}" does not read as a US state/territory. A foreign birth certificate alone does not prove US citizenship; look for CRBA, naturalization, or a US passport.` });
      } else if (docType === "naturalization") {
        F.push({ sev: "ok", area: "US citizen", msg: `Certificate of naturalization recorded${uc.naturalizationDate ? " (" + uc.naturalizationDate + ")" : ""}, number ${mask(uc.certificateNo)}. Citizenship does not expire. Note: this certificate is not on the Form I-9 Lists, so at I-9 time the employee chooses List A or List B + List C — never demand this certificate.` });
        const nat = d(uc.naturalizationDate);
        if (nat && nat > today)
          F.push({ sev: "hold", area: "US citizen", msg: `! Naturalization date ${uc.naturalizationDate} is in the future. A date was edited or misread.` });
        if (nat && dobDate0(uc, c) && days(dobDate0(uc, c), nat) / 365.25 < 18)
          F.push({ sev: "review", area: "US citizen", msg: "Naturalization date makes the candidate under 18 at naturalization. Derived citizenship is possible, but verify both dates." });
      }
    }
    function dobDate0(doc, cand) { return d(doc.dob) || d(cand.dob) || null; }

    // ---- Anti-forgery logic: impossible dates, class rules, number formats ----
    const yearsBetween = (a, b) => (d(a) && d(b)) ? days(d(a), d(b)) / 365.25 : null;
    const dobDate = d(c.dob) || d(p.dob) || d(sid.dob);
    if (dobDate) {
      const age = days(dobDate, today) / 365.25;
      if (age > 100) F.push({ sev: "review", area: "Identity", msg: `! Date of birth makes the candidate ${Math.floor(age)} years old. A digit was edited or misread.` });
      else if (age < 14) F.push({ sev: "review", area: "Identity", msg: `! Date of birth makes the candidate ${Math.floor(age)} years old — not a worker. A digit was edited or misread.` });
    }
    const durationCheck = (area, label, from, to, maxYears) => {
      const y = yearsBetween(from, to);
      if (y === null) return;
      if (y < 0) F.push({ sev: "hold", area, msg: `! ${label} starts ${from} after it ends ${to}. Internally impossible.` });
      else if (y > maxYears) F.push({ sev: "review", area, msg: `! ${label} runs ${y.toFixed(1)} years (${from} to ${to}), longer than the usual ${maxYears}. Verify both dates against the document.` });
    };
    durationCheck("Passport", "Passport validity", p.issueDate, p.expiry, 10.6);
    durationCheck("Visa", "Visa validity", v.issueDate, v.expiry, 10.1);
    durationCheck("EAD", "EAD validity", e.validFrom, e.validTo, 5.1);
    durationCheck("State ID", "State ID validity", sid.issueDate, sid.expiry, 10.1);
    durationCheck("I-797", "I-797 validity", n.validFrom, n.validTo,
      ["H1B", "TN", "L1", "L1A", "L1B", "O1", "O1A", "O1B", "E3"].includes(clsK) ? 3.1 : 5.1);
    if (clsK === "O1" || clsK === "O1A" || clsK === "O1B")
      F.push({ sev: "ok", area: "Status class", msg: "O-1 is petitioner/agent-specific: the approval covers the work described in the petition, not any employer or any project." });
    if (p.issueDate && dobDate && d(p.issueDate) && d(p.issueDate) < dobDate)
      F.push({ sev: "hold", area: "Passport", msg: "! Passport was issued before the candidate was born. A date was edited or misread." });
    if (n.validTo && i.admitUntil && d(n.validTo) && d(i.admitUntil) &&
        days(d(n.validTo), d(i.admitUntil)) > 10)
      F.push({ sev: "review", area: "I-94", msg: `! Admit-until ${i.admitUntil} is ${days(d(n.validTo), d(i.admitUntil))} days after the I-797 ends ${n.validTo}. The usual grace is 10 days; a longer gap suggests an edited admit-until.` });
    if (e.validFrom && e.validTo && d(e.validFrom) && d(e.validTo) && d(e.validFrom) > d(e.validTo))
      F.push({ sev: "hold", area: "EAD", msg: "! EAD valid-from is after valid-to. Internally impossible." });
    // Classes that cannot simply be submitted for a job.
    if (["B1", "B2", "B1B2", "B"].includes(clsK))
      F.push({ sev: "hold", area: "Status class", msg: `! Class ${cls} is visitor status and does not authorize employment. This class does not authorize work.` });
    if (clsK === "F2")
      F.push({ sev: "hold", area: "Status class", msg: "! F-2 dependents cannot work in the US. This class does not authorize work." });
    if (clsK === "H4" && !e.validTo)
      F.push({ sev: "review", area: "Status class", msg: "H-4 alone does not authorize work; an H-4 EAD (category C26) is required. Ask for the EAD card." });
    if (clsK === "L2" || clsK === "L2S")
      F.push({ sev: "review", area: "Status class", msg: "L-2 spouse work authorization is incident to status only with an unexpired I-94 showing L-2S. Confirm the class printed on the I-94." });
    if (clsK === "TD")
      F.push({ sev: "hold", area: "Status class", msg: "! TD dependents cannot work in the US. This class does not authorize work." });
    // EAD category must fit the status class.
    const cat = normalizeCategory(e.category);
    if (e.category && !cat)
      F.push({ sev: "review", area: "EAD", msg: `EAD category "${e.category}" could not be read. Re-read it from the card.` });
    if (cat) {
      if (EAD_CATEGORIES[cat])
        F.push({ sev: "ok", area: "EAD", msg: `EAD category ${cat}: ${EAD_CATEGORIES[cat]}.` });
      else
        F.push({ sev: "review", area: "EAD", msg: `! EAD category ${cat} is not a category this tool recognizes. Re-read it from the card; an invented category is a forgery tell.` });
      const expect = { F1: ["C03", "C03A", "C03B", "C03C"], H4: ["C26"], L2: ["A18"], L2S: ["A18"],
        E1S: ["A17"], E2S: ["A17"], E3S: ["A17"] }[clsK];
      if (expect && !expect.includes(cat))
        F.push({ sev: "review", area: "EAD", msg: `! EAD category ${cat} does not fit class ${cls} (expected ${expect.join("/")}). One of them was misread or belongs to another document.` });
      else if (expect)
        F.push({ sev: "ok", area: "EAD", msg: `EAD category ${cat} fits class ${cls}.` });
    }
    // Receipt / admission / passport number anatomy.
    if (n.receipt && /^[A-Z]{3}\d{10}$/.test(norm(n.receipt))) {
      const r = norm(n.receipt), prefix = r.slice(0, 3);
      const centers = ["EAC", "IOE", "LIN", "MSC", "NBC", "SRC", "WAC", "YSC", "ZCH", "TSC", "VSC", "NSC", "CSC"];
      if (!centers.includes(prefix))
        F.push({ sev: "review", area: "I-797", msg: `! Receipt prefix "${prefix}" is not a known USCIS center code. Re-read the receipt number.` });
      const fy = 2000 + +r.slice(3, 5), workday = +r.slice(5, 8);
      if (fy > today.getUTCFullYear() + 1 || fy < 1990)
        F.push({ sev: "review", area: "I-797", msg: `! Receipt number ${mask(r)} encodes fiscal year ${fy}, which does not fit a current case. Re-read it.` });
      else if (prefix !== "IOE" && (workday < 1 || workday > 366))
        F.push({ sev: "review", area: "I-797", msg: `! Receipt number ${mask(r)} encodes workday ${workday}, outside 1-366. Re-read it.` });
    }
    if (i.admissionNo && /^\d{11}$/.test(norm(i.admissionNo))) {
      const a = norm(i.admissionNo);
      if (/^(\d)\1{10}$/.test(a) || a === "12345678901" || a === "01234567890")
        F.push({ sev: "review", area: "I-94", msg: `! Admission number ${mask(a)} is a placeholder pattern, not a real admission number.` });
    }
    if (p.number && /^(.)\1+$/.test(norm(p.number)))
      F.push({ sev: "review", area: "Passport", msg: "! Passport number is one repeated character — a placeholder, not a document number." });
    // Placeholder / test data must never pass as a real candidate: wrong
    // details typed as a test were reaching READY (TEST PERSON, X0000000).
    const PLACEHOLDER_TOKENS = ["TEST","PERSON","SAMPLE","EXAMPLE","DUMMY","FAKE","XXX","XXXX","UNKNOWN","NA","NONE"];
    const placeholderName = nm => {
      const t = nameTokens(nm || "");
      return t.length && (t.every(x => PLACEHOLDER_TOKENS.includes(x))
        || (t.length === 2 && ["JOHN","JANE"].includes(t[0]) && t[1] === "DOE"));
    };
    const specimenName = nm => nameTokens(nm || "").some(x => PLACEHOLDER_TOKENS.includes(x));
    if (placeholderName(c.name) || placeholderName(p.name))
      F.push({ sev: "hold", area: "Identity", msg: "! Candidate name reads as placeholder/test data, not a real person. Replace it with the name printed on the documents." });
    else for (const [docLabel, nm] of [["candidate", c.name], ["passport", p.name], ["visa", v.name],
        ["I-94", i.name], ["I-797", n.name]])
      if (specimenName(nm))
        F.push({ sev: "review", area: "Identity", msg: `! Name on ${docLabel} contains a specimen/placeholder word ("${nm}"). This reads as sample/test data, not proof of a fake document — replace it with the name printed on the real document.` });
    if (specimenName(n.employer) || specimenName(c.submittingEmployer))
      F.push({ sev: "review", area: "Petitioner", msg: "! Employer/petitioner name contains a specimen/placeholder word (EXAMPLE/SAMPLE/TEST). Replace it with the real employer name." });
    else if (c.name && !/[A-Za-z]/.test(c.name))
      F.push({ sev: "hold", area: "Identity", msg: "! Candidate name contains no letters. A field was misread or filled with test data." });
    const passNorm = norm(p.number);
    const specimenContext = [c.name, p.name, v.name, i.name, n.name, n.employer, c.submittingEmployer].some(specimenName);
    if (passNorm && (/^[A-Z]0+$/.test(passNorm) || /^0+$/.test(passNorm) || passNorm.length < 5 || (specimenContext && (/^[A-Z]?1234567/.test(passNorm) || /1234567890|0123456789/.test(passNorm)))))
      F.push({ sev: "review", area: "Passport", msg: `! Passport number ${mask(p.number)} reads as a placeholder or is too short for a passport number. Re-read it from the bio page.` });
    if (n.receipt && /1234567890|0123456789|0000000000/.test(norm(n.receipt)))
      F.push({ sev: "review", area: "I-797", msg: `! Receipt number ${mask(n.receipt)} contains a sequential/placeholder pattern. Re-read it from the notice.` });
    // Future-dated issue/validity starts: document not yet in force.
    for (const [area, label, dt] of [["Visa","Visa issue date",v.issueDate],["Passport","Passport issue date",p.issueDate],
        ["State ID","State ID issue date",sid.issueDate],["EAD","EAD valid-from",e.validFrom],["I-797","I-797 valid-from",n.validFrom]])
      if (dt && d(dt) && d(dt) > today)
        F.push({ sev: "review", area, msg: `! ${label} ${dt} is in the future — the document is not in force yet, or a date was edited/misread.` });
    if (d(p.expiry) && days(today, d(p.expiry)) > 11 * 366)
      F.push({ sev: "review", area: "Passport", msg: `! Passport expiry ${p.expiry} is more than 11 years away. Passports are not issued that long; verify the expiry year.` });

    // Barcode vs printed fields: disagreement is a hold.
    const barcodeText = docs.barcodeText || sid.barcodeText || p.barcodeText || e.barcodeText || "";
    if (barcodeText) {
      const bc = parseBarcode(barcodeText);
      F.push(...bc.findings);
      const bf = bc.fields;
      const maskedCompare = (label, a, b) => {
        if (!a || !b) return;
        if (norm(a) !== norm(b))
          F.push({ sev: "hold", area: "Barcode", msg: `! ${label} differs: printed ${mask(a)} vs barcode ${mask(b)}. The visible field or the barcode was replaced.` });
        else F.push({ sev: "ok", area: "Barcode", msg: `${label} matches the barcode.` });
      };
      maskedCompare("Document number (printed vs barcode)", sid.number || p.number, bf.number);
      maskedCompare("Receipt number (printed vs barcode)", n.receipt, bf.receipt);
      maskedCompare("Admission number (printed vs barcode)", i.admissionNo, bf.admissionNo);
      compareField(F, "Barcode", "Date of birth (document vs barcode)", p.dob || sid.dob || c.dob, bf.dob);
      compareField(F, "Barcode", "Expiry (document vs barcode)", sid.expiry || p.expiry, bf.expiry);
      if (bf.name && c.name) {
        const bt = nameTokens(bf.name);
        const overlap = bt.filter(x => base.includes(x)).length;
        if (!overlap) F.push({ sev: "hold", area: "Barcode", msg: `! Barcode name "${bf.name}" shares no part with candidate name "${c.name}".` });
        else if (!(bt.length === base.length && bt.every(x => base.includes(x))))
          F.push({ sev: "review", area: "Barcode", msg: `Barcode name reads "${bf.name}", candidate name is "${c.name}". Confirm middle name / spelling.` });
        else F.push({ sev: "ok", area: "Barcode", msg: "Barcode name matches the candidate name." });
      }
      if (bf.class && cls && classKey(bf.class) !== clsK)
        F.push({ sev: "review", area: "Barcode", msg: `! Barcode class ${bf.class} differs from document class ${cls}.` });
      if (bf.category && cat && bf.category !== cat)
        F.push({ sev: "hold", area: "Barcode", msg: `! EAD category printed ${cat} vs barcode ${bf.category}.` });
      if (bc.kind) F.push({ sev: "ok", area: "Barcode", msg: `${bc.kind} barcode payload was checked against the printed fields.` });
    }

    // Status class across documents (OPT/STEM/F-1 are one family).
    const classes = [["visa", v.class], ["I-94", i.class], ["I-797", n.class]].filter(x => x[1]);
    const uniq = [...new Set(classes.map(x => classKey(x[1])))];
    if (uniq.length > 1)
      F.push({ sev: "review", area: "Status class", msg: `Status class differs: ${classes.map(x => x[0] + " " + x[1]).join(", ")}. A change of status or a dependent class can explain this; the latest I-797/I-94 controls.` });
    else if (uniq.length === 1)
      F.push({ sev: "ok", area: "Status class", msg: `Status class ${classes[0][1]} is consistent.` });

    // Fresh CBP comparison — the strongest check in the tool, work-visa only.
    // A Green Card holder or US citizen has no I-94 to compare; asking for
    // one would be a false review and a document demand they should not face.
    if (isGC || isCitizen) {
      F.push({ sev: "ok", area: "Fresh I-94", msg: isGC
        ? "No I-94 check for a permanent resident: the Green Card front/back agreement is the evidence here."
        : "No I-94 check for a US citizen: the citizenship document is the evidence here." });
    } else if (fr.admitUntil || fr.class || fr.admissionNo || fr.passportNo || fr.retrievedOn) {
      for (const [field, label] of [["admitUntil","admit-until"],["class","class of admission"],
          ["admissionNo","admission number"],["passportNo","passport number"]])
        if (!fr[field]) F.push({ sev: "review", area: "Fresh I-94",
          msg: `Fresh CBP ${label} is not recorded. Ready requires the full fresh record, not one matching date.` });
      if (!i.admitUntil)
        F.push({ sev: "review", area: "Fresh I-94", msg: "Fresh CBP I-94 recorded but the submitted copy has no admit-until to compare against." });
      compareField(F, "Fresh I-94", "Admit-until (submitted copy vs fresh CBP record)", i.admitUntil, fr.admitUntil);
      compareField(F, "Fresh I-94", "Class of admission (submitted vs fresh CBP)", i.class, fr.class);
      compareField(F, "Fresh I-94", "Admission number (submitted vs fresh CBP)", i.admissionNo, fr.admissionNo);
      compareField(F, "Fresh I-94", "Passport number (submitted vs fresh CBP)", i.passportNo || p.number || v.passportNo, fr.passportNo);
      // Identity on the fresh record must be this candidate: a matching
      // class/date for a different person is not a government match.
      if (fr.name) compareField(F, "Fresh I-94", "Name (submitted vs fresh CBP)", c.name || p.name || i.name, fr.name);
      if (fr.dob) compareField(F, "Fresh I-94", "Birth date (submitted vs fresh CBP)", c.dob || p.dob || i.dob, fr.dob);
      const ret = d(fr.retrievedOn);
      if (!fr.retrievedOn) F.push({ sev: "review", area: "Fresh I-94", msg: "Record the date the fresh CBP I-94 was retrieved." });
      else if (!ret) F.push({ sev: "review", area: "Fresh I-94", msg: `Retrieved-on date "${fr.retrievedOn}" is not a real calendar date.` });
      else if (ret > today) F.push({ sev: "review", area: "Fresh I-94", msg: `Fresh CBP I-94 retrieval date ${fr.retrievedOn} is in the future. A field was misread.` });
      else if (days(ret, today) > 45) F.push({ sev: "review", area: "Fresh I-94", msg: `Fresh CBP I-94 was retrieved ${days(ret, today)} days ago. Retrieve it again for this submission.` });
      else F.push({ sev: "ok", area: "Fresh I-94", msg: `Fresh CBP I-94 in the documents is dated ${fr.retrievedOn}.` });
    } else {
      F.push({ sev: "review", area: "Fresh I-94", msg: "No fresh CBP I-94 comparison yet. Add a fresh CBP printout to the documents or record its fields below. This is the check that catches an edited admit-until date." });
    }

    // Expiry timeline. An I-797 extension can lawfully extend stay past the
    // I-94 admit-until, so that combination is review with evidence, not hold.
    const timeline = [];
    const addT = (label, dateStr) => { const dt = d(dateStr); if (dt) timeline.push({ label, date: dateStr, daysFromToday: days(today, dt) }); };
    addT("Visa expiry", v.expiry); addT("I-94 admit until", i.admitUntil);
    addT("Fresh CBP admit until", fr.admitUntil); addT("I-797 valid to", n.validTo);
    addT("EAD valid to", e.validTo); addT("Passport expiry", p.expiry); addT("State ID expiry", sid.expiry);
    addT("Resident since", gc.residentSince); addT("Green Card expires", gc.cardExpires);
    addT("Citizenship document expiry", uc.expiry); addT("Naturalization date", uc.naturalizationDate);
    addT("Assignment end", c.assignmentEnd);
    addT("LCA valid to", (docs.lca || {}).validTo); addT("I-129 valid to", (docs.i129 || {}).validTo);
    addT("I-140 priority date", (docs.i140 || {}).priorityDate);
    addT("Advance parole valid to", (docs.i131 || {}).validTo);
    addT("I-20 program end", (docs.i20 || {}).programEnd);
    timeline.sort((a, b) => a.date < b.date ? -1 : 1);

    const admitStr = fr.admitUntil || i.admitUntil;
    const admit = d(admitStr), assignEnd = d(c.assignmentEnd), i797To = d(n.validTo);
    const extensionCovers = i797To && i797To >= today && (!assignEnd || i797To >= assignEnd);
    if (!isGC && !isCitizen && isDS(admitStr)) {
      F.push({ sev: "review", area: "Expiry", msg: "Admit-until is D/S (duration of status). Stay depends on the program/EAD dates, so judge coverage from the EAD and I-20, not this field." });
    } else if (!isGC && !isCitizen && admitStr && !admit) {
      F.push({ sev: "review", area: "Expiry", msg: `Admit-until "${admitStr}" is not a real calendar date. Re-read it from the I-94.` });
    } else if (!isGC && !isCitizen && admit && admit < today) {
      F.push(extensionCovers
        ? { sev: "review", area: "Expiry", msg: `I-94 admit-until ${admitStr} has passed, but the I-797 runs to ${n.validTo}. Confirm the extension I-94 attached to the approval notice before submitting.` }
        : { sev: "hold", area: "Expiry", msg: `Admit-until ${admitStr} is in the past and no covering extension is in the set. Verification failed until status is resolved.` });
    } else if (!isGC && !isCitizen && admit && assignEnd && admit < assignEnd) {
      F.push(extensionCovers
        ? { sev: "review", area: "Expiry", msg: `I-94 stay ends ${admitStr}, before assignment end ${c.assignmentEnd}, but the I-797 runs to ${n.validTo}. Attach the extension evidence to the packet.` }
        : { sev: "hold", area: "Expiry", msg: `Authorized stay ends ${admitStr}, before assignment end ${c.assignmentEnd}. Extension evidence is needed before verification can complete.` });
    } else if (!isGC && !isCitizen && admit && days(today, admit) < 90) {
      F.push({ sev: "review", area: "Expiry", msg: `Authorized stay ends in ${days(today, admit)} days (${admitStr}). Tell the client the extension timeline now, not later.` });
    }
    const eadTo = d(e.validTo);
    if (eadTo && eadTo < today && !isGC && !isCitizen)
      F.push({ sev: "hold", area: "EAD", msg: `EAD expired ${e.validTo}. A timely renewal receipt auto-extends only some categories; verify the category rule and receipt before submitting.` });
    else if (eadTo && eadTo < today && (isGC || isCitizen))
      F.push({ sev: "ok", area: "EAD", msg: `An old EAD expired ${e.validTo}; irrelevant now — ${isGC ? "permanent residence" : "citizenship"} is the work authorization.` });
    else if (eadTo && assignEnd && eadTo < assignEnd && clsK === "F1")
      F.push({ sev: "hold", area: "EAD", msg: `EAD ends ${e.validTo}, before assignment end ${c.assignmentEnd}. Work authorization does not cover the assignment.` });
    else if (eadTo && assignEnd && eadTo < assignEnd && !isGC && !isCitizen && workAuth.unrestricted)
      F.push({ sev: "review", area: "EAD", msg: `EAD ends ${e.validTo}, before assignment end ${c.assignmentEnd}. Confirm renewal / auto-extension eligibility for category ${cat || "on the card"} and tell the client the timeline.` });
    const passExp = d(p.expiry);
    if (passExp && passExp < today && !isGC && !isCitizen)
      F.push({ sev: "hold", area: "Passport", msg: `Passport expired ${p.expiry}. A renewed passport is needed before verification can complete.` });
    else if (passExp && passExp >= today && days(today, passExp) < 180 && !isGC)
      F.push({ sev: "review", area: "Passport", msg: `Passport expires in ${days(today, passExp)} days (${p.expiry}). Short passport validity can shorten admission.` });
    if (v.expiry && admit && d(v.expiry) && d(v.expiry) < admit)
      F.push({ sev: "ok", area: "Visa", msg: "Visa foil expires before admit-until. That is normal: the visa is for entry, the I-94 controls stay." });

    // Government status text, classified — "pending" is not a pass.
    const gb = govBinding(docs);
    if (gb.uscisStale)
      F.push({ sev: "review", area: "USCIS", msg: "! Receipt number changed after the USCIS status was recorded, so that status is stale and no longer counts. Re-check USCIS for the current receipt and paste the result back." });
    if (gb.ceacStale)
      F.push({ sev: "review", area: "CEAC", msg: "! Application / DS-160 ID changed after the CEAC status was recorded, so that status is stale and no longer counts. Re-check CEAC for the current ID." });
    if (n.receipt && !gb.uscisStatus && !isGC && !isCitizen)
      F.push({ sev: "review", area: "USCIS", msg: `Receipt ${mask(n.receipt)} supplied but no USCIS case status recorded. Check egov.uscis.gov from the receipt in the documents and record the result.` });
    if (gb.uscisStatus) {
      const s = gb.uscisStatus.toLowerCase();
      if (/denied|revoked|rejected|terminated|withdrawn|dismissed|card was returned|notice was returned|intent to deny/.test(s))
        F.push({ sev: "hold", area: "USCIS", msg: `USCIS status recorded as "${gb.uscisStatus}". Verification failed.` });
      else if (/request for evidence|rfe|pending|received|in process|review|fingerprint|interview/.test(s))
        F.push({ sev: "review", area: "USCIS", msg: `USCIS status recorded as "${gb.uscisStatus}" — not an approval yet. Tell the client it is pending.` });
      else if (/approved|card (was )?(produced|mailed|delivered)|welcome notice/.test(s))
        F.push({ sev: "ok", area: "USCIS", msg: `USCIS case status recorded: ${gb.uscisStatus}.` });
      else
        F.push({ sev: "review", area: "USCIS", msg: `USCIS status recorded as "${gb.uscisStatus}" — not recognized as an approval. Verify the exact wording on egov.uscis.gov.` });
    }
    if (gb.ceacStatus) {
      const s = gb.ceacStatus.toLowerCase();
      if (/refused/.test(s)) {
        const foilLive = d(v.expiry) && d(v.expiry) >= today;
        F.push(foilLive
          ? { sev: "review", area: "CEAC", msg: `CEAC visa status recorded as "${gb.ceacStatus}", but an unexpired visa foil is in the set. Confirm the foil is the later issuance.` }
          : { sev: "hold", area: "CEAC", msg: `CEAC visa status recorded as "${gb.ceacStatus}" and no unexpired visa foil proves a later issuance. Verification failed.` });
      }
      else if (/issued/.test(s)) F.push({ sev: "ok", area: "CEAC", msg: "CEAC visa status recorded: Issued. This covers the visa application, not current stay." });
      else F.push({ sev: "review", area: "CEAC", msg: `CEAC visa status recorded as "${gb.ceacStatus}" — not an issuance. Verify on the CEAC site.` });
    }
    F.push(...connectingFindings(docs, today, basis, clsK));
    const accuracy = accuracyChecks(docs, today);
    F.push(...accuracy.findings);
    const i9 = i9Guidance(docs, todayStr);
    F.push({ sev: "ok", area: "Form I-9 (after hire)", msg:
      (i9.satisfied && i9.textOnly
        ? `Text fields only (no document copies supplied) suggest a possible Form I-9 combination after hire — actual documents must be presented by the employee then; nothing here proves they hold them. `
        : i9.satisfied
        ? `On the documents seen, the employee could present ${i9.listA.length ? "List A: " + i9.listA.join(", ") : "List B: " + i9.listB.join(", ") + " + List C: " + i9.listC.join(", ")}. `
        : "No complete List A or List B + List C combination is visible in this set yet; that is settled by the employee's choice after hire, not by demanding documents now. ") +
      i9.note });
    // De-duplicate identical findings (same check reached via two routes).
    { const seen = new Set(); for (let k = F.length - 1; k >= 0; k--) {
        const key = F[k].sev + "|" + F[k].area + "|" + F[k].msg;
        if (seen.has(key)) F.splice(k, 1); else seen.add(key); } }
    const verdictNow = verdict(F);
    const CORE_ALT = new Set(["passport","visa","i94","i797","ead","freshI94",
      "greenCardBack","greenCard","citizenDoc","i485","i20"]);
    const govFlowNow = govFlow(docs, todayStr);
    const rfNow = relatedFetchChain(docs, todayStr);
    const genNow = documentGenuineness(docs, { findings: F, verdict: verdictNow, govFlow: govFlowNow }, { classified: docs.classified || [] });
    return { findings: F, timeline, accuracy, verdict: verdictNow, conclusion: conclusion({ verdict: verdictNow, findings: F }), bgOfficer: bgOfficer({ verdict: verdictNow, findings: F }), genuineness: genNow, govFlow: govFlowNow, basis, workAuth, i9,
      chain: documentChain(docs, todayStr), chainGraph: documentChainGraph(docs, todayStr),
      relatedFetch: rfNow,
      detailTabs: detailTabs(docs, { relatedFetch: rfNow }, { classified: docs.classified || [] }),
      verificationOrder: verificationOrder(docs, { findings: F, verdict: verdictNow, govFlow: govFlowNow, genuineness: genNow, relatedFetch: rfNow }, { classified: docs.classified || [] }),
      alternatives: verdictNow === "ready" ? []
        : missingAlternatives(docs, docs.presentTypes || []).filter(a => CORE_ALT.has(a.type)) };
  }
  function verdict(F) {
    if (F.some(f => f.sev === "hold")) return "hold";
    if (F.some(f => f.sev === "review")) return "review";
    return "ready";
  }
  // Final conclusion in plain words. RIGHT only when the ready contract is
  // met (consistent fields + required government evidence matches). WRONG
  // when a material contradiction/expired/denied hold exists. Everything
  // else is INSUFFICIENT EVIDENCE — missing, unread (OCR), or unproven
  // government evidence must never be dressed up as right or wrong.
  function conclusion(result) {
    const v = typeof result === "string" ? result : (result || {}).verdict;
    const F = (result && result.findings) || [];
    const reasons = sev => F.filter(f => f.sev === sev).slice(0, 3).map(f => f.area + ": " + f.msg);
    if (v === "ready") return { code: "right", verdict: v,
      label: "FINAL CONCLUSION: RIGHT — documents verified",
      detail: "Documents agree with each other and the required government evidence matches. (Verification conclusion from the evidence checked, not a government guarantee.)",
      reasons: reasons("ok") };
    if (v === "hold") return { code: "wrong", verdict: v,
      label: "FINAL CONCLUSION: WRONG — verification failed",
      detail: "A material problem was found: contradiction, expired status, denial, or mismatch against government evidence. Verification failed; get fresh/original copies and re-run.",
      reasons: reasons("hold") };
    return { code: "insufficient-evidence", verdict: "review",
      label: "FINAL CONCLUSION: INSUFFICIENT EVIDENCE — verification incomplete",
      detail: "Cannot conclude right or wrong yet. Something is missing, unreadable by OCR, or government evidence (fresh CBP / USCIS / CEAC) is not recorded. Complete the items below, then re-run for a right/wrong conclusion.",
      reasons: reasons("review") };
  }


  // Background-verification officer view: with ONLY the given documents,
  // what is confirmed vs unconfirmed. Genuineness is never confirmed from
  // copies alone — only consistency, traces, and government evidence.
  function bgOfficer(result) {
    const F = (result && result.findings) || [];
    const pick = sev => F.filter(f => f.sev === sev).slice(0, 8).map(f => f.area + ": " + f.msg);
    return {
      confirmed: pick("ok"),
      unconfirmed: [...pick("hold"), ...pick("review")],
      genuineness: "Document genuineness is NOT confirmed from copies alone. Confirmed means only: fields agree across documents, no editor/forgery trace was found, and recorded government evidence matches. Unconfirmed items must be resolved before verification can complete."
    };
  }


  // ---- Per-document genuineness evidence score ----
  // The documents can be INSUFFICIENT (missing passport/gov evidence) while each
  // GIVEN document still gets judged on its own traces, by several ways:
  // file structure, readable content, internal fields, cross-document
  // agreement, and government evidence. The score is evidence strength,
  // never a probability and never proof a copy is genuine: no gov match
  // caps it, unread fields cap it, a contradiction caps it hard.
  function documentGenuineness(docs, result, intake) {
    docs = docs || {}; result = result || {};
    const F = result.findings || [];
    // Only files actually dropped are scored. Typed/pasted fields and a
    // recorded government result are evidence inputs, not given documents:
    // inventing documents from them gave phantom scores (and phantom
    // file-forensics passes) for documents where no file existed. Fresh CBP
    // is government evidence, scored through the gov stage, not as a
    // submitted document.
    const classified = ((intake && intake.classified) || docs.classified || [])
      .filter(x => x && x.type && x.type !== "freshI94");
    const flow = result.govFlow || govFlow(docs);
    const rows = mismatchTable(docs);
    const EXPECTED = {
      passport: ["name","number","dob","expiry","mrz"],
      visa: ["name","class","expiry","passportNo"],
      i94: ["name","class","admitUntil","passportNo","admissionNo"],
      freshI94: ["class","admitUntil","passportNo","admissionNo"],
      i797: ["name","class","employer","receipt","validTo"],
      ead: ["name","category","validFrom","validTo"],
      stateId: ["name","dob","expiry","issueDate","number"],
      greenCard: ["name","dob","aNumber","category","residentSince","cardExpires","mrz"],
      usCitizen: ["name","dob","docType"],
      resume: ["name","employer"]
    };
    const AREA = { passport:/passport|mrz/i, visa:/visa|ceac/i, i94:/i-?94|admit|class/i,
      freshI94:/i-?94|cbp|admit/i, i797:/i-?797|uscis|receipt|petitioner/i,
      ead:/ead|category|work auth/i, stateId:/state id|barcode|license/i,
      greenCard:/green card|card mrz|resident/i, usCitizen:/citizen|passport/i };
    const ROWKEY = { passport:/passport|birth year|name/i, visa:/visa|class|passport/i,
      i94:/admit|admission|class|passport|stay/i, freshI94:/admit|admission|stay/i,
      i797:/petitioner|class|employer/i, ead:/ead|category/i,
      stateId:/state id|birth year|name/i, greenCard:/green card|a-number|birth year|name/i,
      usCitizen:/citizenship|birth year|name/i, resume:/resume|name/i };
    const GOVSTEP = { i94:"cbp", freshI94:"cbp", passport:"cbp", visa:"ceac",
      i797:"uscis", ead:"uscis", i765:"uscis", i129:"uscis", i140:"uscis",
      i485:"uscis", i90:"uscis", i751:"uscis", i829:"uscis", ds160:"ceac" };
    const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, Math.round(v)));
    const documents = classified.map(x => {
      const type = x.type || "unknown";
      const label = x.label || DOC_LABELS[type] || type;
      const fileFindings = (x.fileFindings && x.fileFindings.length) ? x.fileFindings
        : F.filter(f => x.filename && f.msg.startsWith(x.filename + ":"));
      // 1) File structure / forensics (25). No forensics result is
      // unproven, never a pass: 0, not a clean-file score.
      let fileScore = 25; const fileNotes = [];
      if (!fileFindings.length) { fileScore = 0; fileNotes.push("no file-forensics result recorded — not evidence of a clean file"); }
      for (const f of fileFindings) {
        const m = f.msg;
        if (f.sev === "ok") { fileNotes.push("no editor trace, single save, metadata/fonts consistent"); continue; }
        if (/image-only scan/i.test(m)) { fileScore -= 0; fileNotes.push("image-only scan — normal for originals, readability limit only, not a forgery sign"); }
        else if (/saved \d+ times|incremental/i.test(m)) { fileScore -= 5; fileNotes.push("re-saved / incremental update — ask what changed or for the first save"); }
        else if (/: !| ! /.test(m) || m.includes(": !")) { fileScore -= 10; fileNotes.push(m.replace(/^[^:]+:\s*!?\s*/, "")); }
        else { fileScore -= 5; fileNotes.push(m.replace(/^[^:]+:\s*/, "")); }
      }
      fileScore = clamp(fileScore, 0, 25);
      const strongFileFlag = fileFindings.some(f => f.sev !== "ok" && /: !/.test(f.msg));
      // 2) Readable content / classification (20)
      const textChars = Number(x.textChars || 0);
      const found = x.found || [];
      // OCR failing on a scan is OUR reading limit, not a fake sign on the
      // document: a correctly classified original must not score low just
      // because glare/small print beat the reader. Classification carries
      // the weight; readable text/fields add, low OCR confidence only trims.
      let contentScore = Math.round((x.confidence || 0) / 100 * 12)
        + (textChars >= 1000 ? 5 : textChars >= 500 ? 4 : textChars >= 200 ? 3 : textChars >= 50 ? 2 : textChars > 0 ? 1 : 0)
        + (found.length >= 3 ? 3 : found.length === 2 ? 2 : found.length === 1 ? 1 : 0);
      if (type === "unknown") contentScore = Math.min(contentScore, 4);
      if (x.ocrConfidence != null && x.ocrConfidence < 50) contentScore = Math.max(8, contentScore - 2);
      contentScore = clamp(contentScore, 0, 20);
      // 3) Internal fields + type-specific findings (20)
      const docObj = docs[type] || {};
      const expected = EXPECTED[type] || [];
      const presentFields = expected.filter(k => docObj[k] !== "" && docObj[k] != null && docObj[k] !== false);
      // No fields read = unproven, not contradicted: neutral base, fields
      // present earn the rest. Only actual problems deduct (below).
      let internalScore = expected.length ? 8 + Math.round(presentFields.length / expected.length * 8)
        : 8 + Math.min(8, found.length * 3);
      const areaRe = AREA[type];
      const relevant = areaRe ? F.filter(f => areaRe.test(f.area + " " + f.msg) && f.area !== "Missing") : [];
      const relevantHold = relevant.filter(f => f.sev === "hold");
      const relevantReview = relevant.filter(f => f.sev === "review" && !/not recorded|no .* recorded|check .* record/i.test(f.msg));
      const relevantOk = relevant.filter(f => f.sev === "ok");
      internalScore += Math.min(4, relevantOk.length * 2) - Math.min(4, relevantReview.length);
      if (relevantHold.length) internalScore = Math.min(internalScore, 4);
      internalScore = clamp(internalScore, 0, 20);
      // 4) Cross-document agreement (20)
      const rowRe = ROWKEY[type];
      const myRows = rowRe ? rows.filter(r => rowRe.test(r.field)) : [];
      const matches = myRows.filter(r => r.status === "match").length;
      const mismatches = myRows.filter(r => r.status === "mismatch").length;
      let crossScore = !myRows.length ? 13
        : mismatches ? clamp(4 - mismatches * 2 + matches, 0, 8)
        : clamp(14 + Math.round(matches / Math.max(1, myRows.length) * 6), 0, 20);
      // 5) Government evidence (15)
      const stepId = GOVSTEP[type];
      const step = stepId ? (flow.steps || []).find(s => s.id === stepId) : null;
      let govScore, govState, govDetail;
      if (!step || step.state === "not-needed") {
        govScore = type === "stateId" || type === "greenCard" || type === "usCitizen" || type === "resume" ? 9 : 7;
        govState = "unproven";
        govDetail = (type === "ead" || type === "i797") ? "USCIS receipt/status not recorded for this document" : "no direct government lookup recorded for this document type";
      } else if (step.state === "match") { govScore = 15; govState = "pass"; govDetail = "government evidence matches this document"; }
      else if (step.state === "mismatch") { govScore = 0; govState = "fail"; govDetail = "government evidence MISMATCHES this document"; }
      else if (step.state === "recorded") { govScore = 11; govState = "mixed"; govDetail = "government result recorded"; }
      else { govScore = 7; govState = "unproven"; govDetail = "government check needed but not recorded yet"; }
      let score = fileScore + contentScore + internalScore + crossScore + govScore;
      const caps = [];
      if (govState === "fail" || relevantHold.length) { score = Math.min(score, 29); caps.push("material contradiction caps the score"); }
      if (!found.length && !presentFields.length) { score = Math.min(score, 69); caps.push("fields not read yet caps the score until read/typed — a reading limit, not a fake sign"); }
      if (step && step.state === "not-recorded") { score = Math.min(score, 74); caps.push("no government evidence recorded caps the score"); }
      if (strongFileFlag) { score = Math.min(score, 64); caps.push("strong file-editor trace caps the score"); }
      if (!fileFindings.length) { score = Math.min(score, 69); caps.push("no file-forensics result caps the score"); }
      if (type === "unknown") { score = Math.min(score, 39); caps.push("unclassified document caps the score"); }
      score = clamp(score, 0, 100);
      const band = score >= 80 ? "Strong consistency — still not proof of genuineness"
         : score >= 65 ? "No fake signs found — government proof still pending"
         : score >= 50 ? "No contradiction found — proof incomplete"
        : score >= 35 ? "Weak evidence — mostly unproven"
        : "Do not trust yet";
      const plain = score >= 80 ? "Looks consistent"
         : score >= 65 ? "No fake signs found"
         : score >= 50 ? "No contradiction — incomplete proof"
         : score >= 35 ? "Weak proof — check before trusting"
        : "Do not trust yet";
      const methods = [
        { id:"file", label:"File structure & editor traces", score:fileScore, max:25,
          state: !fileFindings.length ? "unproven" : fileScore >= 20 ? "pass" : fileScore >= 12 ? "mixed" : "fail",
          detail: fileNotes.slice(0, 3).join("; ") || "checked" },
        { id:"content", label:"Readable content & classification", score:contentScore, max:20,
          state: contentScore >= 15 ? "pass" : contentScore >= 8 ? "mixed" : "unproven",
          detail: `${label} classified at ${x.confidence || 0}%` +
            (textChars ? `, ${textChars} characters read` : ", no text read") +
            (x.ocrConfidence != null ? `, OCR confidence ${Math.round(x.ocrConfidence)}%` : "") +
            (found.length ? `, fields read: ${found.join(", ")}` : ", no fields read") },
        { id:"internal", label:"Internal fields & date/class logic", score:internalScore, max:20,
          state: relevantHold.length ? "fail" : internalScore >= 15 ? "pass" : internalScore >= 8 ? "mixed" : "unproven",
          detail: expected.length
            ? `${presentFields.length}/${expected.length} expected fields present` +
              (relevantHold.length ? "; material problem: " + relevantHold[0].msg : "") +
              (relevantOk.length ? "; " + relevantOk.length + " internal check(s) passed" : "") +
              (relevantReview.length ? "; " + relevantReview.length + " internal item(s) to resolve" : "")
            : (found.length ? "fields read: " + found.join(", ") : "no internal fields read") },
        { id:"cross", label:"Cross-document agreement", score:crossScore, max:20,
          state: mismatches ? "fail" : matches ? "pass" : "unproven",
          detail: myRows.length ? `${matches} match(es), ${mismatches} mismatch(es) against the rest of the documents`
            : "no comparable field pair read yet — neither agreement nor contradiction" },
        { id:"gov", label:"Government evidence", score:govScore, max:15,
          state: govState, detail: govDetail }
      ];
      const weakest = [...methods].sort((a, b) => a.score / a.max - b.score / b.max)[0];
      const nextAction = govState === "fail" ? "Verification failed for this document; get a fresh/original copy and re-run."
        : weakest.id === "gov" ? "Record the government check for this document (Step 3) — that is what can lift it."
        : weakest.id === "content" || weakest.id === "internal" ? "Send a clearer scan (front and back for cards) so fields can be read and compared."
        : weakest.id === "file" ? "Ask for the original/first-save file and compare."
        : "Add the missing companion documents so fields can cross-check.";
      return { filename: x.filename || label, type, label, score, band, plain,
        methods, caps, nextAction,
        summary: `${label}: ${score}/100 — ${plain}. ` +
          methods.map(m => `${m.label} ${m.score}/${m.max}`).join(" · ") + "." };
    });
    return { documents,
      note: (documents.length ? "" : "No document file given yet — typed/pasted fields and recorded government results are not scored as documents. Drop the files to score them. ") + "Per-document genuineness evidence score: each given document judged by file structure, readable content, internal fields, cross-document agreement and government evidence. It is evidence strength, not a probability and not proof a copy is genuine — only matching government evidence can confirm the record, and a low score means contradicted or strong editor traces, not merely an unread scan: OCR/missing-companion limits cap the score but do not brand an original as fake." };
  }

  // ---- Veridict Complete Verification ----
  // End to end, from our end: every stage Veridict can lawfully run itself
  // is run and tracked; the only human step left is the official-site check
  // government sites reserve for a person (CAPTCHA / no public API), and
  // Veridict guides it, reads the result back, and concludes automatically.
  function completeVerification(docs, result) {
    docs = docs || {}; result = result || check(docs);
    const F = result.findings || [];
    const has = (sev, re) => F.some(f => f.sev === sev && re.test(f.area + " " + f.msg));
    const bad = re => has("hold", re) ? "failed" : has("review", re) ? "blocked" : "done";
    const flow = result.govFlow || govFlow(docs);
    const anyVal = o => o && Object.values(o).some(v => v !== "" && v != null && v !== false);
    const hasDocs = ["passport","visa","i94","freshI94","i797","ead","greenCard","usCitizen","stateId","ds160"].some(k => anyVal(docs[k]))
      || (docs.fileFindings || []).length > 0;
    const hasFiles = (docs.classified || []).length > 0 || (docs.fileFindings || []).length > 0;
    const fieldsRead = ["candidate","passport","visa","i94","i797","ead","greenCard","stateId","ds160"]
      .some(k => anyVal(docs[k])) || (docs.classified || []).some(x => (x.found || []).length);
    const govState = flow.steps.some(s => s.state === "mismatch" || s.outcome === "adverse") ? "failed"
      : flow.complete ? "done"
      : flow.neededCount === 0 && !flow.pendingCount && hasDocs
          && ["us-citizen","green-card"].includes(flow.basis) ? "done" : "blocked";
    const stages = [
      { id: "intake", label: "Intake + OCR reading", state: docs.sample ? "done" : !hasFiles || !fieldsRead ? "blocked" : "done",
        detail: docs.sample ? "Sample documents — synthetic documents read in this browser tab; no real candidate, no free check used." : hasFiles && !fieldsRead ? "Files received, but no fields could be read from them yet — clearer copies are needed before checks can run."
          : hasFiles ? "Files classified, scans read on-device, fields extracted. Nothing uploads."
          : hasDocs ? "Fields were pasted/typed — no file was read, so no OCR or file evidence exists for this check."
          : "No documents given yet — nothing has been read." },
      { id: "forensics", label: "File + pixel forensics", state: docs.sample ? "done" : !(docs.fileFindings || []).length ? "blocked" : has("hold", /file|image|editor|incremental|metadata|font|patch|noise/i) ? "failed" : "done",
        detail: docs.sample ? "Sample documents — synthetic files checked the same way; no real document forensics claimed." : (docs.fileFindings || []).length ? "Editor traces, re-saves, pasted patches and metadata checked on every file." : "No file dropped yet — typed fields alone get no file forensics." },
      { id: "identity", label: "Identity cross-check", state: !(docs.candidate || {}).name ? "blocked" : has("hold", /name|dob|passport|mrz|barcode|mismatch/i) ? "failed" : "done",
        detail: "Name, birth date, passport, MRZ and barcode compared across documents." },
      { id: "status", label: "Status, class + dates",
        state: ![(docs.visa||{}).class,(docs.i94||{}).class,(docs.i797||{}).validTo,(docs.ead||{}).validTo,(docs.greenCard||{}).cardExpires,(docs.usCitizen||{}).expiry].some(Boolean) ? "blocked" : has("hold", /expir|admit|class|valid|assignment|work auth/i) ? "failed" : "done",
        detail: "Class, validity, admit-until and assignment coverage judged against today." },
      { id: "chain", label: "Document chain + missing", state: !hasDocs && !hasFiles ? "blocked" : "done",
        detail: "Every identifier generates its next check; missing documents get alternatives." },
      { id: "gov", label: "Government evidence", state: govState,
        detail: flow.steps.some(s => s.state === "mismatch" || s.outcome === "adverse")
            ? "Government record MISMATCHES the submitted copy — see Gate 3 diff."
          : flow.doneCount > 0
            ? flow.doneCount + "/" + flow.neededCount + " official checks complete (CBP / USCIS / CEAC)" +
              (flow.pendingCount ? "; one check still needs a clearer read." : ".")
          : flow.pendingCount ? "Government checks waiting on a clearer read — identifiers not extracted yet."
          : flow.neededCount === 0 ? "No government check generated for this basis."
          : flow.doneCount + "/" + flow.neededCount + " official checks complete (CBP / USCIS / CEAC)." },
      { id: "conclusion", label: "Final conclusion", state: !hasDocs && !hasFiles ? "blocked" : result.verdict === "hold" ? "failed" : "done",
        detail: binaryVerdict(docs, result).badge + " — " + binaryVerdict(docs, result).reason },
      { id: "packet", label: "Submission Readiness Packet + audit",
        state: (docs.packetGenerated || docs.reportDownloaded) ? "done" : (hasDocs || hasFiles) ? "ready" : "blocked",
        detail: (docs.packetGenerated || docs.reportDownloaded)
          ? "Report/packet generated from this check — keep it with the audit log and fresh official copies."
          : (hasDocs || hasFiles) ? "Report ready to download from this check — packet, audit log and watchlist are created when you download them."
          : "Not generated yet — run a check first." }
    ];
    const done = stages.filter(s => ["done","failed","ready"].includes(s.state)).length; // completed stages; failed = check ran and found a problem
    const nextStage = stages.find(s => s.state !== "done") || null;
    return { brand: "Veridict Complete Verification",
      tagline: "Veridict it before the client sees it.",
      stages, doneCount: done, totalCount: stages.length,
      percent: Math.round(done / stages.length * 100),
      complete: done === stages.length,
      nextAction: (() => {
        const failed = stages.find(x => x.id === "gov" && x.state === "failed")
          || stages.find(x => x.state === "failed" && x.id !== "conclusion");
        const blocked = stages.find(x => x.state === "blocked" && x.id !== "packet" && x.id !== "conclusion"
          && !(result.verdict === "ready" && (x.id === "intake" || x.id === "forensics")));
        if (failed && failed.id === "gov") return "Government evidence is adverse/mismatched — verification failed; resolve it with the original/fresh record, then re-run.";
        if (failed) return "Verification failed at: " + failed.label + " — see reasons below, get fresh/original copies, then re-run.";
        if (result.verdict === "hold") return "Verification failed — resolve the hold reasons below with fresh/original copies, then re-run.";
        if (blocked && blocked.id === "gov") return "Do the highlighted official-site check in Step 3, paste the result back — Veridict concludes automatically.";
        if (blocked) return "Resolve: " + blocked.label + " — see reasons below, then re-run.";
        return "Verification complete. Download the report / audit log below.";
      })(),
      humanStep: "Government sites require a human (CAPTCHA, no public CBP/CEAC API), so Veridict cannot log in or scrape them. Everything else — OCR, forensics, cross-checks, chain, comparison, conclusion, packet — is done by Veridict itself." };
  }

  // ---- Document chain ----
  // One document extracts identifiers; each identifier generates the next
  // official check or document to ask for, with a link to the
  // official site and the fields to compare when the evidence comes back.
  // Nothing is scraped, no captcha is solved, nobody logs in as the candidate.
  // Fresh official copies arrive as documents in the documents; the tool compares.
  const OFFICIAL = {
    cbpI94: "https://i94.cbp.dhs.gov/",
    uscisStatus: "https://egov.uscis.gov/",
    ceac: "https://ceac.state.gov/ceacstattracker/status.aspx",
    everify: "https://www.e-verify.gov/",
    i90: "https://www.uscis.gov/i-90",
    i751: "https://www.uscis.gov/i-751",
    i829: "https://www.uscis.gov/i-829",
    passportRenewal: "https://travel.state.gov/content/travel/en/passports/have-passport/renew.html",
    i9Lists: "https://www.uscis.gov/i-9-central/form-i-9-acceptable-documents",
    i129: "https://www.uscis.gov/i-129", lca: "https://flag.dol.gov/programs/labor-condition-applications",
    i140: "https://www.uscis.gov/i-140", i485: "https://www.uscis.gov/i-485",
    i765: "https://www.uscis.gov/i-765", i131: "https://www.uscis.gov/i-131",
    i539: "https://www.uscis.gov/i-539", ds160: "https://ceac.state.gov/genniv/",
    sevis: "https://studyinthestates.dhs.gov/", ssaCard: "https://www.ssa.gov/number-card",
    cbpTravel: "https://i94.cbp.dhs.gov/"
  };
  function documentChain(docs, todayStr) {
    docs = docs || {};
    const basis = authBasis(docs);
    const c = docs.candidate || {}, p = docs.passport || {}, v = docs.visa || {},
      i = docs.i94 || {}, fr = docs.freshI94 || {}, n = docs.i797 || {}, e = docs.ead || {},
      gc = docs.greenCard || {}, uc = docs.usCitizen || {}, gov = docs.gov || {}, sid = docs.stateId || {};
    const steps = [];
    const step = (id, from, identifier, action, url, compare, status) =>
      steps.push({ id, from, identifier: identifier ? mask(identifier) : "",
        action, url: url || "", compare, status,
        note: "Internal verification step. No scraping, no login as the candidate, no candidate involvement beyond supplying documents." });
    if (basis === "work-visa") {
      if (p.numberOnly || (p.number && !p.expiry && !p.mrz))
        step("passport-copy", "Passport number in email", p.number,
          "Ask for the passport bio page copy. A number alone verifies nothing.",
          "", ["name spelling", "date of birth", "expiry", "MRZ check digits"], "needed");
      if (p.number)
        step("fresh-cbp-i94", "Passport number + name + date of birth", p.number,
          "Get the fresh CBP most-recent-I-94 printout in the document documents and drop it here; it is auto-detected and compared with the submitted copy.",
          OFFICIAL.cbpI94, ["admit-until", "class of admission", "admission number", "passport number"],
          fr.admitUntil ? "done" : "needed");
      if (n.receipt)
        step("uscis-case-status", "I-797 receipt number", n.receipt,
          "Check USCIS case status from the receipt in the documents and record the exact wording.",
          OFFICIAL.uscisStatus, ["approved vs pending/denied", "form type", "petitioner", "validity dates"],
          govBinding(docs).uscisStatus ? "done" : "needed");
      if (v.applicationId || (docs.ds160 || {}).applicationId)
        step("ceac-visa-status", "Visa application / DS-160 ID", v.applicationId || "",
          "Record CEAC visa application status for the application ID in the documents. Covers the application, not current stay.",
          OFFICIAL.ceac, ["issued vs refused/processing", "visa class"],
          govBinding(docs).ceacStatus ? "done" : "needed");
      if (e.receipt)
        step("ead-case-status", "EAD receipt number", e.receipt,
          "Check the I-765 case status from the receipt and record approval and category.",
          OFFICIAL.uscisStatus, ["category", "valid-from / valid-to", "card produced/mailed"],
          govBinding(docs).uscisStatus ? "done" : "needed");
      const petitioner = n.employer || v.employer || "", submitting = c.submittingEmployer || "";
      if (petitioner && submitting && employerMatch(petitioner, submitting) === false)
        step("new-petition", "Petitioner on I-797 vs submitting employer", "",
          `Submitting employer (${submitting}) files its own petition; current approval covers ${petitioner} only. Ask for the new receipt/approval before start date.`,
          OFFICIAL.uscisStatus, ["new petitioner name", "class", "validity dates", "receipt status"], "needed");
      if (i.admissionNo && !fr.admissionNo)
        step("admission-compare", "Admission number on submitted I-94", i.admissionNo,
          "Compare against the fresh CBP record when it arrives; a changed admission number means a different entry or an edit.",
          OFFICIAL.cbpI94, ["admission number", "admit-until", "class"], "needed");
    }
    if (basis === "green-card") {
      if (!gc.mrz)
        step("green-card-back", "Green Card front (A-number, category, resident since)", gc.aNumber,
          "Ask for the back of the card and paste/drop it so the MRZ can be compared with the front.",
          "", ["name", "date of birth", "card expiry", "MRZ check digits"], "needed");
      else
        step("green-card-back", "Green Card front + back MRZ", gc.aNumber,
          "Front and back compared in this check.", "",
          ["name", "date of birth", "card expiry", "MRZ check digits"], "done");
      const cardExp = d(gc.cardExpires), today = d(todayStr) || new Date();
      if (isConditionalCategory(gc.category))
        step("remove-conditions", "Conditional category " + norm(gc.category), gc.aNumber,
          "Removal of conditions evidence: I-751 (marriage) or I-829 (investor) receipt/approval, filed in the 90 days before card expiry.",
          /C5/.test(norm(gc.category)) ? OFFICIAL.i829 : OFFICIAL.i751,
          ["receipt date", "extension length", "name", "A-number"],
          gcExtensionEvidence(docs) ? "done" : "needed");
      else if (cardExp && cardExp < today)
        step("i90-extension", "Expired 10-year card (status does not expire)", gc.aNumber,
          "Ask for the I-90 receipt notice (extends card validity) or ADIT stamp, or the renewed card.",
          OFFICIAL.i90, ["name", "A-number", "extension period"],
          gcExtensionEvidence(docs) ? "done" : "needed");
      if (gc.receipt)
        step("gc-case-status", "I-90/I-751/I-829 receipt number", gc.receipt,
          "Check USCIS case status from the receipt and record the wording.",
          OFFICIAL.uscisStatus, ["received/approved", "form type"], govBinding(docs).uscisStatus ? "done" : "needed");
    }
    if (basis === "us-citizen") {
      const docType = uc.docType || (norm(p.issuing) === "USA" ? "passport" : "");
      const exp = d(uc.expiry || p.expiry), today = d(todayStr) || new Date();
      if ((docType === "passport" || docType === "passportCard") && exp && exp < today)
        step("passport-renewal", "Expired US passport (citizenship does not expire)", uc.number || p.number,
          "Renewal is the candidate's choice; for Form I-9 they may instead present List B + List C. Never demand a specific document.",
          OFFICIAL.passportRenewal, ["name", "date of birth", "new expiry"], "needed");
      else if (docType)
        step("citizen-evidence", "Citizenship document", uc.number || uc.certificateNo || "",
          "No government lookup is needed or available for staffing. The document itself, cross-checked, is the evidence.",
          OFFICIAL.i9Lists, ["name", "date of birth", "document type"], "done");
    }

    // Connecting documents: each receipt/identifier generates its next check.
    const conn = k => docs[k] || {};
    const receiptStep = (k, form, url) => {
      const doc = conn(k);
      if (doc.receipt)
        step(k + "-case-status", CONNECTING_LABELS[k] + " receipt number", doc.receipt,
          `Check the ${form} case status on USCIS from the receipt in the documents and record the exact wording.`,
          OFFICIAL.uscisStatus, ["approved vs pending/denied", "form type", "name", "dates"],
          govBinding(docs).uscisStatus ? "done" : "needed");
      else if (Object.values(doc).some(v => v !== "" && v != null && v !== false))
        step(k + "-receipt", CONNECTING_LABELS[k], "",
          `Ask for the ${form} receipt notice so the case can be checked.`,
          url, ["receipt number", "received date", "name"], "needed");
    };
    if (basis === "work-visa") {
      receiptStep("i129", "I-129", OFFICIAL.i129);
      if (conn("lca").caseNumber)
        step("lca-disclosure", "LCA case number", conn("lca").caseNumber,
          "Compare the certified LCA (employer, worksite, wage level, validity) with the petition; DOL disclosure data is public, the candidate/employer copy controls.",
          OFFICIAL.lca, ["employer", "worksite", "validity dates", "wage level"], "needed");
      else if (conn("i129").employer || conn("i129").receipt)
        step("lca-copy", "I-129 petition", conn("i129").receipt,
          "Ask for the certified LCA behind the H-1B petition.", OFFICIAL.lca,
          ["employer", "worksite", "validity dates"], "needed");
      receiptStep("i539", "I-539", OFFICIAL.i539);
      if (conn("ds160").applicationId)
        step("ds160-ceac", "DS-160 application ID", conn("ds160").applicationId,
          "Record CEAC visa status for the DS-160 ID in the documents; issued/refused/processing.",
          OFFICIAL.ceac, ["issued vs refused", "visa class", "location"],
          govBinding(docs).ceacStatus ? "done" : "needed");
      if (conn("i20").sevisId)
        step("sevis-dso", "SEVIS ID on I-20", conn("i20").sevisId,
          "SEVIS is not a public lookup: use the DSO confirmation document in the documents. Do not log in as the student.",
          OFFICIAL.sevis, ["program dates", "OPT recommendation", "employer on STEM I-20"], "needed");
    }
    receiptStep("i140", "I-140", OFFICIAL.i140);
    receiptStep("i485", "I-485", OFFICIAL.i485);
    receiptStep("i765", "I-765", OFFICIAL.i765);
    receiptStep("i131", "I-131", OFFICIAL.i131);
    receiptStep("i90", "I-90", OFFICIAL.i90);
    receiptStep("i751", "I-751", OFFICIAL.i751);
    receiptStep("i829", "I-829", OFFICIAL.i829);
    if (conn("socialSecurity").legend || conn("socialSecurity").name)
      step("ssn-legend", "Social Security card legend", "",
        "Read the legend only. Unrestricted = List C after hire; restricted legends are not List C. Never record or send the SSN number.",
        OFFICIAL.ssaCard, ["legend wording", "name"], "done");
    if (conn("travelHistory").latestEntry || conn("travelHistory").entries)
      step("travel-history-compare", "CBP travel history", (docs.passport || {}).number,
        "Compare the CBP travel-history copy in the documents: latest entry against the submitted I-94.",
        OFFICIAL.cbpTravel, ["latest entry date", "class", "admit-until"],
        fr.admitUntil ? "done" : "needed");
    for (const k of ["offerLetter","paystub","w2"])
      if (conn(k).employer)
        step(k + "-employer", CONNECTING_LABELS[k] + " employer", "",
          `Employer on the ${CONNECTING_LABELS[k].toLowerCase()} was compared with the petitioner/submitting employer in this check. Amounts and SSN numbers are never recorded.`,
          "", ["employer name", "name", k === "w2" ? "tax year" : "date"], "done");
    if (sid.number && !(docs.barcodeText || sid.barcodeText))
      step("state-id-barcode", "State ID front", sid.number,
        "Scan the PDF417 barcode on the back and paste the decoded payload; it is compared with the printed fields.",
        "", ["name", "date of birth", "expiry", "license number"], "needed");
    else if (docs.barcodeText || sid.barcodeText)
      step("state-id-barcode", "State ID barcode payload", sid.number,
        "Barcode compared with printed fields in this check.", "",
        ["name", "date of birth", "expiry", "license number"], "done");
    step("i9-after-hire", "Work authorization basis: " + basis, "",
      "After hire only: employee chooses one List A, or List B + List C, for Form I-9. Employer must not specify documents or pre-screen with I-9/E-Verify.",
      OFFICIAL.i9Lists, ["employee's chosen document(s)", "unexpired where a date is printed"], "later");
    return steps;
  }


  // Chain graph: candidate -> supplied documents -> next official checks.
  // Nodes/edges are plain data so the page can draw it and the packet can
  // print it as text. Identifiers stay masked.
  function documentChainGraph(docs, todayStr) {
    docs = docs || {};
    const nodes = [{ id: "candidate", label: (docs.candidate || {}).name || "Candidate", kind: "candidate", status: "done" }];
    const edges = [], seen = new Set(["candidate"]);
    const addNode = (id, label, kind, status) => {
      if (!seen.has(id)) { seen.add(id); nodes.push({ id, label, kind, status: status || "" }); }
    };
    const present = new Set(docs.presentTypes || []);
    for (const x of docs.classified || []) if (x.type) present.add(x.type);
    for (const [type, label] of Object.entries(DOC_LABELS)) {
      if (type === "unknown") continue;
      const doc = docs[type] || {};
      const has = present.has(type) || Object.values(doc).some(v => v !== "" && v != null && v !== false);
      if (!has) continue;
      const filed = present.has(type);
      addNode("doc:" + type, filed ? label : label + " (text fields, no file)", "document", filed ? "done" : "needed");
      edges.push({ from: "candidate", to: "doc:" + type, label: filed ? "supplied file" : "text fields only — copy still needed", status: filed ? "done" : "needed" });
    }
    for (const st of documentChain(docs, todayStr)) {
      addNode("from:" + st.from, st.from, "identifier", st.status);
      addNode("check:" + st.id, st.action, "official-check", st.status);
      edges.push({ from: "from:" + st.from, to: "check:" + st.id,
        label: st.identifier ? "identifier " + st.identifier : "next check", status: st.status, url: st.url || "" });
    }
    return { nodes, edges };
  }


  // ---- One document fetches the rest ----
  // Given even ONE document, Veridict tries every lawful route that
  // document unlocks: identifiers read from it (passport number, receipt,
  // application ID, class, employer...) generate the related government
  // records and companion documents to fetch next, in priority order, so
  // the whole set of documents is gathered as early as possible. A route whose
  // identifier was not read yet is "needs-read" (clearer scan / type it),
  // never a blocker for the other routes. A route with no lawful fetch
  // (no public lookup exists) is listed once as ignore — tried, closed,
  // not chased. Fetching stays lawful: guided official-site check or
  // asking for the copy; no scraping, no login as the candidate.
  function relatedFetchChain(docs, dateStr) {
    docs = docs || {};
    const c = docs.candidate || {}, p = docs.passport || {}, v = docs.visa || {},
      i = docs.i94 || {}, fr = docs.freshI94 || {}, n = docs.i797 || {}, e = docs.ead || {},
      gc = docs.greenCard || {}, uc = docs.usCitizen || {}, gov = docs.gov || {},
      sid = docs.stateId || {}, res = docs.resume || {};
    const present = new Set(docs.presentTypes || []);
    const presentFiles = new Set(docs.presentTypes || []);
    for (const x of docs.classified || []) if (x.type && x.type !== "unknown") { present.add(x.type); presentFiles.add(x.type); }
    const TYPES = ["passport","visa","i94","freshI94","i797","ead","resume","stateId",
      "greenCard","passportCard","citizenDoc", ...CONNECTING];
    for (const t of TYPES) {
      const doc = docs[t] || {};
      if (Object.values(doc).some(x => x !== "" && x != null && x !== false)) present.add(t);
    }
    if (uc.docType) present.add("citizenDoc");
    const label = t => DOC_LABELS[t] || t;
    const cls = norm(detectedClass(docs));
    const name = c.name || p.name || i.name || v.name || gc.name || sid.name || res.name || "";
    const dob = c.dob || p.dob || i.dob || fr.dob || gc.dob || uc.dob || sid.dob || "";
    const passportNo = p.number || i.passportNo || fr.passportNo || v.passportNo || "";
    const items = [], seen = new Map();
    // status: in-pack | fetchable-now | ask-now | needs-read | ignore
    const add = (from, target, targetLabel, via, viaValue, source, priority, action, url) => {
      const key = target + "|" + source + "|" + (source === "government" ? String(viaValue || "") : "");
      if (seen.has(key)) { const prev = seen.get(key);
        if (prev.from !== from && !prev.alsoFrom.includes(label(from))) prev.alsoFrom.push(label(from));
        if (prev.status === "needs-read" && viaValue) { prev.status = source === "government" ? "fetchable-now" : "ask-now";
          prev.identifier = mask(viaValue); prev.missingDetails = []; prev.action = action; }
        else if (priority < prev.priority && viaValue) { prev.priority = priority; prev.via = via; prev.action = action; }
        return; }
      let status;
      if (presentFiles.has(target) || (target === "freshI94" && fr.admitUntil) ||
          (target === "uscisStatus" && govBinding(docs).uscisStatus) ||
          (target === "ceacStatus" && govBinding(docs).ceacStatus) ||
          (target === "greenCardBack" && gc.mrz) ||
          (target === "stateIdBarcode" && (docs.barcodeText || sid.barcodeText)))
        status = "in-pack";
      else if (source === "ignore") status = "ignore";
      else if (!viaValue) status = "needs-read";
      else status = source === "government" ? "fetchable-now" : "ask-now";
      const missingDetails = status !== "needs-read" ? [] :
        (target === "freshI94" || target === "travelHistory")
          ? [["name", name], ["date of birth", dob], ["passport number", passportNo]]
              .filter(([, val]) => !val).map(([k]) => k)
        : target === "ceacStatus" ? ["application / DS-160 ID"]
        : target === "uscisStatus" ? ["receipt number"] : [via];
      const item = { from, fromLabel: label(from), alsoFrom: [], target, targetLabel,
        via, identifier: viaValue ? mask(viaValue) : "", source, status, priority, missingDetails,
        action: status === "needs-read"
          ? "Waiting on " + (missingDetails.join(" + ") || via) + " — read it from the given document (clearer scan) or type it, then this fetch opens. Other routes continue meanwhile."
          : action, url: url || "" };
      items.push(item); seen.set(key, item);
    };
    const cbpVia = passportNo && name && dob ? passportNo : "";
    const cbp = from => {
      add(from, "freshI94", "Fresh CBP I-94 (government stay record)",
        "name + date of birth + passport number", cbpVia, "government", 1,
        "Fetch on i94.cbp.dhs.gov (Get Most Recent I-94) with the values read from the given document; drop the printout back in — compared automatically.", OFFICIAL.cbpI94);
      add(from, "travelHistory", "CBP travel history",
        "name + date of birth + passport number", cbpVia, "government", 3,
        "Same CBP site: travel history supports the fresh I-94 (latest entry, class).", OFFICIAL.cbpTravel);
    };
    const uscis = (from, receipt, what) => add(from, "uscisStatus",
      "USCIS case status" + (what ? " (" + what + ")" : ""), "receipt number", receipt,
      "government", 2, "Fetch on egov.uscis.gov from the receipt read on the given document; paste the exact status wording back.", OFFICIAL.uscisStatus);
    const ceac = (from, appId) => add(from, "ceacStatus", "CEAC visa application status",
      "application / DS-160 ID", appId, "government", 2,
      "Fetch on ceac.state.gov from the ID read on the given document; record issued/refused/processing.", OFFICIAL.ceac);
    const ask = (from, target, via, viaValue, priority, why) =>
      add(from, target, label(target), via, viaValue, "ask", priority,
        "Ask for this copy now — " + why, "");

    if (present.has("i94")) {
      cbp("i94");
      ask("i94", "passport", "passport number on the I-94", i.passportNo || passportNo, 1,
        "the I-94 names the passport; its bio page proves name/DOB/expiry and unlocks the CBP fetch.");
      if (cls !== "TN") ask("i94", "visa", "class of admission", i.class || cls, 2,
        "the visa foil for this class cross-checks name, class and validity.");
      if (["H1B","L1","L1A","L1B","O1","O1A","O1B"].includes(cls))
        ask("i94", "i797", "class of admission", i.class || cls, 1,
          "this class needs the I-797 approval; its receipt then unlocks the USCIS fetch.");
      if (cls === "F1" || cls === "H4")
        ask("i94", "ead", "class of admission", i.class || cls, 1,
          "work on this class rests on the EAD card; its receipt/category unlock the USCIS fetch.");
      if (cls === "F1") ask("i94", "i20", "F-1 class", i.class || cls, 2,
        "the I-20 shows OPT/STEM recommendation behind the stay.");
    }
    if (present.has("passport")) {
      cbp("passport");
      ask("passport", "i94", "passport number", p.number, 1,
        "the submitted I-94 is compared against the fresh CBP record this passport unlocks.");
      if (cls !== "TN") ask("passport", "visa", "passport number", p.number, 2,
        "the visa foil sits in this passport; class/validity cross-check the stay.");
      add("passport", "passportGenuinenessLookup", "Passport genuineness lookup",
        "passport number", p.number, "ignore", 9,
        "No public government lookup proves a passport genuine — ignored, not chased. MRZ check digits + fresh CBP match carry this instead.", "");
    }
    if (present.has("visa")) {
      ceac("visa", v.applicationId || (docs.ds160 || {}).applicationId);
      cbp("visa");
      ask("visa", "passport", "passport number on the visa", v.passportNo || passportNo, 1,
        "bio page proves the identity the visa was issued to.");
      ask("visa", "i94", "visa class", v.class, 1,
        "the I-94, not the visa, controls current stay.");
      if (["H1B","L1","L1A","L1B","O1","O1A","O1B"].includes(cls))
        ask("visa", "i797", "visa class / petitioner", v.employer || v.class, 2,
          "approval notice behind this visa class; receipt unlocks USCIS fetch.");
    }
    if (present.has("ead")) {
      uscis("ead", e.receipt, "I-765");
      ask("ead", "i765", "EAD category", e.category, 2,
        "the I-765 receipt notice carries the receipt number for the USCIS fetch.");
      if (norm(e.category) === "C09") ask("ead", "i485", "category C09", e.category, 1,
        "a C09 EAD rests on a pending I-485; its receipt unlocks the USCIS fetch.");
      if (/^C03/.test(norm(e.category))) ask("ead", "i20", "category " + e.category, e.category, 1,
        "OPT/STEM EAD rests on the I-20 recommendation.");
      if (norm(e.category) === "C26") { cbp("ead");
        ask("ead", "i94", "category C26 (H-4)", e.category, 1,
          "H-4 stay record behind this EAD; fresh CBP comparison follows."); }
      ask("ead", "passport", "name / A-number on the card", e.aNumber || name, 2,
        "bio page anchors the identity on the card and unlocks the CBP fetch.");
      add("ead", "eadGenuinenessLookup", "EAD card genuineness lookup",
        "card number", e.cardNo || e.aNumber, "ignore", 9,
        "No public recruiter lookup for EAD cards — ignored. USCIS case status + category/date logic carry this instead.", "");
    }
    if (present.has("i797")) {
      uscis("i797", n.receipt, "petition");
      ask("i797", "i129", "petitioner", n.employer, 3,
        "petition copy behind the approval (supporting).");
      if (cls === "H1B") ask("i797", "lca", "petitioner", n.employer, 3,
        "certified LCA behind the H-1B petition; its case number is compared with DOL data.");
      cbp("i797");
      ask("i797", "i94", "beneficiary / class", n.name || name, 1,
        "stay record for the approved class; fresh CBP comparison follows.");
      ask("i797", "passport", "beneficiary name", n.name || name, 2,
        "bio page anchors beneficiary identity and unlocks the CBP fetch.");
    }
    if (present.has("greenCard")) {
      add("greenCard", "greenCardBack", "Back of the Green Card (MRZ)",
        "A-number", gc.aNumber, "ask", 1,
        "Ask for the back now — its MRZ is the second printing of name/DOB/expiry.", "");
      if (isConditionalCategory(gc.category))
        ask("greenCard", /C5/.test(norm(gc.category)) ? "i829" : "i751",
          "conditional category", gc.category, 1,
          "removal-of-conditions receipt extends this card; receipt unlocks USCIS fetch.");
      else if (gc.cardExpires && d(gc.cardExpires) && d(gc.cardExpires) < (d(dateStr) || new Date()))
        ask("greenCard", "i90", "expired 10-year card", gc.aNumber, 1,
          "I-90 receipt extends card validity (status itself does not expire).");
      uscis("greenCard", gc.receipt, "card case");
      add("greenCard", "greenCardLookup", "Green Card genuineness lookup",
        "A-number", gc.aNumber, "ignore", 9,
        "No public lookup for Form I-551 — ignored. Front/back MRZ agreement carries this; E-Verify is after hire only.", "");
    }
    if (present.has("stateId")) {
      add("stateId", "stateIdBarcode", "State ID barcode (back, PDF417)",
        "license number", sid.number, "ask", 2,
        "Scan/paste the back barcode — compared with the printed front fields.", "");
      ask("stateId", "passport", "name + date of birth on the ID", name && dob ? name : "", 2,
        "identity anchor: ID name/DOB must agree with the passport, which then unlocks the CBP fetch.");
      add("stateId", "stateIdLookup", "State ID / DMV record lookup",
        "license number", sid.number, "ignore", 9,
        "No lawful recruiter DMV lookup — ignored. Barcode-vs-print agreement carries this instead.", "");
    }
    if (present.has("resume")) {
      const emp = res.employer || c.submittingEmployer || "";
      ask("resume", "offerLetter", "employer on the resume", emp, 4,
        "offer letter employer is compared with the petitioner/submitting employer.");
      ask("resume", "paystub", "employer on the resume", emp, 4,
        "redacted paystub employer/date support the employment chain (amounts never recorded).");
      ask("resume", "passport", "candidate name", res.name || name, 2,
        "identity anchor that unlocks the CBP fetch.");
    }
    if (present.has("freshI94")) {
      ask("freshI94", "i94", "admission number", fr.admissionNo, 1,
        "the submitted copy is compared field-by-field with this fresh record.");
      ask("freshI94", "passport", "passport number on the fresh record", fr.passportNo, 1,
        "bio page must match the passport the government record was fetched with.");
    }
    if (present.has("citizenDoc") || present.has("passportCard"))
      add(present.has("passportCard") ? "passportCard" : "citizenDoc",
        "citizenLookup", "Citizenship record lookup", "document number",
        uc.number || uc.certificateNo || p.number, "ignore", 9,
        "No staffing lookup for citizenship documents — ignored. The document itself, cross-checked, is the evidence; I-9 is after hire.", "");
    // Connecting documents: each receipt/ID fetches its government status,
    // and each one points at the document behind it.
    for (const k of ["i129","i140","i485","i765","i131","i539","i90","i751","i829"]) {
      if (!present.has(k)) continue;
      uscis(k, (docs[k] || {}).receipt, CONNECTING_LABELS[k]);
      if (k === "i129" && cls === "H1B")
        ask("i129", "lca", "petitioner", (docs.i129 || {}).employer, 3,
          "certified LCA behind this petition.");
      if (k === "i485") ask("i485", "ead", "pending I-485", (docs.i485 || {}).receipt, 3,
        "C09 EAD, if issued, rests on this application.");
      if (k === "i765") ask("i765", "ead", "I-765 receipt", (docs.i765 || {}).receipt, 2,
        "the card produced from this application.");
    }
    if (present.has("ds160")) ceac("ds160", (docs.ds160 || {}).applicationId);
    if (present.has("i20")) {
      ask("i20", "ead", "OPT/STEM recommendation", (docs.i20 || {}).sevisId || name, 2,
        "EAD card issued from this recommendation.");
      add("i20", "sevisLookup", "SEVIS record lookup", "SEVIS ID",
        (docs.i20 || {}).sevisId, "ignore", 9,
        "SEVIS is not a public lookup — ignored. DSO confirmation document in the documents carries this; never log in as the student.", "");
    }
    if (present.has("lca"))
      add("lca", "lcaDisclosure", "DOL LCA disclosure comparison", "LCA case number",
        (docs.lca || {}).caseNumber, "government", 3,
        "Compare employer/worksite/wage level/validity with the petition; DOL disclosure data is public.", OFFICIAL.lca);
    if (present.has("socialSecurity"))
      add("socialSecurity", "ssnLookup", "SSN verification lookup", "SSN",
        (docs.socialSecurity || {}).name, "ignore", 9,
        "SSN verification is employer-after-hire only (E-Verify/SSNVS) — ignored pre-submission. Legend wording only; the number is never recorded.", "");
    for (const k of ["offerLetter","paystub","w2"])
      if (present.has(k))
        ask(k, "i797", "employer", (docs[k] || {}).employer, 3,
          "petitioner on the approval must agree with this employer, or the timeline must explain it.");
    if (present.has("travelHistory")) cbp("travelHistory");


    // ---- Detail map: every detail on every given document ----
    // Each readable detail is a fetch key: employer, A-number, receipt,
    // category, class, SEVIS/DS-160/LCA ids, annotation, expiry. Routes
    // already added above de-duplicate; government fetches stay separate
    // per identifier so several receipts each get their own USCIS check.
    const employer = v.employer || n.employer || res.employer || c.submittingEmployer ||
      (docs.i129 || {}).employer || (docs.lca || {}).employer ||
      (docs.offerLetter || {}).employer || (docs.paystub || {}).employer || (docs.w2 || {}).employer || "";
    const aNumber = e.aNumber || gc.aNumber || (docs.i485 || {}).aNumber || "";
    const firstPresent = [...present][0] || "passport";
    if (passportNo) cbp(firstPresent);
    for (const k of ["i129","i140","i485","i765","i131","i539","i90","i751","i829","ead","i797","greenCard"])
      if (present.has(k) && (docs[k] || {}).receipt)
        uscis(k, (docs[k] || {}).receipt, CONNECTING_LABELS[k] || label(k));
    if ((docs.ds160 || {}).applicationId) ceac("ds160", (docs.ds160 || {}).applicationId);
    if (v.applicationId) ceac("visa", v.applicationId);
    if ((docs.i20 || {}).sevisId) ask("i20", "passport", "SEVIS ID / name", (docs.i20 || {}).sevisId, 2,
      "bio page anchors the student identity behind the SEVIS record.");
    if (aNumber) ask(firstPresent, "i485", "A-number", aNumber, 3,
      "adjustment receipt behind this A-number, if any; its receipt unlocks the USCIS fetch.");
    if (employer && ["H1B","H1B1","E3"].includes(cls))
      ask(firstPresent, "lca", "employer / petitioner", employer, 2,
        "certified LCA for this employer; case number is compared with DOL disclosure data.");
    if (employer) ask(firstPresent, "offerLetter", "employer / petitioner", employer, 4,
      "offer employer must agree with the petitioner/submitting employer.");
    // Class routes from any stay record (submitted or fresh).
    for (const src of ["i94","freshI94"]) {
      if (!present.has(src)) continue;
      const sc = norm((docs[src] || {}).class || cls);
      if (["H1B","H1B1","E3"].includes(sc)) ask(src, "lca", "class of admission", sc, 2,
        "certified LCA behind this work class.");
      if (["H4","L2","L2S"].includes(sc)) ask(src, "i797", "dependent class", sc, 1,
        "principal spouse approval behind this dependent stay.");
      if (sc === "F2") ask(src, "i20", "dependent class", sc, 1,
        "principal F-1 I-20 behind this dependent stay.");
      if (sc === "TN") ask(src, "offerLetter", "TN class", sc, 1,
        "TN support/offer letter — TN has no visa foil, the letter carries the job basis.");
      if (sc === "J1") add(src, "ds2019", "DS-2019 (exchange visitor)", "J-1 class", sc, "ask", 1,
        "Ask for this copy now — DS-2019 carries program dates behind the J-1 stay.", "");
      if ((docs[src] || {}).admissionNo) add(src, "admissionLookup", "Admission-number lookup",
        "admission number", (docs[src] || {}).admissionNo, "ignore", 9,
        "No public lookup by admission number alone — ignored. Fresh CBP fetch by name+DOB+passport carries this.", "");
      if (src === "freshI94") {
        if (sc !== "TN") ask(src, "visa", "class on fresh record", sc, 2,
          "visa foil cross-checks the class the government record shows.");
        if (["H1B","L1","L1A","L1B","O1","O1A","O1B"].includes(sc)) ask(src, "i797", "class on fresh record", sc, 1,
          "approval behind the class on the fresh government record.");
        if (sc === "F1" || sc === "H4") ask(src, "ead", "class on fresh record", sc, 1,
          "work on this class rests on the EAD card.");
        if (sc === "F1") ask(src, "i20", "F-1 class", sc, 2, "OPT/STEM recommendation behind the stay.");
      }
    }
    if (present.has("passport")) {
      ask("passport", "stateId", "name + date of birth", name && dob ? name : "", 3,
        "US ID name/DOB must agree with the passport.");
      ask("passport", "resume", "candidate name", p.name || name, 4,
        "resume identity/employer chain starts from this name.");
      ask("passport", "ds160", "passport number", p.number, 3,
        "DS-160 confirmation ID then unlocks the CEAC fetch.");
    }
    if (present.has("visa")) {
      if (v.employer) ask("visa", "i797", "petitioner printed on visa", v.employer, 1,
        "approval notice for the petitioner named on the foil; receipt unlocks USCIS fetch.");
      if (v.annotation) uscis("visa", (String(v.annotation).match(/[A-Z]{3}\d{10}/) || [])[0] || "",
        "receipt in visa annotation");
      ask("visa", "ds160", "visa application", v.applicationId || v.class, 3,
        "DS-160 ID unlocks the CEAC fetch if not printed on the foil.");
    }
    if (present.has("ead")) {
      const cat = norm(e.category);
      const EAD_UNDER = { C08: ["i589", "I-589 asylum application"], A05: ["asylumGrant", "Asylum grant letter"],
        C33: ["i821d", "I-821D DACA approval"], A12: ["i821", "I-821 TPS approval"],
        C19: ["i821", "I-821 TPS approval"], C31: ["i360", "I-360 VAWA approval"],
        C10: ["i485", "I-485 (suspension/cancellation)"], C16: ["i485", "I-485 (registry)"],
        C18: ["removalOrder", "Final removal order / supervision papers"],
        C11: ["paroleDoc", "Parole document (I-94 parole stamp)"], C24: ["i485", "I-485 (LIFE Act)"] };
      if (EAD_UNDER[cat]) add("ead", EAD_UNDER[cat][0], EAD_UNDER[cat][1],
        "EAD category " + e.category, e.category, "ask", 1,
        "Ask for this copy now — the document this EAD category rests on.", "");
      if (e.aNumber) ask("ead", "greenCard", "A-number on card", e.aNumber, 3,
        "if residence was granted, the I-551 replaces this card as work evidence.");
      ask("ead", "stateId", "name on card", e.name || name, 3,
        "US ID identity must agree with the card.");
      ask("ead", "socialSecurity", "name on card", e.name || name, 4,
        "SS card legend only (number never recorded) — restricted legend must match EAD basis.");
    }
    if (present.has("i797")) {
      ask("i797", "visa", "beneficiary / class", n.name || name, 2,
        "visa foil issued from this approval cross-checks class/validity.");
      if (["H1B1","E3"].includes(cls)) ask("i797", "lca", "petitioner", n.employer, 2,
        "certified LCA behind this class too, not only H-1B.");
    }
    if (present.has("greenCard")) {
      const gcat = norm(gc.category);
      if (/^(CR|IR)/.test(gcat)) add("greenCard", "i130", "I-130 family petition receipt",
        "resident category", gc.category, "ask", 2,
        "Ask for this copy now — family petition behind this category; receipt unlocks USCIS fetch.", "");
      if (/^E[BC]/.test(gcat) || /^EW/.test(gcat)) ask("greenCard", "i140", "resident category", gc.category, 2,
        "immigrant petition behind this employment category.");
      if (/^(DV|AS|RE)/.test(gcat)) ask("greenCard", "passport", "resident category", gc.category, 2,
        "bio page anchors identity for diversity/asylee/refugee categories.");
      ask("greenCard", "stateId", "name + date of birth", name && dob ? name : "", 3,
        "US ID must agree with the card.");
      ask("greenCard", "socialSecurity", "name on card", gc.name || name, 4,
        "SS card legend only — unrestricted legend expected for residents.");
    }
    if (present.has("stateId")) {
      ask("stateId", "ead", "name + date of birth", name && dob ? name : "", 2,
        "work-authorization card behind this identity, if the basis needs one.");
      ask("stateId", "greenCard", "name + date of birth", name && dob ? name : "", 3,
        "resident card behind this identity, if that is the claimed basis.");
      ask("stateId", "resume", "name on ID", sid.name || name, 4,
        "resume identity chain from this name.");
    }
    if (present.has("resume")) {
      ask("resume", "w2", "employer on resume", res.employer || employer, 4,
        "redacted W-2 employer/year support the employment chain.");
      ask("resume", "i797", "employer on resume", res.employer || employer, 3,
        "approval petitioner must agree with the resume employer.");
      ask("resume", "stateId", "candidate name", res.name || name, 3,
        "US ID identity agreement with the resume name.");
      ask("resume", "i94", "candidate name", res.name || name, 2,
        "stay record behind the claimed work history; fresh CBP comparison follows.");
    }
    if (present.has("citizenDoc") || present.has("passportCard")) {
      const src = present.has("passportCard") ? "passportCard" : "citizenDoc";
      ask(src, "stateId", "name + date of birth", name && dob ? name : "", 3,
        "US ID agreement with the citizenship document.");
      ask(src, "socialSecurity", "citizen name", name, 4,
        "SS card legend only — unrestricted expected for citizens.");
      if (src === "passportCard") ask(src, "passport", "passport card number", uc.number || name, 3,
        "passport book, if held, is the stronger identity anchor.");
    }
    if (present.has("email")) {
      ask("email", "resume", "candidate name in email", name, 3, "resume behind the emailed claim.");
      ask("email", "passport", "candidate name in email", name, 2,
        "identity anchor that unlocks the CBP fetch.");
    }
    // Connecting documents point at each other, not only at USCIS.
    const CONNECT_ASK = {
      i140: [["i485", "approved/pending I-140", 2, "adjustment application this petition feeds."],
             ["offerLetter", "petitioner", 4, "offer employer vs petitioner agreement."]],
      i131: [["i485", "pending I-485", 2, "advance parole rests on the pending adjustment."],
             ["ead", "combo-card basis", 3, "EAD issued with this travel document, if combo."],
             ["passport", "applicant name", 2, "identity anchor + CBP fetch unlock."]],
      i539: [["i94", "extension/change request", 1, "stay record this filing extends/changes."],
             ["i797", "principal approval", 2, "principal approval behind a dependent I-539."],
             ["passport", "applicant name", 2, "identity anchor + CBP fetch unlock."]],
      i90: [["greenCard", "renewal receipt", 1, "card this receipt extends."]],
      i751: [["greenCard", "removal-of-conditions receipt", 1, "conditional card this receipt extends."]],
      i829: [["greenCard", "removal-of-conditions receipt", 1, "conditional card this receipt extends."]],
      ds160: [["visa", "DS-160 confirmation", 2, "visa issued from this application."],
              ["passport", "applicant name", 2, "identity anchor + CBP fetch unlock."]],
      i20: [["visa", "F-1 class", 2, "visa foil for this student record."],
            ["stateId", "student name", 3, "US ID agreement with the I-20 name."]],
      socialSecurity: [["ead", "SS legend", 2, "restricted legend rests on a valid EAD."],
                       ["greenCard", "SS legend", 3, "unrestricted legend rests on residence/citizenship."]],
      offerLetter: [["paystub", "employer", 4, "pay evidence for the offered job."],
                    ["w2", "employer", 4, "year-end wage evidence for this employer."],
                    ["resume", "employer", 4, "resume claim behind this offer."]],
      paystub: [["w2", "employer", 4, "W-2 must agree with paystub employer/year."],
                ["offerLetter", "employer", 4, "offer behind this pay."]],
      w2: [["paystub", "employer", 4, "recent paystub must agree with W-2 employer."],
           ["offerLetter", "employer", 4, "offer behind this wage record."]],
      lca: [["i129", "LCA case number", 2, "petition filed on this certified LCA."],
            ["i797", "LCA case number", 2, "approval behind this LCA."],
            ["offerLetter", "employer/worksite", 4, "offer job vs LCA job/worksite agreement."]],
      travelHistory: [["i94", "latest entry", 1, "submitted copy vs government travel record."],
                      ["passport", "passport number", 2, "identity anchor for the travel record."]]
    };
    for (const [k, rows] of Object.entries(CONNECT_ASK)) {
      if (!present.has(k)) continue;
      for (const [target, via, pri, why] of rows)
        ask(k, target, via, (docs[k] || {}).receipt || (docs[k] || {}).employer ||
          (docs[k] || {}).caseNumber || (docs[k] || {}).sevisId || name, pri, why);
    }

    // ---- Expiry- and class-driven fetches: dates on given documents ----
    const today = d(dateStr) || new Date(); today.setHours(0, 0, 0, 0);
    const within = (dateStr, daysAhead) => { const dt = d(dateStr);
      return dt && dt <= new Date(today.getTime() + daysAhead * 864e5); };
    if (present.has("visa") && within(v.expiry, 0))
      ask("visa", "i797", "visa expiry " + v.expiry, v.expiry, 1,
        "foil is expired for entry; the latest extension approval is what proves status today.");
    if (present.has("passport") && within(p.expiry, 183))
      add("passport", "passportRenewal", "Passport renewal / new passport",
        "passport expiry " + p.expiry, p.expiry, "ask", 2,
        (d(p.expiry) && d(p.expiry) < today
          ? "Ask now — passport is already expired; a renewed passport changes the number the CBP fetch uses."
          : "Ask now — passport expires within 6 months; many entries need 6-month validity, and a renewed passport changes the number the CBP fetch uses."), "");
    if (present.has("ead") && within(e.validTo, 180))
      ask("ead", "i765", "EAD valid-to " + e.validTo, e.validTo, 1,
        "card expires within 180 days (or already has); renewal receipt + auto-extension notice carry work proof.");
    if (present.has("greenCard") && within(gc.cardExpires, 90) && !isConditionalCategory(gc.category))
      ask("greenCard", "i90", "card expiry " + gc.cardExpires, gc.cardExpires, 1,
        "10-year card near expiry; I-90 receipt extends validity (status itself does not expire).");
    if (present.has("stateId") && (sid.limitedTerm || /limited/i.test(String(sid.type || ""))))
      ask("stateId", "i797", "limited-term ID", sid.number || name, 1,
        "limited-term ID was issued against lawful-presence evidence running to its expiry; that approval/I-94 is the document behind it.");
    for (const src of ["i94", "freshI94"]) {
      if (!present.has(src)) continue;
      const doc = docs[src] || {}, sc = norm(doc.class || cls);
      if (/^D\s*\/\s*S$/i.test(String(doc.admitUntil || "")) && sc === "F1")
        ask(src, "i20", "admit-until D/S", doc.admitUntil, 1,
          "duration-of-status stay rests on the I-20 program/OPT dates.");
      if (/^D\s*\/\s*S$/i.test(String(doc.admitUntil || "")) && sc === "J1")
        add(src, "ds2019", "DS-2019 (exchange visitor)", "admit-until D/S", doc.admitUntil, "ask", 1,
          "Ask for this copy now — DS-2019 program dates carry a D/S J-1 stay.", "");
      if (sc === "O1" || sc === "O1A" || sc === "O1B")
        add(src, "itinerary", "O-1 itinerary / agent letter", "O-1 class", sc, "ask", 2,
          "Ask for this copy now — itinerary/agent letter must agree with the petition employer and dates.", "");
      if (sc === "H4")
        add(src, "marriageCert", "Marriage certificate (principal link)", "H-4 class", sc, "ask", 2,
          "Ask for this copy now — links the dependent to the principal approval.", "");
      if (sc === "L2S")
        add(src, "eadLookup", "Separate EAD for L-2S", "L-2S class", sc, "ignore", 9,
          "L-2S is work-authorized incident to status — no EAD to fetch; the I-94 class itself is the evidence.", "");
      if (["B1", "B2", "B1B2"].includes(sc))
        add(src, "workAuthLookup", "Work authorization for visitor class", "visitor class", sc, "ignore", 9,
          "Visitor class carries no work authorization to fetch — a work class/EAD document would have to replace it.", "");
    }
    if (present.has("offerLetter"))
      ask("offerLetter", "lca", "employer / job on offer", (docs.offerLetter || {}).employer, 3,
        "certified LCA job/wage/worksite must agree with the offered job.");
    for (const k of ["paystub", "w2"])
      if (present.has(k))
        add(k, "taxTranscript", "IRS tax transcript", "employer on " + label(k),
          (docs[k] || {}).employer, "ignore", 9,
          "IRS transcripts are the candidate's own record, not a recruiter fetch — ignored. Employer/year agreement in the documents carries this.", "");
    if (present.has("travelHistory"))
      ask("travelHistory", "passport", "entries on travel history", name, 2,
        "passport entry stamps/pages must agree with the government entry list.");

    // ---- Second-order chain: what each fetched document then unlocks ----
    const UNLOCKS = { passport: ["Fresh CBP I-94", "CBP travel history", "Visa foil check"],
      i797: ["USCIS case status (receipt)", "Fresh CBP comparison"],
      i94: ["Fresh CBP I-94 comparison"], visa: ["CEAC status", "Fresh CBP I-94"],
      ead: ["USCIS case status (receipt)"], ds160: ["CEAC status"],
      i485: ["USCIS case status", "C09 EAD"], i765: ["USCIS case status", "EAD card"],
      i751: ["USCIS case status"], i829: ["USCIS case status"], i90: ["USCIS case status"],
      i140: ["USCIS case status", "I-485"], lca: ["DOL disclosure comparison"],
      greenCard: ["Back-of-card MRZ check"], stateId: ["Barcode-vs-print check"],
      i20: ["OPT/STEM EAD check"], resume: ["Offer / paystub chain"] };
    for (const x of items) x.unlocks = UNLOCKS[x.target] || [];

    const rank = { "fetchable-now": 0, "ask-now": 1, "needs-read": 2, "in-pack": 3, "ignore": 4 };
    items.sort((a, b) => rank[a.status] - rank[b.status] || a.priority - b.priority);
    const count = s => items.filter(x => x.status === s).length;
    const fetchOrder = items.filter(x => ["fetchable-now","ask-now","needs-read"].includes(x.status));
    return { items, fetchOrder,
      given: [...present].map(t => ({ type: t, label: label(t) })),
      counts: { fetchableNow: count("fetchable-now"), askNow: count("ask-now"),
        needsRead: count("needs-read"), inPack: count("in-pack"), ignored: count("ignore") },
      nextFetch: fetchOrder[0] || null,
      routeMap: items.reduce((m, x) => { (m[x.fromLabel] = m[x.fromLabel] || []).push(
        x.targetLabel + " [" + x.status + "] via " + x.via); return m; }, {}),
      note: "One given document fetches the rest: every identifier read from it opens its related government record or companion document, fetched in this order as early as possible. Routes that cannot be fetched lawfully are ignored, not chased, and never block the others. Fetching is a guided official-site check or asking for the copy — no scraping, no login as the candidate." };
  }


  // ---- Verification order: given first, fetched second ----
  // Phase 1 judges every document actually given, on its own evidence,
  // before any fetched document is chased. Phase 2 then fetches the
  // related documents those given documents unlock; each fetched
  // document, when it arrives, re-enters Phase 1 and gets its own
  // genuineness score before the conclusion can move.
  function verificationOrder(docs, result, intake) {
    docs = docs || {}; result = result || {}; intake = intake || {};
    const gen = result.genuineness || documentGenuineness(docs, result, intake);
    const rf = result.relatedFetch || relatedFetchChain(docs);
    const scoreByType = {};
    for (const g of gen.documents) if (!(g.type in scoreByType)) scoreByType[g.type] = g;
    const given = gen.documents.map((g, i) => ({ step: i + 1, phase: 1, type: g.type,
      label: g.label, filename: g.filename, score: g.score, plain: g.plain,
      state: "verified-first", nextAction: g.nextAction }));
    const fetched = rf.items.map((x, i) => ({ step: given.length + i + 1, phase: 2,
      from: x.from, fromLabel: x.fromLabel, target: x.target, targetLabel: x.targetLabel,
      via: x.via, identifier: x.identifier, source: x.source, status: x.status,
      state: x.status === "in-pack" ? "fetched-already-supplied-verify"
        : x.status === "ignore" ? "no-lawful-fetch-closed"
        : "fetch-then-verify-on-arrival",
      score: x.status === "in-pack" && scoreByType[x.target] ? scoreByType[x.target].score : null,
      action: x.action, url: x.url || "" }));
    return { phases: [
        { phase: 1, id: "given-first", label: "Phase 1 \u2014 Verify the documents given, first",
          state: given.length ? "done" : "waiting",
          detail: given.length ? given.length + " given document(s) each judged on their own evidence (score below) before anything is fetched."
            : "No document given yet \u2014 drop one and it is verified first." },
        { phase: 2, id: "fetched-second", label: "Phase 2 \u2014 Fetch the related documents, then verify each one too",
          state: fetched.some(x => x.state === "fetch-then-verify-on-arrival") ? "pending"
            : fetched.length ? "done" : "waiting",
          detail: "Every related government record / companion document the given documents unlock is fetched in order; when it arrives it re-enters Phase 1 for its own score before the conclusion moves. Un-fetchable routes are closed, not chased." } ],
      given, fetched,
      counts: { given: given.length,
        fetchedPending: fetched.filter(x => x.state === "fetch-then-verify-on-arrival").length,
        fetchedInPack: fetched.filter(x => x.state === "fetched-already-supplied-verify").length,
        closed: fetched.filter(x => x.state === "no-lawful-fetch-closed").length },
      note: "Order is fixed: given documents are verified first, on their own evidence; only then are related documents fetched, and each fetched document is verified the same way on arrival. A missing fetched document never hides the verdict on what was given." };
  }



  // ---- Repeated details within a single document ----
  // The same detail often appears more than once in one document: header
  // and body, front and back, printed field and MRZ/barcode, page 1 and
  // page 2. Every occurrence is collected and verified against the
  // others. Agreement strengthens the document; disagreement means one
  // copy was edited or OCR misread it — review, never silently kept,
  // and never a fake verdict by itself.
  function repeatedDetails(type, text) {
    const t = text || "";
    const occ = []; // {canon,label,value,key,source,index}
    const LABELS = { name: "Name", dob: "Date of birth", passportNo: "Passport number",
      receipt: "Receipt number", admissionNo: "Admission number", class: "Class",
      category: "EAD/Green Card category", employer: "Employer / petitioner",
      aNumber: "USCIS / A-number", applicationId: "DS-160 application ID",
      sevisId: "SEVIS ID", caseNumber: "LCA case number", licenseNo: "License / ID number",
      cardNo: "Card number", certificateNo: "Certificate number",
      admitUntil: "Admit until", expiry: "Expiry", validFrom: "Valid from",
      validTo: "Valid to", entryDate: "Entry date", residentSince: "Resident since",
      issueDate: "Issue date", country: "Country" };
    const SENSITIVE = new Set(["passportNo","receipt","admissionNo","aNumber",
      "applicationId","sevisId","caseNumber","licenseNo","cardNo","certificateNo"]);
    const tokenKey = v => (v || "").toUpperCase().replace(/[^A-Z ]/g, " ")
      .split(/\s+/).filter(x => x && x !== "THE").sort().join(" ");
    const dateKey = v => v === "D/S" ? "D/S"
      : /^\d{6}$/.test(v || "") ? v.slice(0,2) + "-" + v.slice(2,4) + "-" + v.slice(4,6)
      : (v || "").slice(2); // ISO -> YY-MM-DD, comparable with MRZ YYMMDD
    const add = (canon, value, source, index, keyFn) => {
      value = (value || "").toString().trim();
      if (!value) return;
      const key = keyFn ? keyFn(value) : norm(value);
      if (!key) return;
      if (occ.some(o => o.canon === canon && o.index === index)) return;
      occ.push({ canon, label: LABELS[canon] || canon, value, key,
        source: source || "printed", index: index == null ? -99 : index });
    };
    const all = (canon, re, source, keyFn, group) => {
      for (const m of t.matchAll(re)) add(canon, m[group || 1], source, m.index, keyFn);
    };
    const DATE = "(D\\s*\\/\\s*S|[0-9]{4}[\\s\\-][A-Za-z]{3,9}[\\s\\-,]+[0-9]{1,2}|[0-9]{4}-[0-9]{2}-[0-9]{2}|[0-9]{1,2}[\\/\\-][0-9]{1,2}[\\/\\-][0-9]{4}|[0-9]{1,2}[\\s\\-][A-Za-z]{3,9}[\\s\\-,]+[0-9]{4}|[A-Za-z]{3,9}\\s+[0-9]{1,2},?\\s+[0-9]{4})";
    const dates = (canon, labels) => all(canon,
      new RegExp("(?:" + labels + ")\\s*[:\\-]?\\s*" + DATE, "gi"), "printed",
      v => dateKey(parseDate(v) || v));
    // Name: full-name labels + surname/given pairs in order.
    all("name", /(?:full name|beneficiary|applicant|name|surname,? given names?)\s*[:\-]\s*([A-Za-z][A-Za-z .,'-]{2,60})/gi,
      "printed", tokenKey);
    const surs = [...t.matchAll(/(?:last\s*\/\s*surname|surname|last name)\s*[:\-]\s*([A-Za-z][A-Za-z .,'-]{1,50})/gi)];
    const giv = [...t.matchAll(/(?:first\s*\(given\)\s*name|first name|given names?)\s*[:\-]\s*([A-Za-z][A-Za-z .,'-]{1,50})/gi)];
    surs.forEach((s, i) => { if (giv[i])
      add("name", giv[i][1] + " " + s[1], "printed", s.index, tokenKey); });
    dates("dob", "birth date|date of birth|dob|3 dob");
    all("passportNo", /passport\s*(?:no\.?|number|#)\s*[:\-]?\s*([A-Z0-9]{6,12})/gi, "printed");
    if (["i94","freshI94"].includes(type))
      all("passportNo", /document\s*(?:no\.?|number|#)\s*[:\-]?\s*([A-Z0-9]{6,12})/gi,
        "printed (Document Number)");
    all("receipt", /\b([A-Z]{3}[0-9]{10})\b/g, "printed");
    all("admissionNo",
      /(?:admission\s*(?:\(?\s*i-?94\s*\)?\s*)?(?:record\s*)?(?:no\.?|number|#)|i-?94\s*(?:record\s*)?(?:no\.?|number|#))\s*[:\-]?\s*([0-9OIlZSBGQ]{9,13})/gi,
      "printed", v => v.toUpperCase().replace(/[OQ]/g,"0").replace(/[IL]/g,"1")
        .replace(/Z/g,"2").replace(/S/g,"5").replace(/G/g,"6").replace(/B/g,"8"));
    all("class", /(?:class of admission|visa class|status class|class)\s*[:\-]?\s*(H-?1B|H-?4|L-?1[AB]?|L-?2S?|TN|TD|O-?[13][AB]?|E-?3|STEM OPT|OPT|F-?[12]|B-?[12])\b/gi,
      "printed", v => norm(v));
    all("category", /category\s*[:\-]?\s*(\(?[A-Z]\)?\s*\(?\d{1,2}\)?(?:\s*\([A-Z]\)|[A-Z](?![A-Za-z]))?)/gi,
      "printed", v => norm(normalizeCategory(v) || v));
    all("employer", /(?:petitioner|employer|company name|company)\s*[:\-]\s*([A-Za-z0-9][A-Za-z0-9 .,&'-]{2,60})/gi,
      "printed", tokenKey);
    all("aNumber", /(?:uscis\s*#|a-?number|alien number)\s*[:\-]?\s*(A?\d{8,9})/gi, "printed");
    all("applicationId", /\b(AA[0-9A-Z]{8})\b/gi, "printed");
    all("sevisId", /sevis\s*(?:id)?\s*[:\-]?\s*(N\d{10})/gi, "printed");
    all("caseNumber", /\b([A-Z]-\d{3}-\d{5}-\d{6})\b/gi, "printed");
    all("licenseNo", /(?:lic#?|license\s*(?:no\.?|number)|id\s*(?:no\.?|number))\s*[:\-]?\s*([A-Z0-9-]{6,20})/gi, "printed");
    all("cardNo", /card\s*(?:no\.?|number|#)\s*[:\-]?\s*([A-Z0-9-]{8,16})/gi, "printed");
    all("certificateNo", /certificate\s*(?:no\.?|number|#)\s*[:\-]?\s*([A-Z0-9-]{6,16})/gi, "printed");
    dates("admitUntil", "admit until date|admit until");
    dates("expiry", "card expires|expiration date|date of expiry|expiry|expires|4b exp");
    dates("validFrom", "valid from|validity period from|card valid from");
    if (!["i94","freshI94"].includes(type)) dates("validTo", "valid to|valid until|validity period to");
    dates("entryDate", "most recent date of entry|date of entry|entry date");
    dates("residentSince", "resident since");
    dates("issueDate", "date of issue|issue date|issued|4a iss");
    all("country", /country of (?:issuance|citizenship|nationality|birth)\s*[:\-]?\s*([A-Za-z][A-Za-z .'-]{1,50})/gi,
      "printed", tokenKey);
    // Machine-readable repeats: MRZ / card MRZ / barcode vs printed.
    const mrzText = (t.toUpperCase().match(/P<[A-Z<]{42}\s*\n[A-Z0-9<]{44}/) || [""])[0];
    if (mrzText) { const m = parseMRZ(mrzText);
      add("name", (m.fields.given + " " + m.fields.surname).trim(), "MRZ", -1, tokenKey);
      add("passportNo", m.fields.passportNo, "MRZ", -1);
      add("dob", m.fields.dob, "MRZ", -1, dateKey);
      add("expiry", m.fields.expiry, "MRZ", -1, dateKey); }
    const cardMrz = findCardMRZ(t);
    if (cardMrz) { const m = parseCardMRZ(cardMrz);
      add("name", (m.fields.given + " " + m.fields.surname).trim(), "card MRZ (back)", -2, tokenKey);
      add("dob", m.fields.dob, "card MRZ (back)", -2, dateKey);
      add("expiry", m.fields.expiry, "card MRZ (back)", -2, dateKey);
      add("cardNo", m.fields.cardNo, "card MRZ (back)", -2); }
    const bc = parseBarcode(t);
    if (bc.kind === "AAMVA") {
      add("name", bc.fields.name, "barcode (back)", -3, tokenKey);
      add("dob", bc.fields.dob, "barcode (back)", -3, v => dateKey(v));
      add("expiry", bc.fields.expiry, "barcode (back)", -3, v => dateKey(v));
      add("licenseNo", bc.fields.number, "barcode (back)", -3); }
    const byCanon = {};
    for (const o of occ) (byCanon[o.canon] = byCanon[o.canon] || []).push(o);
    const items = Object.values(byCanon).filter(list => list.length >= 2).map(list => {
      const distinct = [...new Map(list.map(o => [o.key, o])).values()];
      const agree = distinct.length === 1;
      const show = o => SENSITIVE.has(o.canon) ? mask(o.value)
        : o.canon === "dob" ? (parseDate(o.value) || o.value).slice(0, 4) + " (year only)"
        : parseDate(o.value) || o.value;
      return { canon: list[0].canon, label: list[0].label, count: list.length,
        distinct: distinct.length, agree,
        values: distinct.map(show),
        sources: [...new Set(list.map(o => o.source))],
        plain: agree
          ? "Repeated " + list.length + " times in this document — all agree"
          : "Repeated " + list.length + " times in this document — values DISAGREE" };
    }).sort((a, b) => (a.agree - b.agree) || b.count - a.count);
    return { items,
      counts: { repeated: items.length,
        agree: items.filter(x => x.agree).length,
        disagree: items.filter(x => !x.agree).length },
      note: "Repeated details within a single document are verified against each other (printed vs printed, front vs back, printed vs MRZ/barcode). Agreement strengthens the document; disagreement is review — one copy may be edited or OCR misread it — and blocks READY until checked against the original." };
  }

  // ---- Detail tabs: keep tabs on every detail ----
  // One tab per given document: which details are actually available
  // (read from that document), which are not read yet, and what each
  // available detail can fetch. A detail present on one document is a
  // fetch key for the next; a missing detail names exactly what a
  // clearer scan / typed value would unlock. Identifiers are masked,
  // date of birth is year-only, SSN/wage values are never shown.
  // [key, label, canonical, what it can fetch, route-via words, sensitive]
  const DETAIL_SPEC = {
    passport: [["name","Name","name","identity anchor for CBP/CEAC fetches and companion asks",["name"],0],
      ["number","Passport number","passportNo","fresh CBP I-94 + travel history (with name + date of birth)",["passport"],1],
      ["dob","Date of birth","dob","fresh CBP I-94 + travel history (with name + passport number)",["birth","dob"],2],
      ["expiry","Passport expiry","expiry","validity cross-check against visa/I-94 dates",["expiry"],0],
      ["issueDate","Issue date","issueDate","issue-vs-entry date logic",["issue"],0],
      ["nationality","Nationality / issuing country","country","CBP fetch form country field",["country","nationality"],0],
      ["mrz","MRZ (machine-readable zone)","mrz","check-digit proof of name/number/date of birth/expiry",["mrz"],3]],
    visa: [["name","Name","name","identity anchor for companion asks",["name"],0],
      ["class","Visa class","class","class companion documents (I-797/LCA/I-20/principal)",["class"],0],
      ["passportNo","Passport number","passportNo","fresh CBP I-94 + passport bio page",["passport"],1],
      ["expiry","Visa expiry","expiry","entry-window cross-check",["expiry"],0],
      ["issueDate","Issue date","issueDate","issue-vs-entry date logic",["issue"],0],
      ["employer","Petitioner / employer","employer","I-797 + LCA for this petitioner",["petitioner","employer"],0],
      ["annotation","Annotation (may carry a receipt)","annotation","USCIS case status if a receipt is printed there",["annotation","receipt"],1],
      ["applicationId","DS-160 / application ID","applicationId","CEAC visa application status",["application","ds-160"],1]],
    i94: [["name","Name","name","fresh CBP I-94 + travel history (with date of birth + passport number)",["name"],0],
      ["dob","Birth date","dob","fresh CBP I-94 + travel history (with name + passport number)",["birth","dob"],2],
      ["passportNo","Passport number (Document Number)","passportNo","fresh CBP I-94 + travel history + passport bio page",["passport"],1],
      ["countryIssuance","Country of citizenship/issuance","country","CBP fetch form country field",["country"],0],
      ["class","Class of admission","class","visa / I-797 / EAD / I-20 companion for this class",["class"],0],
      ["entryDate","Most recent entry date","entryDate","travel-history agreement",["entry"],0],
      ["admitUntil","Admit until","admitUntil","stay-coverage conclusion",["admit"],0],
      ["admissionNo","Admission (I-94) record number","admissionNo","submitted-vs-fresh CBP comparison (no public lookup by this number)",["admission"],1]],
    i797: [["name","Beneficiary name","name","identity anchor for companion asks",["name"],0],
      ["class","Class","class","LCA / visa / I-94 companion for this class",["class"],0],
      ["employer","Petitioner / employer","employer","LCA + offer-letter agreement",["petitioner","employer"],0],
      ["receipt","Receipt number","receipt","USCIS case status on egov.uscis.gov",["receipt"],1],
      ["validFrom","Valid from","validFrom","validity-window cross-check",["valid"],0],
      ["validTo","Valid to","validTo","validity-window / stay cross-check",["valid"],0]],
    ead: [["name","Name","name","state ID + Social Security legend agreement",["name"],0],
      ["category","EAD category","category","the under-document for this category (I-485/I-20/I-94/I-589…)",["category"],0],
      ["validFrom","Valid from","validFrom","work-authorization window",["valid"],0],
      ["validTo","Card expires","expiry","work-authorization window",["expir","valid"],0],
      ["cardNo","Card number","cardNo","card-identity cross-check (no public EAD lookup)",["card"],1],
      ["aNumber","USCIS / A-number","aNumber","Green Card / I-485 agreement",["a-number","uscis"],1],
      ["receipt","Receipt number","receipt","USCIS I-765 case status",["receipt"],1]],
    stateId: [["name","Name","name","EAD / Green Card / resume agreement",["name"],0],
      ["dob","Date of birth","dob","identity cross-check (year only outside the form)",["birth","dob"],2],
      ["expiry","Expiry","expiry","ID validity cross-check",["expir"],0],
      ["issueDate","Issue date","issueDate","issue-date logic",["issue"],0],
      ["number","License / ID number","licenseNo","barcode (back, PDF417) comparison — no DMV lookup for recruiters",["license","barcode"],1],
      ["barcodeText","Barcode payload (back)","barcode","printed-vs-barcode replacement check",["barcode"],3]],
    greenCard: [["name","Name","name","state ID + Social Security legend agreement",["name"],0],
      ["dob","Date of birth","dob","identity cross-check (year only outside the form)",["birth","dob"],2],
      ["aNumber","USCIS / A-number","aNumber","EAD / I-485 agreement",["a-number","uscis"],1],
      ["category","Category","category","I-130 / I-140 / passport under-document for this category",["category"],0],
      ["residentSince","Resident since","residentSince","conditional-vs-10-year card logic",["resident"],0],
      ["cardExpires","Card expires","expiry","extension-notice (I-90/I-751/I-829) need",["expir"],0],
      ["countryOfBirth","Country of birth","country","identity cross-check",["country"],0],
      ["mrz","Card MRZ (back)","mrz","check-digit proof of card fields",["mrz"],3]],
    citizenDoc: [["name","Name","name","state ID + Social Security legend agreement",["name"],0],
      ["dob","Date of birth","dob","identity cross-check (year only outside the form)",["birth","dob"],2],
      ["docType","Document type","docType","which citizenship proof this is (passport/birth/CRBA/naturalization)",["type"],0],
      ["placeOfBirth","Place of birth","placeOfBirth","citizenship-basis cross-check",["birth"],0],
      ["certificateNo","Certificate number","certificateNo","certificate-identity cross-check (no public lookup)",["certificate"],1],
      ["number","Passport number","passportNo","passport book / state ID agreement",["passport"],1],
      ["expiry","Expiry","expiry","travel-document validity (citizenship itself does not expire)",["expir"],0]],
    resume: [["name","Name","name","W-2 / I-797 / state ID / I-94 agreement",["name"],0],
      ["employer","Current employer","employer","offer letter + paystub + W-2 agreement",["employer"],0],
      ["email","Email","email","candidate contact on file (never a verification fetch)",["email"],1],
      ["phone","Phone","phone","candidate contact on file (never a verification fetch)",["phone"],1]],
    email: [["name","Candidate name (signature)","name","resume + passport asks",["name"],0],
      ["passportNo","Passport number in body (number only)","passportNo","passport bio page ask — number alone never proves the copy",["passport"],1]]
  };
  DETAIL_SPEC.freshI94 = DETAIL_SPEC.i94.concat(
    [["retrievedOn","Retrieved on","retrievedOn","freshness of the government evidence",["retrieved"],0]]);
  DETAIL_SPEC.passportCard = DETAIL_SPEC.passport;
  const DETAIL_GENERIC = [["name","Name","name","identity anchor for companion asks",["name"],0],
    ["employer","Employer / petitioner","employer","LCA / offer / paystub / W-2 agreement",["employer","petitioner"],0],
    ["receipt","Receipt number","receipt","USCIS case status on egov.uscis.gov",["receipt"],1],
    ["class","Class","class","class companion documents",["class"],0],
    ["validFrom","Valid from / start","validFrom","validity-window cross-check",["valid","start"],0],
    ["validTo","Valid to / end","validTo","validity-window cross-check",["valid","end"],0],
    ["receivedDate","Received / filing date","receivedDate","filing-timeline logic",["received","filing"],0]];
  const DETAIL_EXTRA = {
    lca: [["caseNumber","LCA case number","caseNumber","DOL LCA comparison + I-129/I-797 asks",["lca","case"],1],
      ["worksite","Worksite","worksite","offer job/worksite agreement",["worksite"],0],
      ["wageLevel","Wage level","wageLevel","LCA terms cross-check (no wage amount extracted)",["wage"],0]],
    i140: [["priorityDate","Priority date","priorityDate","I-485 timing logic",["priority"],0],
      ["category","Preference category","category","category companion documents",["category"],0]],
    i485: [["aNumber","USCIS / A-number","aNumber","Green Card / EAD agreement",["a-number","uscis"],1]],
    i765: [["category","I-765 category","category","EAD under-document for this category",["category"],0]],
    i131: [["documentType","Travel document type","documentType","advance-parole / reentry-permit companion asks",["document"],0]],
    ds160: [["applicationId","DS-160 application ID","applicationId","CEAC visa application status",["application","ds-160"],1],
      ["location","Consulate / location","location","CEAC location field",["location","consulate"],0]],
    i20: [["sevisId","SEVIS ID","sevisId","I-20 identity cross-check (no public SEVIS lookup)",["sevis"],1],
      ["school","School","school","program/employer agreement",["school"],0],
      ["programStart","Program start","programStart","F-1 timeline logic",["program"],0],
      ["programEnd","Program end","programEnd","OPT/STEM + stay logic",["program"],0],
      ["level","Education level","level","program cross-check",["level"],0]],
    socialSecurity: [["legend","Card legend","legend","EAD / Green Card basis for the legend",["legend"],0]],
    offerLetter: [["title","Job title","title","resume/LCA job agreement",["title"],0],
      ["startDate","Start date","startDate","employment-timeline logic",["start"],0]],
    paystub: [["payPeriodEnd","Pay period end","payPeriodEnd","recent-employment agreement (amounts never extracted)",["pay"],0]],
    w2: [["taxYear","Tax year","taxYear","paystub employer/year agreement (amounts never extracted)",["tax","year"],0]],
    travelHistory: [["latestEntry","Latest entry","latestEntry","submitted I-94 agreement",["entry"],0],
      ["entries","Entries recorded","entries","travel-pattern cross-check",["entries"],0],
      ["retrievedOn","Retrieved on","retrievedOn","freshness of the government evidence",["retrieved"],0]]
  };
  function detailTabs(docs, result, intake) {
    docs = docs || {}; result = result || {}; intake = intake || {};
    const rf = result.relatedFetch || relatedFetchChain(docs);
    const classified = intake.classified || docs.classified || [];
    // Tabs only for files actually given. Typed/pasted fields do not
    // create a document tab, and fresh CBP is government evidence.
    const present = [];
    for (const x of classified) if (x.type && x.type !== "freshI94" && !present.includes(x.type)) present.push(x.type);
    for (const t of docs.presentTypes || []) if (t !== "freshI94" && !present.includes(t)) present.push(t);
    const docFor = t => t === "citizenDoc" ? (docs.usCitizen || {})
      : t === "email" ? { name: (docs.candidate || {}).name || "",
          passportNo: (docs.passport || {}).number || "" }
      : t === "stateId" ? { ...(docs.stateId || {}),
          barcodeText: (docs.stateId || {}).barcodeText || docs.barcodeText || "" }
      : (docs[t] || {});
    const specFor = t => {
      const base = DETAIL_SPEC[t] || (CONNECTING.includes(t) ? DETAIL_GENERIC : []);
      const seen = new Set(base.map(s => s[0]));
      return base.concat((DETAIL_EXTRA[t] || []).filter(s => !seen.has(s[0])));
    };
    const show = (v, sensitive) => {
      if (v === "" || v == null || v === false) return "";
      if (sensitive === 3) return "present (value not shown)";
      if (sensitive === 2) return String(v).slice(0, 4) + " (year only)";
      if (sensitive === 1) return mask(v);
      return String(v);
    };
    const tabs = present.map(type => {
      const doc = docFor(type);
      const repeated = (classified.find(x => x.type === type) || {}).repeated
        || { items: [], counts: { repeated: 0, agree: 0, disagree: 0 } };
      const repByCanon = {};
      for (const r of repeated.items) repByCanon[r.canon] = r;
      const routes = rf.items.filter(x => x.from === type);
      const details = specFor(type).map(([key, label, canon, unlocks, viaWords, sensitive]) => {
        const raw = doc[key];
        const available = !(raw === "" || raw == null || raw === false);
        const mine = routes.filter(x => viaWords.some(w =>
          (x.via + " " + x.targetLabel).toLowerCase().includes(w)));
        const fetchable = mine.filter(x => ["fetchable-now","ask-now","in-pack"].includes(x.status));
        const blocked = mine.filter(x => x.status === "needs-read");
        const status = available
          ? (fetchable.length ? "fetchable" : mine.length ? "available-waiting" : "available")
          : (blocked.length ? "missing-blocks-fetch" : "missing");
        return { key, label, canon, available, value: show(raw, sensitive),
          unlocks, status, repeated: repByCanon[canon] || null,
          routes: mine.map(x => ({ target: x.target, targetLabel: x.targetLabel,
            status: x.status, via: x.via })),
          plain: status === "fetchable" ? "Available — can fetch now"
            : status === "available-waiting" ? "Available — waiting on another detail"
            : status === "available" ? "Available — cross-check detail"
            : status === "missing-blocks-fetch" ? "Not read yet — blocks a fetch"
            : "Not read yet" };
      });
      const file = classified.find(x => x.type === type) || {};
      return { type, label: DOC_LABELS[type] || type,
        filename: file.filename || "",
        details, repeated,
        counts: { total: details.length,
          available: details.filter(x => x.available).length,
          missing: details.filter(x => !x.available).length,
          fetchable: details.filter(x => x.status === "fetchable").length,
          blocking: details.filter(x => x.status === "missing-blocks-fetch").length,
          repeatedAgree: repeated.counts.agree,
          repeatedDisagree: repeated.counts.disagree },
        routes: routes.map(x => ({ target: x.target, targetLabel: x.targetLabel,
          status: x.status, via: x.via })) };
    });
    // Combined ledger: same detail across every given document.
    const ledgerMap = {};
    for (const tab of tabs) for (const det of tab.details) {
      const row = ledgerMap[det.canon] || (ledgerMap[det.canon] =
        { canon: det.canon, label: det.label, unlocks: det.unlocks,
          availableIn: [], missingIn: [], fetchableRoutes: 0, blockedRoutes: 0 });
      (det.available ? row.availableIn : row.missingIn).push(tab.label);
      row.fetchableRoutes += det.routes.filter(r =>
        ["fetchable-now","ask-now"].includes(r.status)).length;
      row.blockedRoutes += det.routes.filter(r => r.status === "needs-read").length;
    }
    const ledger = Object.values(ledgerMap).sort((a, b) =>
      b.blockedRoutes - a.blockedRoutes || b.fetchableRoutes - a.fetchableRoutes);
    const nextRead = tabs.flatMap(tab => tab.details
      .filter(x => x.status === "missing-blocks-fetch")
      .map(x => ({ type: tab.type, fromLabel: tab.label, key: x.key, label: x.label,
        unlocks: x.unlocks,
        blockedRoutes: x.routes.filter(r => r.status === "needs-read").length })))
      .sort((a, b) => b.blockedRoutes - a.blockedRoutes)[0] || null;
    return { tabs, ledger, nextRead,
      counts: { tabs: tabs.length,
        details: tabs.reduce((n, t) => n + t.counts.total, 0),
        available: tabs.reduce((n, t) => n + t.counts.available, 0),
        missing: tabs.reduce((n, t) => n + t.counts.missing, 0),
        fetchableDetails: tabs.reduce((n, t) => n + t.counts.fetchable, 0),
        blockingDetails: tabs.reduce((n, t) => n + t.counts.blocking, 0),
        repeatedAgree: tabs.reduce((n, t) => n + t.counts.repeatedAgree, 0),
        repeatedDisagree: tabs.reduce((n, t) => n + t.counts.repeatedDisagree, 0) },
      note: "Detail tabs keep track of every detail on the documents given: what is available (read from that document), what is not read yet, and what each available detail can fetch next. Repeated details inside one document are verified against each other; disagreement blocks READY. A missing detail is a reading limit, not a fake sign — a clearer scan or typed value opens its fetch. Identifiers are masked and date of birth is year-only here." };
  }

  // ---- Text extraction. Fields are never copied from one document to another:
  // a value only lands on the document it was read from, so cross-checks stay real.
  // Single-line pastes/OCR merge labels into values ("Priya Sharma DOB",
  // "Example LLC Valid From"). Cut a captured name/employer at the first
  // following field label so cross-checks compare the real value.
  const LABEL_TAIL = /\s+(?:DOB|Date of Birth|Birth Date|Passport\s*(?:No\.?|Number|Expiry)|Visa\s*(?:Class|Expiry|Type)|Given Names?|Surname|Last Name|First Name|Class(?: of Admission)?|Expiry|Expiration(?: Date)?|Valid\s*(?:From|To|Until)|Receipt(?: Number)?|Petitioner|Beneficiary|Admission(?: Number)?|Admit Until|Nationality|Country of \w+|Issue Date|Date of Issue|Employer|Assignment End)\b.*$/i;
  const trimLabelTail = v => String(v || "").replace(LABEL_TAIL, "").replace(/[\s,\-]+$/, "").trim();
  // Surname/given in colon form, bare form ("Surname SHARMA"), or label
  // line with the value on the next line (visa foil / CBP printout).
  function surnameGiven(t) {
    const grab = re => { const m = (t || "").match(re); return m ? trimLabelTail(m[1]) : ""; };
    const sur = grab(/(?:last\s*\/\s*surname|surname|last name)\s*[:\-]\s*([A-Za-z][A-Za-z .,'-]{1,50})/i)
      || grab(/(?:surname|last name)\s*\n\s*([A-Za-z][A-Za-z .,'-]{1,50})/i)
      || grab(/\b[Ss]urname\s+([A-Z][A-Z .'-]{1,40}?)(?=\s+(?:[Gg]iven|[Ff]irst)\b|\n|$)/);
    const giv = grab(/(?:first\s*\(given\)\s*name|given names?|first name)\s*[:\-]\s*([A-Za-z][A-Za-z .,'-]{1,50})/i)
      || grab(/(?:given names?|first name)\s*\n\s*([A-Za-z][A-Za-z .,'-]{1,50})/i)
      || grab(/\bgiven names?\s+([A-Z][A-Z .'-]{1,40}?)(?=\s+(?:visa|passport|class|expir|birth|nationality)\b|\n|$)/i);
    return { sur, giv };
  }
  function extractPaste(text, _inSection) {
    const t = text || "";
    const out = { candidate: {}, passport: {}, visa: {}, i94: {}, freshI94: {}, i797: {}, ead: {},
      stateId: {}, resume: {}, greenCard: {}, usCitizen: {}, gov: {}, barcodeText: "", found: [] };
    for (const k of CONNECTING) out[k] = {};
    const grab = re => { const m = t.match(re); return m ? m[1].trim() : ""; };
    const set = (o, k, v, label) => { if (v) { o[k] = v; out.found.push(label || k); } };
    set(out.candidate, "name", grab(/\b(?:candidate|full name|beneficiary|applicant|name)\s*[:\-]\s*([A-Za-z][A-Za-z .,'-]{2,60})/i), "name");
    set(out.candidate, "dob", parseDate(grab(/(?:dob|date of birth)\s*[:\-]?\s*([0-9]{4}[\s\-][A-Za-z]{3,9}[\s\-,]+[0-9]{1,2}|[0-9\/\-]{8,12}|[0-9]{1,2}[\s\-][A-Za-z]{3,9}[\s\-,]+[0-9]{4}|[A-Za-z]{3,9}\s+[0-9]{1,2},?\s+[0-9]{4})/i)), "date of birth");
    const passNo = grab(/passport\s*(?:no\.?|number|#)\s*[:\-]?\s*([A-Z0-9]{6,12})/i);
    if (passNo && /\d/.test(passNo)) { set(out.passport, "number", passNo.toUpperCase(), "passport number (number only, no copy)"); out.passport.numberOnly = true; }
    set(out.visa, "class", (grab(/(?:visa\s*class|class of admission|status class|visa type|class)\s*[:\-]?\s*(H-?1B|H-?4|L-?1[AB]?|L-?2S?|TN|TD|O-?[13][AB]?|E-?3|STEM OPT|OPT|F-?[12]|B-?[12])/i) || "").toUpperCase(), "status class");
    set(out.i94, "admitUntil", parseDate(grab(/(?:admit until|admit-until)(?:\s+date)?\s*[:\-]?\s*(D\s*\/\s*S|[0-9]{4}[\s\-][A-Za-z]{3,9}[\s\-,]+[0-9]{1,2}|[0-9\/\-]{8,12}|[0-9]{1,2}[\s\-][A-Za-z]{3,9}[\s\-,]+[0-9]{4}|[A-Za-z]{3,9}\s+[0-9]{1,2},?\s+[0-9]{4})/i)), "admit until");
    // Admission number is 11 digits; OCR swaps O/0, I/1, Z/2, S/5, G/6, B/8.
    // A letter inside an 11-char token after the label is a misread digit,
    // not a shorter number — normalise it instead of truncating.
    const admRaw = (grab(/(?:admission\s*(?:\(?\s*i-?94\s*\)?\s*)?(?:record\s*)?(?:no\.?|number|#)|i-?94\s*(?:record\s*)?(?:no\.?|number|#))\s*[:\-]?\s*([0-9]{3}[ -][0-9]{4}[ -][0-9]{4}|[0-9OIlZSBGQ]{9,13})/i) || "").replace(/[ -]/g, "");
    if (admRaw) set(out.i94, "admissionNo", admRaw.toUpperCase().replace(/[OQ]/g, "0").replace(/[IL]/g, "1")
      .replace(/Z/g, "2").replace(/S/g, "5").replace(/G/g, "6").replace(/B/g, "8"), "admission number");
    // CBP I-94 printout labels the passport number "Document Number"
    // (with Country of Issuance) — that IS the passport number.
    if (/i-?94|admission|admit until|class of admission/i.test(t)) {
      const dn = grab(/document\s*(?:no\.?|number|#)\s*[:\-]?\s*([A-Z0-9]{6,12})/i);
      if (dn && /\d/.test(dn)) set(out.i94, "passportNo", dn.toUpperCase(), "passport number (I-94 Document Number)");
      set(out.i94, "dob", parseDate(grab(/(?:birth date)\s*[:\-]?\s*([0-9]{4}[\s\-][A-Za-z]{3,9}[\s\-,]+[0-9]{1,2}|[0-9\/\-]{8,12}|[0-9]{1,2}[\s\-][A-Za-z]{3,9}[\s\-,]+[0-9]{4}|[A-Za-z]{3,9}\s+[0-9]{1,2},?\s+[0-9]{4})/i)), "I-94 birth date");
    }
    // Receipts print dashed (EAC-26-123-45678) and OCR swaps digits for
    // letters in the numeric part — normalise both to AAA + 10 digits.
    const recRaw = grab(/(?:receipt|uscis receipt)\s*(?:no\.?|number|#)?\s*[:\-]?\s*([A-Z]{3}[- ]?[0-9OIlZSBG]{2}[- ]?[0-9OIlZSBG]{3}[- ]?[0-9OIlZSBG]{5}|[A-Z]{3}[0-9OIlZSBG]{10})/i);
    if (recRaw) { const flat = recRaw.toUpperCase().replace(/[- ]/g, "");
      set(out.i797, "receipt", flat.slice(0,3) + flat.slice(3).replace(/[OQ]/g,"0").replace(/[IL]/g,"1").replace(/Z/g,"2").replace(/S/g,"5").replace(/G/g,"6").replace(/B/g,"8"), "USCIS receipt"); }
    if (!/green card|permanent resident|form i-?551|resident since/i.test(t) || /employment authorization|form i-?766|\bead\b/i.test(t))
      set(out.ead, "category", normalizeCategory(grab(/category\s*[:\-]?\s*(\(?[A-Z]\)?\s*\(?\d{1,2}\)?(?:\s*\([A-Z]\)|[A-Z](?![A-Za-z]))?)/i)), "EAD category");
    set(out.candidate, "submittingEmployer", grab(/(?:submitting employer|employer|client employer)\s*[:\-]\s*([A-Za-z0-9][A-Za-z0-9 .,&'-]{2,60})/i), "submitting employer");
    // A-number / Category / Card Expires print on BOTH an EAD and a Green
    // Card. Route by document context; never populate the other card.
    const gcContext = /green card|permanent resident|form i-?551|resident since/i.test(t);
    const eadContext = /employment authorization|form i-?766|\bead\b/i.test(t);
    const aNum = grab(/(?:uscis\s*#|a-?number|alien number)\s*[:\-]?\s*(A?\d{8,9})/i);
    if (aNum && gcContext && !eadContext) set(out.greenCard, "aNumber", aNum.toUpperCase(), "A-number");
    else if (aNum && eadContext) set(out.ead, "aNumber", aNum.toUpperCase(), "EAD A-number");
    if (gcContext && !eadContext) {
      set(out.greenCard, "category", (grab(/(?:green card category|immigrant category|category)\s*[:\-]\s*([A-Z]{1,3}\d{1,2})/i) || "").toUpperCase(), "Green Card category");
      set(out.greenCard, "cardExpires", firstDateAfter(t, ["card expires"]), "card expiry");
    }
    set(out.greenCard, "residentSince", firstDateAfter(t, ["resident since"]), "resident since");
    if (/green card|permanent resident|form i-?551/i.test(t)) out.found.push("Green Card mentioned");
    if (/certificate of naturalization|naturalization certificate/i.test(t)) {
      out.usCitizen.docType = "naturalization"; out.found.push("naturalization certificate");
      set(out.usCitizen, "certificateNo", grab(/(?:certificate\s*(?:no\.?|number|#))\s*[:\-]?\s*([A-Z0-9-]{6,16})/i), "certificate number");
    }
    if (/birth certificate|certificate of live birth/i.test(t)) { out.usCitizen.docType = out.usCitizen.docType || "birthCertificate"; out.found.push("birth certificate"); }
    const cardMrz = findCardMRZ(t);
    if (cardMrz) { out.greenCard.mrz = cardMrz; out.found.push("card MRZ (back of card)"); }
    if (/ANSI|AAMVA|\nDCS|\nDAC|\nDBB/.test(t)) { out.barcodeText = t; out.found.push("barcode payload"); }
    // connecting docs initialised above
    set(out.ds160, "applicationId", (grab(/\b(AA[0-9A-Z]{8})\b/i) || "").toUpperCase(), "DS-160 application ID");
    set(out.i20, "sevisId", (grab(/sevis\s*(?:id)?\s*[:\-]?\s*(N\d{10})/i) || "").toUpperCase(), "SEVIS ID");
    set(out.lca, "caseNumber", (grab(/\b([A-Z]-\d{3}-\d{5}-\d{6})\b/i) || "").toUpperCase(), "LCA case number");
    set(out.i140, "priorityDate", firstDateAfter(t, ["priority date"]), "I-140 priority date");
    const mrz = t.toUpperCase().match(/P<[A-Z<]{42}\s*\n[A-Z0-9<]{44}/);
    if (mrz) set(out.passport, "mrz", mrz[0].replace(/\s*\n\s*/, "\n"), "MRZ");
    // Surname + given names: "Last Name: TESTER / First Name: JOHN" must
    // not collapse to the surname alone.
    const { sur, giv } = surnameGiven(t);
    if (sur && giv) set(out.candidate, "name", (giv + " " + sur).replace(/\s+/g, " ").trim(), "name (given + surname)");
    // Labelled fields land on their own document, not only the candidate:
    // a pasted documents stating passport/visa/I-94/I-797 fields must fill
    // those documents so cross-checks compare real per-document values.
    const dateAfter = labels => firstDateAfter(t, labels);
    set(out.passport, "name", grab(/passport name\s*[:\-]\s*([A-Za-z][A-Za-z .,'-]{2,60})/i), "passport name");
    set(out.passport, "expiry", dateAfter(["passport expiry", "passport expiration", "date of expiry"]), "passport expiry");
    set(out.passport, "issueDate", dateAfter(["passport issue date", "date of issue"]), "passport issue date");
    set(out.passport, "issuing", grab(/(?:issuing country|country of issuance|issued by)\s*[:\-]\s*([A-Za-z][A-Za-z .'-]{1,50})/i), "issuing country");
    if (out.passport.expiry || out.passport.name || out.passport.mrz) delete out.passport.numberOnly;
    set(out.visa, "name", grab(/visa name\s*[:\-]\s*([A-Za-z][A-Za-z .,'-]{2,60})/i), "visa name");
    set(out.visa, "expiry", dateAfter(["visa expiry", "visa expiration"]), "visa expiry");
    set(out.visa, "passportNo", (() => { const v = grab(/(?:visa passport|passport number on (?:the )?visa|passport no\.? on (?:the )?visa)\s*(?:no\.?|number)?\s*[:\-]?\s*([A-Z0-9]{6,12})/i); return v ? v.toUpperCase() : ""; })(), "visa passport number");
    set(out.i94, "passportNo", (() => { const v = grab(/(?:i-?94 passport|submitted i-?94 passport|passport number on (?:the )?(?:submitted )?i-?94)\s*(?:no\.?|number)?\s*[:\-]?\s*([A-Z0-9]{6,12})/i); return v ? v.toUpperCase() : ""; })(), "I-94 passport number");
    set(out.i94, "name", grab(/i-?94 name\s*[:\-]\s*([A-Za-z][A-Za-z .,'-]{2,60})/i) ||
      (sur && giv && /i-?94|admission|admit until/i.test(t) ? (giv + " " + sur).trim() : ""), "I-94 name");
    set(out.i94, "class", (grab(/(?:i-?94 class|class of admission)\s*[:\-]?\s*(H-?1B|H-?4|L-?1[AB]?|L-?2S?|TN|O-?[13][AB]?|E-?3|F-?[12]|B-?[12])/i) || "").toUpperCase(), "I-94 class");
    set(out.i797, "name", grab(/(?:beneficiary|i-?797 name)\s*[:\-]\s*([A-Za-z][A-Za-z .,'-]{2,60})/i), "I-797 beneficiary");
    set(out.i797, "class", (grab(/(?:i-?797[a-z]? class|petition class(?:ification)?|class on (?:the )?i-?797[a-z]?)\s*[:\-]?\s*(H-?1B|H-?4|L-?1[AB]?|L-?2S?|TN|O-?[13][AB]?|E-?3|F-?[12]|B-?[12])/i) || "").toUpperCase(), "I-797 class");
    set(out.i797, "employer", grab(/(?:petitioner|i-?797 employer)\s*[:\-]\s*([A-Za-z0-9][A-Za-z0-9 .,&'-]{2,60})/i), "petitioner");
    if (out.i797.receipt || out.i797.employer || /i-?797|petition/i.test(t)) {
      set(out.i797, "validFrom", dateAfter(["valid from", "validity period from", "petition valid from"]), "I-797 valid from");
      set(out.i797, "validTo", dateAfter(["valid to", "validity period to", "petition valid to"]), "I-797 valid to");
    }
    set(out.ead, "name", grab(/ead name\s*[:\-]\s*([A-Za-z][A-Za-z .,'-]{2,60})/i), "EAD name");
    set(out.ead, "validFrom", dateAfter(["ead valid from", "card valid from"]), "EAD valid from");
    set(out.ead, "validTo", dateAfter(eadContext || !gcContext ? ["ead expiry", "card expires"] : ["ead expiry"]), "EAD expiry");
    set(out.stateId, "name", grab(/(?:state id name|license name|licence name)\s*[:\-]\s*([A-Za-z][A-Za-z .,'-]{2,60})/i), "state ID name");
    set(out.stateId, "expiry", dateAfter(["license expiry", "licence expiry", "state id expiry", "4b exp"]), "state ID expiry");
    set(out.stateId, "number", grab(/(?:lic#?|license\s*(?:no\.?|number)|state id\s*(?:no\.?|number))\s*[:\-]?\s*([A-Z0-9-]{6,20})/i), "state ID number");
    for (const [doc, label] of [[out.passport, "passport"], [out.visa, "visa"], [out.i94, "i-?94"], [out.i797, "i-?797[a-z]?"]]) {
      if (!doc.name) set(doc, "name", grab(new RegExp("name on (?:the )?" + label + "\\s*[:\\-]\\s*([A-Za-z][A-Za-z .,'-]{2,60})", "i")), label.replace("?", "") + " name");
      if (doc.name) doc.name = trimLabelTail(doc.name);
      if (doc.name && doc.name.includes(","))
        doc.name = doc.name.split(",").slice(1).join(" ").trim() + " " + doc.name.split(",")[0].trim();
    }
    if (!out.candidate.name) out.candidate.name = out.passport.name || out.visa.name || out.i94.name || out.i797.name || "";
    if (out.candidate.name && out.candidate.name.includes(","))
      out.candidate.name = out.candidate.name.split(",").slice(1).join(" ").trim() + " " + out.candidate.name.split(",")[0].trim();
    // Generic labels in a single-document paste: "Expiry:" beside a
    // passport number is the passport expiry; "Country of Citizenship"
    // is the CBP issuing-country value; "Valid from X to Y" is a range.
    if (!out.passport.expiry && out.passport.number && !/visa|ead|green card|driver|license|licence/i.test(t))
      set(out.passport, "expiry", dateAfter(["expiry", "expiration", "expires"]), "passport expiry");
    const country = grab(/(?:country of citizenship|country of issuance|issuing country|nationality)\s*[:\-]\s*([A-Za-z][A-Za-z .'-]{1,50})/i);
    if (country && /i-?94|admission|admit until/i.test(t)) set(out.i94, "countryIssuance", country, "issuing country");
    else if (country && out.passport.number) { set(out.passport, "issuing", country, "issuing country"); out.passport.nationality = country; }
    const range = t.match(/valid(?:ity)?(?:\s+period)?\s*(?:from|:)?\s*([0-9]{1,4}[\/\-. ][0-9A-Za-z]{1,9}[\/\-. ,]+[0-9]{2,4})\s*(?:to|through|-|\u2013)\s*([0-9]{1,4}[\/\-. ][0-9A-Za-z]{1,9}[\/\-. ,]+[0-9]{2,4})/i);
    if (range) {
      const target = /ead|employment authorization/i.test(t) ? out.ead : out.i797;
      if (!target.validFrom) set(target, "validFrom", parseDate(range[1]), "valid from");
      if (!target.validTo) set(target, "validTo", parseDate(range[2]), "valid to");
    }
    for (const doc of [out.visa, out.i94, out.i797])
      if (doc.class) doc.class = doc.class.replace(/^(H|L|O|E|F|B|J)-?(\d)([AB])?$/, "$1-$2$3");
    // Visa foil wording: "Visa Type/Class H-1B", "Visa: H-1B",
    // "Expiration Date: 30SEP2028" (compact date included).
    if (/visa/i.test(t)) {
      if (!out.visa.class) set(out.visa, "class",
        (grab(/(?:visa\s*type\s*\/\s*class|type\s*\/\s*class|visa)\s*[:\-]?\s*(H-?1B|H-?4|L-?1[AB]?|L-?2S?|TN|TD|O-?[13][AB]?|E-?3|F-?[12]|B-?[12])\b/i) || "").toUpperCase()
          .replace(/^(H|L|O|E|F|B)-?(\d)([AB])?$/, "$1-$2$3"), "visa class");
      if (!out.visa.expiry) set(out.visa, "expiry",
        dateAfter(["visa expiration date", "expiration date", "visa expiry", "expiry date"])
        || parseDate(grab(/expir\w*(?:\s*date)?\s*[:\-]?\s*(\d{1,2}[A-Za-z]{3}\d{4})/i)), "visa expiry");
      if (!out.visa.name && sur && giv) set(out.visa, "name", (giv + " " + sur).trim(), "visa name");
    }
    for (const doc of [out.candidate, out.passport, out.visa, out.i94, out.i797, out.ead, out.stateId])
      if (doc.name) doc.name = trimLabelTail(doc.name);
    if (out.i797.employer) out.i797.employer = trimLabelTail(out.i797.employer);
    if (out.candidate.submittingEmployer) out.candidate.submittingEmployer = trimLabelTail(out.candidate.submittingEmployer);
    // Sectioned documents ("Passport\n...\nI-94\n...\nI-797\n..."): run the
    // per-document extractor on each section so generic labels (Name,
    // Expiry, Class, Valid From) map to the document they sit under.
    if (!_inSection) {
      const HEAD = { passport: "passport", visa: "visa", "i-94": "i94", i94: "i94",
        "fresh cbp i-94": "freshI94", "i-797": "i797", i797: "i797", ead: "ead",
        "green card": "greenCard", "state id": "stateId", resume: "resume" };
      const lines = t.split(/\r?\n/); let cur = null; const secs = [];
      let prevLine = "";
      for (const line of lines) {
        const h = line.trim().toLowerCase().replace(/[:\-]+$/, "");
        // Keep the header line above the heading ("UNITED STATES OF
        // AMERICA" over "Passport") — dropping it lost US-citizen basis.
        if (HEAD[h]) { cur = { type: HEAD[h], text: (prevLine ? prevLine + "\n" : "") + line + "\n" }; secs.push(cur); }
        else if (cur) cur.text += line + "\n";
        if (line.trim()) prevLine = line;
      }
      for (const sec of secs) {
        const f = extractDocumentFields(sec.type, sec.text);
        for (const [doc, fields] of Object.entries(f)) {
          if (!fields || typeof fields !== "object" || doc === "found") continue;
          out[doc] = out[doc] || {};
          for (const [k, v] of Object.entries(fields))
            if (v !== "" && v != null && v !== false && (out[doc][k] === "" || out[doc][k] == null)) out[doc][k] = v;
        }
        for (const x of f.found || []) if (!out.found.includes(x)) out.found.push(x);
        if (f.barcodeText && !out.barcodeText) out.barcodeText = f.barcodeText;
      }
      if (out.passport.expiry || out.passport.name || out.passport.mrz) delete out.passport.numberOnly;
      // No cross-document copying: a class/number stated under one
      // heading never fills another document — cross-checks stay real.
    }
    out.found = [...new Set(out.found)];
    return out;
  }
  function firstDateAfter(text, labels) {
    for (const label of labels) {
      const re = new RegExp(label + "[^0-9A-Za-z]{0,20}(D\\s*\\/\\s*S|[0-9]{4}[-\\/.][0-9]{1,2}[-\\/.][0-9]{1,2}|[0-9]{4}[\\s\\-][A-Za-z]{3,9}[\\s\\-,]+[0-9]{1,2}|[0-9]{1,2}[\\/\\-.][0-9]{1,2}[\\/\\-.][0-9]{4}|[0-9]{1,2}[\\s\\-][A-Za-z]{3,9}[\\s\\-,]+[0-9]{2,4}|[A-Za-z]{3,9}\\s+[0-9]{1,2},?\\s+[0-9]{2,4})", "i");
      const m = (text || "").match(re);
      if (m) { const v = parseDate(m[1]); if (v) return v; }
    }
    return "";
  }
  function extractDocumentFields(type, text) {
    const t = text || "", base = extractPaste(t, true);
    const grab = re => { const m = t.match(re); return m ? m[1].trim() : ""; };
    const { sur: sur0, giv: giv0 } = surnameGiven(t);
    // "Surname: X / Given Names: Y" is the full name — the old bare "name"
    // label matched inside "Surname:" and kept the surname alone.
    const name = trimLabelTail((sur0 && giv0 ? (giv0 + " " + sur0).replace(/\s+/g, " ").trim() : "")
      || grab(/\b(?:beneficiary|applicant|full name|name)\s*[:\-]\s*([A-Za-z][A-Za-z .,'-]{2,60})/i)
      || base.candidate.name || "");
    const cls = (grab(/(?:class of admission|visa class|status class|class)\s*[:\-]?\s*(H-?1B|H-?4|L-?1[AB]?|L-?2S?|TN|TD|O-?[13][AB]?|E-?3|STEM OPT|OPT|F-?[12]|B-?[12])/i) || "").toUpperCase();
    const passNo = (() => { const v = grab(/passport\s*(?:no\.?|number|#)\s*[:\-]?\s*([A-Z0-9]{6,12})/i); return v && /\d/.test(v) ? v.toUpperCase() : ""; })();
    const out = { candidate: {}, passport: {}, visa: {}, i94: {}, freshI94: {}, i797: {}, ead: {},
      resume: {}, stateId: {}, greenCard: {}, usCitizen: {}, barcodeText: base.barcodeText || "", found: [] };
    for (const k of CONNECTING) out[k] = {};
    const found = x => { if (x) out.found.push(x); };
    if (name) { out.candidate.name = name.replace(/\s+/g, " "); found("name"); }
    if (type === "passport" || type === "passportCard") {
      const us = type === "passportCard" || (/UNITED STATES OF AMERICA|U\.S\. DEPARTMENT OF STATE|P<USA/i.test(t) && !/visa class|control number|united states of america\s+visa/i.test(t));
      out.passport = { name, number: passNo, dob: base.candidate.dob || firstDateAfter(t, ["date of birth", "birth"]),
        expiry: firstDateAfter(t, ["date of expiry", "expiration date", "expiry", "expires"]),
        issueDate: firstDateAfter(t, ["date of issue", "issue date", "issued"]), mrz: base.passport.mrz || "",
        issuing: us ? "USA" : "", nationality: us ? "USA" : "" };
      if (out.passport.dob) out.candidate.dob = out.passport.dob;
      if (us) {
        out.usCitizen = { name, dob: out.passport.dob, docType: type === "passportCard" ? "passportCard" : "passport",
          number: passNo, expiry: out.passport.expiry, issueDate: out.passport.issueDate,
          mrz: findCardMRZ(t) };
        found("US " + (type === "passportCard" ? "passport card" : "passport"));
      }
      found(passNo && "passport number"); found(out.passport.expiry && "passport expiry"); found(out.passport.mrz && "MRZ");
    } else if (type === "visa") {
      // Foil layout: labels on one line, values on the next, columns merged
      // by OCR. Bare class token, passport token under its label, and
      // issue/expiry by date order when labels are garbled.
      const bareCls = cls || (grab(/\b(H-1B|H-4|L-1[AB]|L-2S|O-1[AB]?|TN|E-3|F-1|B-1|B-2)\b/i) || "").toUpperCase();
      const lines = t.split(/\r?\n/).map(x => x.trim());
      const lineAfter = re => { const i = lines.findIndex(x => re.test(x));
        return i >= 0 && lines[i + 1] ? lines[i + 1] : ""; };
      let foilPass = passNo;
      if (!foilPass) {
        const tok = (lineAfter(/passport\s*number/i).match(/\b[A-Z0-9]{6,12}\b/i) || [])[0] || "";
        if (tok && /\d/.test(tok) && /[A-Z]/i.test(tok)) foilPass = tok.toUpperCase();
      }
      const allDates = [...new Set([...t.matchAll(/\b\d{1,2}[\/\-.]\d{1,2}[\/\-.]\d{4}\b/g)]
        .map(m => parseDate(m[0])).filter(Boolean))].sort();
      const recent = allDates.filter(x => x >= "2010-01-01");
      let expiry = firstDateAfter(t, ["expiration date", "visa expiry", "expiry", "expires"]);
      let issue = firstDateAfter(t, ["issue date", "date of issue", "issued"]);
      if (!expiry && recent.length) expiry = recent[recent.length - 1];
      if (!issue && recent.length > 1) issue = recent[recent.length - 2];
      if (issue && expiry && issue >= expiry) issue = "";
      const dobLine = lineAfter(/birth\s*date/i);
      const dob = (dobLine.match(/\b\d{1,2}[\/\-]\d{1,2}[\/\-]\d{4}\b/) || [])[0]
        || (t.match(/birth\s*date\s*[:\-]?\s*(\d{1,2}[\/\-]\d{1,2}[\/\-]\d{4})/i) || [])[1];
      out.visa = { name, class: bareCls, passportNo: foilPass, expiry, issueDate: issue,
        dob: dob ? parseDate(dob) : "" };
      if (out.visa.dob && !out.candidate.dob) out.candidate.dob = out.visa.dob;
      found(bareCls && "visa class"); found(expiry && "visa expiry");
      found(foilPass && "passport number (visa)"); found(out.visa.dob && "visa birth date");
    } else if (type === "i94" || type === "freshI94") {
      // CBP labels: Admission (I-94) Record Number, Most Recent Date of
      // Entry, Class of Admission, Admit Until Date, Last/Surname,
      // First (Given) Name, Birth Date, Document Number (= passport
      // number), Country of Issuance.
      const { sur, giv } = surnameGiven(t);
      const i94Dob = base.i94.dob || firstDateAfter(t, ["birth date", "date of birth"]);
      const i94Admit = base.i94.admitUntil || firstDateAfter(t, ["admit until date", "admit until", "valid until", "stay until"]);
      // Entry label is often OCR-merged/garbled; if it does not read, the
      // remaining printed date that is neither birth nor admit-until is entry.
      let i94Entry = firstDateAfter(t, ["most recent date of entry", "date of entry", "entry date", "recent entry"]);
      if (!i94Entry) {
        const printed = [...t.matchAll(/\b\d{4}[\s\-][A-Za-z]{3,9}[\s\-,]+\d{1,2}\b|\b\d{1,2}[\/\-]\d{1,2}[\/\-]\d{4}\b|\b\d{1,2}[\s\-][A-Za-z]{3,9}[\s\-,]+\d{4}\b/g)]
          .map(m => parseDate(m[0])).filter(Boolean);
        i94Entry = printed.find(x => x !== i94Dob && x !== i94Admit) || "";
      }
      const doc = { name: (giv && sur ? giv + " " + sur : name).replace(/\s+/g, " ").trim(),
        class: cls, passportNo: passNo || base.i94.passportNo || "",
        dob: i94Dob,
        // CBP printout says Country of Citizenship; the fetch form asks
        // issuing country — same value for the passport in the documents.
        countryIssuance: grab(/country of (?:issuance|citizenship|nationality)\s*[:\-]?\s*([A-Za-z][A-Za-z .'-]{1,50})/i),
        entryDate: i94Entry,
        admitUntil: i94Admit,
        admissionNo: base.i94.admissionNo || "" };
      if (type === "freshI94") doc.retrievedOn = firstDateAfter(t, ["retrieved on", "retrieved", "checked on"]);
      out[type] = doc;
      if (doc.name && !out.candidate.name) out.candidate.name = doc.name;
      found(doc.passportNo && "passport number (I-94 Document Number)");
      found(doc.dob && "I-94 birth date");
      found(doc.admitUntil && "admit until"); found(doc.admissionNo && "admission number"); found(cls && "class");
      found(doc.entryDate && "entry date"); found(doc.countryIssuance && "country of citizenship/issuance");
    } else if (type === "i797") {
      out.i797 = { name, class: cls,
        employer: trimLabelTail(grab(/(?:petitioner|employer)\s*[:\-]\s*([A-Za-z0-9][A-Za-z0-9 .,&'-]{2,60})/i)),
        receipt: base.i797.receipt || (grab(/\b([A-Z]{3}[0-9]{10})\b/) || "").toUpperCase(),
        validFrom: firstDateAfter(t, ["valid from", "validity period from"]),
        validTo: firstDateAfter(t, ["valid to", "valid until", "validity period to"]) };
      const range = t.match(/([0-9]{1,2}[\/\-][0-9]{1,2}[\/\-][0-9]{4})\s*(?:to|through|-)\s*([0-9]{1,2}[\/\-][0-9]{1,2}[\/\-][0-9]{4})/i);
      if (range && (!out.i797.validFrom || !out.i797.validTo)) {
        out.i797.validFrom = out.i797.validFrom || parseDate(range[1]);
        out.i797.validTo = out.i797.validTo || parseDate(range[2]);
      }
      found(out.i797.receipt && "receipt"); found(out.i797.validTo && "valid to");
    } else if (type === "ead") {
      out.ead = { name, category: base.ead.category || normalizeCategory(grab(/category\s*[:\-]?\s*(\(?[A-Z]\)?\s*\(?\d{1,2}\)?(?:\s*\([A-Z]\)|[A-Z](?![A-Za-z]))?)/i))
        || normalizeCategory((() => { const m = t.match(/category[^A-Za-z0-9]{0,6}\(?\s*([A-Z])\s*\)?\s*\(?\s*(\d{1,2})\s*\)?/i)
            || t.match(/category[^\n]{0,24}?\(\s*([A-Z])\s*\)\s*\(\s*(\d{1,2})\s*\)/i);
            return m ? "(" + m[1] + ")(" + m[2] + ")" : ""; })()),
        validFrom: firstDateAfter(t, ["valid from", "card valid from"]),
        validTo: firstDateAfter(t, ["card expires", "valid to", "expires", "expiry"]),
        cardNo: grab(/(?:card\s*(?:no\.?|number|#))\s*[:\-]?\s*([A-Z0-9-]{8,16})/i),
        aNumber: (grab(/(?:uscis\s*#|a-?number)\s*[:\-]?\s*(A?\d{8,9})/i) || "").toUpperCase() };
      if (!out.ead.category)
        out.ead.category = normalizeCategory(grab(/\(([A-Z])\)\s*\((\d{1,2})\)/) ?
          "(" + grab(/\(([A-Z])\)\s*\(\d{1,2}\)/) + ")(" +
          (t.match(/\([A-Z]\)\s*\((\d{1,2})\)/) || [])[1] + ")" : "");
      if (!out.ead.validTo || !out.ead.validFrom) {
        const ds = [...new Set([...t.matchAll(/\b\d{1,2}[\/\-.]\d{1,2}[\/\-.]\d{4}\b/g)]
          .map(m => parseDate(m[0])).filter(x => x && x >= "2015-01-01"))].sort();
        if (!out.ead.validTo && ds.length) out.ead.validTo = ds[ds.length - 1];
        if (!out.ead.validFrom && ds.length > 1) out.ead.validFrom = ds[ds.length - 2];
      }
      // Composite EAD scans (front + back / approval letter on one page)
      // read the receipt token and TD1 card MRZ even when the small
      // front-of-card labels garble; both are real fields on the documents.
      out.ead.receipt = base.i797.receipt || (grab(/\b([A-Z]{3}\d{10})\b/) || "").toUpperCase();
      const mrzLines = t.toUpperCase().split(/\r?\n/).map(x => x.replace(/\s+/g, ""))
        .filter(x => x.length >= 24 && x.length <= 36 && /^[A-Z0-9<]+$/.test(x));
      out.ead.mrz = mrzLines.filter(x => x.includes("<<")).length >= 2
        ? mrzLines.slice(0, 3).join("\n") : "";
      found(out.ead.category && "category"); found(out.ead.validTo && "card expiry");
      found(out.ead.validFrom && "card valid from"); found(out.ead.cardNo && "card number");
      found(out.ead.aNumber && "A-number"); found(out.ead.receipt && "receipt");
      found(out.ead.mrz && "card MRZ (back)");
    } else if (type === "stateId") {
      // AAMVA-style card OCR: "1 SURNAME 2 GIVEN NAMES 3 DOB .. 4b EXP .. 4d LIC# .."
      const cleanCardName = v => { const x = String(v || "").replace(/\s+/g, " ").trim();
        return x && !/driver|licen[cs]e|state|identification|department|motor|vehicle/i.test(x)
          && /[A-Za-z]{2}/.test(x) ? x : ""; };
      const sur = cleanCardName(grab(/\b1\s+([A-Za-z][A-Za-z' -]{1,40}?)\s+2\s+/)),
        giv = cleanCardName(grab(/\b2\s+([A-Za-z][A-Za-z' -]{1,40}?)\s+3\s+(?:DOB|D\.O\.B)/i));
      out.stateId = { name: (giv && sur ? giv + " " + sur : name).replace(/\s+/g, " ").trim(),
        dob: firstDateAfter(t, ["3 dob", "dob", "date of birth"]),
        expiry: firstDateAfter(t, ["4b exp", "exp", "expires", "expiration"]),
        issueDate: firstDateAfter(t, ["4a iss", "iss", "issue date", "issued"]),
        number: grab(/(?:lic#?|license\s*(?:no\.?|number)|id\s*(?:no\.?|number))\s*[:\-]?\s*([A-Z0-9-]{6,20})/i)
          // OCR merges the LIC label into the header line; the number
          // token then sits a few words after the label, or stands alone
          // as the card's long digit/letter-digit token.
          || grab(/\blic\b[^A-Za-z0-9]{0,4}(?:[A-Za-z]{2,10}\s+){0,3}([A-Z]{0,2}\d{7,13})\b/i)
          || grab(/\b([A-Z]{1,2}\d{7,10})\b/)
          || grab(/\b(\d{9,13})\b/)
          || grab(/\b(\d{8})\b/) };
      // Card OCR often merges the 3/4a/4b labels into the values; when
      // labelled dates miss, order the printed dates: birth earliest,
      // expiry latest, issue in between.
      if (!out.stateId.dob || !out.stateId.expiry) {
        const ds = [...new Set([...t.matchAll(/\b\d{1,2}[\/\-.]\d{1,2}[\/\-.]\d{4}\b/g)]
          .map(m => parseDate(m[0])).filter(Boolean))].sort();
        if (!out.stateId.dob) out.stateId.dob = ds.find(x => x < "2010-01-01") || "";
        if (!out.stateId.expiry) {
          const fut = ds.filter(x => x >= "2024-01-01");
          if (fut.length) out.stateId.expiry = fut[fut.length - 1];
        }
        if (!out.stateId.issueDate) {
          const mid = ds.filter(x => x !== out.stateId.dob && x !== out.stateId.expiry);
          if (mid.length) out.stateId.issueDate = mid[mid.length - 1];
        }
      }
      const bc = parseBarcode(t);
      if (bc.kind === "AAMVA") {
        out.barcodeText = t;
        out.stateId.name = out.stateId.name || bc.fields.name;
        out.stateId.dob = out.stateId.dob || bc.fields.dob;
        out.stateId.expiry = out.stateId.expiry || bc.fields.expiry;
        out.stateId.issueDate = out.stateId.issueDate || bc.fields.issueDate;
        out.stateId.number = out.stateId.number || bc.fields.number;
        found("barcode payload");
      }
      if (out.stateId.name && !out.candidate.name) out.candidate.name = out.stateId.name;
      found(out.stateId.name && "state ID name"); found(out.stateId.dob && "state ID DOB");
      found(out.stateId.expiry && "state ID expiry"); found(out.stateId.number && "state ID number");
    } else if (type === "greenCard") {
      const { sur, giv } = surnameGiven(t);
      out.greenCard = {
        name: (giv && sur ? giv + " " + sur : name).replace(/\s+/g, " ").trim(),
        dob: base.candidate.dob || firstDateAfter(t, ["date of birth", "birth"]),
        aNumber: (grab(/(?:uscis\s*#|a-?number|alien number)\s*[:\-]?\s*(A?\d{8,9})/i) || "").toUpperCase(),
        category: (grab(/(?:category)\s*[:\-]?\s*([A-Z]{1,3}\d{1,2})/i) || "").toUpperCase(),
        residentSince: firstDateAfter(t, ["resident since"]),
        cardExpires: firstDateAfter(t, ["card expires", "expires"]),
        countryOfBirth: grab(/country of birth\s*[:\-]?\s*([A-Za-z ]{2,40})/i),
        mrz: findCardMRZ(t),
        extensionReceipt: /i-?90|i-?751|i-?829|extension notice|receipt notice/i.test(t) ? "recorded" : "",
        noExpiry: /no expiration|no expiry/i.test(t)
      };
      if (out.greenCard.name && !out.candidate.name) out.candidate.name = out.greenCard.name;
      if (out.greenCard.dob && !out.candidate.dob) out.candidate.dob = out.greenCard.dob;
      found(out.greenCard.aNumber && "A-number"); found(out.greenCard.category && "category");
      found(out.greenCard.residentSince && "resident since"); found(out.greenCard.cardExpires && "card expiry");
      found(out.greenCard.mrz && "card MRZ (back)");
    } else if (type === "citizenDoc") {
      const natural = /naturalization|naturalization/i.test(t);
      const crba = /consular report of birth|FS-?240|DS-?1350|FS-?545/i.test(t);
      out.usCitizen = {
        name, dob: base.candidate.dob || firstDateAfter(t, ["date of birth", "birth"]),
        docType: natural ? "naturalization" : crba ? "crba" : "birthCertificate",
        placeOfBirth: grab(/(?:place of birth|city of birth|born in)\s*[:\-]?\s*([A-Za-z][A-Za-z .,'-]{2,60})/i),
        certificateNo: grab(/(?:certificate\s*(?:no\.?|number|#))\s*[:\-]?\s*([A-Z0-9-]{6,16})/i),
        naturalizationDate: natural ? firstDateAfter(t, ["naturalization date", "date of naturalization", "naturalized on"]) : "",
        certified: /certified|official seal|raised seal/i.test(t) ? true : undefined
      };
      if (out.usCitizen.name && !out.candidate.name) out.candidate.name = out.usCitizen.name;
      if (out.usCitizen.dob && !out.candidate.dob) out.candidate.dob = out.usCitizen.dob;
      found(out.usCitizen.docType); found(out.usCitizen.placeOfBirth && "place of birth");
    } else if (type === "email") {
      // Candidate email: passport number in the body is number-only evidence.
      if (passNo) { out.passport = { number: passNo, numberOnly: true }; found("passport number (number only, no copy)"); }
      const lines = t.split(/\r?\n/).map(x => x.trim()).filter(Boolean);
      const mailAt = lines.findIndex(x => /[\w.+-]+@[\w-]+\.[\w.]+/.test(x));
      const sig = mailAt > 0 ? lines[mailAt - 1] : "";
      if (/^[A-Za-z][A-Za-z .'-]{2,50}$/.test(sig) && !out.candidate.name) { out.candidate.name = sig; found("candidate name (signature)"); }
    } else if (CONNECTING.includes(type)) {
      const receipt = (grab(/(?:receipt|uscis receipt)\s*(?:no\.?|number|#)?\s*[:\-]?\s*([A-Z]{3}[0-9]{10})/i) ||
        grab(/\b([A-Z]{3}[0-9]{10})\b/) || "").toUpperCase();
      const employer = grab(/(?:petitioner|employer|company name|company)\s*[:\-]\s*([A-Za-z0-9][A-Za-z0-9 .,&'-]{2,60})/i);
      const doc = { name, employer, receipt, class: cls,
        validFrom: firstDateAfter(t, ["valid from", "validity period from", "employment start", "start date"]),
        validTo: firstDateAfter(t, ["valid to", "valid until", "validity period to", "expiration date", "expires"]),
        receivedDate: firstDateAfter(t, ["received date", "receipt date", "date received", "filing date"]) };
      if (type === "lca") {
        doc.caseNumber = (grab(/\b([A-Z]-\d{3}-\d{5}-\d{6})\b/i) || "").toUpperCase();
        doc.wageLevel = grab(/wage level\s*[:\-]?\s*(I{1,3}|IV|[1-4])/i);
        doc.worksite = grab(/(?:worksite|work site|place of employment)\s*[:\-]\s*([A-Za-z][A-Za-z .,'-]{2,60})/i);
        found(doc.caseNumber && "LCA case number"); found(doc.worksite && "worksite");
      }
      if (type === "i140") {
        doc.priorityDate = firstDateAfter(t, ["priority date"]);
        doc.category = (grab(/(?:preference category|category)\s*[:\-]?\s*(EB-?[1-5]|E[123]\d)/i) || "").toUpperCase();
        found(doc.priorityDate && "priority date");
      }
      if (type === "i485") {
        doc.aNumber = (grab(/(?:uscis\s*#|a-?number)\s*[:\-]?\s*(A?\d{8,9})/i) || "").toUpperCase();
        found(doc.aNumber && "A-number");
      }
      if (type === "i765") {
        doc.category = base.ead.category || normalizeCategory(grab(/category\s*[:\-]?\s*(\(?[A-Z]\)?\s*\(?\d{1,2}\)?(?:\s*\([A-Z]\)|[A-Z](?![A-Za-z]))?)/i));
        found(doc.category && "I-765 category");
      }
      if (type === "i131") doc.documentType = /advance parole/i.test(t) ? "advance parole" : /refugee travel/i.test(t) ? "refugee travel document" : /reentry permit/i.test(t) ? "reentry permit" : "";
      if (type === "ds160") {
        doc.applicationId = (grab(/\b(AA[0-9A-Z]{8})\b/i) || "").toUpperCase();
        doc.location = grab(/(?:location|consulate|embassy)\s*[:\-]\s*([A-Za-z][A-Za-z .,'-]{2,50})/i);
        found(doc.applicationId && "DS-160 application ID");
      }
      if (type === "i20") {
        doc.sevisId = (grab(/sevis\s*(?:id)?\s*[:\-]?\s*(N\d{10})/i) || "").toUpperCase();
        doc.school = grab(/school name\s*[:\-]\s*([A-Za-z0-9][A-Za-z0-9 .,&'-]{2,70})/i);
        doc.programStart = firstDateAfter(t, ["program start date", "program start"]);
        doc.programEnd = firstDateAfter(t, ["program end date", "program end"]);
        doc.level = grab(/(?:education level|level of education)\s*[:\-]\s*([A-Za-z][A-Za-z .'-]{2,40})/i);
        found(doc.sevisId && "SEVIS ID"); found(doc.programEnd && "program end");
      }
      if (type === "socialSecurity") {
        doc.legend = /NOT VALID FOR EMPLOYMENT/i.test(t) ? "NOT VALID FOR EMPLOYMENT"
          : /VALID FOR WORK ONLY WITH DHS AUTHORIZATION/i.test(t) ? "VALID FOR WORK ONLY WITH DHS AUTHORIZATION" : "";
        doc.unrestricted = !doc.legend && /SOCIAL SECURITY/i.test(t) ? true : false;
        delete doc.receipt; delete doc.employer; delete doc.class;
        found(doc.legend ? "SSN card legend (restricted)" : "SSN card (unrestricted legend)");
      }
      if (type === "offerLetter") {
        doc.title = grab(/(?:position|job title|role)\s*[:\-]\s*([A-Za-z][A-Za-z .,'\/-]{2,60})/i);
        doc.startDate = firstDateAfter(t, ["start date", "starting on", "begin on"]);
        found(doc.employer && "offer employer"); found(doc.startDate && "offer start date");
      }
      if (type === "paystub" || type === "w2") {
        doc.containsSsn = /\b\d{3}-\d{2}-\d{4}\b/.test(t);
        if (type === "paystub") doc.payPeriodEnd = firstDateAfter(t, ["pay period end", "period ending", "pay date"]);
        if (type === "w2") doc.taxYear = grab(/\b(20\d{2})\b\s*(?:form\s*)?w-?2/i) || grab(/w-?2[^\n]{0,30}\b(20\d{2})\b/i);
        found(doc.employer && "employer"); found(doc.containsSsn && "SSN present — redact before sharing");
      }
      if (type === "travelHistory") {
        const dates = [...t.matchAll(/\b\d{4}-\d{2}-\d{2}\b|\b\d{1,2}[\/\-]\d{1,2}[\/\-]\d{4}\b/g)]
          .map(m => parseDate(m[0])).filter(Boolean).sort();
        doc.entries = dates.length;
        doc.latestEntry = dates.length ? dates[dates.length - 1] : "";
        doc.retrievedOn = firstDateAfter(t, ["retrieved on", "retrieved", "checked on"]);
        found(doc.entries && "travel-history entries");
      }
      out[type] = doc;
      if (doc.name && !out.candidate.name) out.candidate.name = doc.name;
      found(doc.receipt && "receipt"); found(doc.employer && "employer");
      found(doc.validTo && "valid to"); found(doc.documentType && doc.documentType);
    } else if (type === "resume") {
      const lines = t.split(/\r?\n/).map(x => x.trim()).filter(Boolean);
      const first = lines.find(x => /^[A-Za-z][A-Za-z .'-]{2,50}$/.test(x) && !/resume|curriculum|summary|experience|education/i.test(x)) || "";
      out.resume = { name: name || first,
        employer: grab(/(?:current employer|present employer|employer)\s*[:\-]\s*([A-Za-z0-9][A-Za-z0-9 .,&'-]{2,60})/i),
        email: (t.match(/[\w.+-]+@[\w-]+\.[\w.]+/) || [""])[0],
        phone: (t.match(/(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}/) || [""])[0] };
      if (out.resume.name && !out.candidate.name) out.candidate.name = out.resume.name;
      found(out.resume.email && "resume email");
    }
    return out;
  }

  // ---- Classification of dropped files ----
  const DOC_LABELS = { passport: "Passport", visa: "Visa", i94: "I-94 (submitted copy)",
    freshI94: "Fresh CBP I-94", i797: "I-797 approval notice", ead: "EAD card",
    resume: "Resume", stateId: "State ID / driver's license", email: "Candidate email",
    greenCard: "Green Card (Form I-551)", passportCard: "US passport card",
    citizenDoc: "Citizenship document", unknown: "Unknown document", ...CONNECTING_LABELS };
  function classifyDocument(filename, text) {
    const fn = (filename || "").toLowerCase().replace(/[_-]+/g, " ");
    const t = (text || "").toUpperCase();
    const scores = { passport: 0, visa: 0, i94: 0, freshI94: 0, i797: 0, ead: 0, resume: 0,
      stateId: 0, email: 0, greenCard: 0, passportCard: 0, citizenDoc: 0 };
    for (const k of CONNECTING) scores[k] = 0;
    const reasons = {};
    const add = (type, pts, why) => { scores[type] += pts; (reasons[type] = reasons[type] || []).push(why); };
    if (/\bpassport\b|bio ?page/.test(fn)) add("passport", 5, "filename says passport");
    if (/P<[A-Z]{3}/.test(t)) add("passport", 6, "MRZ found");
    if (/\bPASSPORT\b/.test(t) && /DATE OF (BIRTH|EXPIR)|PLACE OF BIRTH|NATIONALITY/.test(t)) add("passport", 4, "passport fields in text");
    if (/\bvisa\b|foil/.test(fn)) add("visa", 5, "filename says visa");
    if (/UNITED STATES OF AMERICA\s+VISA|VISA CLASS|CONTROL NUMBER/.test(t)) add("visa", 5, "visa fields in text");
    if (/i ?94|arrival/.test(fn)) add("i94", 5, "filename says I-94");
    if (/ARRIVAL\/DEPARTURE RECORD|ADMIT UNTIL|ADMISSION NUMBER|CLASS OF ADMISSION/.test(t)) add("i94", 5, "I-94 fields in text");
    if (/fresh|cbp|most recent/.test(fn) && /i ?94|cbp/.test(fn)) add("freshI94", 7, "filename says fresh/CBP I-94");
    if (/MOST RECENT I-?94|I94\.CBP\.DHS\.GOV/.test(t)) add("freshI94", 7, "fresh CBP wording in text");
    if (/i ?797|approval notice|notice of action/.test(fn)) add("i797", 6, "filename says I-797");
    if (/I-?797|NOTICE OF ACTION|APPROVAL NOTICE/.test(t)) add("i797", 5, "I-797 fields in text");
    if (/\bead\b|i ?766|employment authorization|work permit/.test(fn)) add("ead", 6, "filename says EAD");
    if (/EMPLOYMENT AUTHORIZATION|I-?766|CARD EXPIRES/.test(t)) add("ead", 5, "EAD fields in text");
    if (/resume|\bcv\b/.test(fn)) add("resume", 5, "filename says resume/CV");
    if (/state ?id|driver|licen[cs]e|\bid\b/.test(fn)) add("stateId", 5, "filename says ID/license");
    if (/\b(california|washington|texas|new york|florida|illinois|georgia|arizona|virginia|colorado|ohio|michigan|pennsylvania|north carolina|new jersey|massachusetts)\b/.test(fn))
      add("stateId", 4, "filename is a US state name (state ID scan)");
    if (/IDENTIFICATION CARD|DRIVER LICEN[CS]E|FEDERAL LIMITS APPLY|REAL ID/.test(t)) add("stateId", 6, "state ID wording in text");
    if (/ANSI|AAMVA|PDF417/.test(t) || /\nDCS[^\n]*\nDAC/.test(t)) add("stateId", 8, "AAMVA barcode payload in text");
    if (/\bLIC#|\b4D LIC|\b4B EXP/.test(t)) add("stateId", 4, "license fields in text");
    if (/green ?card|permanent resident|i ?551|lpr/.test(fn)) add("greenCard", 6, "filename says Green Card / I-551");
    if (/PERMANENT RESIDENT CARD|RESIDENT SINCE|FORM I-?551|USCIS #/.test(t)) add("greenCard", 6, "Green Card fields in text");
    if (/CARD EXPIRES/.test(t) && /CATEGORY|RESIDENT/.test(t)) add("greenCard", 3, "card expiry + category in text");
    if (findCardMRZ(t) && /USA/.test(findCardMRZ(t).slice(0, 5))) add("greenCard", 5, "card MRZ (back) in text");
    if (/passport ?card/.test(fn)) add("passportCard", 7, "filename says passport card");
    if (/UNITED STATES PASSPORT CARD|PASSPORT CARD/.test(t)) add("passportCard", 6, "passport card wording in text");
    if (/birth certificate|naturalization|naturalization|crba|fs ?240/.test(fn)) add("citizenDoc", 6, "filename says citizenship document");
    if (/CERTIFICATE OF NATURALIZATION|CERTIFICATE OF LIVE BIRTH|BIRTH CERTIFICATE|CONSULAR REPORT OF BIRTH/.test(t))
      add("citizenDoc", 6, "citizenship document wording in text");
    if (/e-?mail|message/.test(fn)) add("email", 4, "filename says email");
    if (/AUTHORIZE REPRESENTATION|PLEASE FIND|ATTACHMENT/.test(t) && /PASSPORT\s*(NO\.?|NUMBER)/.test(t))
      add("email", 6, "candidate email with passport number in body");

    const fnDoc = (re, type, why) => { if (re.test(fn)) add(type, 6, why); };
    fnDoc(/i ?129|petition.*nonimmigrant/, "i129", "filename says I-129");
    if (/FORM I-?129|PETITION FOR A NONIMMIGRANT WORKER/.test(t)) add("i129", 6, "I-129 wording in text");
    fnDoc(/\blca\b|labor condition|eta ?9035/, "lca", "filename says LCA");
    if (/LABOR CONDITION APPLICATION|ETA FORM 9035/.test(t)) add("lca", 6, "LCA wording in text");
    fnDoc(/i ?140|immigrant petition/, "i140", "filename says I-140");
    if (/FORM I-?140|IMMIGRANT PETITION FOR ALIEN WORKERS|PRIORITY DATE/.test(t)) add("i140", 6, "I-140 wording in text");
    fnDoc(/i ?485|adjustment of status/, "i485", "filename says I-485");
    if (/FORM I-?485|APPLICATION TO REGISTER PERMANENT RESIDENCE|ADJUST STATUS/.test(t)) add("i485", 6, "I-485 wording in text");
    fnDoc(/i ?765/, "i765", "filename says I-765");
    if (/FORM I-?765|APPLICATION FOR EMPLOYMENT AUTHORIZATION/.test(t)) add("i765", 6, "I-765 wording in text");
    fnDoc(/i ?131|advance parole|travel document/, "i131", "filename says I-131 / advance parole");
    if (/FORM I-?131|ADVANCE PAROLE|APPLICATION FOR TRAVEL DOCUMENT/.test(t)) add("i131", 6, "I-131 wording in text");
    fnDoc(/i ?539/, "i539", "filename says I-539");
    if (/FORM I-?539|EXTEND\/CHANGE NONIMMIGRANT STATUS/.test(t)) add("i539", 6, "I-539 wording in text");
    fnDoc(/i ?90\b|replace.*permanent resident/, "i90", "filename says I-90");
    if (/FORM I-?90\b|APPLICATION TO REPLACE PERMANENT RESIDENT CARD/.test(t)) add("i90", 6, "I-90 wording in text");
    fnDoc(/i ?751/, "i751", "filename says I-751");
    if (/FORM I-?751|REMOVE CONDITIONS ON PERMANENT RESIDENCE/.test(t)) add("i751", 6, "I-751 wording in text");
    fnDoc(/i ?829/, "i829", "filename says I-829");
    if (/FORM I-?829|PETITION BY INVESTOR TO REMOVE CONDITIONS/.test(t)) add("i829", 6, "I-829 wording in text");
    fnDoc(/ds ?160|confirmation page/, "ds160", "filename says DS-160");
    if (/DS-?160|NONIMMIGRANT VISA APPLICATION CONFIRMATION/.test(t)) add("ds160", 6, "DS-160 wording in text");
    fnDoc(/i ?20\b|sevis/, "i20", "filename says I-20/SEVIS");
    if (/FORM I-?20\b|CERTIFICATE OF ELIGIBILITY FOR NONIMMIGRANT|SEVIS ID/.test(t)) add("i20", 6, "I-20 wording in text");
    fnDoc(/social security|\bssn\b|ss card/, "socialSecurity", "filename says Social Security card");
    if (/SOCIAL SECURITY/.test(t) && /VALID FOR WORK ONLY|NOT VALID FOR EMPLOYMENT|THIS NUMBER HAS BEEN ESTABLISHED/.test(t))
      add("socialSecurity", 6, "Social Security card wording in text");
    fnDoc(/offer letter|offer of employment/, "offerLetter", "filename says offer letter");
    if (/OFFER OF EMPLOYMENT|PLEASED TO OFFER YOU|WE ARE PLEASED TO OFFER/.test(t)) add("offerLetter", 5, "offer-letter wording in text");
    fnDoc(/pay ?stub|pay ?slip|earnings statement/, "paystub", "filename says paystub");
    if (/PAY STUB|PAYSLIP|EARNINGS STATEMENT|PAY PERIOD/.test(t)) add("paystub", 5, "paystub wording in text");
    fnDoc(/\bw ?2\b|wage and tax/, "w2", "filename says W-2");
    if (/FORM W-?2|WAGE AND TAX STATEMENT/.test(t)) add("w2", 6, "W-2 wording in text");
    fnDoc(/travel history|arrival.*departure history/, "travelHistory", "filename says travel history");
    if (/TRAVEL HISTORY|ARRIVAL\/DEPARTURE HISTORY/.test(t)) add("travelHistory", 6, "travel-history wording in text");
    const resumeHits = ["PROFESSIONAL SUMMARY", "WORK EXPERIENCE", "EMPLOYMENT HISTORY", "TECHNICAL SKILLS", "EDUCATION"]
      .filter(x => t.includes(x)).length;
    if (resumeHits >= 2) add("resume", 2 + resumeHits, "resume sections in text");
    if (scores.freshI94 > 0) scores.i94 = Math.max(0, scores.i94 - 3);
    const ranked = Object.entries(scores).sort((a, b) => b[1] - a[1]);
    const [type, score] = ranked[0], second = ranked[1][1];
    if (!score) return { type: "unknown", label: DOC_LABELS.unknown, confidence: 0, score: 0,
      reasons: ["No filename or text signal matched. Rename the file (passport / visa / i94 / i797 / i129 / lca / i140 / i485 / i765 / i131 / i539 / i90 / i751 / i829 / ds160 / i20 / ead / green-card / passport-card / birth-certificate / state-id / ssn-card / offer-letter / paystub / w2 / travel-history / email / resume) and drop it again. Photos need browser OCR or pasted text."] };
    return { type, label: DOC_LABELS[type], score,
      confidence: Math.min(98, Math.round(45 + score * 6 + Math.max(0, score - second) * 4)),
      reasons: reasons[type] || [] };
  }

  // ---- Missing-document alternatives ----
  // Candidates rarely send the perfect set. For each missing document, name
  // the lawful alternatives that prove the same thing, what each does not
  // prove, and whether it can lift the verdict. Some gaps have no substitute
  // (an H-4 without an EAD cannot work) and the engine says so plainly
  // instead of inventing a workaround. Alternatives never turn review into
  // ready by themselves unless the replacement evidence is actually recorded.
  function missingAlternatives(docs, presentTypes) {
    docs = docs || {};
    const present = new Set(presentTypes || []);
    const basis = authBasis(docs), cls = detectedClass(docs), k = classKey(cls);
    const p = docs.passport || {}, gc = docs.greenCard || {}, uc = docs.usCitizen || {},
      fr = docs.freshI94 || {}, gov = docs.gov || {};
    const out = [];
    const TYPE_OF = [
      [/^Passport bio/, "passport"], [/^Visa foil/, "visa"], [/^Submitted I-94/, "i94"],
      [/^I-797/, "i797"], [/EAD/, "ead"], [/^Fresh CBP/, "freshI94"],
      [/^Back of the Green/, "greenCardBack"], [/^Current evidence/, "greenCard"],
      [/^State ID/, "stateId"], [/Citizenship|Unexpired US|Certified birth/, "citizenDoc"],
      [/^I-129/, "i129"], [/^Certified LCA/, "lca"], [/^I-140/, "i140"], [/^I-485/, "i485"],
      [/^Advance parole/, "i131"], [/^DS-160/, "ds160"], [/^I-20/, "i20"],
      [/^Social Security/, "socialSecurity"], [/barcode/, "barcode"],
      [/^Employer-history/, "offerLetter"], [/^CBP travel/, "travelHistory"], [/^Resume/, "resume"]];
    const add = (missing, alternatives, note) => out.push({
      type: (TYPE_OF.find(([re]) => re.test(missing)) || [])[1] || "",
      missing, alternatives, note: note || "" });
    const alt = (doc, proves, limits, effect, url) =>
      ({ doc, proves, limits, effect, url: url || "" });
    if (basis === "work-visa") {
      if (!present.has("passport") || p.numberOnly)
        add("Passport bio page", [
          alt("Fresh CBP I-94 printout in the documents", "Passport number, class and admit-until as CBP recorded them",
            "Does not show name spelling, date of birth, passport expiry or edits on the bio page", "review until bio page seen", OFFICIAL.cbpI94),
          alt("Visa foil copy", "Name, class, passport number the visa was issued into",
            "Visa expiry is entry validity, not stay; no date of birth/expiry of passport", "review"),
          alt("State ID / driver's license", "Identity: name, date of birth, photo",
            "Proves identity only, never status or passport validity", "review")
        ], "A passport number in an email is not a document. The bio page is still asked for.");
      if (!present.has("visa") && k !== "TN")
        add("Visa foil", [
          alt("I-797 approval notice + submitted I-94", "Approved class, petitioner and authorized stay",
            "Does not prove a visa was issued for re-entry after travel", "can support ready if fresh CBP matches"),
          alt("CEAC status recorded as Issued", "Visa application was issued",
            "Application status only, not current stay", "supporting evidence", OFFICIAL.ceac)
        ], k === "TN" ? "" : "The visa is for entry; the I-94 controls stay. A missing foil alone should not block a submission with strong I-94/I-797 evidence.");
      if (k === "TN" && !present.has("visa"))
        add("Visa foil (TN)", [
          alt("I-94 showing TN + support letter/credentials", "TN class, employer and profession",
            "Mexican citizens need a TN visa to enter; Canadians generally do not", "normal for Canadian TN")
        ]);
      if (!present.has("i94"))
        add("Submitted I-94 copy", [
          alt("Fresh CBP I-94 printout in the documents", "The official current record: class, admit-until, admission number",
            "Nothing to compare an edited copy against, so ask what the candidate originally sent", "replaces the submitted copy", OFFICIAL.cbpI94),
          alt("I-797 with attached I-94 (approval notice tear-off)", "Stay granted by USCIS after extension/change of status",
            "CBP site may not show a USCIS-issued I-94; a CBP no-result is not proof of a fake", "supporting evidence")
        ]);
      if (["H1B", "L1", "L1A", "L1B", "O1", "O1A", "O1B"].includes(k) && !present.has("i797"))
        add("I-797 approval notice", [
          alt("USCIS case status recorded as Approved (receipt number in the documents)",
            "A case with that receipt was approved", "Does not show petitioner, class validity dates or beneficiary name as printed", "review until notice seen", OFFICIAL.uscisStatus),
          alt("Visa foil annotation + I-94 class", "Class and often petitioner name at issuance",
            "Petitioner/validity may have changed since issuance (transfer, amendment)", "review")
        ], "For employer-specific classes the approval notice is the core evidence; alternatives support, they do not replace it.");
      if (k === "H4" && !present.has("ead"))
        add("H-4 EAD card", [],
          "No substitute. H-4 status alone does not authorize work; a C26 EAD (or a change to a work class) is required before verification can complete for a job.");
      if (k === "F1" && !present.has("ead"))
        add("EAD card (OPT/STEM)", [
          alt("I-20 with OPT recommendation + USCIS receipt", "OPT was recommended and applied for",
            "Work cannot start until the EAD is approved and the start date arrives", "review, verification is incomplete for work readiness")
        ]);
      if ((k === "L2" || k === "L2S") && !present.has("ead"))
        add("EAD card (L-2)", [
          alt("Unexpired I-94 showing L-2S", "Work authorization incident to L-2 spouse status",
            "I-94 must actually print L-2S; plain L-2 needs an A18 EAD", "can support ready")
        ]);
      if (!fr.admitUntil)
        add("Fresh CBP I-94 comparison", [
          alt("Fresh CBP I-94 printout in the documents", "Official record compared field by field",
            "No public API exists for agencies; anyone offering passport-number lookup is guessing", "required for ready", OFFICIAL.cbpI94)
        ]);
    }
    if (basis === "green-card") {
      if (!gc.mrz)
        add("Back of the Green Card", [
          alt("Front of card + state ID", "Name, A-number, category, dates, plus independent identity",
            "No second printing to compare; an edited front has nothing to disagree with", "review until back seen"),
          alt("I-90/I-751/I-829 receipt notice", "USCIS case tied to the same A-number",
            "Receipt proves a filing, not the card fields", "supporting evidence", OFFICIAL.uscisStatus)
        ]);
      const cardExp = d(gc.cardExpires);
      if (cardExp && cardExp < new Date() && !gcExtensionEvidence(docs))
        add("Current evidence of permanent residence", isConditionalCategory(gc.category) ? [
          alt("I-751 receipt notice (marriage) / I-829 receipt (investor)",
            "Conditional status extended while removal of conditions is pending",
            "Must be unexpired and match name/A-number", "required; without it, hold",
            /C5/.test(norm(gc.category)) ? OFFICIAL.i829 : OFFICIAL.i751)
        ] : [
          alt("I-90 receipt notice", "Card validity extended while renewal is pending; status never expired",
            "Keep with the expired card; check the extension period printed", "lifts review", OFFICIAL.i90),
          alt("ADIT stamp in passport", "Temporary evidence of permanent residence from USCIS",
            "Time-limited; check stamp validity", "lifts review"),
          alt("Machine-readable immigrant visa with temporary I-551 stamp", "Temporary permanent-resident evidence after admission",
            "Valid only for the period stated on the stamp/visa", "lifts review")
        ]);
      if (!present.has("stateId"))
        add("State ID", [
          alt("Green Card alone", "Form I-9 List A: identity and work authorization together",
            "Nothing else is needed for I-9; do not demand extrthe documents", "not required")
        ]);
    }
    if (basis === "us-citizen") {
      const docType = uc.docType || (norm(p.issuing) === "USA" ? "passport" : "");
      const exp = d(uc.expiry || p.expiry);
      if (!docType)
        add("Citizenship document", [
          alt("US passport or passport card (unexpired)", "Citizenship + identity; Form I-9 List A",
            "Expired passport still evidences citizenship for submission, but is not List A", "any one suffices"),
          alt("Certified US birth certificate / CRBA (FS-240)", "Citizenship by birth; Form I-9 List C",
            "Needs a List B identity document at I-9 time, employee's choice", "any one suffices"),
          alt("Naturalization certificate", "Citizenship by naturalization",
            "Not on the Form I-9 Lists; never demand it — employee chooses List A or B + C after hire", "any one suffices")
        ], "Ask for one, not all. The candidate chooses what to share; the employee chooses for Form I-9.");
      else if ((docType === "passport" || docType === "passportCard") && exp && exp < new Date())
        add("Unexpired US passport", [
          alt("Renewed US passport / passport card", "List A again", "Candidate's timing and cost", "lifts review", OFFICIAL.passportRenewal),
          alt("Certified birth certificate + state ID", "List C + List B at I-9 time",
            "Employee's choice after hire, not a pre-submission demand", "lifts review"),
          alt("Unrestricted Social Security card + state ID", "List C + List B at I-9 time",
            "Card must not carry a work restriction legend", "lifts review")
        ], "Citizenship does not expire; this is about evidence strength and Form I-9, not work authorization.");
      else if (docType === "birthCertificate" && uc.certified === false)
        add("Certified birth certificate", [
          alt("Original/certified copy with seal", "List C citizenship evidence",
            "Plain photocopy is weak evidence", "lifts review"),
          alt("US passport / passport card", "List A, citizenship + identity",
            "Candidate may not hold one; do not demand a specific document", "alternative")
        ]);
    }

    const connHas = k => present.has(k) || Object.values(docs[k] || {}).some(v => v !== "" && v != null && v !== false);
    if (basis === "work-visa" && ["H1B","L1","L1A","L1B","O1","O1A","O1B"].includes(k) && !connHas("i129"))
      add("I-129 petition copy", [
        alt("I-797 approval notice", "Petition was approved, petitioner, class, validity",
          "Does not show worksite, wage or job duties as petitioned", "supporting evidence"),
        alt("USCIS case status recorded as Approved", "A case with that receipt was approved",
          "No petitioner/dates as printed", "review until notice seen", OFFICIAL.uscisStatus)
      ], "The petition copy is supporting evidence; the approval notice remains the core document.");
    if (basis === "work-visa" && k === "H1B" && !connHas("lca"))
      add("Certified LCA", [
        alt("I-797 approval + offer letter", "Approved H-1B and the offered role/employer",
          "Does not prove the LCA worksite/wage the petition rested on", "review until LCA seen", OFFICIAL.lca)
      ]);
    if (!connHas("i140") && (connHas("i485") || normalizeCategory((docs.ead || {}).category) === "C09"))
      add("I-140 approval / priority date", [
        alt("I-485 receipt notice", "Adjustment case is pending with USCIS",
          "Does not show priority date or preference category", "supporting evidence", OFFICIAL.i485)
      ]);
    if (!connHas("i485") && normalizeCategory((docs.ead || {}).category) === "C09")
      add("I-485 receipt notice", [
        alt("USCIS case status for the I-485 receipt (receipt in the documents)", "Adjustment case pending/approved",
          "Needs the receipt number from the candidate", "review until receipt seen", OFFICIAL.uscisStatus)
      ], "A C09 EAD rests on a pending I-485; without the receipt the chain has a gap.");
    if (!connHas("ead") && connHas("i765"))
      add("EAD card", [
        alt("I-765 receipt + expired EAD in the same category", "Possible auto-extension for eligible categories",
          "Category-specific and time-limited; verify the current USCIS rule", "review, verify category", OFFICIAL.i765)
      ], "An I-765 receipt alone is not work authorization.");
    if (connHas("i485") && !connHas("i131"))
      add("Advance parole (I-131), if travel is planned", [
        alt("Valid visa + status route back in", "Re-entry without AP in some classes (for example H/L)",
          "Leaving without AP abandons many pending I-485s; immigration advice required", "advice before travel", OFFICIAL.i131)
      ]);
    if (basis === "work-visa" && !connHas("ds160") && present.has("visa"))
      add("DS-160 confirmation", [
        alt("Visa foil + CEAC status recorded as Issued", "Visa application outcome and class",
          "DS-160 answers themselves are not needed for submission", "not required", OFFICIAL.ceac)
      ]);
    if (k === "F1" && !connHas("i20"))
      add("I-20 with OPT/STEM recommendation", [
        alt("DSO confirmation letter/email the candidate supplies", "SEVIS active, OPT recommended, employer recorded",
          "SEVIS is not a public lookup; DSO is the source", "review until seen", OFFICIAL.sevis)
      ]);
    if (!connHas("socialSecurity"))
      add("Social Security card", [
        alt("Any List A document, or List B + another List C (employee's choice after hire)",
          "Form I-9 completed lawfully after hire",
          "Never demand an SSN card before hire; restricted cards are not List C", "not required", OFFICIAL.i9Lists)
      ]);
    if (present.has("stateId") && !(docs.barcodeText || (docs.stateId || {}).barcodeText))
      add("Driver-license barcode (PDF417 payload)", [
        alt("Back-of-card photo the candidate supplies, decoded on-device",
          "Barcode fields compared with the printed front",
          "A photo alone proves nothing until decoded and compared", "review until compared")
      ]);
    if (!connHas("offerLetter") && !connHas("paystub") && !connHas("w2"))
      add("Employer-history evidence (offer letter / paystub / W-2, redacted)", [
        alt("Resume employer history + I-797 petitioner", "Claimed employer timeline against the approval",
          "Resume is self-reported; paystub/W-2 must be redacted (no SSN, no amounts needed)", "packet support")
      ]);
    if (basis === "work-visa" && !connHas("travelHistory"))
      add("CBP travel history", [
        alt("Fresh CBP I-94 printout in the documents", "Most recent admission, class and admit-until",
          "Travel history adds entry pattern; the latest I-94 controls stay", "supporting evidence", OFFICIAL.cbpTravel)
      ]);
    if (!present.has("resume"))
      add("Resume", [
        alt("Candidate profile summary / LinkedIn export the candidate supplies",
          "Role history for the client packet", "Not identity or status evidence; never a substitute for documents", "packet only")
      ]);
    return out;
  }

  function missingDocuments(docs, presentTypes) {
    const present = new Set(presentTypes || []);
    const cls = detectedClass(docs), k = classKey(cls), basis = authBasis(docs);
    let required = [], recommended = [];
    if (basis === "green-card") {
      required = [["greenCard", "Green Card front and back (Form I-551)"]];
      if (!(docs.greenCard || {}).mrz)
        recommended.push({ type: "greenCardBack", label: "Back of the Green Card, so the MRZ can be compared with the front" });
    } else if (basis === "us-citizen") {
      const has = present.has("passport") || present.has("passportCard") || present.has("citizenDoc");
      required = has ? [] : [["citizenDoc", "Citizenship document (US passport/card, certified birth certificate, CRBA, or naturalization certificate)"]];
      if (!present.has("stateId"))
        recommended.push({ type: "stateId", label: "State ID if the candidate chooses List B + List C at I-9 time (their choice, do not demand it)" });
    } else {
      required = [["passport", (docs.passport || {}).numberOnly
        ? "Passport bio page (number supplied, copy missing)" : "Passport bio page"],
        ["i94", "Submitted I-94 copy"]];
      if (k !== "TN") required.push(["visa", "Visa foil"]);
      if (["H1B", "L1", "L1A", "L1B", "O1", "O1A", "O1B"].includes(k)) required.push(["i797", "I-797 approval notice"]);
      if (k === "F1" || k === "H4") required.push(["ead", "EAD card"]);
      if (!present.has("freshI94") && !(docs.freshI94 || {}).admitUntil)
        recommended.push({ type: "freshI94", label: "Fresh CBP I-94 printout in the documents" });
    }
    const missing = required.filter(([type]) => !present.has(type)).map(([type, label]) => ({ type, label }));
    if (!present.has("resume")) recommended.push({ type: "resume", label: "Resume for the client packet" });
    if (basis === "work-visa" && ["H1B","L1","L1A","L1B","O1","O1A","O1B"].includes(k) && !present.has("i129"))
      recommended.push({ type: "i129", label: "I-129 petition copy (supporting; approval notice is core)" });
    if (basis === "work-visa" && k === "H1B" && !present.has("lca"))
      recommended.push({ type: "lca", label: "Certified LCA behind the H-1B petition" });
    if (k === "F1" && !present.has("i20"))
      recommended.push({ type: "i20", label: "I-20 with OPT/STEM recommendation (SEVIS via DSO, no public lookup)" });
    if (basis === "work-visa" && !present.has("travelHistory"))
      recommended.push({ type: "travelHistory", label: "CBP travel history printout (supports the fresh I-94)" });
    return { missing, recommended, alternatives: missingAlternatives(docs, presentTypes),
      class: basis === "green-card" ? "Green Card (LPR)"
      : basis === "us-citizen" ? "US citizen" : (cls || "Not detected"), basis };
  }
  function mergeInto(target, source, conflicts, path) {
    for (const [k, v] of Object.entries(source || {})) {
      if (v === undefined || v === null || v === "" || k === "found") continue;
      if (v && typeof v === "object" && !Array.isArray(v)) {
        target[k] = target[k] || {};
        mergeInto(target[k], v, conflicts, (path ? path + "." : "") + k);
      } else if (!target[k]) target[k] = v;
      else if (norm(target[k]) !== norm(v) && String(target[k]).trim() !== String(v).trim())
        conflicts.push({ field: (path ? path + "." : "") + k, kept: String(target[k]), other: String(v) });
    }
  }
  function intakePack(files, opts) {
    opts = opts || {};
    const docs = { sample: !!opts.sample, recruiterAttested: !!(opts.recruiterAttested ?? opts.consent), consent: !!(opts.recruiterAttested ?? opts.consent), basis: opts.basis || "",
      candidate: { name: "", dob: "", assignmentEnd: opts.assignmentEnd || "",
        submittingEmployer: opts.submittingEmployer || "" },
      passport: {}, visa: {}, i94: {}, freshI94: {}, i797: {}, ead: {}, resume: {}, stateId: {},
      greenCard: {}, usCitizen: {},
      gov: opts.gov || {}, barcodeText: opts.barcodeText || "", fileFindings: [], meta: opts.meta || {} };
    for (const k of CONNECTING) docs[k] = {};
    const classified = [], conflicts = [];
    // Idempotent re-drop: the exact same file (same SHA, or same
    // name+size+text) replaces nothing and duplicates nothing.
    const seenFileKeys = new Set(); let duplicatesIgnored = 0;
    const uniqueFiles = [];
    for (const f of files || []) {
      const key = f.sha256 || hashString((f.name || f.filename || "") + "|" +
        (f.size ?? "") + "|" + (f.text || ""));
      if (seenFileKeys.has(key)) { duplicatesIgnored++; continue; }
      seenFileKeys.add(key); uniqueFiles.push(f);
    }
    for (const f of uniqueFiles) {
      const c = classifyDocument(f.name || f.filename || "", f.text || "");
      const fields = extractDocumentFields(c.type, f.text || "");
      mergeInto(docs, fields, conflicts, "");
      docs.fileFindings.push(...(f.fileFindings || []));
      classified.push({ filename: f.name || f.filename || "unnamed", type: c.type,
        label: c.label, confidence: c.confidence, reasons: c.reasons, found: fields.found,
        textChars: (f.text || "").length, ocrConfidence: f.ocrConfidence,
        nameParts: surnameGiven(f.text || ""), orientation: f.orientation || 0,
        repeated: repeatedDetails(c.type, f.text || ""), template: templateScore(c.type, f.text || ""),
        fileFindings: f.fileFindings || [], meta: f.meta || {},
        size: f.size, source: f.source || "", fallbackText: !!f.fallbackText,
        sha256: f.sha256 || "" });
    }
    if (!docs.candidate.name)
      docs.candidate.name = docs.passport.name || docs.visa.name || docs.i94.name ||
        docs.greenCard.name || docs.usCitizen.name || docs.stateId.name || docs.resume.name ||
      docs.i129.name || docs.i140.name || docs.i485.name || docs.offerLetter.name || "";
    const present = [...new Set(classified.map(x => x.type).filter(x => x !== "unknown"))];
    const miss = missingDocuments(docs, present);
    docs.presentTypes = present;
    docs.classified = classified;
    const result = check(docs, opts.today);
    for (const x of classified.filter(x => x.type === "unknown"))
      result.findings.push({ sev: "review", area: "Intake", msg: `${x.filename}: could not classify. ${x.reasons[0]}` });
    for (const type of present.filter(t => t !== "greenCard" && classified.filter(x => x.type === t).length > 1))
      result.findings.push({ sev: "review", area: "Intake", msg: `More than one ${DOC_LABELS[type]} dropped. Confirm which is the latest; fields from the first readable copy were kept.` });
    for (const x of classified)
      for (const r of (x.repeated || { items: [] }).items.filter(y => !y.agree))
        result.findings.push({ sev: "review", area: x.label + " repeated detail",
          msg: `${r.label} appears ${r.count} times within this single document (${x.filename}) with different values (${r.values.join(" vs ")}, via ${r.sources.join(" + ")}). One copy may be edited or OCR misread it — verify against the original or a clearer scan before verification can complete.` });
    for (const c of conflicts.slice(0, 8))
      result.findings.push({ sev: "review", area: "Intake conflict", msg: `${c.field} differs between dropped files ("${redactText(c.kept).text}" vs "${redactText(c.other).text}"). Verify the field below.` });
    result.verdict = verdict(result.findings);
    result.conclusion = conclusion(result);
    result.bgOfficer = bgOfficer(result);
    docs.classified = classified;
    result.genuineness = documentGenuineness(docs, result, { classified });
    result.relatedFetch = relatedFetchChain(docs, opts.today);
    result.detailTabs = detailTabs(docs, result, { classified });
    result.verificationOrder = verificationOrder(docs, result, { classified });
    docs.presentTypes = present;
    for (const x of classified) x.status = fileStatus(x);
    const maskedFields = detectMaskedFields(docs,
      uniqueFiles.map(f => ({ text: f.text || "", filename: f.name || f.filename || "document",
        label: (classified.find(c => c.filename === (f.name || f.filename)) || {}).label })));
    result.binary = binaryVerdict(docs, result, { maskedFields });
    const baseline = threeDocBaseline(docs, present);
    return { docs, classified, present, missing: miss.missing, recommended: miss.recommended,
      alternatives: miss.alternatives, duplicatesIgnored, baseline,
      secondary: baseline.secondary, pullTray: pullTray(docs, classified),
      maskedFields, binary: result.binary,
      fileStatuses: classified.map(x => ({ filename: x.filename, status: x.status })),
      detectedClass: miss.class, conflicts, result, verdict: result.verdict };
  }

  // ---- Evidence table, redaction, packet ----
  // Evidence table: basis-filtered, both sides present only. Empty-vs-empty
  // is not a match and an irrelevant basis row is noise that costs trust.
  // Dates of birth are shown as year only outside the device form.
  function mismatchTable(docs) {
    docs = docs || {};
    const basis = authBasis(docs);
    const c = docs.candidate || {}, p = docs.passport || {}, v = docs.visa || {}, i = docs.i94 || {},
      f = docs.freshI94 || {}, n = docs.i797 || {}, e = docs.ead || {}, sid = docs.stateId || {},
      gc = docs.greenCard || {}, uc = docs.usCitizen || {};
    const yr = x => x ? String(x).slice(0, 4) : "";
    const work = basis === "work-visa";
    const rows = [
      ...(work ? [
        ["Name (candidate vs passport)", c.name, p.name],
        ["Birth year (candidate vs passport)", yr(c.dob), yr(p.dob)],
        ["Passport number (passport vs visa/I-94)", mask(p.number), mask(v.passportNo || i.passportNo)],
        ["Status class (visa vs I-94/I-797)", v.class, i.class || n.class],
        ["Admit until (submitted vs fresh CBP)", i.admitUntil, f.admitUntil],
        ["Admission number (submitted vs fresh)", mask(i.admissionNo), mask(f.admissionNo)],
        ["Stay vs assignment end", f.admitUntil || i.admitUntil, c.assignmentEnd],
        ["EAD valid to vs assignment end", e.validTo, e.validTo ? c.assignmentEnd : ""],
        ["Petitioner vs submitting employer", n.employer || v.employer, c.submittingEmployer],
        ["I-129 petitioner vs I-797 petitioner", (docs.i129 || {}).employer, n.employer],
        ["LCA employer vs petitioner", (docs.lca || {}).employer, n.employer || c.submittingEmployer],
        ["I-765 category vs EAD category", (docs.i765 || {}).category, e.category],
        ["Latest travel entry vs admit-until", (docs.travelHistory || {}).latestEntry, f.admitUntil || i.admitUntil]
      ] : []),
      ...(basis === "green-card" ? [
        ["Name (candidate vs Green Card)", c.name, gc.name],
        ["Birth year (candidate vs Green Card)", yr(c.dob), yr(gc.dob)],
        ["A-number (Green Card vs EAD)", mask(gc.aNumber), mask(e.aNumber)]
      ] : []),
      ...(basis === "us-citizen" ? [
        ["Name (candidate vs citizenship document)", c.name, uc.name],
        ["Birth year (candidate vs citizenship document)", yr(c.dob), yr(uc.dob)]
      ] : []),
      ["Birth year (passport vs state ID)", yr(p.dob), yr(sid.dob)],
      ["Name (candidate vs state ID)", c.name, sid.name],
      ["I-140 petitioner vs petitioner", (docs.i140 || {}).employer, n.employer || c.submittingEmployer],
      ["Resume employer vs petitioner/submitting", (docs.resume || {}).employer, n.employer || c.submittingEmployer],
      ["Offer-letter employer vs submitting employer", (docs.offerLetter || {}).employer, c.submittingEmployer],
      ["Paystub employer vs petitioner/submitting", (docs.paystub || {}).employer, n.employer || c.submittingEmployer],
      ["W-2 employer vs petitioner/submitting", (docs.w2 || {}).employer, n.employer || c.submittingEmployer]
    ].filter(r => r[1] && r[2] && r[1] !== "—" && r[2] !== "—");
    return rows.map(([field, a, b]) => ({
      field, left: a, right: b,
      status: norm(a) === norm(b) || (/class/i.test(field) && classKey(a) === classKey(b)) ? "match"
        : /assignment/.test(field) && d(a) && d(b) && d(a) >= d(b) ? "match"
        : /Petitioner|employer/i.test(field) && employerMatch(a, b) ? "match"
        : /travel entry/i.test(field) && d(a) && d(b) && d(a) <= d(b) ? "match"
        : /Name/.test(field) && nameTokens(a).length === nameTokens(b).length &&
          nameTokens(a).every(x => nameTokens(b).includes(x)) ? "match"
        : "mismatch"
    }));
  }
  function redactText(text) {
    let count = 0;
    const sub = (re, rep) => { text = text.replace(re, (...m) => { count++; return typeof rep === "function" ? rep(...m) : rep; }); };
    text = text || "";
    sub(/\b[\w.+-]+@[\w-]+\.[\w.]+\b/g, "[email redacted]");
    sub(/\b(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]\d{3}[\s.-]\d{4}\b/g, "[phone redacted]");
    sub(/\b[A-Z]{3}\d{10}\b/g, m => "[receipt " + mask(m) + "]");
    sub(/\b\d{11}\b/g, m => "[admission " + mask(m) + "]");
    sub(/(passport\s*(?:no\.?|number|#)\s*[:\-]\s*)([A-Z0-9]{6,12})/gi,
      (m, p1, p2) => /\d/.test(p2) ? p1 + "[passport " + mask(p2) + "]" : m);
    sub(/\bP<[A-Z<]{20,}/g, "[MRZ redacted]");
    sub(/\b\d{3}-\d{2}-\d{4}\b/g, "[SSN redacted]");
    sub(/\bAA[0-9A-Z]{8}\b/g, m => "[DS-160 " + mask(m) + "]");
    sub(/\bN\d{10}\b/g, m => "[SEVIS " + mask(m) + "]");
    sub(/\b[A-Z]-\d{3}-\d{5}-\d{6}\b/g, m => "[LCA " + mask(m) + "]");
    // Identifier-shaped tokens (passport numbers in filenames, long digit
    // runs) never travel into packets or audit logs unmasked.
    sub(/\b(?=[A-Z0-9]*\d)(?=[A-Z0-9]*[A-Z])[A-Z0-9]{7,}\b/g, m => mask(m));
    sub(/\b\d{7,}\b/g, m => mask(m));
    return { text, count };
  }
  function scrubIdentifiers(text, docs) {
    let out = redactText(text || "").text;
    const ids = [(docs.passport || {}).number, (docs.i94 || {}).admissionNo,
      (docs.freshI94 || {}).admissionNo, (docs.i797 || {}).receipt, (docs.ead || {}).cardNo,
      (docs.stateId || {}).number, (docs.greenCard || {}).aNumber, (docs.ead || {}).aNumber,
      (docs.usCitizen || {}).number, (docs.usCitizen || {}).certificateNo, (docs.greenCard || {}).receipt,
      parseBarcode(docs.barcodeText || "").fields.number,
      parseBarcode(docs.barcodeText || "").fields.receipt,
      parseBarcode(docs.barcodeText || "").fields.admissionNo,
      ...CONNECTING.flatMap(k => [(docs[k] || {}).receipt, (docs[k] || {}).caseNumber,
        (docs[k] || {}).applicationId, (docs[k] || {}).sevisId, (docs[k] || {}).aNumber])].filter(Boolean);
    for (const id of ids) out = out.split(id).join(mask(id));
    return out;
  }
  function hashString(str) {
    let h1 = 0x811c9dc5, h2 = 0x01000193;
    for (let i = 0; i < str.length; i++) {
      const ch = str.charCodeAt(i);
      h1 = Math.imul(h1 ^ ch, 0x01000193) >>> 0;
      h2 = Math.imul(h2 + ch, 0x85ebca6b) >>> 0;
    }
    return h1.toString(16).padStart(8, "0") + h2.toString(16).padStart(8, "0");
  }
  // SHA-256 (pure JS, no dependency) so packet/audit integrity works offline
  // and in Node tests. This is an integrity hash, not a cryptographic
  // signature: it proves the packet was not edited after generation only
  // when the hash is compared with a copy kept separately (audit log).
  function sha256Hex(input) {
    const K = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
    const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
    const bitLen = bytes.length * 8;
    const padded = new Uint8Array(((bytes.length + 9 + 63) >> 6) << 6);
    padded.set(bytes); padded[bytes.length] = 0x80;
    const dv = new DataView(padded.buffer);
    dv.setUint32(padded.length - 4, bitLen >>> 0);
    dv.setUint32(padded.length - 8, Math.floor(bitLen / 4294967296));
    let h = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
    const w = new Uint32Array(64), rotr = (x, n) => (x >>> n) | (x << (32 - n));
    for (let off = 0; off < padded.length; off += 64) {
      for (let t = 0; t < 16; t++) w[t] = dv.getUint32(off + t * 4);
      for (let t = 16; t < 64; t++) {
        const s0 = rotr(w[t-15],7) ^ rotr(w[t-15],18) ^ (w[t-15] >>> 3);
        const s1 = rotr(w[t-2],17) ^ rotr(w[t-2],19) ^ (w[t-2] >>> 10);
        w[t] = (w[t-16] + s0 + w[t-7] + s1) >>> 0;
      }
      let [a,b,c,dd,e,f,g,hh] = h;
      for (let t = 0; t < 64; t++) {
        const S1 = rotr(e,6) ^ rotr(e,11) ^ rotr(e,25);
        const ch = (e & f) ^ (~e & g);
        const t1 = (hh + S1 + ch + K[t] + w[t]) >>> 0;
        const S0 = rotr(a,2) ^ rotr(a,13) ^ rotr(a,22);
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        hh=g; g=f; f=e; e=(dd+t1)>>>0; dd=c; c=b; b=a; a=(t1+t2)>>>0;
      }
      h = h.map((x, idx) => (x + [a,b,c,dd,e,f,g,hh][idx]) >>> 0);
    }
    return h.map(x => x.toString(16).padStart(8, "0")).join("");
  }
  // OCR cleanup: fix the confusions that actually break extraction on scans
  // (O/0 and l/1 inside numbers and dates, broken MRZ filler, spaced dates).
  // Applied only inside number/date-shaped tokens, never to names.
  // Multi-line stitching for real scans: MRZ rows wrapped/split by OCR and
  // labels separated from their values by a line break are rejoined before
  // extraction, so field regexes see the document as printed.
  function stitchOcrText(text) {
    const lines = String(text || "").split(/\r?\n/).map(l => l.trim());
    const out = [];
    for (let i = 0; i < lines.length; i++) {
      let line = lines[i];
      // MRZ fragment: join following MRZ-shaped fragments up to a full row.
      if (/^[A-Z0-9<]{8,43}$/.test(line.replace(/\s/g, "")) &&
          (/</.test(line) || (i + 1 < lines.length && /</.test(lines[i + 1])))) {
        let joined = line.replace(/\s/g, "");
        while (joined.length < 44 && i + 1 < lines.length &&
               /^[A-Z0-9<]{4,}$/.test(lines[i + 1].replace(/\s/g, ""))) {
          joined += lines[++i].replace(/\s/g, "");
        }
        out.push(joined); continue;
      }
      // Label split from its value: "Passport" / "No: X123", "Admit Until" /
      // "Date: 09/30/2028", "Date of" / "Birth 12 AUG 1974".
      if (/^(passport|admit until|date of|class of|receipt|admission|expiration|expiry|valid|card expires|surname|given names?|control|visa type|type\/class)$/i.test(line) &&
          i + 1 < lines.length && lines[i + 1] &&
          !/^[A-Z0-9<]{8,}$/.test(lines[i + 1].replace(/\s/g, ""))) {
        line = line + " " + lines[++i];
      } else if (/^(passport no|admit until date|date of birth|date of expiry|class of admission|receipt number|admission number|expiration date|control number)[:\s]*$/i.test(line) &&
          i + 1 < lines.length && lines[i + 1]) {
        line = line.replace(/[:\s]+$/, "") + ": " + lines[++i];
      }
      out.push(line);
    }
    return out.join("\n");
  }
  // Low-DPI retry decision: small images get one extra adaptive-binarized,
  // higher-upscale pass before orientation scoring when fields are thin.
  function lowDpiRetry(width, height, fieldsFound) {
    const longSide = Math.max(width || 0, height || 0);
    return longSide > 0 && longSide < 1100 && (fieldsFound || 0) < 3;
  }
  function normalizeOcrText(text) {
    text = stitchOcrText(text);
    let t = (text || "").replace(/[|]/g, "I").replace(/\u00a0/g, " ");
    // Month-name dates as printed on visas/I-797s: 30 SEP 2028, SEP 30, 2028.
    const MON = { JAN:1,FEB:2,MAR:3,APR:4,MAY:5,JUN:6,JUL:7,AUG:8,SEP:9,SEPT:9,OCT:10,NOV:11,DEC:12 };
    const md = (m, d, y) => String(MON[m.toUpperCase()]).padStart(2, "0") + "/" +
      String(d).padStart(2, "0") + "/" + y;
    t = t.replace(/\b(\d{1,2})[\s\-](JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEPT?|OCT|NOV|DEC)[A-Z]*[\s\-,]+(\d{4})\b/gi,
      (m, d, mon, y) => md(mon, d, y));
    t = t.replace(/\b(JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEPT?|OCT|NOV|DEC)[A-Z]*\.?\s+(\d{1,2}),?\s+(\d{4})\b/gi,
      (m, mon, d, y) => md(mon, d, y));
    // CBP I-94 printout dates: 2026 JAN 10 (entry / birth).
    t = t.replace(/\b(\d{4})[\s\-](JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEPT?|OCT|NOV|DEC)[A-Z]*[\s\-,]+(\d{1,2})\b/gi,
      (m, y, mon, d) => md(mon, d, y));
    // Merged visa-foil dates with no spaces: 30SEP2028, SEP302028.
    t = t.replace(/\b(\d{1,2})(JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEPT?|OCT|NOV|DEC)(\d{4})\b/gi,
      (m, d, mon, y) => md(mon, d, y));
    t = t.replace(/\b(JAN|FEB|MAR|APR|MAY|JUN|JUL|AUG|SEPT?|OCT|NOV|DEC)(\d{1,2})(\d{4})\b/gi,
      (m, mon, d, y) => md(mon, d, y));
    // O/l/I inside date-shaped tokens, then spaced dates.
    t = t.replace(/\b[\dOIl]{1,2}\s*[\/\-.]\s*[\dOIl]{1,2}\s*[\/\-.]\s*[\dOIl]{4}\b/g,
      m => m.replace(/O/g, "0").replace(/[Il]/g, "1"));
    t = t.replace(/\b(\d{1,2})\s*[\/\-.]\s*(\d{1,2})\s*[\/\-.]\s*(\d{4})\b/g, "$1/$2/$3");
    // Spaced receipt / admission numbers: IOE 123 456 7890.
    t = t.replace(/\b([A-Za-z]{3})\s+(\d{3})\s+(\d{3})\s+(\d{4})\b/g,
      (m, pre, a, b, c) => pre.toUpperCase() + a + b + c);
    t = t.replace(/\b([A-Za-z]{3})([0-9OIl]{9,10})\b/g,
      (m, pre, num) => pre.toUpperCase() + num.replace(/O/g, "0").replace(/[Il]/g, "1"));
    t = t.replace(/\b\d[\dOIl]{9,10}\b/g, m => m.replace(/O/g, "0").replace(/[Il]/g, "1"));
    // 11-char admission number with OCR letter-for-digit swaps (mostly digits).
    t = t.replace(/\b(?=(?:[^\d]*\d){8})[0-9OIlZSBGQ]{11}\b/g,
      m => m.toUpperCase().replace(/[OQ]/g, "0").replace(/[IL]/g, "1")
        .replace(/Z/g, "2").replace(/S/g, "5").replace(/G/g, "6").replace(/B/g, "8"));
    // Class spellings OCR produces: H1B, H 1 B, L-1 A.
    t = t.replace(/\b([HLO])\s*-?\s*([12])\s*-?\s*([AB])\b/g, "$1-$2$3");
    t = t.replace(/\bH\s*-?\s*1\s*-?\s*B\b/g, "H-1B").replace(/\bH\s*-?\s*4\b/g, "H-4");
    t = t.replace(/([A-Z0-9<]{20,})/g, m => /</.test(m) ? m.replace(/ /g, "") : m);
    // Label spellings OCR mangles on real scans, and spaced EAD category.
    t = t.replace(/\bADMIT\s*UNT[IL1]L\b/gi, "ADMIT UNTIL")
      .replace(/\bCLASS\s+OF\s+ADM[IL1]SS[IL1]ON\b/gi, "CLASS OF ADMISSION")
      .replace(/\bARR[IL1]VAL\s*\/\s*DEPARTURE\b/gi, "ARRIVAL/DEPARTURE")
      .replace(/\bEMPLOYMENT\s+AUTH[O0]R[IL1]ZAT[IL1]ON\b/gi, "EMPLOYMENT AUTHORIZATION")
      .replace(/\bDR[IL1]VER\s+L[IL1]CEN[CS]E\b/gi, "DRIVER LICENSE")
      .replace(/\(\s*([A-Z])\s*\)\s*\(\s*(\d{1,2})\s*\)/g, "($1)($2)")
      .replace(/\bCATEGORY\s*[:\-]?\s*\(?([A-Z])\)?\s*\(?(\d{2})\)?\b/gi, "Category ($1)($2)")
      .replace(/\b10E(\d{10})\b/g, "IOE$1")
      .replace(/\b1-?94\b/g, "I-94");
    return t;
  }

  // Submitted copy vs fresh government record, side by side. Identifiers
  // masked; status is match / mismatch / not recorded — never guessed.
  function govCompare(docs) {
    docs = docs || {};
    const i = docs.i94 || {}, fr = docs.freshI94 || {}, gov = docs.gov || {},
      c = docs.candidate || {}, p = docs.passport || {}, v = docs.visa || {}, n = docs.i797 || {};
    const row = (field, sub, fresh, masked) => {
      const a = String(sub || "").trim(), b = String(fresh || "").trim();
      const norm = v => v.toUpperCase().replace(/[\s-]/g, "");
      return { field, submitted: masked && a ? mask(a) : a || "—",
        fresh: masked && b ? mask(b) : b || "—",
        status: !a || !b ? "not recorded" : norm(a) === norm(b) ? "match" : "MISMATCH" };
    };
    const nameRow = row("Name", c.name || p.name || i.name, fr.name);
    if (nameRow.status === "MISMATCH") {
      const x = nameTokens(nameRow.submitted), y = nameTokens(nameRow.fresh);
      const overlap = x.filter(t => y.includes(t)).length;
      // Surname-first is how CBP prints it: same tokens, any order, match.
      // Middle-name subset is partial, not a government mismatch.
      if (x.length && x.length === y.length && overlap === x.length) nameRow.status = "match";
      else if (overlap >= 2) nameRow.status = "partial — middle name/order differs";
    }
    const dobRow = row("Birth date", c.dob || p.dob || i.dob, fr.dob);
    // Birth date compared in full, shown as year only in this table.
    if (dobRow.submitted !== "—") dobRow.submitted = dobRow.submitted.slice(0, 4);
    if (dobRow.fresh !== "—") dobRow.fresh = dobRow.fresh.slice(0, 4);
    return [row("Class of admission", i.class || v.class || n.class, fr.class),
      row("Admit until", i.admitUntil, fr.admitUntil),
      row("Passport number", i.passportNo || p.number || v.passportNo, fr.passportNo, true),
      row("Admission number", i.admissionNo, fr.admissionNo, true),
      nameRow, dobRow,
      { field: "USCIS case status", submitted: "—", fresh: govBinding(docs).uscisStatus || "—",
        status: govBinding(docs).uscisStale ? "stale — receipt changed, re-check" : govBinding(docs).uscisStatus ? "recorded" : "not recorded" },
      { field: "CEAC visa status", submitted: "—", fresh: govBinding(docs).ceacStatus || "—",
        status: govBinding(docs).ceacStale ? "stale — ID changed, re-check" : govBinding(docs).ceacStatus ? "recorded" : "not recorded" }];
  }

  // ---- One-flow government verification ----
  // The buyable flow: drop documents -> Veridict tells you exactly which official
  // checks this candidate needs, hands you copy-ready values read from the
  // documents, you check on the government site (human/CAPTCHA, no scraping),
  // paste/drop the result back, and the conclusion updates by itself.
  function govFlow(docs, dateStr) {
    docs = docs || {};
    const basis = authBasis(docs);
    const c = docs.candidate || {}, p = docs.passport || {}, v = docs.visa || {},
      i94 = docs.i94 || {}, fr = docs.freshI94 || {}, n = docs.i797 || {}, e = docs.ead || {}, gov = docs.gov || {};
    const receipt = n.receipt || e.receipt || "";
    const ds160 = (docs.ds160 || {}).applicationId || v.applicationId || "";
    // No invented checks: CBP is generated only when work-visa evidence is
    // actually in the documents (or the basis was picked explicitly), and CEAC
    // only when a DS-160/application ID exists to check — a visa class
    // alone cannot run CEAC, so counting it inflates the total.
    const workEvidence = ["WORKVISA","VISA","EAD","NONIMMIGRANT"].includes(norm(docs.basis || c.basis || ""))
      || !!(v.class || i94.class || fr.class || n.class || n.receipt || e.category || e.receipt || ds160);
    // A classified visa/I-94/I-797/EAD file whose fields OCR could not
    // read still generates its government check — as NEEDS-READ, never
    // "NOT NEEDED" (that closed the gov stage as done on unread documents).
    const present = new Set(docs.presentTypes || []);
    for (const x of docs.classified || []) if (x && x.type) present.add(x.type);
    const cbpDocPresent = ["visa","i94","i797","ead","ds160"].some(k => present.has(k));
    const cbpRunnable = !!(fullNameReady(docs) && (p.number || v.passportNo || i94.passportNo));
    function fullNameReady(d) { return !!((d.candidate||{}).name || (d.passport||{}).name || (d.i94||{}).name); }
    const rows = govCompare(docs);
    const cbpRows = rows.slice(0, 6);
    // Class + date alone could be another person's record: a government
    // match also needs one identity field (passport / admission / name)
    // to match, with no mismatch anywhere.
    const identityMatch = fr.passportNo ? rows[2].status === "match"
      : [rows[3], rows[4]].some(r => r.status === "match");
    const cbpState = cbpRows.some(r => r.status === "MISMATCH") ? "mismatch"
      : (rows[0].status === "match" && rows[1].status === "match" && identityMatch) ? "match"
      : (fr.class || fr.admitUntil || fr.passportNo || fr.admissionNo) ? "recorded" : "not-recorded";
    const cf = pairs => pairs.filter(([, val]) => val).map(([label, value]) => ({ label, value: String(value) }));
    // CBP's Country of Citizenship is a typeahead showing "India (IND)".
    // The documents may carry the name ("INDIA") or the MRZ code ("IND") —
    // either alone can pick the wrong suggestion, so send CBP's own format.
    const cbpCountry = raw => {
      const MAP = { IND:"India",PAK:"Pakistan",BGD:"Bangladesh",NPL:"Nepal",LKA:"Sri Lanka",CHN:"China",PHL:"Philippines",VNM:"Vietnam",MEX:"Mexico",CAN:"Canada",GBR:"United Kingdom",USA:"United States",ARE:"United Arab Emirates",SAU:"Saudi Arabia",KOR:"South Korea",JPN:"Japan",AUS:"Australia",DEU:"Germany",FRA:"France",ESP:"Spain",ITA:"Italy",BRA:"Brazil",NGA:"Nigeria",KEN:"Kenya",ETH:"Ethiopia",IDN:"Indonesia",MYS:"Malaysia",SGP:"Singapore",THA:"Thailand",MMR:"Myanmar",AFG:"Afghanistan",IRN:"Iran",IRQ:"Iraq",TUR:"Turkey",RUS:"Russia",UKR:"Ukraine",POL:"Poland",ROU:"Romania",COL:"Colombia",PER:"Peru",VEN:"Venezuela",GTM:"Guatemala",HND:"Honduras",SLV:"El Salvador",DOM:"Dominican Republic",JAM:"Jamaica",HTI:"Haiti",CUB:"Cuba",ARG:"Argentina",CHL:"Chile",ZAF:"South Africa",EGY:"Egypt",MAR:"Morocco",DZA:"Algeria",ISR:"Israel",JOR:"Jordan",LBN:"Lebanon",KWT:"Kuwait",QAT:"Qatar",OMN:"Oman",NZL:"New Zealand",IRL:"Ireland",NLD:"Netherlands",BEL:"Belgium",CHE:"Switzerland",AUT:"Austria",SWE:"Sweden",NOR:"Norway",DNK:"Denmark",FIN:"Finland",PRT:"Portugal",GRC:"Greece",CZE:"Czechia",SVK:"Slovakia",HUN:"Hungary",BGR:"Bulgaria",HRV:"Croatia",SRB:"Serbia",ALB:"Albania",GEO:"Georgia",ARM:"Armenia",AZE:"Azerbaijan",KAZ:"Kazakhstan",UZB:"Uzbekistan",MNG:"Mongolia",KHM:"Cambodia",LAO:"Laos",FJI:"Fiji",GUY:"Guyana",TTO:"Trinidad and Tobago",CRI:"Costa Rica",PAN:"Panama",ECU:"Ecuador",BOL:"Bolivia",PRY:"Paraguay",URY:"Uruguay",GHA:"Ghana",CMR:"Cameroon",SEN:"Senegal",UGA:"Uganda",TZA:"Tanzania",ZWE:"Zimbabwe",AGO:"Angola" };
      const ALIAS = { "UNITED STATES OF AMERICA":"USA", "UNITED KINGDOM OF GREAT BRITAIN":"GBR", "UK":"GBR", "KOREA":"KOR", "VIET NAM":"VNM", "TURKIYE":"TUR", "UAE":"ARE" };
      const t = String(raw || "").trim().toUpperCase().replace(/\s+/g, " ");
      if (!t) return "";
      if (MAP[t]) return MAP[t] + " (" + t + ")";
      const code = ALIAS[t] || Object.keys(MAP).find(k => MAP[k].toUpperCase() === t);
      if (code) return MAP[code] + " (" + code + ")";
      return t.toLowerCase().replace(/\b\w/g, ch => ch.toUpperCase());
    };
    // Values in the exact order/format each government form asks, so the
    // human only pastes + solves the CAPTCHA — wrong format/order is the
    // usual cause of failed attempts and repeat CAPTCHAs.
    const fullName = String(c.name || p.name || i94.name || "").trim();
    const surname = fullName.includes(",") ? fullName.split(",")[0].trim()
      : fullName.split(/\s+/).slice(-1)[0] || "";
    const given = fullName.includes(",") ? fullName.split(",").slice(1).join(" ").trim()
      : fullName.split(/\s+/).slice(0, -1).join(" ");
    const dobRaw = c.dob || p.dob || i94.dob || "";
    const dobM = String(dobRaw).match(/^(\d{4})-(\d{2})-(\d{2})/);
    const dobUS = dobM ? dobM[2] + "/" + dobM[3] + "/" + dobM[1] : dobRaw;
    const steps = [
      { id: "cbp", label: "CBP I-94 — fresh stay record", url: "https://i94.cbp.dhs.gov/search/recent-search",
        needed: basis === "work-visa" && (workEvidence || cbpDocPresent),
        state: basis !== "work-visa" ? "not-needed"
          : cbpState !== "not-recorded" ? cbpState
          : (workEvidence || cbpDocPresent) && !cbpRunnable ? "needs-read"
          : (workEvidence || cbpDocPresent) ? cbpState : "not-needed",
        instruction: "One click below copies the first value and opens the exact CBP form. Paste each value in order (Copy next value), accept the terms, solve the CAPTCHA once, submit — then copy the result page and paste it back here (or paste a screenshot).",
        captcha: "CBP shows a CAPTCHA only a human may solve — Veridict never solves or bypasses it. Everything before and after it is one-click here.",
        copyFields: cf([["Last (surname) name", surname], ["First (given) name", given],
          ["Date of birth (MM/DD/YYYY)", dobUS],
          ["Country of citizenship", cbpCountry(p.issuing || i94.countryIssuance || p.nationality)],
          ["Document type", (p.number || v.passportNo || i94.passportNo) ? "Passport" : ""],
          ["Document number", p.number || v.passportNo || i94.passportNo]]) },
      { id: "uscis", label: "USCIS — case status", url: "https://www.uscis.gov/casestatus",
        needed: !!receipt || !!gov.uscisStatus || present.has("i797") || present.has("ead"),
        state: (receipt || gov.uscisStatus) ? (govBinding(docs).uscisStale ? "stale" : govBinding(docs).uscisStatus ? "recorded" : "not-recorded")
          : (present.has("i797") || present.has("ead")) ? "needs-read" : "not-needed",
        captcha: "If USCIS shows a CAPTCHA, only a human may solve it — Veridict never solves or bypasses it. The automatic API option below avoids this check entirely.",
        instruction: receipt ? "One click copies the receipt number and opens USCIS Case Status. Paste, solve any CAPTCHA once, check — then copy the status wording and paste it back here (or paste a screenshot). Or use the automatic API option below: no CAPTCHA at all."
          : (present.has("i797") || present.has("ead")) ? "An approval/EAD file is in the documents but its receipt number was not read yet — this check unlocks when the receipt is read or typed."
          : "No receipt number in these documents, so no USCIS case check is generated.",
        copyFields: cf([["Receipt number", receipt]]) },
      { id: "ceac", label: "CEAC — visa application status", url: "https://ceac.state.gov/ceacstattracker/status.aspx",
        needed: basis === "work-visa" && (!!ds160 || !!gov.ceacStatus || present.has("visa") || present.has("ds160")),
        state: basis === "work-visa" && (ds160 || gov.ceacStatus) ? (govBinding(docs).ceacStale ? "stale" : govBinding(docs).ceacStatus ? "recorded" : "not-recorded")
          : basis === "work-visa" && (present.has("visa") || present.has("ds160")) ? "needs-read" : "not-needed",
        instruction: "One click copies the application ID and opens CEAC. Choose the visa location, paste the values in order, type the CAPTCHA code shown, submit — then paste the result back here. CEAC proves the visa application, not current stay.",
        captcha: "CEAC's image code must be typed by a human — Veridict never reads or bypasses it. Do it in one sitting; the code expires if the page sits idle.",
        copyFields: cf([["Visa location", (docs.ds160 || {}).location || v.location], ["Application / DS-160 ID", ds160], ["Passport number", p.number || v.passportNo || i94.passportNo], ["Surname (first 5 letters)", surname ? surname.slice(0, 5) : ""]]) }
    ];
    // Outcome, not mere recording: a Denied/Refused status is evidence
    // recorded but adverse (conclusion WRONG, stage failed); a pending
    // status (Received/RFE/Administrative Processing) is recorded but
    // NOT complete — counting it done made the gate claim finality.
    for (const s of steps) {
      const st = s.id === "uscis" ? govBinding(docs).uscisStatus : s.id === "ceac" ? govBinding(docs).ceacStatus : "";
      const foilLive = s.id === "ceac" && /refused/i.test(st) && v.expiry && v.expiry >= (dateStr || new Date().toISOString().slice(0, 10));
      s.outcome = s.state === "mismatch" ? "adverse" : s.state === "match" ? "pass"
        : foilLive ? "pending"
        : /denied|rejected|withdrawn|refused|intent to deny|dismissed|card was returned|notice was returned|revoked|terminated/i.test(st) ? "adverse"
        : /approved|issued|card was (?:produced|mailed|delivered)|motion was granted|appeal was sustained/i.test(st) ? "pass"
        : st ? "pending" : "";
    }
    const needed = steps.filter(s => s.needed);
    const done = needed.filter(s => s.outcome === "pass" || s.outcome === "adverse");
    const adverse = needed.some(s => s.outcome === "adverse");
    // Partial CBP (recorded, not match) is still the next step.
    const next = needed.find(s => s.outcome !== "pass" && s.outcome !== "adverse") || null;
    const pendingCount = steps.filter(x => x.needed && x.state === "needs-read").length;
    return { basis, steps, neededCount: needed.length, doneCount: done.length, pendingCount,
      complete: needed.length > 0 && done.length === needed.length && !adverse, adverse,
      nextStep: next ? next.id : "",
      gate: needed.some(s => s.state === "mismatch") ? "Government record MISMATCHES the submitted copy — FAKE until the original/fresh record resolves it."
        : adverse ? "Government evidence is ADVERSE (denied/refused/withdrawn) — FAKE on this record."
        : done.length === needed.length && needed.length > 0 ? "Government evidence recorded for every generated check. The conclusion above is final for these documents."
        : pendingCount && done.length < needed.length ? (done.length
            ? done.length + "/" + needed.length + " government checks recorded; the remaining check is waiting on a clearer read — re-drop clearer copies or type the missing values."
            : "Government checks are waiting on a clearer read — identifiers were not extracted from the documents yet, so no official check can run. Re-drop clearer copies or type the missing values; the checks unlock automatically.")
        : needed.length === 0 ? "No government check is generated yet — drop documents first; checks appear only for identifiers actually in the documents."
        : "Government evidence is incomplete — conclusion cannot become LEGIT until the government check" + (needed.length - done.length > 1 ? "s" : "") + " above " + (needed.length - done.length > 1 ? "are" : "is") + " recorded" + (needed.some(s => s.id === "cbp" && s.state === "recorded") ? " in full (fresh CBP class + admit-until must match the submitted copy)" : "") + ". A mismatch turns it FAKE." };
  }

  // Autofill packet for the Veridict Gov Helper extension: semantic fields
  // for one government form, copied by the user and pasted/read by the
  // extension on the official site. The extension fills fields only; the
  // human solves the CAPTCHA and submits. No packet leaves the device
  // except through the user's own clipboard.
  function govAutofillPacket(docs, stepId) {
    const flow = govFlow(docs);
    const step = flow.steps.find(x => x.id === stepId);
    if (!step) return null;
    const keyOf = label => /surname.*5|first 5/i.test(label) ? "surname5"
      : /surname|last/i.test(label) ? "surname"
      : /given|first/i.test(label) ? "givenName"
      : /birth/i.test(label) ? "dob"
      : /receipt/i.test(label) ? "receiptNumber"
      : /location/i.test(label) ? "location"
      : /application|ds-160/i.test(label) ? "applicationId"
      : /document type/i.test(label) ? "documentType"
      : /country/i.test(label) ? "country"
      : /passport/i.test(label) && stepId === "ceac" ? "passportNumber"
      : /document|passport/i.test(label) ? "documentNumber" : "";
    const fields = {};
    for (const f of step.copyFields) { const k = keyOf(f.label); if (k && f.value) fields[k] = f.value; }
    return { marker: "VERIDICT-AUTOFILL-V1", site: stepId, url: step.url, fields };
  }
  // Paste the government result page text back: Veridict reads only the
  // status/fields it states and fills the government record. Nothing typed.
  function parseGovPaste(text) {
    const t = String(text || "");
    const out = { freshI94: {}, gov: {}, found: [] };
    // Last status in the paste wins: a history page lists old statuses
    // first; taking the first turned a later Denied into Approved.
    const uscisAll = [...t.matchAll(/Case Was (?:Approved|Denied|Received|Rejected|Withdrawn|Reopened|Transferred)|Request for (?:Additional )?Evidence (?:Was Sent|Received)|Notice of Intent to Deny|Case Is Being Actively Reviewed|Card Was (?:Produced|Mailed|Delivered|Returned)|Notice Was Returned|Interview Was Scheduled|Biometrics Appointment Was Scheduled|Motion Was (?:Granted|Dismissed)|Appeal Was (?:Sustained|Dismissed)|Decision Notice Mailed|Case Was Updated/gi)];
    const uscis = uscisAll[uscisAll.length - 1];
    if (uscis) { out.gov.uscisStatus = uscis[0].replace(/\s+/g, " ").trim().replace(/\b\w/g, ch => ch.toUpperCase()); out.found.push("USCIS status"); }
    const ceacAll = [...t.matchAll(/\b(Administrative Processing|Issued|Refused|Ready|No Status)\b/gi)];
    const ceac = ceacAll[ceacAll.length - 1];
    if (ceac && /ceac|application id|ds-?160|consular|embassy|visa (application )?status/i.test(t)) {
      out.gov.ceacStatus = ceac[1].replace(/\s+/g, " ").trim().replace(/\b\w/g, ch => ch.toUpperCase()); out.found.push("CEAC status");
    }
    // CBP result pages also paste as bare field lines ("Class of
    // Admission: H1B", "Admit Until Date: 09/30/2028") with no I-94
    // heading — the labels themselves are enough.
    if (/i-?94|admit until|class of admission|admission number|most recent date of entry/i.test(t)) {
      const f = extractDocumentFields("freshI94", t).freshI94 || {};
      for (const k of ["class", "admitUntil", "passportNo", "admissionNo", "retrievedOn", "dob", "countryIssuance", "name"])
        if (f[k]) out.freshI94[k] = f[k];
      if (Object.keys(out.freshI94).length) out.found.push("fresh CBP I-94 fields");
    }
    return out;
  }
  // Premium batch queue: one row per candidate checked this session.
  // In-memory only in the app; CSV is the recruiter's own record.
  function batchCsv(rows) {
    const esc = v => { let x = String(v ?? ""); if (/^[=+\-@\t\r]/.test(x)) x = "'" + x;
      return '"' + x.replace(/"/g, '""') + '"'; };
    const head = "candidate,conclusion,verdict,hold,review,passed,missing,checked_on";
    return [head, ...(rows || []).map(r => [r.candidate, r.conclusion || conclusion(r.verdict).code, r.verdict, r.hold,
      r.review, r.passed, (r.missing || []).map(m => (m && m.label) || m).join("; "), r.checkedOn].map(esc).join(","))].join("\n") + "\n";
  }
  function batchCounts(rows) {
    const c = { total: (rows || []).length, ready: 0, review: 0, hold: 0, right: 0, wrong: 0, insufficientEvidence: 0 };
    for (const r of rows || []) { if (c[r.verdict] !== undefined) c[r.verdict]++; const cc = r.conclusion || conclusion(r.verdict).code; if (cc === "right") c.right++; else if (cc === "wrong") c.wrong++; else c.insufficientEvidence++; }
    return c;
  }
  const oneLine = v => String(v ?? "").replace(/[\r\n\t]+/g, " ").replace(/\s{2,}/g, " ").trim();
  function packetMeta(docs, intake, dateStr) {
    const meta = { ...((intake || {}).meta || {}), ...(docs.meta || {}) };
    return {
      checker: oneLine(meta.checker) || "—",
      vendor: oneLine(meta.vendor) || "—",
      checkedAt: oneLine(meta.checkedAt || dateStr || ""),
      version: VERSION, rulesReviewed: RULES_REVIEWED
    };
  }
  // Licence identity stamp: exports permanently carry who the licence
  // was issued to, so a shared key leaves an audit trail on every packet.
  // Free/sandbox exports say so honestly instead of implying a licence.
  function licenceStampOf(docs, intake) {
    const lic = (intake && intake.licence) || (docs && docs.licence) ||
      ((intake && intake.meta) || {}).licence || ((docs && docs.meta) || {}).licence || null;
    const buyer = lic && oneLine(lic.buyer), company = lic && oneLine(lic.company);
    const fp = lic && /^[a-f0-9]{8,16}$/i.test(String(lic.fingerprint || ""))
      ? String(lic.fingerprint).toLowerCase() : "";
    return buyer ? `Licensed to: ${buyer}${company ? ` (${company})` : ""}` +
        (fp ? ` \u00b7 key ${fp}` : "")
      : "Free check \u2014 no license";
  }
  // Client-side key-format/checksum-shape pre-validation: VRD1 keys are
  // VRD1.<base64url JSON payload>.<base64url 64-byte ECDSA signature>.
  // Reject malformed keys before any network call; the real signature
  // check stays in verifyLicence.
  function licenceKeyFormatOk(key) {
    const parts = String(key || "").trim().split(".");
    if (parts.length !== 3 || parts[0] !== "VRD1") return false;
    if (!/^[A-Za-z0-9_-]+$/.test(parts[1]) || !/^[A-Za-z0-9_-]+$/.test(parts[2]))
      return false;
    try {
      const payload = JSON.parse(new TextDecoder().decode(b64urlBytes(parts[1])));
      if (!payload || payload.product !== "veridict" ||
          !["single", "team"].includes(payload.plan) ||
          !Array.isArray(payload.features) || !payload.licenceId) return false;
      return b64urlBytes(parts[2]).length === 64;
    } catch { return false; }
  }
  // Online licence decision: a server "blocked" answer is final and
  // locks premium (never bypassed). Activated/verified, offline grace,
  // and a not-yet-reached server keep the signed licence usable; the UI
  // shows which state applies. Documents never leave the device.
  function licenceOnlineDecision(status, error, extra) {
    if (status === "revoked" || error === "license_revoked")
      return { allow: false, state: "revoked",
        label: "Licence revoked: this key has been revoked by the seller. Premium is locked. Email elugam.labs@gmail.com if you believe this is a mistake." };
    if (status === "blocked" && error === "seat_limit")
      return { allow: false, state: "blocked",
        label: "Licence blocked: all seats for this key are in use on other devices. Premium is locked. Email elugam.labs@gmail.com to reset a device or add seats." };
    if (status === "blocked") return { allow: false, state: "blocked",
      label: "Licence blocked: this key is already activated on another device. Premium is locked. Email elugam.labs@gmail.com to reset your device." };
    if (status === "expired" || error === "license_expired")
      return { allow: false, state: "expired",
        label: "Licence expired: this key has passed its expiry date. Premium is locked. Email elugam.labs@gmail.com to renew." };
    if (status === "OFFLINE_GRACE") {
      const days = extra && typeof extra.graceDays === "number"
        ? Math.max(0, Math.ceil(extra.graceDays)) : null;
      return { allow: true, state: "OFFLINE_GRACE",
        label: "Offline grace: licence server unreachable, premium stays active" +
          (days === null ? " for up to 7 days from the last successful check."
            : ` for ${days} more day${days === 1 ? "" : "s"} (7 days from the last successful check).`) };
    }
    if (status === "activated" || status === "verified") return { allow: true, state: status,
      label: "Licence verified online for this device." };
    return { allow: true, state: "pending",
      label: "Online licence check pending (server unreachable); signed licence active, will retry." };
  }
  // Pure seat-pool decision mirroring verify-license (tested offline).
  function licenceSeatDecision(row, devices, deviceId) {
    if (!row) return { status: "activated", seats_used: 1, seat_cap: 1 };
    if (row.status === "revoked") return { status: "revoked", error: "license_revoked" };
    if (row.status === "blocked") return { status: "blocked", error: "license_blocked" };
    if (row.expires_at && new Date(row.expires_at).getTime() <= Date.now())
      return { status: "expired", error: "license_expired" };
    const cap = [1, 5, 10, 20].includes(row.seat_cap) ? row.seat_cap : 1;
    const pool = [...(devices || [])];
    if (row.device_id && !pool.includes(row.device_id)) pool.push(row.device_id);
    if (pool.includes(deviceId))
      return { status: "verified", seats_used: pool.length, seat_cap: cap };
    if (pool.length >= cap)
      return { status: "blocked", error: "seat_limit", seats_used: pool.length, seat_cap: cap };
    return { status: "activated", seats_used: pool.length + 1, seat_cap: cap };
  }
  // Pure admin-action decision mirroring reset-license.
  function licenceAdminDecision(row, action, seatCap) {
    if (!row) return { status: "error", error: "license_not_found" };
    if (action === "revoke") return { status: "revoked" };
    if (action === "unrevoke") return { status: "active" };
    if (action === "set_seats")
      return [1, 5, 10, 20].includes(seatCap)
        ? { status: row.status, seat_cap: seatCap }
        : { status: "error", error: "invalid_seat_cap" };
    if ((row.reset_count || 0) >= 10)
      return { status: "blocked", error: "reset_limit", reset_count: row.reset_count };
    return { status: "reset", reset_count: (row.reset_count || 0) + 1 };
  }
  function clientPacket(docs, result, intake, dateStr) {
    intake = intake || {};
    result = result || check(docs, dateStr);
    const basis = result.basis || authBasis(docs);
    const meta = packetMeta(docs, intake, dateStr);
    // Filenames stay out of the client packet: candidates name files with
    // passport numbers, birth dates and worse. Label + hash is the evidence.
    const received = (intake.classified || []).map(x =>
      `- ${oneLine(x.label)}${x.sha256 ? " (sha256 " + String(x.sha256).slice(0, 16) + "…)" : ""}`);
    const missingLabels = (intake.missing || []).map(x => x.label);
    // Alternatives only for documents actually missing in these documents. The old
    // packet listed alternatives for present documents next to "nothing
    // missing" — a contradiction in client-facing output.
    const missingTypes = new Set((intake.missing || []).map(x => x.type));
    let alts = result.alternatives || [];
    if (result.verdict === "ready") alts = [];
    else if (intake.classified || intake.missing)
      alts = alts.filter(a => a.type && missingTypes.has(a.type));
    const next = result.verdict === "ready"
      ? ["Verification complete. Keep this report, the audit log, and the fresh official copies together."]
      : result.verdict === "hold"
        ? ["Verification failed. Resolve every HOLD finding, get fresh/original copies, then re-run."]
        : ["Resolve the REVIEW items and missing documents, complete the needed chain steps, then re-run to complete verification."];
    const keyDates = [];
    if (basis === "work-visa") {
      if ((docs.passport || {}).number || (docs.passport || {}).expiry)
        keyDates.push(`- Passport ${mask(docs.passport.number)} expires ${docs.passport.expiry || "—"}${docs.passport.numberOnly ? " (number only, copy not seen)" : ""}`);
      if ((docs.visa || {}).class) keyDates.push(`- Visa ${docs.visa.class} expires ${docs.visa.expiry || "—"}`);
      if ((docs.i94 || {}).admitUntil || (docs.freshI94 || {}).admitUntil)
        keyDates.push(`- I-94 admit until ${(docs.i94 || {}).admitUntil || "—"}; fresh CBP admit until ${(docs.freshI94 || {}).admitUntil || "not in documents"}${(docs.freshI94 || {}).retrievedOn ? " (dated " + docs.freshI94.retrievedOn + ")" : ""}`);
      if ((docs.i797 || {}).validTo || (docs.i797 || {}).employer)
        keyDates.push(`- I-797 petitioner ${oneLine(docs.i797.employer) || "—"}, valid to ${docs.i797.validTo || "—"}, receipt ${mask(docs.i797.receipt)}`);
      if ((docs.ead || {}).category) keyDates.push(`- EAD ${docs.ead.category} valid to ${docs.ead.validTo || "—"}`);
      if ((docs.candidate || {}).submittingEmployer) keyDates.push(`- Submitting employer ${oneLine(docs.candidate.submittingEmployer)}`);
    }
    if (basis === "green-card" && (docs.greenCard || {}).category)
      keyDates.push(`- Green Card category ${docs.greenCard.category}, resident since ${docs.greenCard.residentSince || "—"}, card expires ${docs.greenCard.cardExpires || "—"}, A-number ${mask(docs.greenCard.aNumber)}`);
    if (basis === "us-citizen" && (docs.usCitizen || {}).docType)
      keyDates.push(`- Citizenship document ${docs.usCitizen.docType}, expires ${docs.usCitizen.expiry || "—"}, number ${mask(docs.usCitizen.number || docs.usCitizen.certificateNo)}`);
    if ((docs.stateId || {}).expiry) keyDates.push(`- State ID ${mask(docs.stateId.number)} expires ${docs.stateId.expiry}`);
    if ((docs.candidate || {}).assignmentEnd) keyDates.push(`- Assignment end ${docs.candidate.assignmentEnd}`);
    for (const k of CONNECTING) {
      const doc = docs[k] || {};
      if (!Object.values(doc).some(v => v !== "" && v != null && v !== false)) continue;
      keyDates.push(`- ${CONNECTING_LABELS[k]}: ${[doc.employer, doc.class, doc.category,
        doc.receipt ? "receipt " + mask(doc.receipt) : "",
        doc.caseNumber ? "case " + mask(doc.caseNumber) : "",
        doc.applicationId ? "ID " + mask(doc.applicationId) : "",
        doc.sevisId ? "SEVIS " + mask(doc.sevisId) : "",
        doc.priorityDate ? "priority " + doc.priorityDate : "",
        doc.validTo ? "valid to " + doc.validTo : "",
        doc.programEnd ? "program end " + doc.programEnd : "",
        doc.legend ? "legend: " + doc.legend : "",
        doc.taxYear ? "tax year " + doc.taxYear : "",
        doc.latestEntry ? "latest entry " + doc.latestEntry : ""].filter(Boolean).join(", ") || "in set"}`);
    }
    const evidence = mismatchTable(docs);
    const lines = [
      "# Submission Readiness Packet — Veridict", "",
      (result.conclusion || conclusion(result)).label,
      (result.conclusion || conclusion(result)).detail,
      `Binary verdict: ${(result.binary || binaryVerdict(docs, result, intake)).badge} — ${(result.binary || binaryVerdict(docs, result, intake)).reason}`,
      ...(((result.binary || binaryVerdict(docs, result, intake)).hardBlock)
        ? [(result.binary || binaryVerdict(docs, result, intake)).hardBlock] : []),
      ...((intake.classified || []).some(x => x.status === "LOW_CONFIDENCE")
        ? ["Manual review recommended: a card document (driver's licence / EAD) was read with low confidence. Check every field against the document before relying on this packet."] : []),
      `Verdict: ${result.verdict.toUpperCase()} — document verification only, not a legal determination or a decision for you`,
      "Internal gatekeeper check (single operator): candidate consent via call/email before internal submission to manager.",
      `Candidate: ${oneLine((docs.candidate || {}).name) || "—"}`,
      `Basis: ${basis}${detectedClass(docs) ? " · " + detectedClass(docs) : ""}`,
      `Work authorization: ${(result.workAuth || workAuthorization(docs, dateStr)).label}`,
      `Checked by: ${meta.checker} · Vendor: ${meta.vendor} · Checked at: ${meta.checkedAt}`,
      licenceStampOf(docs, intake),
      `Veridict v${meta.version} · Rules reviewed ${meta.rulesReviewed}`,
      "Recruiter attestation: documents were received for verification.",
      "Government evidence sources: " + govSourceTags(docs).map(t => t.label + " = " + t.tag).join(" · "),
      (() => { const so = validateSignOff(docs, result, signOffOf(docs, intake));
        return so.ok ? so.stamp
          : so.recorded ? "Recruiter All-Green sign-off: NOT stamped — " + so.reason
          : "Recruiter All-Green sign-off: not recorded. Automated verdict stands alone."; })(),
      "",
      "## Documents received", ...(received.length ? received : ["- Fields entered manually; no files classified"]),
      "", "## Missing / still needed",
      ...(missingLabels.length ? missingLabels.map(x => "- " + x) : ["- Nothing missing from the standard set for this basis"]),
      "", "## Key dates (identifiers masked)",
      ...(keyDates.length ? keyDates : ["- None recorded"]),
      "", "## Evidence table (both sides read; birth year only)",
      ...(evidence.length ? evidence.map(r => `- ${r.field}: ${r.left} vs ${r.right} — ${r.status}`) : ["- No comparable field pairs were read"]),
      "", "## Veridict Complete Verification — " + completeVerification({ ...docs, packetGenerated: true }, result).percent + "% (" + completeVerification({ ...docs, packetGenerated: true }, result).doneCount + "/" + completeVerification({ ...docs, packetGenerated: true }, result).totalCount + " stages)",
      ...completeVerification({ ...docs, packetGenerated: true }, result).stages.map(s => "- [" + s.state.toUpperCase() + "] " + s.label + " — " + s.detail),
      "- Next action: " + completeVerification({ ...docs, packetGenerated: true }, result).nextAction,
      "- " + completeVerification({ ...docs, packetGenerated: true }, result).humanStep,
      "", "## Background-verification officer view",
      "Confirmed from the given documents:",
      ...((result.bgOfficer || bgOfficer(result)).confirmed.length ? (result.bgOfficer || bgOfficer(result)).confirmed.map(x => "- " + scrubIdentifiers(x, docs)) : ["- Nothing confirmed yet"]), 
      "Unconfirmed:",
      ...((result.bgOfficer || bgOfficer(result)).unconfirmed.length ? (result.bgOfficer || bgOfficer(result)).unconfirmed.map(x => "- " + scrubIdentifiers(x, docs)) : ["- Nothing unconfirmed"]), 
      "- " + (result.bgOfficer || bgOfficer(result)).genuineness,
      "", "## Verification order \u2014 given documents first, fetched documents second",
      ...((result.verificationOrder || verificationOrder(docs, result, intake)).phases.map(ph =>
        "- [" + ph.state.toUpperCase() + "] " + ph.label + ": " + ph.detail)),
      ...((result.verificationOrder || verificationOrder(docs, result, intake)).given.map(g =>
        "- Phase 1 \u00b7 step " + g.step + ": " + g.label + " \u2014 " + g.score + "/100 \u00b7 " + g.plain + " (verified first, on its own evidence)")),
      ...((result.verificationOrder || verificationOrder(docs, result, intake)).fetched.map(x =>
        "- Phase 2 \u00b7 step " + x.step + ": " + x.fromLabel + " \u2192 " + x.targetLabel + " [" + x.state + "]" + (x.score != null ? " \u2014 already supplied, own score " + x.score + "/100" : ""))),
      "- " + (result.verificationOrder || verificationOrder(docs, result, intake)).note,
      "", "## Detail tabs \u2014 details available on each given document, and what each can fetch",
      ...(((result.detailTabs || detailTabs(docs, result, intake)).tabs.length)
        ? (result.detailTabs || detailTabs(docs, result, intake)).tabs.flatMap(tab => [
            `- Tab: ${tab.label}${tab.filename ? " (" + scrubIdentifiers(tab.filename, docs) + ")" : ""} \u2014 ${tab.counts.available}/${tab.counts.total} details available, ${tab.counts.fetchable} can fetch now, ${tab.counts.blocking} not read yet and blocking a fetch`,
            ...tab.details.flatMap(x => [`  - [${x.available ? "AVAILABLE" : "NOT READ"}] ${x.label}${x.value ? ": " + x.value : ""} \u2014 ${x.plain}. Can fetch: ${x.unlocks}.`,
              ...(x.repeated ? [`    - Repeated in this document: ${x.repeated.plain} (${x.repeated.values.join(" vs ")}, via ${x.repeated.sources.join(" + ")}).`] : [])])])
        : ["- No document given yet \u2014 drop one and its detail tab appears here."]),
      ...(((result.detailTabs || detailTabs(docs, result, intake)).nextRead)
        ? ["- Next detail to read: " + (result.detailTabs || detailTabs(docs, result, intake)).nextRead.label +
           " on the " + (result.detailTabs || detailTabs(docs, result, intake)).nextRead.fromLabel +
           " \u2014 unlocks " + (result.detailTabs || detailTabs(docs, result, intake)).nextRead.unlocks + "."]
        : []),
      "- " + (result.detailTabs || detailTabs(docs, result, intake)).note,
      "", "## Per-document genuineness evidence scores",
      ...(((result.genuineness || documentGenuineness(docs, result, intake)).documents.length)
        ? (result.genuineness || documentGenuineness(docs, result, intake)).documents.flatMap(g => [
            `- ${scrubIdentifiers(g.filename, docs)} — ${g.score}/100 · ${g.plain} (${g.band})`,
            ...g.methods.map(m => `  - ${m.label}: ${m.score}/${m.max} [${m.state}] — ${scrubIdentifiers(m.detail, docs)}`),
            ...(g.caps.length ? ["  - Caps: " + g.caps.join("; ")] : []),
            "  - Next: " + g.nextAction])
        : ["- No documents dropped yet"]),
      "- " + (result.genuineness || documentGenuineness(docs, result, intake)).note,
      "", "## Findings",
      ...result.findings.filter(f => f.sev !== "ok").map(f => `- [${f.sev.toUpperCase()}] ${f.area}: ${scrubIdentifiers(f.msg, docs)}`),
      ...(result.findings.some(f => f.sev === "ok")
        ? ["", "## Checks that passed", ...result.findings.filter(f => f.sev === "ok").map(f => `- ${f.area}: ${scrubIdentifiers(f.msg, docs)}`)] : []),
      "", "## Timeline",
      ...result.timeline.map(t => `- ${t.date} — ${t.label} (${t.daysFromToday < 0 ? Math.abs(t.daysFromToday) + " days ago" : "in " + t.daysFromToday + " days"})`),
      ...(alts.length ? ["", "## Alternatives for missing documents",
        ...alts.flatMap(a => [
          `- Missing: ${a.missing}${a.note ? " — " + a.note : ""}`,
          ...(a.alternatives.length
            ? a.alternatives.map(x => `  - Alternative: ${x.doc}. Proves: ${x.proves}. Limits: ${x.limits}. Effect: ${x.effect}.${x.url ? " Official: " + x.url : ""}`)
            : ["  - No substitute. This document/evidence is required."])])] : []),
      "", "## One document fetches the rest (related-document fetch chain)",
      ...((result.relatedFetch || relatedFetchChain(docs)).items.length
        ? (result.relatedFetch || relatedFetchChain(docs)).items.map(x =>
            `- [${x.status.toUpperCase()}] From ${x.fromLabel}${x.alsoFrom && x.alsoFrom.length ? " (also " + x.alsoFrom.join(", ") + ")" : ""} via ${x.via}${x.identifier ? " (" + x.identifier + ")" : ""} → ${x.targetLabel}: ${x.action}${x.missingDetails && x.missingDetails.length ? " Missing detail: " + x.missingDetails.join(" + ") + "." : ""}${x.unlocks && x.unlocks.length ? " Then unlocks: " + x.unlocks.join(", ") + "." : ""}${x.url ? " Official: " + x.url : ""}`)
        : ["- No document given yet — drop one document and its related fetches appear here."]),
      "- " + (result.relatedFetch || relatedFetchChain(docs)).note,
      "", "## Document chain (next official checks, no scraping)",
      ...(result.chain || documentChain(docs, dateStr)).map(st =>
        `- [${st.status.toUpperCase()}] From ${st.from}${st.identifier ? " (" + st.identifier + ")" : ""}: ${st.action}` +
        `${st.url ? " Official: " + st.url : ""} Compare on return: ${st.compare.join(", ")}.`),
      "", "## Form I-9 (after hire, employee chooses)",
      `- ${(result.i9 || i9Guidance(docs, dateStr)).note}`,
      "", "## Next step", ...next.map(x => "- " + x),
      "", "## Redaction checklist (before this packet leaves your desk)",
      "- [ ] Identifiers in this packet are masked; full document numbers, birth dates and addresses are not included.",
      "- [ ] Do not attach full passport, visa, license or Green Card copies unless the client contract requires them.",
      "- [ ] Redact any Social Security number and wage amounts on paystubs/W-2s before forwarding.",
      "- [ ] Send only to the named client contact; keep the audit log and fresh official copies with your company.",
      "- [ ] If the verdict is NOT PROVEN YET or REVIEW, resolve the reasons above before submission — do not forward as ready.",
      "", "## Limits",
      "Trust-nobody verification: documents are assumed possibly fake or unauthorized until independent traces agree.",
      "Local document checks plus official-source copies in the documents. Not a government determination, not Form I-9, not E-Verify, not legal advice. Documents were not uploaded by Veridict."
    ];
    const body = scrubIdentifiers(lines.join("\n"), docs);
    const hash = packetHash(body, docs, result, intake);
    return body + `\n\nPacket SHA-256: ${hash}\n` +
      `Recorded by: ${meta.checker} (${meta.vendor}), ${meta.checkedAt}. Hash is over the canonical packet (whitespace/date/name-order normalised) bound to government source tags, sign-off, license stamp, app v${VERSION} and cache ${CACHE_VERSION}. This hash is an integrity check, not a cryptographic signature. ` +
      "Compare this hash with the audit log copy; any edit after generation changes it.\n";
  }
  const report = (docs, result, dateStr) => clientPacket(docs, result, {}, dateStr);
  // Tamper-evident audit record the company keeps (the tool stores nothing):
  // who checked, when, which files (hashes), which version, what verdict.

  // PII-safe JSON receipt: verdict/gates/stamp/hashes only. No candidate
  // name, no document numbers, no filenames.
  function jsonReceipt(docs, result, intake, dateStr) {
    intake = intake || {}; result = result || check(docs, dateStr);
    const meta = packetMeta(docs, intake, dateStr);
    const bin = result.binary || binaryVerdict(docs, result, intake);
    return JSON.stringify({
      tool: "Veridict", version: VERSION, cacheVersion: CACHE_VERSION,
      generatedAtUtc: new Date().toISOString(), checkedAt: meta.checkedAt,
      verdict: result.verdict, conclusion: (result.conclusion || conclusion(result)).code,
      binaryBadge: bin.badge, licenceStamp: licenceStampOf(docs, intake),
      gates: { documents: (intake.classified || []).map(x => x.status || fileStatus(x)),
        government: govPortalStates(docs).map(g => ({ portal: g.id, state: g.state })) },
      manualOverrides: Object.values(intake.manualOverrides || {}).length,
      findings: { hold: result.findings.filter(f => f.sev === "hold").length,
        review: result.findings.filter(f => f.sev === "review").length,
        ok: result.findings.filter(f => f.sev === "ok").length },
      packetSha256: packetHash(docs, result, intake, dateStr),
      scope: "Triage only; not legal adjudication or forgery forensics. No candidate identifiers in this receipt."
    }, null, 2);
  }
  function auditLog(docs, result, intake, dateStr) {
    intake = intake || {}; result = result || check(docs, dateStr);
    const meta = packetMeta(docs, intake, dateStr);
    const packet = clientPacket(docs, result, intake, dateStr);
    const record = {
      tool: "Veridict", version: VERSION, cacheVersion: CACHE_VERSION, rulesReviewed: RULES_REVIEWED,
      govTags: govSourceTags(docs),
      signOff: (() => { const so = validateSignOff(docs, result, signOffOf(docs, intake));
        return so.recorded ? { ...signOffOf(docs, intake), stamped: so.ok,
          stamp: so.ok ? so.stamp : "", blockedReason: so.ok ? "" : so.reason } : null; })(),
      baseline: threeDocBaseline(docs, docs.presentTypes),
      binary: result.binary || binaryVerdict(docs, result, intake),
      maskedFields: (intake && intake.maskedFields) || detectMaskedFields(docs, []),
      fileStatuses: (intake.classified || []).map(x => ({ filename: scrubIdentifiers(oneLine(x.filename), docs), status: x.status || fileStatus(x) })),
      checkedAt: meta.checkedAt, checker: meta.checker, vendor: meta.vendor,
      licenceStamp: licenceStampOf(docs, intake),
      manualOverrides: Object.entries((intake && intake.manualOverrides) || {}).map(([filename, o]) => ({ filename: scrubIdentifiers(oneLine(filename), docs), reason: scrubIdentifiers(oneLine(o && o.reason), docs), at: (o && o.at) || "", effect: "audit-only; verdict unchanged" })),
      recruiterAttested: !!(docs.recruiterAttested ?? docs.consent),
      candidate: oneLine((docs.candidate || {}).name),
      basis: result.basis || authBasis(docs), statusClass: detectedClass(docs) || "",
      verdict: result.verdict, conclusion: (result.conclusion || conclusion(result)).code,
      conclusionLabel: (result.conclusion || conclusion(result)).label,
      bgOfficer: result.bgOfficer || bgOfficer(result),
      genuineness: (result.genuineness || documentGenuineness(docs, result, intake)).documents.map(g => ({
        filename: scrubIdentifiers(oneLine(g.filename), docs), type: g.type, label: g.label,
        score: g.score, band: g.band, plain: g.plain, caps: g.caps, nextAction: g.nextAction,
        methods: g.methods.map(m => ({ id: m.id, label: m.label, score: m.score, max: m.max,
          state: m.state, detail: scrubIdentifiers(m.detail, docs) })) })),
      files: (intake.classified || []).map(x => ({ filename: scrubIdentifiers(oneLine(x.filename), docs), type: x.type,
        confidence: x.confidence, sha256: x.sha256 || "" })),
      findings: result.findings.map(f => ({ sev: f.sev, area: f.area,
        msg: scrubIdentifiers(f.msg, docs) })),
      verificationOrder: (() => { const vo = result.verificationOrder || verificationOrder(docs, result, intake); return { phases: vo.phases, counts: vo.counts, given: vo.given.map(g => ({ step: g.step, type: g.type, label: g.label, score: g.score, plain: g.plain, state: g.state })), fetched: vo.fetched.map(x => ({ step: x.step, from: x.from, target: x.target, status: x.status, state: x.state, score: x.score })) }; })(),
      detailTabs: (() => { const dt = result.detailTabs || detailTabs(docs, result, intake);
        return { counts: dt.counts, nextRead: dt.nextRead,
          tabs: dt.tabs.map(tab => ({ type: tab.type, label: tab.label,
            filename: scrubIdentifiers(oneLine(tab.filename), docs), counts: tab.counts,
            repeated: tab.repeated,
            details: tab.details.map(x => ({ key: x.key, label: x.label,
              available: x.available, value: x.value, status: x.status,
              unlocks: x.unlocks, repeated: x.repeated })) })),
          ledger: dt.ledger }; })(),
      relatedFetch: (result.relatedFetch || relatedFetchChain(docs)).items.map(x => ({
        from: x.from, target: x.target, targetLabel: x.targetLabel, via: x.via,
        identifier: x.identifier, source: x.source, status: x.status, priority: x.priority })),
      missing: (intake.missing || []).map(x => x.label),
      recommended: (intake.recommended || []).map(x => x.label),
      packetSha256: (packet.match(/Packet SHA-256: ([a-f0-9]{64})/) || [])[1] || sha256Hex(packet)
    };
    record.recordSha256 = sha256Hex(JSON.stringify({ ...record }));
    return JSON.stringify(record, null, 2);
  }
  // Internal draft for the recruiter: only what is missing, plain ask.
  // Internal draft only; attestation is the recruiter's explicit tick.
  function missingRequest(docs, intake) {
    intake = intake || {};
    const items = [...(intake.missing || []), ...(intake.recommended || [])].map(x => x.label);
    for (const x of relatedFetchChain(docs).items)
      if (x.status === "ask-now" && !items.some(y => y.toLowerCase().includes(x.targetLabel.toLowerCase().split(" (")[0])))
        items.push(x.targetLabel + " (unlocked by the " + x.fromLabel + " already supplied)");
    const name = oneLine((docs.candidate || {}).name) || "candidate";
    if (!items.length) return `No missing documents for ${name}. Nothing to request.`;
    return [`Hi, for the client submission we still need the following for ${name}:`,
      ...items.map(x => `- ${x}`),
      "Please send clear copies (front and back where a card). Thank you."].join("\n");
  }
  function expiryWatchlist(docs, result, dateStr) {
    result = result || check(docs, dateStr);
    const name = (docs.candidate || {}).name || "candidate";
    return (result.timeline || []).filter(t => d(t.date)).map(t => ({
      candidate: name, item: t.label, date: t.date, daysFromToday: t.daysFromToday,
      urgency: t.daysFromToday < 0 ? "expired" : t.daysFromToday <= 30 ? "urgent"
        : t.daysFromToday <= 90 ? "soon" : "watch"
    })).sort((a, b) => a.date < b.date ? -1 : 1);
  }
  function watchlistCsv(rows) {
    const q = v => { let x = String(v ?? ""); if (/^[=+\-@\t\r]/.test(x)) x = "'" + x;
      return '"' + x.replace(/"/g, '""') + '"'; };
    return ["candidate,item,date,days_from_check,urgency",
      ...rows.map(r => [r.candidate, r.item, r.date, r.daysFromToday, r.urgency].map(q).join(","))].join("\n") + "\n";
  }
  function watchlistIcs(rows, dateStr) {
    const stamp = (dateStr || "").replace(/-/g, "") + "T000000Z";
    const escIcs = v => oneLine(v).replace(/([,;\\])/g, "\\$1");
    const events = rows.flatMap(r => [90, 30, 7].map(daysBefore => {
      const dt = d(r.date); if (!dt) return "";
      const when = new Date(dt.getTime() - daysBefore * 86400000).toISOString().slice(0, 10).replace(/-/g, "");
      return ["BEGIN:VEVENT",
        `UID:${sha256Hex(r.candidate + r.item + r.date + daysBefore).slice(0, 24)}@veridict`,
        `DTSTAMP:${stamp}`, `DTSTART;VALUE=DATE:${when}`,
        `SUMMARY:${escIcs(r.candidate)} — ${escIcs(r.item)} expires ${r.date} (${daysBefore} days)`,
        "END:VEVENT"].join("\r\n");
    })).filter(Boolean);
    return ["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Veridict//Expiry Watchlist//EN",
      ...events, "END:VCALENDAR"].join("\r\n") + "\r\n";
  }

  // ---- Premium power: history, expiry alerts, exports ----
  // History is a summary the premium user explicitly saves on their own
  // device: candidate name, verdict, class and expiry dates only. Never
  // document numbers, DOB, files or extracted fields.
  function historyEntry(docs, result, intake, dateStr) {
    docs = docs || {}; result = result || check(docs, dateStr); intake = intake || {};
    const counts = { hold: 0, review: 0, passed: 0 };
    for (const f of result.findings || [])
      counts[f.sev === "pass" ? "passed" : f.sev] = (counts[f.sev === "pass" ? "passed" : f.sev] || 0) + 1;
    const expiries = expiryWatchlist(docs, result, dateStr)
      .map(r => ({ item: oneLine(r.item), date: r.date }));
    const entry = {
      id: sha256Hex([oneLine((docs.candidate || {}).name), dateStr, result.verdict,
        (result.conclusion || conclusion(result)).code, detectedClass(docs) || "",
        counts.hold || 0, counts.review || 0, counts.passed || 0,
        (intake.missing || []).map(x => oneLine(x.label || x)).join("|"),
        expiries.map(x => x.item + x.date).join("|")].join(":")).slice(0, 20),
      checkedOn: dateStr || "", candidate: oneLine((docs.candidate || {}).name) || "Candidate",
      basis: result.basis || authBasis(docs), statusClass: detectedClass(docs) || "",
      verdict: result.verdict, conclusion: (result.conclusion || conclusion(result)).code,
      hold: counts.hold || 0, review: counts.review || 0, passed: counts.passed || 0,
      missing: (intake.missing || []).map(x => oneLine(x.label || x)).filter(Boolean),
      expiries
    };
    return entry;
  }
  function normalizeHistory(input) {
    if (!Array.isArray(input)) return [];
    const seen = new Set(), out = [];
    for (const raw of input) {
      if (!raw || typeof raw !== "object") continue;
      const e = {
        id: oneLine(raw.id).slice(0, 40), checkedOn: d(raw.checkedOn) ? raw.checkedOn : "",
        candidate: oneLine(raw.candidate).slice(0, 120) || "Candidate",
        basis: oneLine(raw.basis).slice(0, 40), statusClass: oneLine(raw.statusClass).slice(0, 20),
        verdict: ["ready", "review", "hold"].includes(raw.verdict) ? raw.verdict : "review",
        conclusion: ["right", "wrong", "insufficient"].includes(raw.conclusion) ? raw.conclusion : "insufficient",
        hold: Math.max(0, Math.min(999, Number(raw.hold) || 0)),
        review: Math.max(0, Math.min(999, Number(raw.review) || 0)),
        passed: Math.max(0, Math.min(999, Number(raw.passed) || 0)),
        missing: (Array.isArray(raw.missing) ? raw.missing : []).map(x => oneLine(x).slice(0, 120)).filter(Boolean).slice(0, 30),
        expiries: (Array.isArray(raw.expiries) ? raw.expiries : [])
          .filter(x => x && d(x.date)).map(x => ({ item: oneLine(x.item).slice(0, 120), date: x.date })).slice(0, 30)
      };
      if (!e.id) e.id = sha256Hex(JSON.stringify(e)).slice(0, 20);
      if (seen.has(e.id)) continue;
      seen.add(e.id); out.push(e);
      if (out.length >= 500) break;
    }
    return out.sort((a, b) => (b.checkedOn || "").localeCompare(a.checkedOn || ""));
  }
  function historyAlerts(entries, dateStr) {
    const todayMs = (d(dateStr) || new Date()).getTime();
    const rows = [];
    for (const e of normalizeHistory(entries))
      for (const x of e.expiries) {
        const days = Math.round((d(x.date).getTime() - todayMs) / 86400000);
        if (days > 180) continue;
        rows.push({ candidate: e.candidate, item: x.item, date: x.date, daysFromToday: days,
          level: days < 0 ? "expired" : days <= 30 ? "urgent" : days <= 90 ? "soon" : "watch",
          verdict: e.verdict, conclusion: e.conclusion, checkedOn: e.checkedOn });
      }
    const byKey = new Map();
    for (const r of rows) {
      const k = r.candidate.toLowerCase() + "|" + r.item.toLowerCase() + "|" + r.date;
      const prev = byKey.get(k);
      if (!prev || (r.checkedOn || "") >= (prev.checkedOn || "")) byKey.set(k, r);
    }
    return [...byKey.values()].sort((a, b) => a.date.localeCompare(b.date) || a.candidate.localeCompare(b.candidate));
  }
  const csvCell = v => { let x = String(v ?? ""); if (/^[=+\-@\t\r]/.test(x)) x = "'" + x;
    return '"' + x.replace(/"/g, '""') + '"'; };
  function historyCsv(entries) {
    return ["checked_on,candidate,basis,status_class,verdict,conclusion,hold,review,passed,missing,next_expiry",
      ...normalizeHistory(entries).map(e => [e.checkedOn, e.candidate, e.basis, e.statusClass,
        e.verdict, e.conclusion, e.hold, e.review, e.passed, e.missing.join("; "),
        (e.expiries.slice().sort((a, b) => a.date.localeCompare(b.date))[0] || {}).date || ""]
        .map(csvCell).join(","))].join("\n") + "\n";
  }
  function historyJson(entries, dateStr) {
    return JSON.stringify({ tool: "Veridict", version: VERSION, exportedOn: dateStr || "",
      entries: normalizeHistory(entries) }, null, 2);
  }
  function alertsCsv(rows) {
    return ["candidate,item,expiry_date,days_from_today,level,verdict,conclusion,checked_on",
      ...(rows || []).map(r => [r.candidate, r.item, r.date, r.daysFromToday, r.level,
        r.verdict, r.conclusion, r.checkedOn].map(csvCell).join(","))].join("\n") + "\n";
  }
  function alertsIcs(rows, dateStr) { return watchlistIcs(rows || [], dateStr); }
  function batchJson(rows, dateStr) {
    return JSON.stringify({ tool: "Veridict", version: VERSION, exportedOn: dateStr || "",
      counts: batchCounts(rows || []), candidates: rows || [] }, null, 2);
  }


  const DEFAULT_SETTINGS = Object.freeze({
    ocrMode: "enhanced", // enhanced | standard | off
    pdfPacket: true,
    autoAudit: true,
    dropFirst: true,
    requireCheckerVendor: false, // packet never blocks on typing names
    showTerms: true
  });
  function normalizeSettings(input) {
    const s = { ...DEFAULT_SETTINGS, ...(input || {}) };
    if (!["enhanced", "standard", "off"].includes(s.ocrMode)) s.ocrMode = DEFAULT_SETTINGS.ocrMode;
    for (const k of ["pdfPacket", "autoAudit", "dropFirst", "requireCheckerVendor", "showTerms"])
      s[k] = input && k in input ? !!input[k] : DEFAULT_SETTINGS[k];
    return s;
  }
  function termsSecuritySheet() {
    return [
      "# Veridict — terms, security and retention sheet", "",
      `Veridict v${VERSION} · Rules reviewed ${RULES_REVIEWED}`, "",
      "## What Veridict is",
      "A pre-submission risk and compliance packet for candidate documents supplied for verification: one readiness verdict (ready / review / NOT PROVEN YET) with reasons, missing documents and a redaction checklist, produced locally on the recruiter's device.",
      "It is not a government determination, Form I-9, E-Verify, background-check report, or legal advice.",
      "Ready, review and hold describe submission readiness from the documents and evidence in the documents.", "",
      "## Security and privacy",
      "- Documents are read in the browser on the recruiter's device and are not uploaded by Veridict.",
      "- No account, analytics, advertising tracker or third-party script is used by the checker page.",
      "- User options and, if entered, checker/vendor names are stored in this browser's local storage. Premium history, only when the user presses Save to history, stores a summary (candidate name, verdict, class, expiry dates) on this device; it can be cleared in the app. On a shared device, clear both after use.",
      "- Candidate documents, document numbers, dates of birth and extracted fields are not stored by Veridict.",
      "- Downloaded packets mask identifiers and carry a SHA-256 integrity hash; audit logs carry file hashes.",
      "- The recruiter's device, browser profile, email and downloaded records remain the company's responsibility.", "",
      "## Verification rules",
      "- Attestation is explicit: the recruiter ticks that the documents were received for verification. Supplying documents creates no consent; any consent or lawful basis for government lookups is held by the agency outside Veridict.",
      "- Trust nobody: a document is assumed possibly fake or unauthorized until independent traces agree.",
      "- A passport number without the passport copy stays review, never ready.",
      "- File-format flags are review signals, not proof of forgery. Material disagreement can hold submission.",
      "- Government sites are not scraped; captchas are not solved; nobody logs in as the candidate.",
      "- E-Verify and Form I-9 are after-hire employer processes and must not be used to pre-screen.",
      "- Apply the same verification check consistently. Do not demand a specific document, or extrthe documents, because of citizenship, immigration status or national origin; have counsel review the request list.",
      "- A hold or review is a reason to resolve evidence, not a finding about the person and not an instruction to reject them.", "",
      "## Licence",
      "- Premium licence is single-seat: one named individual, one workspace. Sharing a key across desks, devices or recruiters is a licence breach and may result in revocation without refund.",
      "- Exported packets and audit logs permanently carry the licensed buyer's identity (Licensed to: name, company) as an audit stamp, bound into the packet hash. Free checks are stamped as free checks with no licence.",
      "- Teams: desk bundles of 5, 10 or 20 individually-named keys are available on one combined invoice — email elugam.labs@gmail.com.",
      "- Signed licence keys are emailed back usually within 24 hours on working days after payment verification; 7-day refund window from payment.", "",
      "## Retention guidance",
      "- Keep the packet, audit log and fresh official copies together only for the period your company policy and counsel require.",
      "- Restrict access to people with a submission, audit or contract need; delete local downloads when that need ends.",
      "- Do not forward full identity documents when a masked packet answers the client's question.", "",
      "## Limits",
      "Veridict cannot prove a passport, visa, Green Card or citizenship document genuine where no public government lookup exists.",
      "OCR is a draft and extracted fields must be checked against the documents before verification can complete.",
      "Have immigration counsel review document-request timing, retention and client wording before company-wide use.", ""
    ].join("\n");
  }
  // Small dependency-free PDF writer for the short client packet. Text is
  // wrapped and paginated; non-ASCII is transliterated to plain ASCII so
  // byte offsets in the cross-reference table stay exact.
  function packetPdf(docs, result, intake, dateStr) {
    const text = clientPacket(docs, result, intake, dateStr)
      .normalize("NFD").replace(/[\u0300-\u036f]/g, "")
      .replace(/[—–]/g, "-").replace(/[·•]/g, "-").replace(/[“”]/g, '"')
      .replace(/[‘’]/g, "'").replace(/[^\x09\x0A\x0D\x20-\x7E]/g, "?");
    const wrapped = [];
    for (const raw of text.split("\n")) {
      let line = raw.replace(/\t/g, "  ");
      if (!line) { wrapped.push(""); continue; }
      line = line.replace(/^#{1,6}\s+/, "").replace(/\*\*/g, "");
      while (line.length > 92) {
        let cut = line.lastIndexOf(" ", 92);
        if (cut < 40) cut = 88; // hard-wrap long tokens (hash/URL) inside the page
        wrapped.push(line.slice(0, cut).trimEnd());
        line = "  " + line.slice(cut).trimStart();
      }
      wrapped.push(line);
    }
    const pages = [];
    for (let i = 0; i < wrapped.length; i += 48) pages.push(wrapped.slice(i, i + 48));
    if (!pages.length) pages.push(["Veridict Submission Readiness Packet"]);
    const escPdf = s => s.replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
    const objects = [];
    const add = body => { objects.push(body); return objects.length; };
    const catalogId = 1, pagesId = 2, fontId = 3;
    objects[catalogId - 1] = `<< /Type /Catalog /Pages ${pagesId} 0 R >>`;
    objects[fontId - 1] = "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>";
    const pageIds = [];
    for (const page of pages) {
      const stream = ["BT", "/F1 9 Tf", "42 752 Td", "13 TL",
        ...page.map(line => `(${escPdf(line)}) Tj T*`), "ET"].join("\n");
      const contentId = add(`<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`);
      const pageId = add(`<< /Type /Page /Parent ${pagesId} 0 R /MediaBox [0 0 612 792] ` +
        `/Resources << /Font << /F1 ${fontId} 0 R >> >> /Contents ${contentId} 0 R >>`);
      pageIds.push(pageId);
    }
    objects[pagesId - 1] = `<< /Type /Pages /Kids [${pageIds.map(id => id + " 0 R").join(" ")}] /Count ${pageIds.length} >>`;
    let pdf = "%PDF-1.4\n";
    const offsets = [0];
    objects.forEach((body, i) => {
      offsets[i + 1] = pdf.length;
      pdf += `${i + 1} 0 obj\n${body}\nendobj\n`;
    });
    const xref = pdf.length;
    pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
    for (let i = 1; i <= objects.length; i++)
      pdf += String(offsets[i]).padStart(10, "0") + " 00000 n \n";
    pdf += `trailer\n<< /Size ${objects.length + 1} /Root ${catalogId} 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
    return pdf;
  }

  const CHECKLISTS = {
    "H-1B": ["Passport bio page + MRZ", "H-1B visa foil (if stamped)", "Submitted I-94 copy",
      "Fresh CBP I-94 printout in the documents", "I-797 approval notice with receipt", "I-129 petition + certified LCA (supporting)", "Resume"],
    "OPT": ["Passport bio page + MRZ", "F-1 visa foil", "Submitted I-94 copy",
      "Fresh CBP I-94 printout in the documents", "EAD card", "I-20 with OPT recommendation", "I-765 receipt if EAD pending", "Resume"],
    "STEM OPT": ["Passport bio page + MRZ", "F-1 visa foil", "Submitted I-94 copy",
      "Fresh CBP I-94 printout in the documents", "STEM EAD card", "I-20 with STEM recommendation", "Resume"],
    "TN": ["Passport bio page + MRZ", "Submitted I-94 copy showing TN",
      "Fresh CBP I-94 printout in the documents", "Support letter / credentials", "Resume"],
    "L-1": ["Passport bio page + MRZ", "L-1 visa foil", "Submitted I-94 copy",
      "Fresh CBP I-94 printout in the documents", "I-797 / blanket L evidence", "Resume"],
    "O-1": ["Passport bio page + MRZ", "O-1 visa foil", "Submitted I-94 copy",
      "Fresh CBP I-94 printout in the documents", "I-797 approval (petitioner/agent)", "Petition work plan / itinerary", "Resume"],
    "EAD": ["EAD card front and back", "Category check against status", "Receipt notice if renewal/auto-extension claimed",
      "Passport or state ID for identity", "Resume"],
    "Green Card": ["Green Card front (name, USCIS/A-number, category, resident since, card expires)",
      "Green Card back (MRZ compared with front)", "State ID if available (identity, optional)",
      "I-90 / I-751 / I-829 receipt only if card expired or conditional", "I-140/I-485 receipts if adjustment history is claimed", "Resume"],
    "US Citizen": ["One of: US passport / passport card, certified birth certificate, CRBA, naturalization certificate",
      "State ID if available (identity, optional)", "Resume",
      "Never demand a specific document; employee chooses for Form I-9 after hire"]
  };
  function checklistFor(cls) {
    const k = Object.keys(CHECKLISTS).find(x => norm(x) === norm(cls)) ||
      (/green|permanent resident|lpr/i.test(cls || "") ? "Green Card"
      : /citizen/i.test(cls || "") ? "US Citizen"
      : /STEM/i.test(cls || "") ? "STEM OPT" : /OPT/i.test(cls || "") ? "OPT"
      : /^O-?1/i.test(cls || "") ? "O-1" : /^L-?1/i.test(cls || "") ? "L-1"
      : /^H-?1/i.test(cls || "") ? "H-1B" : null);
    return k ? { class: k, items: CHECKLISTS[k] }
      : { class: cls || "General", items: ["Passport bio page + MRZ", "Visa foil", "Submitted I-94 copy",
          "Fresh CBP I-94 printout in the documents", "Approval notice / EAD if applicable", "Resume"] };
  }

  // Text inside a file, read locally. Plain text directly; PDF text-showing
  // operators where present. Scanned PDFs yield little — the UI says so.
  function extractBytesText(bytes, filename) {
    const name = (filename || "").toLowerCase();
    let raw = "";
    for (let i = 0; i < bytes.length && raw.length < 3000000; i += 65536)
      raw += String.fromCharCode.apply(null, bytes.subarray(i, Math.min(i + 65536, bytes.length)));
    if (/\.(txt|md|csv|json)$/.test(name) || !raw.startsWith("%PDF")) {
      try { return new TextDecoder("utf-8", { fatal: false }).decode(bytes); } catch { return raw; }
    }
    // Window scan around text-showing operators instead of a global regex
    // over megabytes of compressed binary, which can backtrack for minutes.
    const pieces = [];
    const unescape = x => x.replace(/\\([0-7]{1,3})/g, (_, o) => String.fromCharCode(parseInt(o, 8) & 255))
      .replace(/\\([()\\])/g, "$1").replace(/\\n/g, "\n").replace(/\\r/g, " ").replace(/\\t/g, " ");
    let scanned = 0;
    for (let at = raw.indexOf(" Tj"); at >= 0 && scanned < 4000; at = raw.indexOf(" Tj", at + 3), scanned++) {
      const win = raw.slice(Math.max(0, at - 600), at);
      const m = win.match(/\((?:\\.|[^\\()]){2,}\)\s*$/);
      if (m) pieces.push(unescape(m[0].slice(1, m[0].lastIndexOf(")"))));
    }
    scanned = 0;
    for (let at = raw.indexOf(" TJ"); at >= 0 && scanned < 4000; at = raw.indexOf(" TJ", at + 3), scanned++) {
      const win = raw.slice(Math.max(0, at - 1200), at);
      const m = win.match(/\[((?:\((?:\\.|[^\\()])*\)|-?\d+\s*)+)\]\s*$/);
      if (m) pieces.push([...m[1].matchAll(/\((?:\\.|[^\\()])*\)/g)]
        .map(x => unescape(x[0].slice(1, -1))).join(""));
    }
    // Hex strings <48656C6C6F> Tj — common in generated PDFs.
    scanned = 0;
    for (let at = raw.indexOf(" Tj"); at >= 0 && scanned < 4000; at = raw.indexOf(" Tj", at + 3), scanned++) {
      const win = raw.slice(Math.max(0, at - 2000), at);
      const m = win.match(/<([0-9A-Fa-f\s]{4,})>\s*$/);
      if (m) { const hex = m[1].replace(/\s/g, "");
        let txt = ""; for (let i = 0; i + 1 < hex.length; i += 2) txt += String.fromCharCode(parseInt(hex.slice(i, i + 2), 16));
        if (/[A-Za-z]{2,}/.test(txt)) pieces.push(txt); }
    }
    const joined = pieces.join("\n");
    // Compressed image bytes can contain "(...) Tj" byte patterns by chance.
    // Real document text is mostly printable words; binary fragments are not.
    const printable = (joined.match(/[\x20-\x7E\n]/g) || []).length;
    if (joined.trim().length >= 20 && printable / Math.max(1, joined.length) > 0.9 &&
        /[A-Za-z]{3,}\s+[A-Za-z]{3,}/.test(joined)) return joined;
    // Image-only scan: compressed image bytes are not text. Returning printable
    // fragments of them only invents garbage fields, so return nothing and
    // let the file finding point at OCR paste / manual entry.
    return "";
  }

  // Extension is a claim, not evidence. A renamed executable/archive must
  // never be parsed as a candidate document.
  function validateFileSignature(bytes, filename) {
    const ext = ((filename || "").toLowerCase().match(/\.([a-z0-9]+)$/) || [])[1] || "";
    const b = bytes || new Uint8Array();
    if (!b.length) return { ok: false, kind: ext || "unknown", reason: "empty file (0 bytes) — ask for the document again" };
    if (ext === "pdf") {
      const head = new TextDecoder("latin1").decode(b.subarray(0, Math.min(b.length, 262144)));
      if (/\/Encrypt\b/.test(head)) return { ok: false, kind: "pdf", reason: "PDF is encrypted/password-protected — ask for an unlocked original" };
    }
    const starts = arr => arr.every((v,i) => b[i] === v);
    if (ext === "pdf") return starts([0x25,0x50,0x44,0x46,0x2d]) ? {ok:true,kind:"pdf"} : {ok:false,kind:"pdf",reason:"file does not start with a PDF header"};
    if (ext === "jpg" || ext === "jpeg") return starts([0xff,0xd8,0xff]) ? {ok:true,kind:"jpeg"} : {ok:false,kind:"jpeg",reason:"file does not start with a JPEG header"};
    if (ext === "png") return starts([0x89,0x50,0x4e,0x47,0x0d,0x0a,0x1a,0x0a]) ? {ok:true,kind:"png"} : {ok:false,kind:"png",reason:"file does not start with a PNG header"};
    if (ext === "webp") return (starts([0x52,0x49,0x46,0x46]) && b[8]===0x57 && b[9]===0x45 && b[10]===0x42 && b[11]===0x50) ? {ok:true,kind:"webp"} : {ok:false,kind:"webp",reason:"file does not start with a WEBP header"};
    if (ext === "heic" || ext === "heif") {
      const brand = String.fromCharCode(b[8]||0,b[9]||0,b[10]||0,b[11]||0);
      const okBrand = ["heic","heix","hevc","heim","heis","hevm","hevs","mif1","mif2","msf1","heif"].includes(brand);
      return (b[4]===0x66 && b[5]===0x74 && b[6]===0x79 && b[7]===0x70 && okBrand) ? {ok:true,kind:"heic"} : {ok:false,kind:"heic",reason:"file does not start with a HEIC header"};
    }
    if (ext === "txt" || ext === "md") {
      const sample = b.subarray(0, Math.min(b.length, 8192));
      return sample.includes(0) ? {ok:false,kind:"text",reason:"text file contains binary data"} : {ok:true,kind:"text"};
    }
    return {ok:false,kind:"unknown",reason:"unsupported file type"};
  }

  // ---- Signed licence (public key only; issuer stays private) ----
  // Key format VRD1.<base64url canonical payload>.<base64url ECDSA sig>.
  // Every gated action re-verifies; premium is never a stored boolean.
  const LICENCE_PUBLIC_JWK = { kty: "EC", crv: "P-256",
    x: "Aq5NeParHYzEbXdp6fBjPB9D_hb80Hs5jIT8ECBeKlo",
    y: "nbYZDqlPglSxffejSynB1vGj272wBDO8ELEwsV9yeMk" };
  const REVOKED_LICENCES = new Set([]);
  const b64urlBytes = t => {
    t = String(t).replace(/-/g, "+").replace(/_/g, "/");
    while (t.length % 4) t += "=";
    const bin = atob(t), out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  };
  async function verifyLicence(key, who) {
    who = who || {};
    const parts = String(key || "").trim().split(".");
    if (parts.length !== 3 || parts[0] !== "VRD1")
      return { ok: false, reason: "Licence key format not recognized. Paste the full VRD1 key from your email." };
    let payload;
    try { payload = JSON.parse(new TextDecoder().decode(b64urlBytes(parts[1]))); }
    catch { return { ok: false, reason: "Licence integrity check failed — key is edited or forged." }; }
    if (!payload || payload.product !== "veridict" || !["single", "team"].includes(payload.plan)
        || !Array.isArray(payload.features) || !payload.licenceId)
      return { ok: false, reason: "Licence integrity check failed — key is edited or forged." };
    if (REVOKED_LICENCES.has(payload.licenceId))
      return { ok: false, reason: "This licence has been revoked." };
    const subtle = (typeof crypto !== "undefined" && crypto.subtle) || null;
    if (!subtle) return { ok: false, reason: "Licence could not be verified in this browser (no WebCrypto)." };
    let valid = false;
    try {
      const pub = await subtle.importKey("jwk", LICENCE_PUBLIC_JWK,
        { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
      valid = await subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub,
        b64urlBytes(parts[2]), new TextEncoder().encode("VRD1." + parts[1]));
    } catch { valid = false; }
    if (!valid)
      return { ok: false, reason: "Licence signature check failed — key is edited or forged." };
    const same = (a, b) => String(a || "").trim().toLowerCase() === String(b || "").trim().toLowerCase();
    if (!same(payload.buyer, who.buyer) || !same(payload.company, who.company))
      return { ok: false, reason: "Licence is issued to a different buyer/company. Enter the licensed buyer and company exactly as in the licence email." };
    return { ok: true, plan: payload.plan, seats: payload.seats || 1, payload };
  }
  function licenceAllows(v, feature) {
    if (!(v && v.ok && v.payload && Array.isArray(v.payload.features))) return false;
    if (v.payload.features.includes(feature)) return true;
    // Premium is the core need: unlimited verification. Licences issued
    // before that feature name existed still unlock it — a paid licence
    // must never leave the core locked.
    return ["unlimitedChecks", "history", "alerts", "exports"].includes(feature)
      && (v.payload.features.includes("pdfPacket") || v.payload.features.includes("unlimitedChecks"));
  }
  // ---- Free limit: premium is the verification itself ----
  // First FREE_CHECK_LIMIT candidate checks are free in full (reading,
  // forensics, cross-checks, government evidence, verdict, report) so the
  // value is proven on real candidate's documents. After that the core locks until a
  // premium licence is activated; premium is unlimited checks plus the
  // team outputs. Only a count is stored locally — never candidate data.
  // The count is sealed: editing it down without the seal is tampering
  // and locks verification until a valid licence (candidate data safe).
  const FREE_CHECK_LIMIT = 5;
  function sealFreeRecord(used) {
    const n = Math.max(0, Math.floor(Number(used) || 0));
    return { used: n, seal: hashString("veridict-free-v1:" + n) };
  }
  function freeLimitState(record) {
    if (!record) return { used: 0, limit: FREE_CHECK_LIMIT,
      remaining: FREE_CHECK_LIMIT, reached: false, tampered: false };
    const used = Number(record.used);
    const valid = Number.isInteger(used) && used >= 0 && used <= 100000
      && record.seal === sealFreeRecord(used).seal;
    if (!valid) return { used: FREE_CHECK_LIMIT, limit: FREE_CHECK_LIMIT,
      remaining: 0, reached: true, tampered: true };
    return { used, limit: FREE_CHECK_LIMIT,
      remaining: Math.max(0, FREE_CHECK_LIMIT - used),
      reached: used >= FREE_CHECK_LIMIT, tampered: false };
  }

  // Real scanned PDFs: page images are DCTDecode (JPEG) or FlateDecode
  // (raw RGB/gray, common for state-ID scans). JPEG-only extraction left
  // Flate documents with zero fields. Parse image XObjects with exact stream
  // offsets; tiny strips/logos are not document pages.
  function pdfImageXObjects(bytes) {
    const s = Array.from(bytes || [], b => String.fromCharCode(b)).join("");
    const out = [], re = /\/Subtype\s*\/Image/g;
    let m;
    while ((m = re.exec(s))) {
      // Anchor on /Subtype: a lazy <<...>> match swallows earlier
      // dictionaries (ProcSet/XObject) and skips the real image dict.
      const start = s.lastIndexOf("<<", m.index);
      const endM = s.slice(m.index, m.index + 900).match(/>>\s*stream\r?\n/);
      if (start < 0 || m.index - start > 700 || !endM) continue;
      const d = s.slice(start, m.index + endM.index);
      const streamOffset = m.index + endM.index + endM[0].length;
      const num = k => { const x = d.match(new RegExp("/" + k + "\\s+(\\d+)")); return x ? +x[1] : 0; };
      const width = num("Width"), height = num("Height"), length = num("Length");
      const filter = /DCTDecode/.test(d) ? "DCTDecode" : /FlateDecode/.test(d) ? "FlateDecode" : "";
      if (!filter || width < 300 || height < 120 || length < 2000) continue;
      if (/\/SMask\b/.test(d) && width * height < 400000) continue;
      out.push({ width, height, length, filter, offset: streamOffset,
        gray: /DeviceGray/.test(d), bits: num("BitsPerComponent") || 8 });
    }
    return out;
  }
  // Outlined-text PDFs (CBP I-94 printouts saved via some browsers):
  // every glyph is a filled vector path, there is no text layer, and
  // the only embedded images are a header strip and icons — image-only
  // OCR read 0 fields. Detect that shape so the app can rasterize the
  // page paths to a canvas and OCR the rendering instead.
  function pdfMediaBox(bytes) {
    const s = Array.from(bytes || [], b => String.fromCharCode(b)).join("");
    const m = s.match(/\/(?:MediaBox|CropBox)\s*\[\s*([\d.]+)\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)\s*\]/);
    if (!m) return { width: 612, height: 792 };
    const width = Math.abs(+m[3] - +m[1]), height = Math.abs(+m[4] - +m[2]);
    return width > 50 && height > 50 ? { width, height } : { width: 612, height: 792 };
  }
  // True when inflated content streams carry glyph-outline path work
  // (hundreds of fill ops) rather than a scanned page image.
  function pdfVectorWorth(contentTexts) {
    let fills = 0, curves = 0;
    for (const t of contentTexts || []) {
      fills += (String(t).match(/(?:^|\s)f\*?(?:\s|$)/g) || []).length;
      curves += (String(t).match(/(?:^|\s)c(?:\s|$)/g) || []).length;
    }
    return fills >= 80 && curves >= 200;
  }
  // Tokenize one content stream into [operator, numericArgs, nameArg]
  // rows for the path/colour/state operators the rasterizer draws.
  // Text-showing and image operators are reported so callers can skip.
  function pdfPathOps(text) {
    const rows = [], stack = [];
    const tokens = String(text || "").match(/\/[A-Za-z0-9]+|-?\d*\.?\d+|[A-Za-z*'"]+|\[[^\]]*\]|\([^)]*\)/g) || [];
    for (const tok of tokens) {
      if (/^-?\d*\.?\d+$/.test(tok)) { stack.push(+tok); continue; }
      if (tok[0] === "/") { stack.push(tok); continue; }
      if (tok[0] === "[" || tok[0] === "(") { stack.push(tok); continue; }
      rows.push([tok, stack.splice(0)]);
    }
    return rows;
  }
  // Stop OCR passes once fields are actually read — a card with every
  // field in 400 chars must not run seven passes chasing 1200 chars
  // (the real-time stall on genuine documents).
  // Fields a clean read of each document should yield. OCR passes keep
  // running (budget-guarded) until the target is met: stopping at a
  // char count left real driver licences at 2 fields and visa foils at
  // 3, because the first pass already read 450+ chars of card furniture.
  const OCR_FIELD_TARGETS = { passport: 4, passportCard: 4, visa: 5, i94: 6,
    freshI94: 6, i797: 2, ead: 3, stateId: 4, greenCard: 4 };
  function ocrEnough(text, type, mode) {
    const chars = String(text || "").replace(/\s/g, "").length;
    // Anchor-aware: gibberish from a rotated page can exceed the char
    // threshold with zero document anchors — that must never stop OCR
    // passes or block the rotation fallback (v4.1.2 blocker fix).
    if (type && type !== "unknown") {
      let fields = 0;
      try { fields = extractDocumentFields(type, text || "").found.length; } catch { return false; }
      const target = OCR_FIELD_TARGETS[type] || 3;
      if (fields >= target) return true;
      // One field short with plenty of anchored text: further passes of
      // the same image rarely add it; do not burn the whole budget.
      return fields >= target - 1 && chars >= (mode === "standard" ? 650 : 900)
        && anchorScore(text) > 0;
    }
    return chars >= (mode === "standard" ? 450 : 650) && anchorScore(text) > 0;
  }
  // A free check is spent only when verification actually read fields.
  // An unreadable scan (OCR failed / no fields) must not burn one.
  function freeCheckCountable(classified) {
    return (classified || []).some(x => x && Array.isArray(x.found) && x.found.length > 0);
  }

  // ---- v4.0 Gate 1: zero dead-end intake ----
  // Anchor keywords prove a text layer / OCR pass actually read a document,
  // not just page furniture. A PDF whose embedded text has no anchors (or
  // no extracted fields for its type) is treated as a scan and OCR'd —
  // previously >=40 chars of anything skipped OCR, leaving scanned documents
  // with a header/footer text layer at 0 fields.
  const ANCHORS = ["PASSPORT","VISA","ADMIT UNTIL","CLASS OF ADMISSION","I-94","I94",
    "I-797","RECEIPT","PETITIONER","DATE OF BIRTH","EXPIR","MRZ","EMPLOYMENT AUTHORIZATION",
    "PERMANENT RESIDENT","ADMISSION NUMBER","BENEFICIARY","SURNAME","GIVEN NAME"];
  function anchorScore(text) {
    const t = String(text || "").toUpperCase();
    return ANCHORS.filter(a => t.includes(a)).length;
  }
  function pdfTextNeedsOcr(text, hintType) {
    const chars = String(text || "").replace(/\s/g, "").length;
    if (chars < 40) return true;               // image-only scan
    if (anchorScore(text) === 0) return true;  // furniture-only text layer
    if (hintType && hintType !== "unknown") {
      try { if (!extractDocumentFields(hintType, text).found.length) return true; }
      catch { return true; }
    }
    return false; // real text layer with fields: never rasterize/OCR
  }
  // Rotation fallback order when anchors/confidence are low. 0 first (EXIF
  // already applied), then the two sideways cases, then upside-down.
  function rotationPlan(text, confidence) {
    const low = anchorScore(text) === 0 ||
      (typeof confidence === "number" && confidence < 55);
    return low ? [0, 90, 180, 270] : [0];
  }
  // Deterministic orientation pick: highest anchor score wins, then
  // most readable chars; a pass with zero anchors is never "valid".
  function orientationPick(passes, type) {
    let best = null;
    for (const p of passes || []) {
      const text = String((p && p.text) || "");
      let fields = 0;
      if (type && type !== "unknown") {
        try { fields = extractDocumentFields(type, text).found.length; } catch {}
      }
      const confidence = anchorScore(text) * 1000 +
        Math.min(999, text.replace(/\s/g, "").length);
      // Rank: field_count, then confidence, then -angle_penalty.
      const rank = [fields, confidence, -(((p && p.angle) || 0) / 90)];
      if (!best || rank[0] > best.rank[0] ||
          (rank[0] === best.rank[0] && (rank[1] > best.rank[1] ||
           (rank[1] === best.rank[1] && rank[2] > best.rank[2]))))
        best = { angle: (p && p.angle) || 0, text, score: confidence,
          fields, rank, anchors: anchorScore(text) };
    }
    return best || { angle: 0, text: "", score: 0, fields: 0, anchors: 0 };
  }
  // Explicit diagnostic instead of a silent "0 fields read": why, plus the
  // two recovery actions (rotate/re-OCR, paste raw text into same engine).
  function intakeDiagnostic(x) {
    x = x || {};
    const name = x.filename || "file";
    const chars = Math.max(String(x.text || "").replace(/\s/g, "").length,
      x.textChars || 0);
    const base = { filename: name, actions: ["rotate-reocr", "paste-raw-text"] };
    if (x.decodeFailed) return { ...base, code: "decode-failure",
      msg: name + ": this browser could not decode the photo (often HEIC). Share/export it as JPG, or paste the document text below." };
    if (x.ocrFailed) return { ...base, code: "ocr-engine",
      msg: name + ": the on-device OCR engine could not load, so the scan was not read. Reload once online to cache it, or paste the document text below." };
    if ((x.found || []).length) return { ...base, code: "read", actions: [],
      msg: name + ": " + x.found.length + " field(s) read." };
    if (x.width && x.width < 800) return { ...base, code: "low-dpi",
      msg: name + ": image is small (" + x.width + "px wide — messenger-compressed photos often are), so OCR could not read fields. Send the original photo/document, Rotate / Re-OCR, or paste the text below." };
    if (/\.(txt|md)$/i.test(name)) return { ...base, code: "no-fields",
      msg: name + ": text file read, but no document fields could be extracted from it. Paste the document text below or drop the document copy." };
    if (chars < 20) return { ...base, code: "blank-or-image-only",
      msg: name + ": no readable text (blank page, image-only scan, or photo too faint). Rotate / Re-OCR, or paste the document text below." };
    if (anchorScore(x.text) === 0) return { ...base, code: "missing-anchors",
      msg: name + ": text was read but no document anchor words (passport / admit until / receipt…) matched — the page may be rotated or the wrong page. Rotate / Re-OCR, or paste the document text below." };
    return { ...base, code: "no-fields",
      msg: name + ": document words matched but no fields could be extracted. Rotate / Re-OCR for a clearer read, or paste the document text below." };
  }
  // Surname/given-name swap (CBP prints surname first): same tokens, order
  // flipped = same person, flagged so it is never read as a mismatch.
  function nameOrderSwap(a, b) {
    const x = nameTokens(a), y = nameTokens(b);
    if (x.length < 2 || x.length !== y.length) return false;
    if (x.join(" ") === y.join(" ")) return false;
    return x.every(t => y.includes(t));
  }
  // ---- v4.0 gov evidence source tags (lawful & explicit) ----
  function govSourceTags(docs) {
    docs = docs || {};
    const fr = docs.freshI94 || {}, gov = docs.gov || {};
    const cbp = (fr.class || fr.admitUntil || fr.passportNo || fr.admissionNo)
      ? "Fresh Import (CBP/CEAC)" : "Missing";
    const uscis = gov.uscisViaApi && gov.uscisStatus ? "API-Verified (USCIS backend)"
      : gov.uscisStatus ? "Fresh Import (CBP/CEAC)" : "Missing";
    const ceac = gov.ceacStatus ? "Fresh Import (CBP/CEAC)" : "Missing";
    const states = govPortalStates(docs);
    const withState = (id, label, tag, url) => ({ id, label, tag, url,
      state: (states.find(x => x.id === id) || {}).state || "GOV CHECK PENDING" });
    return [
      withState("cbp", "CBP I-94 fresh record", cbp, "https://i94.cbp.dhs.gov/"),
      withState("uscis", "USCIS case status", uscis, "https://egov.uscis.gov/casestatus/"),
      withState("ceac", "CEAC visa status", ceac, "https://ceac.state.gov/ceacstattracker/status.aspx")];
  }
  // Explicit, reproducible portal-verification states (Gate 3). A portal is
  // VERIFIED only when a fresh record is recorded and every comparable
  // field matches; any compared-field conflict is MISMATCH; anything else
  // is GOV CHECK PENDING. Missing gov can therefore never read as proof.
  function govPortalStates(docs) {
    docs = docs || {};
    const rows = govCompare(docs), gov = docs.gov || {}, fr = docs.freshI94 || {};
    const cbpRows = rows.slice(0, 6);
    const state = (recorded, mismatch, source) => ({
      state: mismatch ? "MISMATCH" : recorded ? "VERIFIED" : "GOV CHECK PENDING",
      source });
    const cbpRecorded = !!(fr.class || fr.admitUntil || fr.passportNo || fr.admissionNo);
    const cbpMismatch = cbpRows.some(r => r.status === "MISMATCH");
    const cbpMatch = cbpRows.some(r => r.status === "match");
    const bind = govBinding(docs);
    return [
      { id: "cbp", label: "CBP I-94 fresh record", url: "https://i94.cbp.dhs.gov/",
        ...state(cbpRecorded && cbpMatch, cbpMismatch,
          cbpRecorded ? "Fresh Import (CBP/CEAC)" : "Missing") },
      { id: "uscis", label: "USCIS case status", url: "https://egov.uscis.gov/casestatus/",
        ...state(!!bind.uscisStatus && !bind.uscisStale, false,
          gov.uscisViaApi && gov.uscisStatus ? "API-Verified (USCIS backend)"
            : gov.uscisStatus ? "Fresh Import (CBP/CEAC)" : "Missing") },
      { id: "ceac", label: "CEAC visa status",
        url: "https://ceac.state.gov/ceacstattracker/status.aspx",
        ...state(!!bind.ceacStatus && !bind.ceacStale, false,
          gov.ceacStatus ? "Fresh Import (CBP/CEAC)" : "Missing") }];
  }
  // Minimal-exposure checkout: copyable UPI ID only when a VPA is configured
  // and verified. Blank (default) = ID hidden, mailto fallback shown. A VPA
  // is never invented or guessed.
  const UPI_VPA = "shop9912@ybl"; // owner-confirmed 2027-01-02
  function upiFallback(vpa) {
    const id = String(vpa == null ? UPI_VPA : vpa).trim();
    const configured = /^[A-Za-z0-9._-]{2,}@[A-Za-z]{2,}$/.test(id);
    return { configured, vpa: configured ? id : "",
      uri: configured ? "upi://pay?pa=" + id + "&pn=Veridict&am=4999&cu=INR" : "",
      mailto: "mailto:elugam.labs@gmail.com?subject=" +
        encodeURIComponent("Veridict premium licence payment") +
        "&body=" + encodeURIComponent("Buyer name:\nCompany:\nUPI transaction ID:\n") };
  }
  // ---- v4.0 evidence chain rail + honest region mapping ----
  // Regions are zones (MRZ strip, header, field body, whole page), never
  // fake pixel-precise boxes: OCR here does not return trusted boxes.
  function regionForFinding(f) {
    const a = String((f && f.area) || ""), m = String((f && f.msg) || "");
    if (/MRZ|barcode/i.test(a + m)) return "mrz";
    if (/^File|editor|re-save|metadata|pixel|trace/i.test(a + m)) return "page";
    if (/Fresh I-94|government|USCIS|CEAC|CBP/i.test(a)) return "gov";
    if (/name|identity/i.test(a)) return "header";
    return "fields";
  }
  function evidenceChain(docs, result, classified) {
    const F = (result && result.findings) || [];
    const item = f => ({ sev: f.sev, area: f.area, msg: f.msg, region: regionForFinding(f) });
    const stages = [
      { id: "ocr", label: "OCR / Forensics",
        items: F.filter(f => /Intake|File|OCR|scan|read/i.test(f.area + f.msg)).map(item) },
      { id: "barcode", label: "Barcode / MRZ",
        items: F.filter(f => /MRZ|barcode/i.test(f.area + f.msg)).map(item) },
      { id: "crossdoc", label: "Cross-Doc",
        items: F.filter(f => !/Intake|File|MRZ|barcode|Fresh I-94|government|USCIS|CEAC/i.test(f.area)).map(item) },
      { id: "gov", label: "Gov Record",
        items: F.filter(f => /Fresh I-94|government|USCIS|CEAC/i.test(f.area)).map(item) },
      { id: "verdict", label: "Verdict", items: [] }];
    const v = (result && result.verdict) || "review";
    stages[4].items = [{ sev: v === "ready" ? "ok" : v,
      area: "Verdict",
      msg: v === "ready" ? "LEGIT — consistent documents + fresh government record."
        : v === "hold" ? "FAKE — material contradiction found. See red items."
        : "GOV CHECK PENDING — gaps or missing government check. See amber items.",
      region: "page" }];
    for (const st of stages) if (!st.items.length && st.id !== "verdict")
      st.items = [{ sev: "review", area: st.label, region: "fields",
        msg: "Nothing recorded at this stage yet." }];
    return { stages, verdict: v,
      govTags: govSourceTags(docs),
      diffs: govCompare(docs).filter(r => r.status === "MISMATCH") };
  }

  // ---- v4.1: 3-doc baseline, pull tray, sign-off, canonical hashing ----
  const CACHE_VERSION = "veridict-v76-4.3.3";
  const SIGNOFF_REASONS = [
    ["gov-checked-manually", "Government record checked manually on the official portal"],
    ["client-accepted-review", "Client accepted the REVIEW items in writing"],
    ["originals-seen", "Original documents seen in person / on live video"],
    ["secondary-docs-pending", "Secondary documents requested; submission not held for them"]];
  // UTC date-only: an offset timestamp converts to its UTC calendar date;
  // a plain date stays exactly as printed (never timezone-shifted).
  function canonicalDate(s) {
    if (!s) return "";
    s = String(s).trim();
    const m = s.match(/^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.\d+)?)?\s*(Z|[+-]\d{2}:?\d{2})?$/i);
    if (m) {
      if (!m[7]) return `${m[1]}-${m[2]}-${m[3]}`;
      let off = 0;
      if (m[7].toUpperCase() !== "Z") {
        const dig = m[7].replace(/[^0-9]/g, "");
        off = (m[7][0] === "-" ? -1 : 1) * (+dig.slice(0, 2) * 60 + +dig.slice(2, 4));
      }
      const t = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] || 0)) - off * 60000;
      return new Date(t).toISOString().slice(0, 10);
    }
    return parseDate(s);
  }
  function canonicalValue(v) {
    if (Array.isArray(v)) return v.map(canonicalValue);
    if (v && typeof v === "object")
      return Object.fromEntries(Object.keys(v).sort().map(k => [k, canonicalValue(v[k])]));
    if (typeof v === "string") {
      const x = v.replace(/\s+/g, " ").trim();
      return /^\d{4}-\d{2}-\d{2}([T ].*)?$/.test(x) || /^\d{1,2}\/\d{1,2}\/\d{4}$/.test(x)
        ? (canonicalDate(x) || x) : x;
    }
    return v;
  }
  // Canonical hash input: whitespace collapsed, dates ISO/UTC date-only,
  // candidate name tokens order-normalised, plus a binding block (gov
  // source tags, sign-off, app + cache version). Same facts typed with
  // different spacing/name order hash identically; any fact change differs.
  function canonicalHashInput(body, binding) {
    const lines = String(body || "").split(/\r?\n/).map(line => {
      let x = line.replace(/[ \t]+/g, " ").trimEnd();
      x = x.replace(/\b(\d{1,2})\/(\d{1,2})\/(\d{4})\b/g, m => parseDate(m) || m);
      x = x.replace(/^Candidate:\s*(.+)$/i,
        (m, n) => "Candidate: " + nameTokens(n).sort().join(" "));
      return x;
    });
    return lines.join("\n") + "\n--binding--\n" +
      JSON.stringify(canonicalValue(binding || {}));
  }
  function signOffOf(docs, intake) {
    const s = (docs && docs.signOff) || (intake && intake.signOff) ||
      ((docs && docs.meta) || {}).signOff || ((intake && intake.meta) || {}).signOff || null;
    if (!s) return null;
    return { checker: oneLine(s.checker), reasonCode: oneLine(s.reasonCode),
      date: canonicalDate(s.date) || oneLine(s.date), confirmed: !!s.confirmed };
  }
  // All-Green is a recruiter stamp, never a verdict change: HOLD can never
  // be signed off, and missing government evidence still blocks READY.
  function validateSignOff(docs, result, signOff) {
    const s = signOff || signOffOf(docs, {});
    const verdictNow = (result && result.verdict) || "review";
    if (!s) return { ok: false, recorded: false, verdict: verdictNow,
      reason: "No recruiter All-Green sign-off recorded." };
    if (verdictNow === "hold") return { ok: false, recorded: true, verdict: verdictNow,
      reason: "All-Green sign-off blocked: the automated verdict is HOLD (material contradiction). Resolve the HOLD findings and re-run — a sign-off cannot override them." };
    // Recomputed from evidence every time: a stored/tampered sign-off can
    // never stamp a FAKE documents.
    if (binaryVerdict(docs, result, {}).badge === "FAKE")
      return { ok: false, recorded: true, verdict: verdictNow,
        reason: "All-Green sign-off blocked: binary verdict is FAKE (deterministic failure). No sign-off, stored or new, can override it." };
    if (!s.checker) return { ok: false, recorded: true, verdict: verdictNow,
      reason: "All-Green sign-off needs the checker name." };
    if (!SIGNOFF_REASONS.some(([code]) => code === s.reasonCode))
      return { ok: false, recorded: true, verdict: verdictNow,
        reason: "All-Green sign-off needs a reason code." };
    if (!s.confirmed) return { ok: false, recorded: true, verdict: verdictNow,
      reason: "All-Green sign-off needs the explicit confirm tick." };
    const label = (SIGNOFF_REASONS.find(([code]) => code === s.reasonCode) || [])[1];
    return { ok: true, recorded: true, verdict: verdictNow, signOff: s,
      stamp: `Recruiter All-Green sign-off: ${s.checker}, reason ${s.reasonCode} (${label}), ${s.date || "date not recorded"}; automated verdict was ${verdictNow.toUpperCase()} (unchanged by this sign-off).` };
  }
  function packetHash(body, docs, result, intake) {
    return sha256Hex(canonicalHashInput(body, {
      version: VERSION, cache: CACHE_VERSION,
      verdict: (result && result.verdict) || "",
      govTags: govSourceTags(docs).map(t => t.id + ":" + t.tag),
      signOff: signOffOf(docs, intake),
      licenceStamp: licenceStampOf(docs, intake) }));
  }
  // Every file ends in one explicit status — never a silent 0-fields.
  function fileStatus(x) {
    x = x || {};
    const found = x.found || [];
    if (x.failedReason) return "FAILED:" + String(x.failedReason).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");
    if (x.size === 0) return "FAILED:empty-file";
    if (x.encrypted) return "FAILED:encrypted-pdf";
    if (!found.length) return "FAILED:" + intakeDiagnostic(x).code;
    if (x.fallbackText || x.source === "paste") return "FALLBACK_TEXT";
    if ((typeof x.ocrConfidence === "number" && x.ocrConfidence < 55) ||
        (typeof x.confidence === "number" && x.confidence > 0 && x.confidence < 55) ||
        found.length === 1) return "LOW_CONFIDENCE";
    return "PARSED";
  }
  // Exact secondary documents to pull, driven by the IDs actually read.
  function secondaryDocs(docs, presentTypes) {
    docs = docs || {};
    const present = new Set(presentTypes || docs.presentTypes || []);
    const out = [], seen = new Set();
    const add = (label, why, portal, url) => {
      if (!seen.has(label)) { seen.add(label); out.push({ label, why, portal, url }); } };
    const receipt = (docs.i797 || {}).receipt || (docs.ead || {}).receipt;
    const passportNo = (docs.passport || {}).number || (docs.visa || {}).passportNo || (docs.i94 || {}).passportNo;
    const cls = (docs.visa || {}).class || (docs.i94 || {}).class || (docs.ead || {}).category;
    if (receipt && !present.has("i797"))
      add("I-797 approval notice", "Receipt number was read — pull the approval notice behind it.", "USCIS", "https://egov.uscis.gov/casestatus/");
    if (receipt)
      add("USCIS case status record", "Check the receipt number on the official USCIS status page and paste/screenshot the result back.", "USCIS", "https://egov.uscis.gov/casestatus/");
    if (passportNo && !present.has("freshI94") && !(docs.freshI94 || {}).admitUntil)
      add("Fresh CBP I-94 record", "Passport number was read — pull the fresh I-94 (surname first) and paste/screenshot it back.", "CBP", "https://i94.cbp.dhs.gov/");
    if (cls && !present.has("i94"))
      add("Submitted I-94 copy", "Status class " + cls + " was read — ask for the candidate's submitted I-94 copy to diff against the fresh record.", "CBP", "https://i94.cbp.dhs.gov/");
    if ((docs.visa || {}).class && !(docs.gov || {}).ceacStatus)
      add("CEAC visa status record", "Visa class was read — record the CEAC result for the visa application.", "CEAC", "https://ceac.state.gov/ceacstattracker/status.aspx");
    if ((docs.ead || {}).category && !present.has("i797") && !receipt)
      add("EAD approval / I-797 behind the EAD", "EAD category was read but no receipt number — ask for the approval notice.", "USCIS", "https://egov.uscis.gov/casestatus/");
    if (((docs.greenCard || {}).aNumber || (docs.ead || {}).aNumber) && !present.has("greenCard"))
      add("Green Card front and back", "An A-number was read — ask for both sides of the card so the MRZ can be compared.", "USCIS", "https://egov.uscis.gov/casestatus/");
    return out;
  }
  // 3-doc baseline: passport/travel ID + photo ID + visa/EAD is a valid
  // starting documents. No incomplete-documents penalty for <full set; the verdict
  // stays honest (missing government evidence still blocks READY).
  function threeDocBaseline(docs, presentTypes) {
    const present = new Set(presentTypes || (docs && docs.presentTypes) || []);
    const groups = {
      travelId: present.has("passport") || present.has("passportCard"),
      photoId: present.has("stateId"),
      statusDoc: present.has("visa") || present.has("ead") };
    const isBaseline = groups.travelId && groups.photoId && groups.statusDoc;
    return { isBaseline, groups,
      message: isBaseline
        ? "3-doc baseline documents (travel ID + photo ID + visa/EAD) — a valid starting documents. No incomplete-documents penalty; pull the secondary documents below to finish verification."
        : "Not yet a 3-doc baseline (travel ID + photo ID + visa/EAD).",
      secondary: secondaryDocs(docs, presentTypes) };
  }
  // Extracted-ID Pull Tray: every parsed identifier, grouped for the
  // government portals. Shown unmasked on this device only; never stored,
  // never put in share links.
  function pullTray(docs, classified) {
    docs = docs || {};
    const out = [], seen = new Set();
    const add = (label, value, source, portal, url) => {
      value = oneLine(value);
      if (!value) return;
      const k = label + "|" + value;
      if (seen.has(k)) return;
      seen.add(k); out.push({ label, value, source, portal, url });
    };
    const CBP = ["CBP I-94", "https://i94.cbp.dhs.gov/"];
    const USCIS = ["USCIS case status", "https://egov.uscis.gov/casestatus/"];
    const CEAC = ["CEAC visa status", "https://ceac.state.gov/ceacstattracker/status.aspx"];
    add("Passport number", (docs.passport || {}).number, "Passport", ...CBP);
    add("Passport number", (docs.visa || {}).passportNo, "Visa", ...CBP);
    add("Passport number", (docs.i94 || {}).passportNo, "Submitted I-94", ...CBP);
    add("Receipt number", (docs.i797 || {}).receipt, "I-797", ...USCIS);
    add("Receipt number", (docs.ead || {}).receipt, "EAD", ...USCIS);
    for (const k of CONNECTING) {
      add("Receipt number", (docs[k] || {}).receipt, CONNECTING_LABELS[k] || k, ...USCIS);
      add("Application ID", (docs[k] || {}).applicationId, CONNECTING_LABELS[k] || k, ...CEAC);
    }
    add("A-number", (docs.greenCard || {}).aNumber, "Green Card", ...USCIS);
    add("A-number", (docs.ead || {}).aNumber, "EAD", ...USCIS);
    add("Admission number", (docs.i94 || {}).admissionNo, "Submitted I-94", ...CBP);
    add("Admission number", (docs.freshI94 || {}).admissionNo, "Fresh CBP I-94", ...CBP);
    add("Date of birth", (docs.candidate || {}).dob || (docs.passport || {}).dob || (docs.stateId || {}).dob, "Candidate documents", ...CBP);
    const name = (docs.candidate || {}).name || (docs.passport || {}).name || "";
    const toks = nameTokens(name);
    // Document-printed surname/given win over token guessing: a swapped
    // passport (Surname ANNA MARIA / Given ERIKSSON) must not invent
    // Surname MARIA. Fallback split is labelled as an assumption.
    const np = (classified || []).map(x => x && x.nameParts).find(p => p && p.sur && p.giv)
      || (((docs.passport || {}).surname && (docs.passport || {}).given)
        ? { sur: docs.passport.surname, giv: docs.passport.given } : null);
    if (np) {
      add("Surname (CBP first field)", np.sur, "As printed on document", ...CBP);
      add("Given name(s)", np.giv, "As printed on document", ...CBP);
      add("Name, surname-first order (swapped variant for CBP)",
        np.sur + " " + np.giv, "As printed on document", ...CBP);
      add("Name, given-first order", np.giv + " " + np.sur, "As printed on document", ...CBP);
    } else if (toks.length >= 2) {
      add("Surname (CBP first field, assumed last name token — verify)", toks[toks.length - 1], "Candidate name", ...CBP);
      add("Given name(s)", toks.slice(0, -1).join(" "), "Candidate name", ...CBP);
      add("Name, surname-first order (swapped variant for CBP)",
        toks[toks.length - 1] + " " + toks.slice(0, -1).join(" "), "Candidate name", ...CBP);
      add("Name, given-first order", toks.join(" "), "Candidate name", ...CBP);
    }
    if ((docs.passport || {}).mrz) add("Passport MRZ", docs.passport.mrz, "Passport", ...CBP);
    if ((docs.greenCard || {}).mrz) add("Green Card MRZ", docs.greenCard.mrz, "Green Card back", ...USCIS);
    const bc = parseBarcode(docs.barcodeText || "");
    if (docs.barcodeText) add("Barcode payload", "present (" + Object.keys(bc.fields || {}).length + " fields decoded)", "Barcode", ...CBP);
    for (const m of detectMaskedFields(docs, []))
      add("NEEDS_UNMASK — " + m.field, "masked on " + m.document + " (portal query paused)",
        m.document, m.portal, m.portal.startsWith("USCIS")
          ? "https://egov.uscis.gov/casestatus/" : m.portal.startsWith("CEAC")
          ? "https://ceac.state.gov/ceacstattracker/status.aspx" : "https://i94.cbp.dhs.gov/");
    add("Visa class", (docs.visa || {}).class, "Visa", ...CEAC);
    add("EAD category", (docs.ead || {}).category, "EAD", ...USCIS);
    return out;
  }


  // ---- Binary verdict layer + partial masking ----
  // Badge is exactly LEGIT / FAKE / NEEDS_UNMASK, plus one documented
  // hard-block sub-state: when the only blocker is a pending government
  // check (or another unproven gap), the badge reads GOV CHECK PENDING /
  // NOT PROVEN — unproven is never labelled LEGIT or FAKE.
  const MASK_RE = /(X{3,}|\*{3,}|•{2,}|●{2,}|#{3,}|[A-Z0-9]{1,4}(?:X{2,}|\*{2,}|•{2,})[A-Z0-9]{0,4})/i;
  const MASK_FIELDS = [
    [/passport\s*(no|number|#)/i, "Passport number", "CBP I-94"],
    [/receipt/i, "Receipt number", "USCIS case status"],
    [/admission/i, "Admission number", "CBP I-94"],
    [/a-?number|uscis\s*#/i, "A-number", "USCIS case status"],
    [/date of birth|dob/i, "Date of birth", "CBP I-94"],
    [/surname|given name|full name|^name/i, "Name", "CBP I-94"],
    [/visa|class/i, "Visa class", "CEAC visa status"],
    [/expir/i, "Expiry date", "CBP I-94"]];
  function detectMaskedFields(docs, texts) {
    const out = [], seen = new Set();
    const add = (field, document, portal) => {
      const k = field + "|" + document;
      if (!seen.has(k)) { seen.add(k); out.push({ field, document, portal,
        prompt: `NEEDS_UNMASK: the ${field} on the ${document} is partially masked. Ask for the unmasked value; only the ${portal} query that needs those characters is paused — every visible field was still processed.` }); }
    };
    for (const t of texts || []) {
      for (const line of String(t.text || t || "").split(/\r?\n/)) {
        if (!MASK_RE.test(line)) continue;
        const hit = MASK_FIELDS.find(([re]) => re.test(line));
        if (hit) add(hit[1], t.label || t.filename || "document", hit[2]);
      }
    }
    const scan = (obj, label) => {
      for (const [k, v] of Object.entries(obj || {})) {
        if (typeof v === "string" && MASK_RE.test(v)) {
          const hit = MASK_FIELDS.find(([re]) => re.test(k)) ||
            [/number/i.test(k) ? ["x", "Document number", "CBP I-94"] : null].filter(Boolean)[0];
          if (hit) add(hit[1], label, hit[2]);
        }
      }
    };
    scan(docs && docs.passport, "Passport"); scan(docs && docs.visa, "Visa");
    scan(docs && docs.i94, "Submitted I-94"); scan(docs && docs.i797, "I-797");
    scan(docs && docs.ead, "EAD"); scan(docs && docs.greenCard, "Green Card");
    scan(docs && docs.candidate, "Candidate details");
    return out;
  }
  const FAKE_RE = /MRZ.*(check digit|mismatch|fail)|check digit.*(fail|mismatch)|barcode.*(mismatch|differ|conflict)|Fresh I-94|submitted vs fresh|government record.*(mismatch|conflict|differ)|editor trace|tamper|re-?save|metadata trace|identity contradiction|name.*(differ|contradict)|passport number.*(differ|contradict|mismatch)|date of birth.*(differ|contradict)|class.*(differ|contradict|mismatch)/i;
  function binaryVerdict(docs, result, intake) {
    docs = docs || {}; result = result || check(docs);
    const masked = (intake && intake.maskedFields) ||
      detectMaskedFields(docs, (intake && intake.texts) || []);
    const fake = (result.findings || []).find(f => f.sev === "hold" && FAKE_RE.test(f.area + " " + f.msg));
    const govPending = govPortalStates(docs).some(t => t.state === "GOV CHECK PENDING") &&
      authBasis(docs) === "work-visa";
    const hardBlock = govPending
      ? "HARD BLOCK: government check pending — blocked for internal submission until the fresh .gov record is recorded and diffed."
      : "";
    if (fake) return { badge: "FAKE", hardBlock,
      reason: "Deterministic failure: " + oneLine(fake.msg).replace(/^!\s*/, "") };
    if (masked.length) return { badge: "NEEDS_UNMASK", hardBlock, maskedFields: masked,
      reason: masked[0].prompt };
    if (result.verdict === "ready") return { badge: "LEGIT", hardBlock: "",
      reason: "All document checks and required government diffs pass." };
    if (govPending) return { badge: "GOV CHECK PENDING", hardBlock, maskedFields: masked,
      reason: "Documents show no deterministic fake signal, but the required government record has not been checked yet." };
    const top = (result.findings || []).find(f => f.sev !== "ok");
    return { badge: "NOT PROVEN", hardBlock, maskedFields: masked,
      reason: top ? oneLine(top.msg).replace(/^!\s*/, "")
        : "Verification is incomplete; no deterministic fake signal and no government proof yet." };
  }

  // ---- v4.0 synthetic sandbox documents (zero real PII, ICAO specimen) ----
  // Run through the exact intakePack engine. Clean reaches READY only
  // because it carries a labelled synthetic fresh CBP record; the hard
  // lock (no fresh gov check = REVIEW) is unchanged for real candidate's documents.
  function sandboxPacks(todayStr) {
    const pp = "PASSPORT\nSurname ERIKSSON Given Names ANNA MARIA\nDate of Birth 12 AUG 1974 Nationality UTO\nPassport No L898902C3 Date of Expiry 15 APR 2032\nP<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<\nL898902C36UTO7408122F3204153ZE184226B<<<<<16";
    const visa = "UNITED STATES OF AMERICA VISA\nSurname ERIKSSON Given Name ANNA MARIA\nVisa Type/Class H-1B Expiration Date 30SEP2028\nPassport Number L898902C3 Control Number 20261234567890";
    const i94 = admit => "ARRIVAL/DEPARTURE RECORD I-94\nName: Anna Maria Eriksson\nClass of Admission: H1B\nAdmit Until Date: " + admit + "\nPassport Number: L898902C3\nAdmission Number: 73482910561";
    const now = todayStr ? new Date(todayStr + "T12:00:00") : new Date();
    const retrieved = String(now.getMonth() + 1).padStart(2, "0") + "/" +
      String(now.getDate()).padStart(2, "0") + "/" + now.getFullYear();
    const fresh = "MOST RECENT I-94 (synthetic sample record) i94.cbp.dhs.gov\nName: Anna Maria Eriksson\nRetrieved On: " + retrieved + "\nClass of Admission: H1B\nAdmit Until Date: 09/30/2028\nPassport Number: L898902C3\nAdmission Number: 73482910561";
    const n = "I-797A NOTICE OF ACTION APPROVAL NOTICE\nBeneficiary: Anna Maria Eriksson\nClass: H-1B\nPetitioner: Acme Systems Inc\nReceipt Number: IOE2598765432\nValid From: 10/01/2025 Valid To: 09/30/2028";
    const opts = { recruiterAttested: true, assignmentEnd: "2027-06-30",
      submittingEmployer: "Acme Systems Inc",
      gov: { uscisStatus: "Case Was Approved", ceacStatus: "Issued" } };
    const F = (name, text, extra) => ({ name, text, ...(extra || {}) });
    return [
      { id: "clean", label: "Clean H-1B documents", expect: "ready", opts,
        files: [F("passport.txt", pp), F("visa.txt", visa), F("i94.txt", i94("09/30/2028")),
          F("fresh-cbp-i94.txt", fresh), F("i797.txt", n)] },
      { id: "altered", label: "Altered I-94 Admit-Until", expect: "hold", opts,
        files: [F("passport.txt", pp), F("visa.txt", visa),
          F("i94.txt", i94("09/30/2030"),
            { fileFindings: [{ sev: "review", area: "File",
              msg: "i94.txt: editor trace in the file data (synthetic sample). Ask for the original file." }] }),
          F("fresh-cbp-i94.txt", fresh), F("i797.txt", n)] },
      { id: "badmrz", label: "Bad MRZ / Passport-Number-Only", expect: "review", opts,
        files: [F("email.txt",
          "Candidate email: my passport number is L898902C3. MRZ: P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<< L898902C30UTO7408122F3204153ZE184226B<<<<<16 (check digit altered in this synthetic sample)")] }];
  }
// ---- Veridict Companion extension bridge (zero-copy portal bridge) ----
  // Pure logic only: payload schema, origin lock, runId, TTL, result
  // parsing/merging. The extension moves data tab-to-tab inside the
  // browser (chrome.storage.session, RAM-only); nothing is uploaded.
  const COMPANION_TTL_MS = 10 * 60 * 1000;
  const COMPANION_PORTALS = {
    cbp: { label: "CBP I-94", url: "https://i94.cbp.dhs.gov/",
      fields: ["surname", "givenName", "dob", "passportNumber", "country"] },
    uscis: { label: "USCIS Case Status", url: "https://egov.uscis.gov/casestatus/",
      fields: ["receiptNumber"] },
    ceac: { label: "CEAC Visa Status",
      url: "https://ceac.state.gov/ceacstattracker/status.aspx",
      fields: ["caseNumber", "location"] } };
  function companionOriginOk(origin) {
    const o = String(origin || "");
    return o === "https://amanvicky.github.io" ||
      /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(o);
  }
  // Minimal per-portal payload: whitelist only, never the whole set of documents.
  function companionPayload(docs, portal, runId, nowMs) {
    const spec = COMPANION_PORTALS[portal];
    if (!spec || !runId) return null;
    const packet = govAutofillPacket(docs, portal) || { fields: {} };
    const src = { ...packet.fields };
    if (portal === "cbp" && src.documentNumber) src.passportNumber = src.documentNumber;
    if (portal === "ceac" && src.applicationId) src.caseNumber = src.applicationId;
    const fields = {};
    for (const k of spec.fields) if (src[k]) fields[k] = String(src[k]);
    if (!Object.keys(fields).length) return null;
    const issued = Number(nowMs) || Date.now();
    return { marker: "VERIDICT-COMPANION-V1", runId: String(runId), portal,
      url: spec.url, fields, issuedAt: issued, expiresAt: issued + COMPANION_TTL_MS };
  }
  function companionSessionValid(entry, nowMs) {
    return !!(entry && entry.marker === "VERIDICT-COMPANION-V1" && entry.runId &&
      COMPANION_PORTALS[entry.portal] && entry.fields &&
      Number(entry.expiresAt) > (Number(nowMs) || Date.now()));
  }
  // Result callback gate: exact one-time runId + known portal, else reject.
  function companionResultCheck(expectedRunId, msg) {
    return !!(expectedRunId && msg && msg.marker === "VERIDICT-COMPANION-RESULT" &&
      msg.runId === expectedRunId && COMPANION_PORTALS[msg.portal] &&
      msg.extractedFields && typeof msg.extractedFields === "object");
  }
  // Parse an official result page's text into a callback result. Status is
  // VERIFIED only when the page actually states a result; MISMATCH is
  // decided against the submitted copy after merging (govPortalStates),
  // never guessed from the page alone.
  function parsePortalResult(portal, text, checkedAtUtc) {
    if (!COMPANION_PORTALS[portal]) return null;
    const x = parseGovPaste(text);
    const extractedFields = portal === "cbp" ? { ...x.freshI94 }
      : portal === "uscis" ? (x.gov.uscisStatus ? { uscisStatus: x.gov.uscisStatus } : {})
      : (x.gov.ceacStatus ? { ceacStatus: x.gov.ceacStatus } : {});
    const found = Object.keys(extractedFields).length > 0;
    return { marker: "VERIDICT-COMPANION-RESULT", portal,
      status: found ? "VERIFIED" : "GOV CHECK PENDING", extractedFields,
      checkedAtUtc: checkedAtUtc || new Date().toISOString() };
  }
  // Merge a validated callback into docs (new object; input untouched) so
  // one refresh() renders badge+reason+tags+compare atomically.
  function companionMerge(docs, result) {
    const d = { ...(docs || {}), freshI94: { ...((docs || {}).freshI94 || {}) },
      gov: { ...((docs || {}).gov || {}) } };
    const f = (result && result.extractedFields) || {};
    if (result && result.portal === "cbp")
      for (const k of ["name", "dob", "class", "admitUntil", "passportNo", "admissionNo", "retrievedOn"])
        if (f[k]) d.freshI94[k] = f[k];
    if (f.uscisStatus) d.gov.uscisStatus = f.uscisStatus;
    if (f.ceacStatus) d.gov.ceacStatus = f.ceacStatus;
    return d;
  }
  const api = { parseMRZ, parseCardMRZ, findCardMRZ, checkDigit, inspectBytes, check, verdict, conclusion, bgOfficer, parseDate, extractPaste,
    extractDocumentFields, classifyDocument, parseBarcode, analyzeImagePixels, normalizeCategory, missingDocuments, intakePack, mismatchTable,
    redactText, clientPacket, report, checklistFor, CHECKLISTS, extractBytesText, mask, norm,
    hashString, sha256Hex, normalizeOcrText, auditLog, missingRequest,
    expiryWatchlist, watchlistCsv, watchlistIcs, DEFAULT_SETTINGS, normalizeSettings, termsSecuritySheet, packetPdf, VERSION, RULES_REVIEWED, DOC_LABELS, authBasis, workAuthorization, i9Guidance, documentChain, govBinding, OFFICIAL,
    EAD_CATEGORIES, employerMatch, isConditionalCategory, missingAlternatives,

CONNECTING, CONNECTING_LABELS, connectingFindings, documentChainGraph, gcExtensionEvidence, validateFileSignature, govCompare, govFlow, govAutofillPacket, completeVerification, documentGenuineness, relatedFetchChain, verificationOrder, detailTabs, repeatedDetails, parseGovPaste, batchCsv, batchCounts, accuracyChecks, templateScore, parseVisaMRZ, verifyLicence, licenceAllows, FREE_CHECK_LIMIT, sealFreeRecord, freeLimitState, historyEntry, normalizeHistory, historyAlerts, historyCsv, historyJson, alertsCsv, alertsIcs, batchJson, pdfImageXObjects, pdfMediaBox, pdfVectorWorth, pdfPathOps, ocrEnough, freeCheckCountable, anchorScore, pdfTextNeedsOcr, rotationPlan, intakeDiagnostic, nameOrderSwap, govSourceTags, regionForFinding, evidenceChain, sandboxPacks, CACHE_VERSION, SIGNOFF_REASONS, canonicalDate, canonicalValue, canonicalHashInput, packetHash, signOffOf, validateSignOff, fileStatus, secondaryDocs, threeDocBaseline, pullTray, detectMaskedFields, binaryVerdict, orientationPick, stitchOcrText, lowDpiRetry, govPortalStates, UPI_VPA, upiFallback, COMPANION_TTL_MS, COMPANION_PORTALS, companionOriginOk, companionPayload, companionSessionValid, companionResultCheck, parsePortalResult, companionMerge, licenceStampOf, licenceOnlineDecision, licenceSeatDecision, licenceAdminDecision, licenceKeyFormatOk, jsonReceipt };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  root.DocTrust = api;
})(typeof window !== "undefined" ? window : globalThis);
