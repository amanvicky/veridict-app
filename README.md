# Veridict

![Veridict logo](logo.svg)

Candidate document check for US staffing, before you rely on them.
Drop the documents — passport, visa, I-94, I-797, EAD, Green Card or US
citizen documents — and get one verdict: ready, review, or hold, with
every reason. Work visa, Green Card and US citizen bases have different
rules. A passport number without the copy stays review, never ready.

- Runs locally in the browser. Nothing uploads, no account, no tracking.
- First 5 candidate checks are free in full — complete verification and report, no account or card.
- After that, premium unlocks unlimited verification plus single-recruiter outputs (PDF Submission Readiness Packet, audit log, expiry watchlist, print, batch, saved history, expiry alerts, CSV/JSON/calendar exports) with a signed licence, one-time. Price is shown in the app only at the free limit, or in Pricing for direct purchase.
- Not Form I-9, E-Verify, a background check, or legal advice.
  Verification only; it cannot prove a document genuine.

Support: elugam.labs@gmail.com — never send candidate documents or
identifiers.

Proprietary software. Copyright (c) 2026 Aman Elugam. All rights
reserved. Free to use on the official site; no copy, host, mirror,
resale or derivative rights. See LICENSE.

## Install (Windows, Mac, Linux)

Install from the browser (**Install & health → Install Veridict**) or run the
installer in `install/` for your system — no admin rights, safe to re-run to
repair. Works offline after the first load, updates itself without reloading
away a loaded documents, and self-heals: corrupt saved values are quarantined,
full storage is pruned/retried, faults show a repair path, and a check fault
falls back to REVIEW, never ready. See `INSTALL.md`.

Final conclusion is plain: **RIGHT — documents verified** only when documents agree and required government evidence matches; **WRONG — verification failed** on material contradiction/expired/denied/government mismatch; otherwise **INSUFFICIENT EVIDENCE — verification incomplete** (missing, OCR-unreadable, or government evidence not recorded), with the exact items needed.

Government verification is one guided flow: Veridict generates only the official checks this candidate needs (CBP I-94, USCIS, CEAC), gives copy-ready values read from the documents, and you paste the government result back — the RIGHT / WRONG / INSUFFICIENT EVIDENCE conclusion updates automatically. Government sites require a human/CAPTCHA, so Veridict never logs in or scrapes; USCIS also offers an official Case Status API for agencies with an approved backend.


## Per-document genuineness evidence score

Every given document is judged on its own, by various ways — file structure and editor traces, readable OCR content, internal fields and date/class logic, cross-document agreement, and government evidence — and gets a score out of 100 with the method breakdown, even when the documents as a whole is INSUFFICIENT EVIDENCE. The score is evidence strength, not a probability and not proof a copy is genuine: no government match caps it, unread fields cap it, and a contradiction caps it hard.

## Veridict Complete Verification

Veridict it before the client sees it. End to end from our end: intake + on-device OCR, file/pixel forensics, identity cross-check, status/class/dates, document chain + missing alternatives, guided government evidence (CBP/USCIS/CEAC), final RIGHT/WRONG/INSUFFICIENT EVIDENCE conclusion, client packet + audit. Government sites require a human (CAPTCHA, no public CBP/CEAC API), so Veridict cannot log in or scrape them; it guides that one step, reads the result back, and concludes automatically. USCIS automatic check is available via the official Case Status API through an agency backend.

Card documents (driver's licence / EAD) can read at low confidence: **Manual review recommended** — check every field against the document before relying on the result.

## Licence server disclosure

Licence activation/heartbeat disclosure (v4.1.7): candidate documents and OCR stay 100% local and are never sent anywhere. Only licence activation and a periodic heartbeat send the licence key (stored server-side only as a SHA-256 hash), a random device ID, and the licensed buyer/company names to the licence server, so one single-seat key cannot be shared across devices. A blocked (other-device) key locks premium; if the server is unreachable, premium stays active for up to 7 days from the last successful check (offline grace).
