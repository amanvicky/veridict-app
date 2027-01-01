# Veridict Gov Helper (browser extension)

Autofills the official CBP I-94, USCIS Case Status and CEAC forms from the
values Veridict already read from the candidate pack (on CBP that includes
Document Type = Passport and Country of Citizenship in CBP's own
"India (IND)" format) — so the only manual
part left is the CAPTCHA and the submit button, which by law/design only a
human may do. The helper never solves or bypasses a CAPTCHA, never submits,
never reads the result page, and sends nothing anywhere.

## Install (Chrome / Edge / Brave, 1 minute)

1. Download this `extension` folder (GitHub: Code → Download ZIP, unzip).
2. Open `chrome://extensions`, turn on **Developer mode**.
3. **Load unpacked** → choose the `extension` folder.
4. In Veridict, click **⚡ Autofill packet: copy + open site** on a
   government check. On the official site, click **⚡ Autofill** in the
   helper panel (bottom-right). Fields fill and are outlined.
5. Check the values, solve the CAPTCHA, submit yourself. Copy the result
   and paste it back into Veridict — the conclusion updates itself.

Firefox: `about:debugging` → This Firefox → Load Temporary Add-on →
`manifest.json` (temporary until restart; a signed store build comes later).

## Privacy / scope

- Runs **only** on `i94.cbp.dhs.gov`, `uscis.gov`, `egov.uscis.gov`,
  `ceac.state.gov` (see `manifest.json` — no other sites, no tracking).
- The packet travels through **your clipboard**, copied by you in Veridict.
  No server, no analytics, nothing stored by the extension.
- CAPTCHA, password, one-time-code and submit controls are explicitly
  excluded from filling (see `autofill-core.js`, covered by tests).

© 2026 Aman Elugam. Proprietary — see ../LICENSE. Free to use with Veridict.
