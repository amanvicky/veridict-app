# Veridict Companion (browser extension)

Zero-copy bridge between Veridict and the official US government portals
(CBP I-94, USCIS Case Status, CEAC). Manifest V3, no backend, no analytics,
no remote scripts, no uploads.

## Install (unpacked)

1. Open `chrome://extensions`, enable **Developer mode**.
2. **Load unpacked** and select this `extension/` folder.
3. Open Veridict, drop a document pack, click **Verify on Official Portals**.

## How it works

- Veridict sends only the minimal fields for the chosen portal plus a
  one-time run token, via origin-locked `postMessage` to the content script.
- The payload is held in `chrome.storage.session` (browser memory only,
  10-minute expiry, wiped on completion or tab close).
- The official portal tab opens and the form is autofilled. **You solve the
  CAPTCHA and click Submit** — the extension never solves or bypasses it.
- The result status is read from the official page, sent back to the
  Veridict tab, and the session payload is purged immediately.
- If a portal form changes and autofill misses, a banner offers one-click
  **Copy Field** buttons instead. Manual paste/screenshot in Veridict always
  works without the extension.

## Permissions

Host access is limited to `i94.cbp.dhs.gov`, `egov.uscis.gov`,
`ceac.state.gov`, the Veridict app page, and `localhost` for local QA.
