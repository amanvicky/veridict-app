// Veridict Companion background: RAM-only session bridge.
// Payloads live in chrome.storage.session (never disk), expire in
// 10 minutes, and are purged the moment a result comes back.
const TTL_MS = 10 * 60 * 1000;
const PORTALS = {
  cbp: "https://i94.cbp.dhs.gov/",
  uscis: "https://egov.uscis.gov/casestatus/",
  ceac: "https://ceac.state.gov/ceacstattracker/status.aspx"
};
const key = runId => "veridict-run-" + runId;
async function purge(runId) {
  if (runId) await chrome.storage.session.remove(key(runId));
}
async function purgeExpired() {
  const all = await chrome.storage.session.get(null);
  const now = Date.now();
  const dead = Object.keys(all).filter(k =>
    k.startsWith("veridict-run-") && !(all[k] && all[k].expiresAt > now));
  if (dead.length) await chrome.storage.session.remove(dead);
}
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    await purgeExpired();
    if (!msg || typeof msg !== "object") return sendResponse({ ok: false });
    if (msg.type === "VERIDICT-START") {
      const p = msg.payload || {};
      if (p.marker !== "VERIDICT-COMPANION-V1" || !p.runId || !PORTALS[p.portal] ||
          !p.fields || !(p.expiresAt > Date.now()))
        return sendResponse({ ok: false, error: "invalid payload" });
      const entry = { ...p, veridictTabId: sender.tab && sender.tab.id,
        expiresAt: Math.min(p.expiresAt, Date.now() + TTL_MS) };
      await chrome.storage.session.set({ [key(p.runId)]: entry });
      const tab = await chrome.tabs.create({ url: PORTALS[p.portal] });
      entry.portalTabId = tab.id;
      await chrome.storage.session.set({ [key(p.runId)]: entry });
      return sendResponse({ ok: true });
    }
    if (msg.type === "VERIDICT-GET-PAYLOAD") {
      const all = await chrome.storage.session.get(null);
      const entry = Object.values(all).find(e => e && e.portalTabId ===
        (sender.tab && sender.tab.id) && e.expiresAt > Date.now());
      return sendResponse({ ok: !!entry, payload: entry || null });
    }
    if (msg.type === "VERIDICT-RESULT") {
      const r = msg.result || {};
      const stored = (await chrome.storage.session.get(key(r.runId)))[key(r.runId)];
      await purge(r.runId); // purge first, whatever happens next
      if (!stored || stored.expiresAt <= Date.now() || r.portal !== stored.portal)
        return sendResponse({ ok: false, error: "run expired or mismatched" });
      if (stored.veridictTabId != null)
        await chrome.tabs.sendMessage(stored.veridictTabId,
          { type: "VERIDICT-RESULT", result: r }).catch(() => {});
      return sendResponse({ ok: true });
    }
    return sendResponse({ ok: false });
  })();
  return true; // async response
});
chrome.tabs.onRemoved.addListener(async tabId => {
  const all = await chrome.storage.session.get(null);
  const dead = Object.keys(all).filter(k => all[k] &&
    (all[k].portalTabId === tabId || all[k].veridictTabId === tabId));
  if (dead.length) await chrome.storage.session.remove(dead);
});
