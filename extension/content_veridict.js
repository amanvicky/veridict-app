// Runs only on the Veridict app page. Bridges window.postMessage
// (origin-locked to this page) to the extension background.
(() => {
  const okOrigin = o => o === "https://amanvicky.github.io" ||
    /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(o);
  if (!okOrigin(location.origin)) return;
  window.addEventListener("message", e => {
    if (e.source !== window || e.origin !== location.origin || !e.data) return;
    if (e.data.marker === "VERIDICT-COMPANION-PING")
      window.postMessage({ marker: "VERIDICT-COMPANION-PONG" }, location.origin);
    if (e.data.marker === "VERIDICT-COMPANION-START" && e.data.payload)
      chrome.runtime.sendMessage({ type: "VERIDICT-START", payload: e.data.payload },
        resp => window.postMessage({ marker: "VERIDICT-COMPANION-STARTED",
          runId: e.data.payload.runId, ok: !!(resp && resp.ok) }, location.origin));
  });
  chrome.runtime.onMessage.addListener(msg => {
    if (msg && msg.type === "VERIDICT-RESULT" && msg.result)
      window.postMessage(msg.result, location.origin);
  });
})();
