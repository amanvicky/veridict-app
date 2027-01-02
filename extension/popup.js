chrome.storage.session.get(null).then(all => {
  const runs = Object.values(all).filter(e => e && e.expiresAt > Date.now());
  document.getElementById("state").textContent = runs.length
    ? "A portal check is in progress (" + runs.map(r => r.portal.toUpperCase()).join(", ") + ")."
    : "No portal check in progress.";
});
