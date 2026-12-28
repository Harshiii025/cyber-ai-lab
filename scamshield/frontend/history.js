(() => {
  "use strict";
  const KEY = "scamshield.scanHistory.v1";
  const panel = document.getElementById("resultPanel");
  const list = document.getElementById("historyList");
  const clear = document.getElementById("clearHistoryBtn");
  if (!panel || !list || !clear) return;

  const read = () => {
    try {
      const value = JSON.parse(localStorage.getItem(KEY) || "[]");
      return Array.isArray(value) ? value : [];
    } catch (_) { return []; }
  };
  const write = items => {
    try { localStorage.setItem(KEY, JSON.stringify(items.slice(0, 20))); }
    catch (_) { /* Private browsing or storage limits: history remains unavailable. */ }
  };
  const safe = value => String(value || "").replace(/[<>]/g, "").slice(0, 180);
  const render = () => {
    const items = read();
    list.replaceChildren();
    if (!items.length) {
      const empty = document.createElement("div");
      empty.className = "history-empty";
      empty.textContent = "No scans yet. Your completed checks will appear here.";
      list.appendChild(empty);
      return;
    }
    items.forEach(item => {
      const row = document.createElement("article");
      row.className = "history-item";
      const icon = document.createElement("div");
      icon.className = "history-status " + item.risk;
      icon.textContent = item.risk === "low" ? "✓" : "!";
      const info = document.createElement("div");
      info.className = "history-info";
      const title = document.createElement("strong");
      title.textContent = item.title;
      const meta = document.createElement("span");
      meta.textContent = item.tool + " · " + new Date(item.time).toLocaleString();
      info.append(title, meta);
      const risk = document.createElement("span");
      risk.className = "history-risk " + item.risk;
      risk.textContent = item.risk.toUpperCase();
      row.append(icon, info, risk);
      list.appendChild(row);
    });
  };
  let lastCapture = "";
  const capture = () => {
    if (panel.classList.contains("hidden")) { lastCapture = ""; return; }
    const title = safe(document.getElementById("resultTitle")?.textContent);
    const riskText = document.getElementById("riskBadge")?.textContent.toLowerCase() || "";
    const risk = ["high", "low"].includes(riskText) ? riskText : "suspicious";
    if (!title) return;
    const tool = safe(document.getElementById("checkerTitle")?.textContent || "Security check");
    const signature = tool + "|" + title + "|" + risk;
    if (signature === lastCapture) return;
    lastCapture = signature;
    const items = read();
    items.unshift({
      title,
      risk,
      tool,
      time: Date.now()
    });
    write(items);
    render();
  };
  const observer = new MutationObserver(() => {
    if (!panel.classList.contains("hidden")) capture();
  });
  observer.observe(panel, { attributes: true, childList: true, subtree: true });
  clear.addEventListener("click", () => {
    try { localStorage.removeItem(KEY); } catch (_) {}
    lastCapture = "";
    render();
  });
  render();
})();