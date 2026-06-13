const TYPE_LABELS = {
  PHISHING: "Phishing",
  MALWARE_DELIVERY: "Malware Delivery",
  CRYPTOJACKING: "Cryptojacking",
  CREDENTIAL_THEFT: "Credential Theft",
  DRIVE_BY_DOWNLOAD: "Drive-by Download",
  C2_COMMUNICATION: "C2 Communication",
  XSS_ACTIVITY: "XSS Attack",
  MALVERTISING: "Malvertising",
};

async function checkBackend() {
  try {
    const res = await fetch("http://localhost:8000/health", { signal: AbortSignal.timeout(2000) });
    if (res.ok) return;
  } catch {}
  const el = document.getElementById("status");
  el.textContent = "● Backend offline";
  el.className = "status offline";
}

async function load() {
  await checkBackend();

  const { recentThreats = [] } = await chrome.storage.local.get("recentThreats");
  const blockedDomains = await getBlockedDomains();

  document.getElementById("total").textContent = recentThreats.length;
  document.getElementById("critical").textContent = recentThreats.filter(t => t.severity === "CRITICAL").length;
  document.getElementById("blocked").textContent = blockedDomains.length;

  const list = document.getElementById("list");
  renderBlockedSites(blockedDomains);

  if (recentThreats.length === 0) {
    list.innerHTML = '<div class="empty">No threats detected this session</div>';
    return;
  }

  list.innerHTML = recentThreats.slice(0, 7).map(t => `
    <div class="threat ${t.severity}">
      <div class="threat-row">
        <span class="threat-type">${TYPE_LABELS[t.attack_type] || t.attack_type}</span>
        <span>
          <span class="badge badge-${t.severity}">${t.severity}</span>
          ${t.blocked ? '<span class="badge badge-BLOCKED">BLOCKED</span>' : ""}
        </span>
      </div>
      <div class="threat-domain">${t.domain} · ${t.risk_score}/100</div>
      <div class="threat-time">${formatTime(t.timestamp)}</div>
    </div>
  `).join("");

}

async function getBlockedDomains() {
  try {
    const res = await chrome.runtime.sendMessage({ type: "getBlockedDomains" });
    return res?.domains || [];
  } catch {
    return [];
  }
}

function renderBlockedSites(domains) {
  const list = document.getElementById("blockedList");
  if (!domains.length) {
    list.innerHTML = '<div class="empty">No sites currently blocked</div>';
    return;
  }

  list.innerHTML = domains.map(domain => `
    <div class="blocked-site">
      <span class="blocked-name" title="${escapeHtml(domain)}">${escapeHtml(domain)}</span>
      <button class="mini-btn" data-domain="${escapeHtml(domain)}">Unblock</button>
    </div>
  `).join("");

  list.querySelectorAll("[data-domain]").forEach(btn => {
    btn.addEventListener("click", async () => {
      await chrome.runtime.sendMessage({ type: "unblock", domain: btn.dataset.domain });
      load();
    });
  });
}

function escapeHtml(value) {
  return String(value ?? "").replace(/[&<>"']/g, c => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[c]));
}

function formatTime(ts) {
  const d = new Date(ts);
  const now = new Date();
  const diff = Math.floor((now - d) / 1000);
  if (diff < 60) return `${diff}s ago`;
  if (diff < 3600) return `${Math.floor(diff / 60)}m ago`;
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

document.getElementById("dashBtn").addEventListener("click", () => {
  chrome.tabs.create({ url: "http://localhost:8000/" });
});

document.getElementById("clearBtn").addEventListener("click", async () => {
  await chrome.runtime.sendMessage({ type: "clearBlocks" });
  await chrome.storage.local.set({ recentThreats: [] });
  load();
});

load();
