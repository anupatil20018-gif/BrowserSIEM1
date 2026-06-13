const API = "http://localhost:8000";
const SKIP_SCHEMES = ["chrome://", "chrome-extension://", "about:", "data:", "blob:"];
const DEV_HOSTS = new Set(["localhost", "127.0.0.1", "::1"]);

// Track redirect hops per tab
const redirectCounts = {};

chrome.webNavigation.onCommitted.addListener((details) => {
  if (details.frameId !== 0) return;
  const isRedirect = details.transitionQualifiers?.some(q =>
    q === "client_redirect" || q === "server_redirect"
  );
  if (isRedirect) {
    redirectCounts[details.tabId] = (redirectCounts[details.tabId] || 0) + 1;
  } else {
    redirectCounts[details.tabId] = 0;
  }
});

// Main hook — fires when a page finishes loading
chrome.webNavigation.onCompleted.addListener(async (details) => {
  if (details.frameId !== 0) return;
  const { url, tabId } = details;

  if (SKIP_SCHEMES.some(s => url.startsWith(s))) return;

  let domain;
  try {
    domain = new URL(url).hostname;
  } catch {
    return;
  }

  const { allowedDomains = [] } = await chrome.storage.local.get("allowedDomains");
  if (allowedDomains.includes(domain)) return;

  // Small delay so content.js has time to populate window.__siemSignals
  await sleep(700);

  // Pull signals injected by content.js
  let signals = {};
  try {
    const [res] = await chrome.scripting.executeScript({
      target: { tabId },
      func: () => window.__siemSignals || {},
    });
    signals = res?.result || {};
  } catch {
    // Tab may have been closed or navigated away
  }

  signals.redirectCount = redirectCounts[tabId] || 0;

  // Send to detection backend
  let data;
  try {
    const res = await fetch(`${API}/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, domain, signals }),
    });
    if (!res.ok) return;
    data = await res.json();
  } catch {
    return; // Backend unreachable — fail silently
  }

  if (!data.threat_detected) return;

  // Store in local history
  const { recentThreats = [] } = await chrome.storage.local.get("recentThreats");
  recentThreats.unshift({
    domain,
    attack_type: data.attack_type,
    severity: data.severity,
    risk_score: data.risk_score,
    reason: data.reason,
    blocked: data.blocked,
    timestamp: new Date().toISOString(),
  });
  await chrome.storage.local.set({
    recentThreats: recentThreats.slice(0, 50),
  });

  // Show browser notification
  chrome.notifications.create(`threat-${Date.now()}`, {
    type: "basic",
    iconUrl: "icons/icon48.png",
    title: `🛡️ ${data.severity} — ${formatType(data.attack_type)}`,
    message: `${domain}\n${data.reason.substring(0, 120)}`,
    priority: data.severity === "CRITICAL" ? 2 : 1,
  });

  // Block dangerous real sites, but never block local demo/development hosts.
  if (data.blocked && !isDevHost(domain)) {
    await blockDomain(domain, tabId, url);
  }
});

async function blockDomain(domain, tabId, originalUrl) {
  try {
    const existing = await chrome.declarativeNetRequest.getDynamicRules();
    const nextId = existing.length > 0
      ? Math.max(...existing.map(r => r.id)) + 1
      : 1000;

    // Add block rule (redirect to our warning page)
    await chrome.declarativeNetRequest.updateDynamicRules({
      addRules: [{
        id: nextId,
        priority: 10,
        action: {
          type: "redirect",
          redirect: {
            extensionPath: `/blocked.html?domain=${encodeURIComponent(domain)}&url=${encodeURIComponent(originalUrl)}`,
          },
        },
        condition: {
          urlFilter: `||${domain}^`,
          resourceTypes: ["main_frame"],
        },
      }],
    });

    // Redirect the current tab to the warning page
    if (tabId) {
      chrome.tabs.update(tabId, {
        url: chrome.runtime.getURL(`blocked.html?domain=${encodeURIComponent(domain)}&url=${encodeURIComponent(originalUrl)}`),
      });
    }
  } catch (e) {
    console.error("BrowserSIEM block failed:", e);
  }
}

// Message handler — popup requests unblock
chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg.type === "unblock") {
    unblockDomain(msg.domain).then(() => sendResponse({ ok: true }));
    return true;
  }

  if (msg.type === "getBlockedDomains") {
    getBlockedDomains().then((domains) => sendResponse({ ok: true, domains }));
    return true;
  }

  if (msg.type === "allowOnce") {
    allowDomain(msg.domain).then(() => sendResponse({ ok: true }));
    return true;
  }

  if (msg.type === "clearBlocks") {
    clearBlocks().then(() => sendResponse({ ok: true }));
    return true;
  }
});

async function unblockDomain(domain) {
  const rules = await chrome.declarativeNetRequest.getDynamicRules();
  const toRemove = rules
    .filter(r => r.condition?.urlFilter?.includes(domain))
    .map(r => r.id);

  if (toRemove.length > 0) {
    await chrome.declarativeNetRequest.updateDynamicRules({ removeRuleIds: toRemove });
  }
}

async function getBlockedDomains() {
  const rules = await chrome.declarativeNetRequest.getDynamicRules();
  return rules
    .map(r => r.condition?.urlFilter || "")
    .map(filter => filter.replace(/^\|\|/, "").replace(/\^$/, ""))
    .filter(Boolean);
}

async function allowDomain(domain) {
  const { allowedDomains = [] } = await chrome.storage.local.get("allowedDomains");
  await chrome.storage.local.set({
    allowedDomains: [...new Set([...allowedDomains, domain])],
  });
  await unblockDomain(domain);
}

async function clearBlocks() {
  const rules = await chrome.declarativeNetRequest.getDynamicRules();
  await chrome.declarativeNetRequest.updateDynamicRules({
    removeRuleIds: rules.map(r => r.id),
  });
  await chrome.storage.local.set({ allowedDomains: [] });
}

function sleep(ms) {
  return new Promise(r => setTimeout(r, ms));
}

function isDevHost(domain) {
  return DEV_HOSTS.has(domain) || domain.endsWith(".localhost");
}

function formatType(t) {
  const map = {
    PHISHING: "Phishing", HOMOGLYPH_PHISHING: "Homoglyph Phishing",
    MALWARE_DELIVERY: "Malware",
    CRYPTOJACKING: "Cryptojacking", CREDENTIAL_THEFT: "Credential Theft",
    DRIVE_BY_DOWNLOAD: "Drive-by Download", C2_COMMUNICATION: "C2 Comms",
    XSS_ACTIVITY: "XSS Attack", MALVERTISING: "Malvertising",
    BROWSER_EXPLOIT: "Browser Exploit", DATA_EXFILTRATION: "Data Exfiltration",
    TECH_SUPPORT_SCAM: "Support Scam", CLICKJACKING: "Clickjacking",
    SUSPICIOUS_DOMAIN: "Suspicious Domain", EXTENSION_ABUSE: "Extension Abuse",
  };
  return map[t] || t;
}
