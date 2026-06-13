const params = new URLSearchParams(location.search);
const domain = params.get("domain") || "unknown";
const originalUrl = params.get("url") || `https://${domain}`;

document.getElementById("domain").textContent = domain;

chrome.storage.local.get("recentThreats", ({ recentThreats = [] }) => {
  const match = recentThreats.find(t => t.domain === domain);
  const el = document.getElementById("reason");

  if (match) {
    const title = `${formatType(match.attack_type)} - Score ${match.risk_score}/100`;
    el.replaceChildren(makeStrong(title), document.createTextNode(match.reason));
    return;
  }

  el.replaceChildren(
    makeStrong("Detection reason"),
    document.createTextNode("Domain blocked due to malicious activity.")
  );
});

document.getElementById("safeBtn").addEventListener("click", () => {
  window.location.href = "about:blank";
});

document.getElementById("unblockBtn").addEventListener("click", () => {
  chrome.runtime.sendMessage({ type: "unblock", domain }, () => {
    alert(`${domain} has been unblocked.`);
    window.location.href = originalUrl;
  });
});

document.getElementById("proceedBtn").addEventListener("click", () => {
  if (!confirm("This site was flagged as malicious. Are you sure you want to proceed?")) return;

  chrome.runtime.sendMessage({ type: "allowOnce", domain }, () => {
    window.location.href = originalUrl;
  });
});

function makeStrong(text) {
  const strong = document.createElement("strong");
  strong.textContent = text;
  return strong;
}

function formatType(type) {
  return (type || "Threat").replace(/_/g, " ");
}
