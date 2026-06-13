(function () {
  "use strict";

  const signals = {
    hasHiddenIframe: false,
    hasMiningScript: false,
    hasObfuscatedScript: false,
    hasWasm: false,
    hasForm: false,
    formTarget: null,
    formSubmitted: false,
    autoDownload: false,
    downloadFilename: null,
    clipboardAccess: false,
    hasPasswordField: false,
    sensitiveInputCount: 0,
    hiddenInputCount: 0,
    insecurePasswordForm: false,
    externalScriptCount: 0,
    hasLargeOverlay: false,
    hasTransparentIframe: false,
    hasFullscreenPromptText: false,
    notificationPromptText: false,
    pageTextSample: "",
  };

  // Hidden iframes
  const iframes = document.querySelectorAll("iframe");
  signals.hasHiddenIframe = Array.from(iframes).some((f) => {
    const s = getComputedStyle(f);
    return (
      s.display === "none" ||
      s.visibility === "hidden" ||
      parseInt(f.width || "1") < 2 ||
      parseInt(f.height || "1") < 2 ||
      parseInt(s.width) < 2
    );
  });
  signals.hasTransparentIframe = Array.from(iframes).some((f) => {
    const s = getComputedStyle(f);
    return Number(s.opacity) < 0.15 || s.pointerEvents === "none";
  });

  // Crypto mining scripts (check script src URLs)
  const miningRe = /coinhive|cryptoloot|webminepool|xmr.?miner|crypto.?miner|coinimp/i;
  signals.hasMiningScript = Array.from(
    document.querySelectorAll("script[src]")
  ).some((s) => miningRe.test(s.src));
  signals.externalScriptCount = Array.from(document.querySelectorAll("script[src]"))
    .filter((s) => {
      try { return new URL(s.src).hostname !== location.hostname; } catch { return false; }
    }).length;

  // Obfuscated inline scripts
  // Heuristic: very long single-line scripts with hex escapes
  signals.hasObfuscatedScript = Array.from(
    document.querySelectorAll("script:not([src])")
  ).some((s) => {
    const code = s.textContent || "";
    const avgLine = code.length / Math.max(code.split("\n").length, 1);
    return avgLine > 400 && /\\x[0-9a-f]{2}|\\u[0-9a-f]{4}/i.test(code);
  });

  // WebAssembly usage
  signals.hasWasm = typeof WebAssembly !== "undefined";

  // Forms — detect external submission targets
  const forms = document.querySelectorAll("form");
  signals.hasForm = forms.length > 0;
  signals.hasPasswordField = document.querySelectorAll('input[type="password"]').length > 0;
  signals.sensitiveInputCount = document.querySelectorAll(
    'input[type="password"], input[name*="card" i], input[name*="pass" i], input[name*="ssn" i], input[name*="otp" i], input[name*="token" i], input[name*="cvv" i]'
  ).length;
  signals.hiddenInputCount = document.querySelectorAll('input[type="hidden"]').length;

  forms.forEach((form) => {
    if (form.action) {
      try {
        const actionUrl = new URL(form.action);
        const actionDomain = actionUrl.hostname;
        if (actionDomain && actionDomain !== location.hostname) {
          signals.formTarget = actionDomain;
        }
        if (signals.hasPasswordField && actionUrl.protocol !== "https:") {
          signals.insecurePasswordForm = true;
        }
      } catch {}
    }
  });

  signals.hasLargeOverlay = Array.from(document.querySelectorAll("div, section, aside"))
    .some((el) => {
      const s = getComputedStyle(el);
      const r = el.getBoundingClientRect();
      return ["fixed", "absolute"].includes(s.position) &&
        r.width > innerWidth * 0.75 &&
        r.height > innerHeight * 0.55 &&
        Number(s.zIndex || 0) > 100;
    });

  const text = (document.body?.innerText || "").replace(/\s+/g, " ").slice(0, 1200);
  signals.pageTextSample = text;
  signals.hasFullscreenPromptText = /press f11|full.?screen|do not close|security warning|virus detected|computer is infected/i.test(text);
  signals.notificationPromptText = /allow notifications|click allow|enable notifications|verify you are not a robot/i.test(text);

  // Auto-download links
  const dlLink = document.querySelector(
    'a[download], a[href$=".exe"], a[href$=".msi"], a[href$=".bat"], a[href$=".ps1"]'
  );
  if (dlLink) {
    signals.autoDownload = true;
    signals.downloadFilename = (dlLink.href || "").split("/").pop().split("?")[0];
  }

  // Monitor form submissions in real time
  document.addEventListener(
    "submit",
    (e) => {
      signals.formSubmitted = true;
      const form = e.target;
      if (form?.action) {
        try {
          signals.formTarget = new URL(form.action).hostname;
        } catch {}
      }
      window.__siemSignals = { ...signals };
    },
    { capture: true }
  );

  // Monitor clipboard access
  const origExecCommand = document.execCommand;
  document.execCommand = function (cmd, ...args) {
    if (cmd === "copy" || cmd === "cut") {
      signals.clipboardAccess = true;
      window.__siemSignals = { ...signals };
    }
    return origExecCommand.call(this, cmd, ...args);
  };

  window.__siemSignals = signals;
})();
