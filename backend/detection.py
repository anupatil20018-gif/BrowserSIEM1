import re
from dataclasses import dataclass, field
from typing import List, Optional
import tldextract


# Base risk scores per attack type
SCORES = {
    "PHISHING": 72,
    "HOMOGLYPH_PHISHING": 82,
    "MALWARE_DELIVERY": 75,
    "CRYPTOJACKING": 65,
    "CREDENTIAL_THEFT": 70,
    "DRIVE_BY_DOWNLOAD": 80,
    "C2_COMMUNICATION": 78,
    "XSS_ACTIVITY": 60,
    "MALVERTISING": 62,
    "BROWSER_EXPLOIT": 84,
    "DATA_EXFILTRATION": 76,
    "TECH_SUPPORT_SCAM": 68,
    "CLICKJACKING": 58,
    "SUSPICIOUS_DOMAIN": 52,
    "EXTENSION_ABUSE": 66,
}

EXECUTABLE_EXTS = {".exe", ".msi", ".bat", ".cmd", ".ps1", ".vbs", ".scr", ".jar", ".sh"}

KNOWN_BRANDS = {
    "paypal": "paypal.com", "google": "google.com", "microsoft": "microsoft.com",
    "apple": "apple.com", "amazon": "amazon.com", "facebook": "facebook.com",
    "netflix": "netflix.com", "chase": "chase.com", "wellsfargo": "wellsfargo.com",
    "bankofamerica": "bankofamerica.com", "instagram": "instagram.com",
}

FREE_ABUSED_TLDS = {".tk", ".cf", ".ga", ".gq", ".ml"}

MINING_RE = re.compile(r"coinhive|cryptoloot|webminepool|xmr.?miner|crypto.?miner|coinimp|deepminer", re.I)
TYPOSQUAT_RE = re.compile(r"paypa[l1]|g[o0]{2}gle|microso[f]+t|app[l1]e|amaz[o0]n|faceb[o0]{2}k|netf[l1]ix")
C2_RE = re.compile(r"/beacon|/c2/|/gate\.php|/panel/|/check-in|/heartbeat")
XSS_RE = re.compile(r"<script|javascript:|onerror\s*=|eval\(|alert\(|document\.cookie|onload\s*=", re.I)
FAKE_UPDATE_RE = re.compile(r"update-chrome|update-flash|browser-update|flash-player-update|fake-update", re.I)
EXPLOIT_RE = re.compile(r"cve-\d{4}-\d{4,7}|/exploit|/payload|/shell|/cmd\.php|rce=|union\s+select|base64_decode|/wp-admin/admin-ajax\.php", re.I)
SCAM_RE = re.compile(r"virus detected|call support|microsoft support|windows defender alert|security warning|your computer is infected|toll.?free", re.I)
EXTENSION_RE = re.compile(r"install extension|add to chrome|browser extension required|enable notifications|allow notifications", re.I)
LOGIN_KEYWORDS = {"login", "signin", "sign-in", "password", "verify", "secure-account", "credentials"}


@dataclass
class ThreatResult:
    detected: bool
    attack_type: str = ""
    severity: str = "SAFE"
    risk_score: int = 0
    confidence: float = 0.0
    reason: str = ""
    indicators: List[str] = field(default_factory=list)
    blocked: bool = False


def _severity(score: int) -> str:
    if score >= 81: return "CRITICAL"
    if score >= 61: return "HIGH"
    if score >= 41: return "MEDIUM"
    if score >= 21: return "LOW"
    return "SAFE"


def _result(attack_type: str, indicators: List[str], confidence: float, bonus: int = 0) -> Optional[ThreatResult]:
    if not indicators or confidence < 0.3:
        return None
    score = min(100, SCORES[attack_type] + bonus)
    sev = _severity(score)
    return ThreatResult(
        detected=True,
        attack_type=attack_type,
        severity=sev,
        risk_score=score,
        confidence=round(confidence, 2),
        reason=f"{'; '.join(indicators)}",
        indicators=indicators,
        blocked=score >= 80,
    )


WHITELIST = {
    "google.com", "googleapis.com", "gstatic.com",
    "microsoft.com", "windows.com", "live.com", "azure.com",
    "apple.com", "icloud.com", "amazon.com", "amazonaws.com",
    "paypal.com", "facebook.com", "meta.com", "instagram.com",
    "netflix.com", "twitter.com", "x.com", "linkedin.com",
    "cloudflare.com", "fastly.net", "akamai.net",
}


class ThreatDetector:

    def analyze(self, url: str, domain: str, signals: dict) -> ThreatResult:
        url_l = url.lower()
        domain_l = domain.lower()

        # Skip known-good domains entirely
        if domain_l in WHITELIST or any(domain_l.endswith(f".{w}") for w in WHITELIST):
            return ThreatResult(detected=False)

        extracted = tldextract.extract(domain)

        checks = [
            self._suspicious_domain(domain_l, extracted),
            self._homoglyph(domain_l),
            self._phishing(url_l, domain_l, extracted, signals),
            self._malware(signals),
            self._credential_theft(domain_l, signals),
            self._data_exfiltration(domain_l, signals),
            self._cryptojacking(url_l, signals),
            self._drive_by(signals),
            self._c2(url_l, signals),
            self._xss(url_l),
            self._malvertising(url_l, signals),
            self._browser_exploit(url_l, signals),
            self._tech_support_scam(url_l, signals),
            self._clickjacking(signals),
            self._extension_abuse(url_l, signals),
        ]

        matches = [r for r in checks if r is not None]
        if not matches:
            return ThreatResult(detected=False)

        best = max(matches, key=lambda r: r.risk_score * r.confidence)
        return best

    def _suspicious_domain(self, domain, extracted) -> Optional[ThreatResult]:
        indicators, confidence = [], 0.0
        label = extracted.domain or domain.split(".")[0]

        if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", domain):
            indicators.append("Raw IP address used instead of a domain name")
            confidence += 0.45

        digit_ratio = sum(ch.isdigit() for ch in label) / max(len(label), 1)
        if len(label) > 18 and digit_ratio > 0.25:
            indicators.append("Domain has a high number of digits")
            confidence += 0.25

        if label.count("-") >= 3:
            indicators.append("Domain contains many hyphens, common in throwaway phishing hosts")
            confidence += 0.25

        if len(label) >= 24 and len(set(label)) / len(label) > 0.72:
            indicators.append("Domain appears randomly generated")
            confidence += 0.35

        tld = f".{extracted.suffix}"
        if tld in FREE_ABUSED_TLDS:
            indicators.append(f"Free/abused TLD: {tld}")
            confidence += 0.2

        return _result("SUSPICIOUS_DOMAIN", indicators, min(confidence, 1.0), int(confidence * 12))

    def _homoglyph(self, domain) -> Optional[ThreatResult]:
        indicators, confidence = [], 0.0

        if "xn--" in domain:
            indicators.append("Punycode domain can hide lookalike characters")
            confidence += 0.65

        if any(ord(ch) > 127 for ch in domain):
            indicators.append("Unicode characters in domain can impersonate trusted brands")
            confidence += 0.55

        compact = domain.replace("-", "")
        for brand in KNOWN_BRANDS:
            if brand not in compact:
                swapped = compact.translate(str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s"}))
                if brand in swapped:
                    indicators.append(f"Lookalike brand spelling: {brand}")
                    confidence += 0.35
                    break

        return _result("HOMOGLYPH_PHISHING", indicators, min(confidence, 1.0), int(confidence * 18))

    def _phishing(self, url, domain, extracted, signals) -> Optional[ThreatResult]:
        indicators, confidence = [], 0.0

        if TYPOSQUAT_RE.search(domain):
            indicators.append("Typosquatting pattern detected in domain")
            confidence += 0.4

        for brand, legit in KNOWN_BRANDS.items():
            if brand in domain and legit not in domain:
                indicators.append(f"Brand impersonation: {brand}")
                confidence += 0.45
                break

        tld = f".{extracted.suffix}"
        if tld in FREE_ABUSED_TLDS:
            indicators.append(f"Free/abused TLD: {tld}")
            confidence += 0.2

        if signals.get("formTarget") and signals.get("formTarget") != domain:
            indicators.append(f"Form submitting credentials to external domain: {signals['formTarget']}")
            confidence += 0.5

        if any(kw in url for kw in LOGIN_KEYWORDS) and signals.get("hasForm"):
            indicators.append("Login form on suspicious URL")
            confidence += 0.25

        return _result("PHISHING", indicators, min(confidence, 1.0), int(min(confidence, 1.0) * 20))

    def _malware(self, signals) -> Optional[ThreatResult]:
        indicators, confidence = [], 0.0

        fname = signals.get("downloadFilename", "")
        if fname and any(fname.lower().endswith(ext) for ext in EXECUTABLE_EXTS):
            indicators.append(f"Executable file download: {fname}")
            confidence += 0.75

        if signals.get("redirectCount", 0) > 5:
            indicators.append(f"Long redirect chain: {signals['redirectCount']} hops")
            confidence += 0.3

        return _result("MALWARE_DELIVERY", indicators, min(confidence, 1.0))

    def _credential_theft(self, domain, signals) -> Optional[ThreatResult]:
        indicators, confidence = [], 0.0

        target = signals.get("formTarget")
        if target and target != domain and signals.get("formSubmitted"):
            indicators.append(f"Credentials posted to external domain: {target}")
            confidence += 0.7

        if signals.get("clipboardAccess") and signals.get("formSubmitted"):
            indicators.append("Clipboard accessed during form submission")
            confidence += 0.3

        return _result("CREDENTIAL_THEFT", indicators, min(confidence, 1.0))

    def _data_exfiltration(self, domain, signals) -> Optional[ThreatResult]:
        indicators, confidence = [], 0.0
        target = signals.get("formTarget")

        if target and target != domain and signals.get("sensitiveInputCount", 0) >= 2:
            indicators.append(f"Sensitive form fields submit to external domain: {target}")
            confidence += 0.55

        if signals.get("hiddenInputCount", 0) >= 8 and signals.get("hasPasswordField"):
            indicators.append("Large hidden form payload near credential fields")
            confidence += 0.35

        if signals.get("insecurePasswordForm"):
            indicators.append("Password form submits over an insecure or mismatched endpoint")
            confidence += 0.35

        return _result("DATA_EXFILTRATION", indicators, min(confidence, 1.0), int(confidence * 10))

    def _cryptojacking(self, url, signals) -> Optional[ThreatResult]:
        indicators, confidence = [], 0.0

        if signals.get("hasMiningScript"):
            indicators.append("Crypto mining script detected on page")
            confidence += 0.75

        if MINING_RE.search(url):
            indicators.append("Mining script URL pattern detected")
            confidence += 0.55

        if signals.get("hasWasm") and signals.get("hasObfuscatedScript"):
            indicators.append("WASM + obfuscated script (mining fingerprint)")
            confidence += 0.3

        cpu = signals.get("cpuUsage", 0)
        if cpu > 80:
            indicators.append(f"High CPU: {cpu}%")
            confidence += 0.25

        return _result("CRYPTOJACKING", indicators, min(confidence, 1.0))

    def _drive_by(self, signals) -> Optional[ThreatResult]:
        indicators, confidence = [], 0.0

        if signals.get("autoDownload"):
            fname = signals.get("downloadFilename", "")
            if fname and any(fname.lower().endswith(e) for e in EXECUTABLE_EXTS):
                indicators.append(f"Auto-download of executable: {fname}")
                confidence += 0.75
            else:
                indicators.append("Unsolicited automatic download triggered")
                confidence += 0.4

        if signals.get("hasHiddenIframe") and signals.get("autoDownload"):
            indicators.append("Hidden iframe triggered the download")
            confidence += 0.35

        return _result("DRIVE_BY_DOWNLOAD", indicators, min(confidence, 1.0))

    def _c2(self, url, signals) -> Optional[ThreatResult]:
        indicators, confidence = [], 0.0

        if C2_RE.search(url):
            indicators.append("C2 beaconing URL pattern detected")
            confidence += 0.55

        if signals.get("hasHiddenIframe") and signals.get("hasObfuscatedScript"):
            indicators.append("Hidden iframe + obfuscated script (C2 staging)")
            confidence += 0.45

        return _result("C2_COMMUNICATION", indicators, min(confidence, 1.0))

    def _xss(self, url) -> Optional[ThreatResult]:
        indicators, confidence = [], 0.0

        if XSS_RE.search(url):
            indicators.append("XSS payload detected in URL")
            confidence += 0.65

        return _result("XSS_ACTIVITY", indicators, min(confidence, 1.0))

    def _malvertising(self, url, signals) -> Optional[ThreatResult]:
        indicators, confidence = [], 0.0

        if FAKE_UPDATE_RE.search(url):
            indicators.append("Fake software update page")
            confidence += 0.65

        if signals.get("redirectCount", 0) > 4 and signals.get("autoDownload"):
            indicators.append("Ad redirect chain leading to download")
            confidence += 0.5

        return _result("MALVERTISING", indicators, min(confidence, 1.0))

    def _browser_exploit(self, url, signals) -> Optional[ThreatResult]:
        indicators, confidence = [], 0.0

        if EXPLOIT_RE.search(url):
            indicators.append("Exploit or payload pattern detected in URL")
            confidence += 0.65

        if signals.get("hasObfuscatedScript") and signals.get("hasWasm") and signals.get("hasHiddenIframe"):
            indicators.append("Obfuscated script, WebAssembly, and hidden iframe combined")
            confidence += 0.45

        if signals.get("externalScriptCount", 0) > 18:
            indicators.append(f"Unusually many external scripts: {signals['externalScriptCount']}")
            confidence += 0.2

        return _result("BROWSER_EXPLOIT", indicators, min(confidence, 1.0), int(confidence * 12))

    def _tech_support_scam(self, url, signals) -> Optional[ThreatResult]:
        indicators, confidence = [], 0.0
        text = f"{url} {signals.get('pageTextSample', '')}".lower()

        if SCAM_RE.search(text):
            indicators.append("Tech-support scam language detected")
            confidence += 0.55

        if signals.get("hasFullscreenPromptText"):
            indicators.append("Page pressures user with fullscreen/security warning language")
            confidence += 0.3

        return _result("TECH_SUPPORT_SCAM", indicators, min(confidence, 1.0))

    def _clickjacking(self, signals) -> Optional[ThreatResult]:
        indicators, confidence = [], 0.0

        if signals.get("hasLargeOverlay") and signals.get("hasHiddenIframe"):
            indicators.append("Large overlay combined with hidden iframe")
            confidence += 0.45

        if signals.get("hasTransparentIframe"):
            indicators.append("Transparent iframe may be used for clickjacking")
            confidence += 0.45

        return _result("CLICKJACKING", indicators, min(confidence, 1.0))

    def _extension_abuse(self, url, signals) -> Optional[ThreatResult]:
        indicators, confidence = [], 0.0
        text = f"{url} {signals.get('pageTextSample', '')}".lower()

        if EXTENSION_RE.search(text):
            indicators.append("Page pushes risky browser permission or extension action")
            confidence += 0.45

        if signals.get("notificationPromptText"):
            indicators.append("Page uses notification-permission pressure language")
            confidence += 0.25

        return _result("EXTENSION_ABUSE", indicators, min(confidence, 1.0))
