"""Heuristic + feature-based URL phishing & brand-spoofing analyzer."""

from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

RISKY_TLDS = {".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".zip", ".mov", ".click", ".gq"}
LURE_KEYWORDS = (
    "login", "verify", "update-account", "secure", "banking", "wallet", "suspend",
    "reset-password", "confirm", "invoice", "mfa", "microsoft", "paypal", "emirates",
)


def analyze_url(raw_url: str) -> dict[str, object]:
    """Extract structural/lexical URL risk signals and compute a 0-100 phishing score."""
    candidate = raw_url.strip()
    if "://" not in candidate:
        candidate = "http://" + candidate
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower()

    score = 0
    signals: list[str] = []

    if parsed.scheme != "https":
        score += 12
        signals.append("Non-HTTPS transport scheme")

    if "@" in parsed.netloc:
        score += 30
        signals.append("Embedded '@' credential-obfuscation trick in authority")

    try:
        ipaddress.ip_address(host)
        score += 32
        signals.append("Raw IP literal used instead of registered domain")
    except ValueError:
        pass

    if "xn--" in host:
        score += 28
        signals.append("Punycode (xn--) domain — potential IDN homoglyph spoofing")

    dot_count = host.count(".")
    if dot_count >= 3:
        score += 16
        signals.append(f"Deep subdomain nesting ({dot_count + 1} labels)")

    if any(host.endswith(tld) for tld in RISKY_TLDS):
        score += 20
        signals.append("High-abuse top-level domain (TLD)")

    full_lower = candidate.lower()
    matched_lures = [kw for kw in LURE_KEYWORDS if kw in full_lower]
    if len(matched_lures) >= 2:
        score += 24
        signals.append(f"Multiple credential-lure keywords detected: {', '.join(matched_lures[:4])}")
    elif len(matched_lures) == 1:
        score += 10
        signals.append(f"Sensitive keyword present: {matched_lures[0]}")

    if len(candidate) > 95 or candidate.count("-") >= 4:
        score += 10
        signals.append("Abnormally long URL or excessive hyphenation")

    bounded = min(100, score)
    verdict = "Malicious" if bounded >= 60 else "Suspicious" if bounded >= 30 else "Low Risk"
    return {
        "url": raw_url,
        "host": host,
        "risk_score": bounded,
        "verdict": verdict,
        "signals": signals or ["No structural phishing indicators detected"],
    }
