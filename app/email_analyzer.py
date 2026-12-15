"""Email header authentication (SPF/DKIM/DMARC), spoofing, and lure analyzer."""

from __future__ import annotations

import re

from app.url_analyzer import analyze_url

EMAIL_ADDR_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
URL_EXTRACT_RE = re.compile(r"https?://[^\s<>\"']+")
DANGEROUS_EXT_RE = re.compile(r"\b\S+\.(exe|scr|js|vbs|bat|ps1|iso|xlsm|docm)\b", re.I)
URGENCY_TERMS = ("urgent", "immediately", "suspended", "wire transfer", "verify now", "24 hours", "locked")


def extract_domain(header_value: str) -> str:
    match = EMAIL_ADDR_RE.search(header_value)
    return match.group(1).lower() if match else ""


def analyze_email(raw_email: str) -> dict[str, object]:
    """Analyze raw email headers and body for spoofing, auth failures, and embedded phishing URLs."""
    headers: dict[str, str] = {}
    parts = re.split(r"\r?\n\r?\n", raw_email.strip(), maxsplit=1)
    header_block = parts[0]
    body = parts[1] if len(parts) > 1 else ""

    for line in header_block.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()

    score = 0
    findings: list[str] = []

    from_dom = extract_domain(headers.get("from", ""))
    reply_dom = extract_domain(headers.get("reply-to", ""))
    return_dom = extract_domain(headers.get("return-path", ""))

    if from_dom and reply_dom and from_dom != reply_dom:
        score += 26
        findings.append(f"From domain ({from_dom}) mismatches Reply-To domain ({reply_dom})")
    if from_dom and return_dom and from_dom != return_dom:
        score += 18
        findings.append(f"From domain ({from_dom}) mismatches Return-Path ({return_dom})")

    auth_results = headers.get("authentication-results", "").lower()
    for proto in ("spf=fail", "spf=softfail", "dkim=fail", "dmarc=fail"):
        if proto in auth_results:
            score += 22
            findings.append(f"Authentication failure detected: {proto.upper()}")

    combined_text = (headers.get("subject", "") + "\n" + body).lower()
    urgency_hits = [t for t in URGENCY_TERMS if t in combined_text]
    if urgency_hits:
        score += min(20, 8 * len(urgency_hits))
        findings.append(f"Social-engineering urgency cues: {', '.join(urgency_hits)}")

    risky_attachments = DANGEROUS_EXT_RE.findall(raw_email)
    if risky_attachments:
        score += 28
        findings.append(f"High-risk attachment extension detected: {', '.join(set(risky_attachments))}")

    embedded_urls = [analyze_url(u) for u in URL_EXTRACT_RE.findall(body)[:5]]
    for u_res in embedded_urls:
        if int(u_res["risk_score"]) >= 50:
            score += 25
            findings.append(f"Malicious/suspicious embedded link: {u_res['url']} (score={u_res['risk_score']})")

    bounded = min(100, score)
    verdict = "Malicious" if bounded >= 60 else "Suspicious" if bounded >= 30 else "Low Risk"
    return {
        "from_domain": from_dom or None,
        "reply_to_domain": reply_dom or None,
        "risk_score": bounded,
        "verdict": verdict,
        "findings": findings or ["No spoofing or phishing indicators detected"],
        "embedded_urls": embedded_urls,
    }
