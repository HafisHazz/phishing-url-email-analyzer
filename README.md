# Phishing URL & Email Spoofing Threat Analyzer

A **Cybersecurity SOC & Threat Triage** web application built with **Python FastAPI** that scores suspicious URLs and raw emails for spoofing, authentication failures (`SPF`/`DKIM`/`DMARC`), IDN punycode homoglyphs, risky attachments, and social-engineering lures.

## Capabilities
- **URL Threat Inspector (`app/url_analyzer.py`):** Flags IP-literal URLs, `@` credential obfuscation, `xn--` punycode domains, deep subdomain nesting, high-abuse TLDs, and credential-lure keywords.
- **Email Header & Body Analyzer (`app/email_analyzer.py`):** Detects `From` vs `Reply-To`/`Return-Path` domain spoofing, `SPF/DKIM/DMARC` failures, dangerous attachments (`.exe`, `.xlsm`, `.iso`), and embedded malicious URLs.

## Quick Start

```bash
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
pytest -v
```
