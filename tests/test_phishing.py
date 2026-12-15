"""Automated tests for Phishing URL & Email Spoofing Analyzer."""

from fastapi.testclient import TestClient

from app.main import create_app


def test_url_and_email_threat_scoring() -> None:
    app = create_app()
    with TestClient(app) as client:
        safe = client.post("/api/analyze-url", json={"url": "https://github.com/HafisHazz"})
        assert safe.status_code == 200
        assert safe.json()["verdict"] == "Low Risk"

        phish = client.post(
            "/api/analyze-url",
            json={"url": "http://198.51.100.22/microsoft-login-verify.xyz"},
        )
        assert phish.status_code == 200
        assert phish.json()["verdict"] == "Malicious"
        assert phish.json()["risk_score"] >= 60

        raw_email = (
            "From: IT Helpdesk <support@enterprise.com>\n"
            "Reply-To: harvest@evil-verify.xyz\n"
            "Authentication-Results: spf=fail dkim=fail dmarc=fail\n"
            "Subject: Urgent account suspended\n\n"
            "Verify now at http://xn--logn-9pa.xyz/secure-login or open invoice.xlsm"
        )
        em = client.post("/api/analyze-email", json={"raw_email": raw_email})
        assert em.status_code == 200
        em_data = em.json()
        assert em_data["verdict"] == "Malicious"
        assert em_data["from_domain"] == "enterprise.com"
        assert em_data["reply_to_domain"] == "evil-verify.xyz"
