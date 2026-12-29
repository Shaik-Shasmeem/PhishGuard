import pytest
from fastapi.testclient import TestClient

from app.main import app
from app.pipeline import analyze, detect_type

PHISH_EMAIL = """From: "PayPal Support" <service@paypa1-alerts.top>
Reply-To: help.desk.99@gmail.com
Subject: Your account is limited
Content-Type: text/html

<p>Please <a href="http://paypa1-alerts.top/verify/login">www.paypal.com/myaccount</a> to restore access.</p>
"""

GOOD_EMAIL = """From: "Flipkart" <noreply@flipkart.com>
Subject: Your order has shipped
Content-Type: text/plain

Track it at https://www.flipkart.com/account/orders
"""


def test_detect_type():
    assert detect_type("https://example.com/a") == "url"
    assert detect_type("paypa1.com") == "url"
    assert detect_type(PHISH_EMAIL) == "email"
    assert detect_type("Your SBI KYC expires today, update at http://sbi-kyc.xyz") == "sms"


def test_phishing_email_flagged_with_reasons():
    r = analyze(PHISH_EMAIL)
    ind = {f.indicator for f in r.findings}
    assert r.input_type == "email" and r.verdict == "malicious"
    assert {"display_name_brand_mismatch", "reply_to_mismatch", "link_text_mismatch"} <= ind
    assert "<mark" in r.highlighted_text


def test_legit_email_is_safe():
    r = analyze(GOOD_EMAIL)
    assert r.verdict == "safe", [(f.indicator, f.weight) for f in r.findings]


def test_thresholds_configurable(monkeypatch):
    monkeypatch.setenv("PHISHGUARD_SUSPICIOUS", "5")
    assert analyze("http://example.com/").verdict == "suspicious"


def test_highlight_escapes_html():
    r = analyze("<script>alert(1)</script> http://192.168.1.1/login")
    assert "<script>" not in r.highlighted_text


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("PHISHGUARD_DB", str(tmp_path / "t.db"))
    with TestClient(app) as c:
        yield c


def test_api_roundtrip(client):
    r = client.post("/analyze", json={"input": "http://paypa1-secure-login.xyz/verify"})
    assert r.status_code == 200 and r.json()["verdict"] == "malicious"
    client.post("/analyze", json={"input": "https://www.google.com/", "input_type": "url"})
    hist = client.get("/history").json()
    assert [h["verdict"] for h in hist] == ["safe", "malicious"]
    assert client.get(f"/history/{hist[0]['id']}").json()["result"]["input_type"] == "url"
    s = client.get("/stats").json()
    assert s["total_analyses"] == 2 and s["by_verdict"]["malicious"] == 1
    assert sum(b["count"] for b in s["risk_distribution"]) == 2


def test_api_rejects_blank(client):
    assert client.post("/analyze", json={"input": "   "}).status_code == 422
    assert client.post("/analyze", json={"input": "x", "input_type": "fax"}).status_code == 422


def test_dashboard_served(client):
    c = client
    r = c.get("/dashboard/")
    assert r.status_code == 200 and "PhishGuard" in r.text
    assert c.get("/dashboard/script.js").status_code == 200
    assert c.get("/dashboard/style.css").status_code == 200
    assert c.get("/stats").status_code == 200  # API routes unaffected by the mount
