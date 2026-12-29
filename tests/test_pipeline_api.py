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


def test_forced_email_on_bare_url_still_flagged():
    r = analyze("http://paypa1-secure-login.top/verify/account", "email")
    assert r.verdict == "malicious"
    assert r.input_type == "url"  # fell back to auto-detection


def test_forced_type_fallbacks():
    assert analyze("Your SBI KYC expires today http://sbi-kyc.xyz", "url").input_type == "sms"
    assert analyze(PHISH_EMAIL, "sms").input_type == "email"
    assert analyze("hello there", "email").input_type == "sms"
    # a correctly forced type is honoured
    assert analyze(GOOD_EMAIL, "email").input_type == "email"


def test_forced_email_without_headers_still_checks_every_url():
    r = analyze("Please verify now at http://192.168.1.5/login or https://paypa1-secure-login.top/x", "email")
    assert r.verdict != "safe" and {f.layer for f in r.findings} >= {"url"}


def test_clear_history_requires_confirm(client):
    for _ in range(3):
        client.post("/analyze", json={"input": "http://paypa1-secure-login.top/verify"})
    assert client.get("/stats").json()["total_analyses"] == 3

    for url in ("/history", "/history?confirm=clear", "/history?confirm=yes", "/history?confirm="):
        r = client.delete(url)
        assert r.status_code == 400 and "confirm=CLEAR" in r.json()["detail"]
    assert client.get("/stats").json()["total_analyses"] == 3   # nothing deleted

    r = client.delete("/history?confirm=CLEAR")
    assert r.status_code == 200 and r.json() == {"deleted": 3}
    assert client.get("/history").json() == []
    s = client.get("/stats").json()
    assert s["total_analyses"] == 0 and s["by_verdict"] == {"safe": 0, "suspicious": 0, "malicious": 0}
    assert client.delete("/history?confirm=CLEAR").json() == {"deleted": 0}


def test_advice_for_each_verdict(client):
    mal = client.post("/analyze", json={"input": "https://g00gle.com/login"}).json()
    assert mal["verdict"] == "malicious" and 2 <= len(mal["advice"]) <= 4
    assert any("cybercrime.gov.in" in t and "1930" in t for t in mal["advice"])
    assert any("Don't click" in t for t in mal["advice"])

    phish = analyze(PHISH_EMAIL)
    assert any("sender" in t.lower() for t in phish.advice) and any("1930" in t for t in phish.advice)

    safe = client.post("/analyze", json={"input": "https://www.flipkart.com/account/orders"}).json()
    assert safe["verdict"] == "safe" and 2 <= len(safe["advice"]) <= 4
    assert any("no tool is perfect" in t.lower() for t in safe["advice"])
    assert not any("1930" in t for t in safe["advice"])


def test_advice_survives_history_roundtrip(client):
    client.post("/analyze", json={"input": "https://g00gle.com/login"})
    entry = client.get("/history/1").json()
    assert entry["result"]["advice"] and entry["result"]["findings"][0]["compare_to"]


FLIPKART_EMAIL = """From: "Flipkart" <noreply@flipkart.com>
To: you@example.com
Subject: Your Flipkart order has shipped
Content-Type: text/plain

Hi, your Flipkart order #OD123456 has shipped and arrives on Friday.
Track it at https://www.flipkart.com/account/orders
"""


def test_own_brand_mention_not_flagged_when_sender_is_that_brand():
    r = analyze(FLIPKART_EMAIL)
    assert r.verdict == "safe" and r.risk_score == 0, [(f.indicator, f.weight) for f in r.findings]
    assert not any(f.indicator == "brand_impersonation" for f in r.findings)


def test_brand_mention_still_flagged_for_other_senders():
    # lookalike sender domain: the brand word is evidence, not noise
    fake = FLIPKART_EMAIL.replace("noreply@flipkart.com", "noreply@flipkart.com.secure-login.top")
    assert any(f.indicator == "brand_impersonation" for f in analyze(fake).findings)
    # a different brand's name from flipkart.com is still flagged
    other = FLIPKART_EMAIL.replace("Your Flipkart order has shipped", "Your Amazon order has shipped").replace("Flipkart order", "Amazon order")
    assert any(f.indicator == "brand_impersonation" for f in analyze(other).findings)
    # an SMS has no sender domain, so nothing is dropped
    assert any(f.indicator == "brand_impersonation" for f in analyze("Your Flipkart order has shipped", "sms").findings)
