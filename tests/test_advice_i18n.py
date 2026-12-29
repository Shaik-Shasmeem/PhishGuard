import re

import pytest
from fastapi.testclient import TestClient

from app import advice_i18n as i18n
from app.main import app
from app.pipeline import analyze

TELUGU = re.compile(r"[ఀ-౿]")
DEVANAGARI = re.compile(r"[ऀ-ॿ]")

PHISH_EMAIL = """From: "PayPal Support" <service@paypa1-alerts.top>
Reply-To: help.desk.99@gmail.com
Subject: Your account is limited
Content-Type: text/html

<p>Please <a href="http://paypa1-alerts.top/verify/login">www.paypal.com/myaccount</a> to restore access.</p>
"""
SAMPLES = [
    "https://g00gle.com/login", "http://192.168.44.12/login/update.php", PHISH_EMAIL, "https://www.flipkart.com/account/orders",
    "Your SBI account is blocked. Share the OTP sent to your mobile to reactivate immediately.",
    "Dear SBI customer, your YONO account will be blocked today. Update KYC at http://sbi-kyc-update.xyz/login and share the OTP.",
    "Hey, running 10 mins late. See you at the cafe.",
]


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("PHISHGUARD_DB", str(tmp_path / "t.db"))
    with TestClient(app) as c:
        yield c


def test_every_id_has_all_three_languages():
    wanted = set(i18n.TIP_IDS) | set(i18n.VERDICT_IDS) | {"what_to_do", "download_report"}
    assert wanted <= set(i18n.MESSAGES)
    for mid, m in i18n.MESSAGES.items():
        assert set(m) == {"en", "te", "hi"}, mid
        assert all(m[l].strip() for l in m), mid
        assert TELUGU.search(m["te"]), f"{mid}: Telugu text has no Telugu script"
        assert DEVANAGARI.search(m["hi"]), f"{mid}: Hindi text has no Devanagari"
        assert not TELUGU.search(m["en"]) and not DEVANAGARI.search(m["en"])


def test_protected_terms_kept_as_is():
    for lang in ("en", "te", "hi"):
        r = i18n.MESSAGES["report"][lang]
        assert "1930" in r and "cybercrime.gov.in" in r
        assert all(t in i18n.MESSAGES["share_secrets"][lang] for t in ("OTP", "PIN", "CVV"))


def test_every_emitted_advice_id_is_translated_and_english_matches():
    for text in SAMPLES:
        r = analyze(text)
        assert r.advice_ids and len(r.advice_ids) == len(r.advice)
        assert set(r.advice_ids) <= set(i18n.TIP_IDS), r.advice_ids
        assert r.advice == [i18n.MESSAGES[i]["en"] for i in r.advice_ids]
        assert ("report" in r.advice_ids) == (r.verdict != "safe")


def test_i18n_endpoint(client):
    j = client.get("/advice/i18n").json()
    assert j["default"] == "en" and set(j["languages"]) == {"en", "te", "hi"}
    assert j["messages"] == i18n.MESSAGES


def test_report_data_and_page(client):
    r = client.post("/analyze", json={"input": "https://g00gle.com/login"}).json()
    assert isinstance(r["history_id"], int)
    e = client.get(f"/history/{r['history_id']}").json()           # data the report page renders
    assert e["created_at"] and e["result"]["advice_ids"] == r["advice_ids"]
    assert e["result"]["findings"] and e["result"]["highlighted_text"]
    for f in ("report.html", "report.js", "report.css"):
        assert client.get(f"/dashboard/{f}").status_code == 200
    assert "PhishGuard analysis report" in client.get("/dashboard/report.html").text
    assert "no data left this device" in client.get("/dashboard/report.js").text
    assert "@media print" in client.get("/dashboard/report.css").text
    assert client.get("/history/9999").status_code == 404
