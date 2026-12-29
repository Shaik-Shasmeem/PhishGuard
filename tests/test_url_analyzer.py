import pytest

from app.scoring import Thresholds, score_findings
from app.url_analyzer import analyze_url, extract_urls

TH = Thresholds()


def indicators(url):
    return {f.indicator for f in analyze_url(url)}


def verdict(url):
    return score_findings(analyze_url(url), url, "url", TH).verdict


# ---------------------------------------------------------------- extraction
def test_extract_urls_from_free_text():
    text = "Dear user, click https://sbi-kyc.xyz/login. Or visit www.paytm-offer.top/win, bit.ly/3abc, mail me at help@sbi.co.in!"
    urls = extract_urls(text)
    assert "https://sbi-kyc.xyz/login" in urls
    assert "www.paytm-offer.top/win" in urls
    assert "bit.ly/3abc" in urls
    assert not any("help@" in u or u == "sbi.co.in" for u in urls)  # email address is not a URL


def test_extract_urls_none():
    assert extract_urls("Your OTP is 482913. Do not share it.") == []


# ---------------------------------------------------------------- individual checks
@pytest.mark.parametrize("url,expected", [
    ("http://192.168.4.10/secure/login.php", "ip_address_host"),
    ("http://3232235777/verify", "ip_address_host"),
    ("http://www.google.com@evil-site.top/login", "at_symbol_in_url"),
    ("https://a.b.c.d.secure.example-pay.com/x", "too_many_subdomains"),
    ("http://bit.ly/3xYz12", "url_shortener"),
    ("https://free-gift.xyz/claim", "suspicious_tld"),
    ("http://example.com/a", "insecure_http"),
    ("https://example.com/login-verify/account-update", "misleading_path"),
    ("https://example.com/redirect?url=http://evil.top/steal", "embedded_redirect"),
    ("https://example.com/" + "a" * 130, "long_url"),
    ("https://paypa1.com/signin", "lookalike_brand_substitution"),
    ("https://paypall.com/signin", "lookalike_brand_typo"),
    ("https://hdfcbank.com.account-check.xyz/", "brand_in_subdomain"),
    ("https://sbi-secure-kyc.in/update", "brand_on_unofficial_domain"),
    ("https://amaz0n.in/deal", "lookalike_brand_substitution"),
    ("https://flipkart-sale.online/", "brand_on_unofficial_domain"),
    ("https://xn--pypal-4ve.com/", "idn_homoglyph"),       # decodes to Cyrillic 'a'
    ("https://xn--bcher-kva.example.com/", "punycode_domain"),  # genuine IDN (bücher): weak flag only
    ("https://раypal.com/", "idn_homoglyph"),   # Cyrillic p + a
    ("https://example.com:8081/login", "unusual_port"),
])
def test_indicator_detected(url, expected):
    found = analyze_url(url)
    assert expected in {f.indicator for f in found}, [f.indicator for f in found]
    hit = next(f for f in found if f.indicator == expected)
    assert hit.evidence and 0 < hit.weight <= 100
    assert hit.layer == "url"


# ---------------------------------------------------------------- clearly malicious
@pytest.mark.parametrize("url", [
    "http://paypa1-secure-login.xyz/verify/account",
    "http://192.168.0.5/hdfcbank/netbanking/login",
    "http://www.sbi.co.in@secure-kyc-update.top/login",
    "https://icici-bank.account-verify.tk/otp",
    "http://hdfcbank.com.kyc-update.cyou/login-verify",
    "https://раypal.com/signin",
    "http://amazon-india-refund.click/claim?id=77",
])
def test_phishing_is_malicious(url):
    assert verdict(url) == "malicious", [(f.indicator, f.weight) for f in analyze_url(url)]


def test_shortener_is_at_least_suspicious():
    assert verdict("https://bit.ly/3xYz12") in {"suspicious", "malicious"}


# ---------------------------------------------------------------- clearly legitimate
@pytest.mark.parametrize("url", [
    "https://www.google.com/",
    "https://accounts.google.com/signin/v2/identifier?service=mail&continue=https%3A%2F%2Fmail.google.com",
    "https://www.amazon.in/gp/css/order-history?ref_=nav_AccountFlyout_orders",
    "https://netbanking.hdfcbank.com/netbanking/",
    "https://www.onlinesbi.sbi/",
    "https://www.flipkart.com/account/login",
    "https://login.microsoftonline.com/common/oauth2/authorize",
    "https://www.incometax.gov.in/iec/foportal/",
    "https://github.com/pallets/flask",
    "https://en.wikipedia.org/wiki/Phishing",
    "https://www.kodak.com/",
    "https://stackoverflow.com/questions/12345/how-to-parse-urls",
])
def test_legitimate_is_safe(url):
    found = analyze_url(url)
    assert verdict(url) == "safe", [(f.indicator, f.weight) for f in found]


def test_http_on_legit_domain_only_weak():
    s = score_findings(analyze_url("http://www.flipkart.com/"), "", "url", TH)
    assert s.verdict == "safe" and s.risk_score > 0


def test_malformed_url_does_not_crash():
    for bad in ["http://[::1", "http://", "://", "http://exa mple.com:99999999/"]:
        analyze_url(bad)  # must not raise


# ---- scoring fixes: real brand domain as subdomain prefix, lookalike + login path ----
def _verdict(url):
    from app.pipeline import analyze
    return analyze(url)


def test_real_brand_domain_as_subdomain_prefix_is_malicious():
    r = _verdict("http://hdfcbank.com.secure-login.info/")
    assert r.verdict == "malicious", (r.risk_score, [(f.indicator, f.weight) for f in r.findings])
    assert "brand_in_subdomain" in {f.indicator for f in r.findings}


def test_lookalike_brand_with_login_path_is_malicious():
    r = _verdict("https://g00gle.com/login")
    assert r.verdict == "malicious", (r.risk_score, [(f.indicator, f.weight) for f in r.findings])
    assert "lookalike_login_page" in {f.indicator for f in r.findings}


def test_lookalike_without_login_path_stays_suspicious():
    assert _verdict("https://g00gle.com/").verdict == "suspicious"


@pytest.mark.parametrize("url", [
    "https://www.google.com/login", "https://accounts.google.com/signin", "https://netbanking.hdfcbank.com/netbanking/",
    "https://www.paypal.com/signin", "https://www.amazon.in/ap/signin", "https://www.flipkart.com/account/login",
    "https://secure.icicibank.com/verify", "https://www.wikipedia.org/wiki/Phishing",
])
def test_legit_login_urls_stay_safe(url):
    assert _verdict(url).verdict == "safe"


def test_lookalike_findings_carry_compare_fields():
    f = next(f for f in _verdict("https://g00gle.com/login").findings if f.indicator == "lookalike_brand_substitution")
    assert (f.compare_from, f.compare_to) == ("g00gle.com", "google.com")
    f = next(f for f in _verdict("http://paypa1-secure-login.top/x").findings if f.indicator.startswith("lookalike"))
    assert f.compare_to is not None and f.compare_from is not None
