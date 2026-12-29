"""Offline, multi-check URL analysis. No network lookups of any kind.

Public API:
    extract_urls(text)            -> list[str]      every URL-looking thing in free text
    analyze_url(url)              -> list[Finding]  all checks on one URL
    analyze_text_urls(text)       -> list[Finding]  extract + analyse every URL in text
    analyze_domain(domain, layer) -> list[Finding]  host-only checks (used for email sender domains)
    registered_domain(host)       -> str            "login.paypal.co.uk" -> "paypal.co.uk"
    brands_mentioned(text)        -> list[str]      brand names a free text claims to be
"""
from __future__ import annotations

import ipaddress
import re
import unicodedata
from urllib.parse import unquote, urlsplit

from .schemas import Finding

LAYER = "url"

# --------------------------------------------------------------------------- brands
# display name -> (keywords that identify the brand in a domain, official registered domains)
BRANDS: dict[str, tuple[tuple[str, ...], tuple[str, ...]]] = {
    "PayPal": (("paypal",), ("paypal.com", "paypal.me")),
    "Amazon": (("amazon", "amazonpay"), ("amazon.com", "amazon.in", "amazon.co.in", "amazon.co.uk", "amazon.de", "amazonpay.in", "primevideo.com")),
    "Flipkart": (("flipkart",), ("flipkart.com",)),
    "Myntra": (("myntra",), ("myntra.com",)),
    "Microsoft": (("microsoft", "office365", "outlook"), ("microsoft.com", "microsoftonline.com", "office.com", "office365.com", "outlook.com", "live.com", "msn.com")),
    "Google": (("google", "gmail"), ("google.com", "google.co.in", "gmail.com", "gstatic.com", "googleusercontent.com", "withgoogle.com")),
    "Google Pay": (("googlepay", "gpay"), ("google.com", "gpay.app")),
    "Apple": (("apple", "icloud"), ("apple.com", "icloud.com")),
    "Facebook": (("facebook",), ("facebook.com", "fb.com", "messenger.com")),
    "Instagram": (("instagram",), ("instagram.com",)),
    "WhatsApp": (("whatsapp",), ("whatsapp.com", "whatsapp.net", "wa.me")),
    "Netflix": (("netflix",), ("netflix.com",)),
    "LinkedIn": (("linkedin",), ("linkedin.com",)),
    "HDFC Bank": (("hdfcbank", "hdfc"), ("hdfcbank.com", "hdfc.com", "hdfcsec.com", "hdfclife.com")),
    "ICICI Bank": (("icicibank", "icici"), ("icicibank.com", "icicidirect.com", "icicilombard.com", "iciciprulife.com")),
    "SBI": (("sbi", "onlinesbi"), ("onlinesbi.sbi", "onlinesbi.com", "sbi.co.in", "bank.sbi", "sbicard.com")),
    "Axis Bank": (("axisbank",), ("axisbank.com",)),
    "Kotak": (("kotak", "kotakbank"), ("kotak.com",)),
    "Punjab National Bank": (("pnb", "pnbindia"), ("pnbindia.in", "netpnb.com")),
    "Bank of Baroda": (("bankofbaroda", "bobibanking"), ("bankofbaroda.in", "bankofbaroda.com", "bobibanking.com")),
    "Canara Bank": (("canarabank",), ("canarabank.com", "canarabank.in")),
    "Yes Bank": (("yesbank",), ("yesbank.in",)),
    "IndusInd Bank": (("indusind",), ("indusind.com",)),
    "PhonePe": (("phonepe",), ("phonepe.com",)),
    "Paytm": (("paytm",), ("paytm.com", "paytmbank.com", "paytm.in")),
    "BHIM / NPCI UPI": (("bhim", "npci"), ("npci.org.in", "bhimupi.org.in")),
    "Swiggy": (("swiggy",), ("swiggy.com", "swiggy.in")),
    "Zomato": (("zomato",), ("zomato.com",)),
    "IRCTC": (("irctc",), ("irctc.co.in", "irctc.com")),
    "Income Tax India": (("incometax", "incometaxindia"), ("incometax.gov.in", "incometaxindiaefiling.gov.in")),
    "UIDAI / Aadhaar": (("uidai", "aadhaar"), ("uidai.gov.in",)),
    "Jio": (("jio",), ("jio.com", "jio.in")),
    "Airtel": (("airtel",), ("airtel.in", "airtel.com")),
    "DHL": (("dhl",), ("dhl.com",)),
    "Blue Dart": (("bluedart",), ("bluedart.com",)),
    "India Post": (("indiapost",), ("indiapost.gov.in",)),
}

_LEGIT_DOMAINS = {d for _, doms in BRANDS.values() for d in doms}
# Real words that happen to sit one edit away from a brand.
_BENIGN_WORDS = {"kodak", "apply", "applet", "ample", "maple", "payroll"}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
    "shorturl.at", "tiny.cc", "rb.gy", "t.ly", "s.id", "bl.ink", "v.gd", "clck.ru", "adf.ly", "bit.do",
    "shorte.st", "tr.im", "x.co", "soo.gd", "qr.ae", "lnkd.in", "fb.me", "is.gd", "u.to", "shrtco.de",
}

SUSPICIOUS_TLDS = {
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "link", "icu", "cyou", "buzz", "rest", "monster",
    "sbs", "cfd", "bond", "quest", "support", "loan", "work", "zip", "mov", "country", "stream", "download",
    "review", "win", "bid", "party", "men", "date", "racing", "accountant", "science", "cam", "fit", "surf",
    "gdn", "kim", "uno", "vip",
}
MILD_TLDS = {"shop", "online", "site", "store", "club", "info", "biz", "live", "life", "today", "pw", "ws"}

SENSITIVE_WORDS = {
    "login", "signin", "verify", "verification", "secure", "security", "update", "account", "confirm",
    "banking", "password", "passwd", "wallet", "kyc", "otp", "suspend", "suspended", "unlock", "validate",
    "authenticate", "billing", "payment", "refund", "reward", "claim", "recover", "unusual", "alert",
    "netbanking", "credential", "credentials",
}

# --------------------------------------------------------------------------- extraction
_COMMON_TLDS = (
    "com net org in co io info biz xyz top tk ml ga cf gq click link site online shop store live icu cyou buzz "
    "club vip work support app dev me us uk de fr ru cn jp au ca br ly gl to cc ws pw sbi gov edu ac nic "
    "bank life today tech cloud page rest monster sbs cfd bond quest loan zip mov country stream download "
    "review win bid party men date racing accountant science cam fit surf gdn kim uno xn--p1ai"
).split()
_TLD_ALT = "|".join(sorted(set(_COMMON_TLDS), key=len, reverse=True))
_HOSTCH = r"[a-z0-9¡-￿]"
_URL_RE = re.compile(
    r"(?:(?:https?|ftp)://[^\s<>\"'`{}|\\^]+)"
    r"|(?:www\.[^\s<>\"'`{}|\\^]+)"
    rf"|(?:(?<![@\w./\-]){_HOSTCH}(?:[a-z0-9¡-￿\-]*{_HOSTCH})?(?:\.{_HOSTCH}(?:[a-z0-9¡-￿\-]*{_HOSTCH})?)*"
    rf"\.(?:{_TLD_ALT})(?![\w\-])(?::\d+)?(?:[/?#][^\s<>\"'`{{}}|\\^]*)?)",
    re.I,
)
_TRAILING = ".,;:!?'\"*"


def extract_urls(text: str) -> list[str]:
    """Return every URL in `text` (scheme URLs, www.*, and bare domains with a known TLD), de-duplicated, in order."""
    out: list[str] = []
    seen: set[str] = set()
    for m in _URL_RE.finditer(text or ""):
        url = m.group(0)
        while url and (url[-1] in _TRAILING or (url[-1] == ")" and "(" not in url) or (url[-1] == "]" and "[" not in url)):
            url = url[:-1]
        key = url.lower()
        if len(url) >= 4 and key not in seen:
            seen.add(key)
            out.append(url)
    return out


# --------------------------------------------------------------------------- helpers
def registered_domain(host: str) -> str:
    """Approximate eTLD+1 without the public suffix list (handles co.in, com.au, gov.in ...)."""
    labels = [l for l in host.lower().strip(".").split(".") if l]
    if len(labels) <= 2:
        return ".".join(labels)
    n = 3 if (labels[-2] in {"co", "com", "org", "net", "gov", "edu", "ac", "nic"} and len(labels[-1]) == 2) else 2
    return ".".join(labels[-n:])


def _suffix_len(host: str) -> int:
    labels = host.split(".")
    return 2 if (len(labels) > 2 and labels[-2] in {"co", "com", "org", "net", "gov", "edu", "ac", "nic"} and len(labels[-1]) == 2) else 1


def _lev(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


_CONFUSABLES = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y",
    "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ӏ": "l", "к": "k",
    "м": "m", "т": "t", "н": "h", "в": "b", "ɡ": "g", "ı": "i", "ο": "o",
    "α": "a", "ν": "v", "ρ": "p", "ι": "i", "κ": "k", "τ": "t", "ѵ": "v",
}
_LEET = str.maketrans({"0": "o", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s", "@": "a"})


def _skeleton(s: str) -> str:
    """Fold look-alike characters (Cyrillic/Greek/accents/full-width) to plain ASCII letters."""
    s = "".join(_CONFUSABLES.get(c, c) for c in s.lower())
    s = unicodedata.normalize("NFKD", s)
    return "".join(c for c in s if unicodedata.category(c) != "Mn")


def _decode_idna(host: str) -> tuple[str, bool, bool]:
    """Return (unicode host, had xn-- label, decode failed)."""
    out, puny, failed = [], False, False
    for lab in host.split("."):
        if lab.startswith("xn--"):
            puny = True
            try:
                lab = lab.encode("ascii").decode("idna")
            except Exception:
                failed = True
        out.append(lab)
    return ".".join(out), puny, failed


def _variants(token: str) -> set[str]:
    base = token.translate(_LEET)
    out = {token}
    for one in ("l", "i"):
        v = base.replace("1", one)
        out.add(v)
        out.add(v.replace("rn", "m").replace("vv", "w"))
    return out


def _match_kind(token: str, kw: str) -> str | None:
    if token == kw or token.rstrip("0123456789") == kw:
        return "exact"
    variants = _variants(token)
    if kw in variants:
        return "substitution"
    if len(kw) >= 5 and token not in _BENIGN_WORDS:
        limit = 1 if len(kw) < 8 else 2
        if abs(len(token) - len(kw)) <= 2 and min(_lev(v, kw) for v in variants) <= limit:
            return "typo"
        if any(kw in v for v in variants):
            return "embedded"
    return None


def is_official_domain(reg: str) -> bool:
    return reg in _LEGIT_DOMAINS


def domain_belongs_to_brand_in(reg: str, text: str) -> bool:
    """True if `reg` (a registered domain) is an official domain of a brand named in `text`."""
    return any(reg in BRANDS[b][1] for b in brands_mentioned(text))


def brands_mentioned(text: str) -> list[str]:
    """Brands whose names appear in free text (e.g. an email display name)."""
    tokens = set(re.findall(r"[a-z0-9]+", text.lower()))
    compact = re.sub(r"[^a-z0-9]", "", text.lower())
    found = []
    for brand, (kws, _) in BRANDS.items():
        for kw in kws:
            if kw in tokens or (len(kw) >= 5 and kw in compact):
                found.append(brand)
                break
    return found


def _sub(url: str, piece: str) -> str:
    """Return `piece` as spelled in `url` (case-preserved) for highlighting; fall back to whole URL."""
    i = url.lower().find(piece.lower())
    return url[i:i + len(piece)] if i >= 0 and piece else url


def _f(indicator: str, evidence: str, weight: float, match: str | None, layer: str = LAYER, **extra: str | None) -> Finding:
    return Finding(layer=layer, indicator=indicator, evidence=evidence, weight=weight, match=match, **extra)


def _compare_pair(tok: str, kw: str, brand: str, label: str, reg: str, is_registered_label: bool) -> tuple[str, str]:
    """(fake, real) strings for the 'spot the difference' view. Full domains when the lookalike is the registered name."""
    real_domains = [d for d in BRANDS[brand][1] if d.split(".")[0] == kw] or list(BRANDS[brand][1])
    if is_registered_label and tok == label:
        suffix = reg[len(label):]
        same = [d for d in real_domains if d.endswith(suffix)]
        return reg, (same or real_domains)[0]
    return tok, kw


# --------------------------------------------------------------------------- host-level checks
def _brand_findings(host_u: str, reg: str, layer: str) -> list[Finding]:
    """Lookalike / impersonation of known brands in the *name* part of a host."""
    labels = host_u.split(".")
    name_labels = labels[: -_suffix_len(host_u)]
    if not name_labels:
        return []
    best: dict[str, tuple[float, Finding]] = {}
    for idx, label in enumerate(name_labels):
        in_sub = idx < len(name_labels) - 1
        tokens = {label, label.replace("-", ""), *label.split("-")}
        for brand, (kws, _) in BRANDS.items():
            for kw in kws:
                for tok in tokens:
                    if not tok:
                        continue
                    kind = _match_kind(tok, kw)
                    if not kind:
                        continue
                    if kind == "exact":
                        w = 48 if in_sub else 38
                        where = "as a subdomain of" if in_sub else "in the domain"
                        ev = f'Brand name "{kw}" ({brand}) appears {where} {reg}, which is not an official {brand} domain'
                        ind = "brand_in_subdomain" if in_sub else "brand_on_unofficial_domain"
                    elif kind == "substitution":
                        w, ind = 48, "lookalike_brand_substitution"
                        ev = f'"{tok}" imitates "{kw}" ({brand}) using look-alike characters; real {brand} domains are {", ".join(BRANDS[brand][1][:2])}'
                    elif kind == "typo":
                        w, ind = 45, "lookalike_brand_typo"
                        ev = f'"{tok}" is {min(_lev(v, kw) for v in _variants(tok))} edit(s) away from "{kw}" ({brand}); likely typosquatting'
                    else:
                        w, ind = 22, "brand_embedded_in_domain"
                        ev = f'"{kw}" ({brand}) is embedded in "{tok}" on unofficial domain {reg}'
                    cmp_kw = {}
                    if kind in ("substitution", "typo"):
                        fake, real = _compare_pair(tok, kw, brand, label, reg, idx == len(name_labels) - 1)
                        cmp_kw = {"compare_from": fake, "compare_to": real}
                    cur = best.get(brand)
                    if not cur or w > cur[0]:
                        best[brand] = (w, _f(ind, ev, w, label if label in host_u else host_u, layer, **cmp_kw))
    return [f for _, f in sorted(best.values(), key=lambda t: -t[0])[:2]]


def _host_findings(host: str, url: str, layer: str = LAYER, full: bool = True) -> list[Finding]:
    findings: list[Finding] = []
    host_u, had_puny, puny_failed = _decode_idna(host)
    reg = registered_domain(host)

    # punycode / homoglyphs
    non_ascii = any(ord(c) > 127 for c in host_u)
    if puny_failed:
        findings.append(_f("punycode_domain", f"Domain {host} contains malformed punycode (xn--) labels", 25, _sub(url, host), layer))
    elif non_ascii:
        confusable = [c for c in host_u if c in _CONFUSABLES]
        if confusable:
            findings.append(_f(
                "idn_homoglyph",
                f'Domain "{host_u}" (shown as {host}) uses non-Latin characters that look like Latin letters '
                f'({", ".join(sorted(set(confusable)))}); it reads as "{_skeleton(host_u)}"',
                50, _sub(url, host), layer))
        else:
            findings.append(_f("punycode_domain", f'Internationalised domain "{host_u}" ({host}); verify it is the intended site', 18, _sub(url, host), layer))
    elif had_puny:
        findings.append(_f("punycode_domain", f"Domain {host} uses punycode (xn--) encoding, often used to disguise lookalike domains", 20, _sub(url, host), layer))

    skeleton = _skeleton(host_u)
    if reg not in _LEGIT_DOMAINS:
        findings += _brand_findings(skeleton, reg, layer)

    tld = host.rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        findings.append(_f("suspicious_tld", f'".{tld}" is a top-level domain heavily used for throwaway/phishing sites', 22, _sub(url, "." + tld), layer))
    elif tld in MILD_TLDS:
        findings.append(_f("suspicious_tld", f'".{tld}" is a TLD with above-average abuse rates (weak signal)', 8, _sub(url, "." + tld), layer))

    if full:
        labels = host.split(".")
        subs = [l for l in labels[: -_suffix_len(host) - 1] if l != "www"]
        if len(subs) >= 3:
            w = {3: 18, 4: 26}.get(len(subs), 32)
            findings.append(_f("too_many_subdomains", f"{len(subs)} subdomain levels in {host}; attackers bury the real domain ({reg}) at the end", w, _sub(url, host), layer))
        if host.count("-") >= 3:
            findings.append(_f("excessive_hyphens", f"{host} contains {host.count('-')} hyphens, typical of keyword-stuffed fake domains", 12, _sub(url, host), layer))
    return findings


def analyze_domain(domain: str, layer: str = LAYER) -> list[Finding]:
    """Host-only checks (punycode, homoglyph, brand lookalike, TLD). Used for email sender domains."""
    domain = domain.strip().lower().strip(".")
    if not domain:
        return []
    return _host_findings(domain, domain, layer, full=False)


# --------------------------------------------------------------------------- URL-level checks
def _ip_of(host: str) -> tuple[str, bool] | None:
    """(dotted address, was_obfuscated) if host is an IP in any common notation."""
    h = host.strip("[]")
    try:
        return str(ipaddress.ip_address(h)), False
    except ValueError:
        pass
    try:
        if re.fullmatch(r"\d{8,10}", h) and int(h) < 2**32:
            return str(ipaddress.ip_address(int(h))), True
        if re.fullmatch(r"0x[0-9a-f]{1,8}", h, re.I):
            return str(ipaddress.ip_address(int(h, 16))), True
        if re.fullmatch(r"(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){3}", h, re.I) and any(p.lower().startswith("0x") or (len(p) > 1 and p.startswith("0")) for p in h.split(".")):
            parts = [int(p, 16) if p.lower().startswith("0x") else int(p, 8) if len(p) > 1 and p.startswith("0") else int(p) for p in h.split(".")]
            return ".".join(map(str, parts)), True
    except ValueError:
        pass
    return None


def analyze_url(url: str) -> list[Finding]:
    """Run every URL check on a single URL and return the Findings (empty list = nothing suspicious)."""
    raw = url.strip()
    if not raw:
        return []
    has_scheme = bool(re.match(r"^[a-z][a-z0-9+.\-]*://", raw, re.I))
    try:
        sp = urlsplit(raw.replace("\\", "/") if has_scheme else "http://" + raw.replace("\\", "/"))
        host = (sp.hostname or "").rstrip(".")
        port = sp.port
    except ValueError:
        return [_f("malformed_url", f"URL could not be parsed (malformed host or port): {raw[:80]}", 15, raw)]
    if not host:
        return [_f("malformed_url", f"URL has no recognisable host: {raw[:80]}", 15, raw)]

    findings: list[Finding] = []
    reg = registered_domain(host)
    ip = _ip_of(host)
    trusted = ip is None and reg in _LEGIT_DOMAINS

    # scheme
    if has_scheme and sp.scheme.lower() == "http":
        findings.append(_f("insecure_http", "Uses plain HTTP, so anything typed (passwords, OTPs) is sent unencrypted", 10, raw))

    # '@' userinfo trick
    if "@" in sp.netloc:
        userinfo = sp.netloc.rpartition("@")[0]
        looks_like_domain = "." in userinfo
        findings.append(_f(
            "at_symbol_in_url",
            f'"{userinfo}@" is ignored by the browser; the link really goes to {host}' + (f' while appearing to be "{userinfo}"' if looks_like_domain else ""),
            50 if looks_like_domain else 38, _sub(raw, userinfo + "@")))

    if trusted:
        return findings

    # IP host
    if ip:
        addr, obfuscated = ip
        findings.append(_f(
            "ip_address_host",
            f"Link points to a raw IP address ({addr}) instead of a domain name" + (f" written in obfuscated form ({host})" if obfuscated else ""),
            45 if obfuscated else 38, _sub(raw, host)))
    else:
        findings += _host_findings(host, raw)

    # brand name used in the path of an unrelated host (also for raw-IP hosts)
    path_tokens = set(re.findall(r"[a-z0-9]+", unquote(sp.path + " " + sp.query).lower()))
    path_brands = [b for b, (kws, _) in BRANDS.items() if any(k in path_tokens or (len(k) >= 5 and any(k in t for t in path_tokens)) for k in kws)]
    if path_brands and not any(f.indicator in {"brand_on_unofficial_domain", "brand_in_subdomain"} for f in findings):
        findings.append(_f("brand_in_path", f"Path mentions {path_brands[0]} but the site is {reg}, not an official {path_brands[0]} domain", 30 if ip else 20, _sub(raw, sp.path.strip("/").split("/")[0] or reg)))

    if not ip:
        # sensitive keywords in domain
        host_tokens = set(re.findall(r"[a-z0-9]+", ".".join(host.split(".")[: -_suffix_len(host)])))
        host_kw = sorted(host_tokens & SENSITIVE_WORDS)
        if host_kw:
            findings.append(_f("sensitive_words_in_domain", f"Domain contains account/security wording ({', '.join(host_kw)}); real brands rarely put these in the domain", 22 if len(host_kw) >= 2 else 14, _sub(raw, host)))

    # shortener
    if host in URL_SHORTENERS or reg in URL_SHORTENERS:
        findings.append(_f("url_shortener", f"{reg} is a link shortener; the real destination is hidden", 30, _sub(raw, host)))

    # misleading path / query keywords
    path_q = unquote(sp.path + " " + sp.query).lower()
    kw = sorted(set(re.findall(r"[a-z]+", path_q)) & SENSITIVE_WORDS)
    if kw:
        w = 24 if len(kw) >= 3 else 18 if len(kw) == 2 else 6
        m = re.search(r"[^/?#\s]*(?:" + "|".join(map(re.escape, kw)) + r")[^/?#\s]*", sp.path + "?" + sp.query, re.I)
        findings.append(_f("misleading_path", f"Path/query contains credential-bait wording ({', '.join(kw)})", w, _sub(raw, m.group(0)) if m else raw))

    # a lookalike brand domain that also asks you to log in / verify is a classic fake login page
    if kw and any(f.indicator in {"lookalike_brand_substitution", "lookalike_brand_typo"} for f in findings):
        findings.append(_f("lookalike_login_page", f"Lookalike brand domain {reg} combined with login/verify wording ({', '.join(kw)}): looks like a fake sign-in page", 30, _sub(raw, host)))

    # embedded redirect
    tail = sp.path + "?" + sp.query + ("#" + sp.fragment if sp.fragment else "")
    if re.search(r"(?:https?:?//|https?%3a%2f%2f)", tail, re.I) or "//" in sp.path:
        findings.append(_f("embedded_redirect", "URL contains another URL/redirect inside its path or parameters, a common way to launder a malicious link", 18, _sub(raw, tail[:60].strip("?")) if tail.strip("?") else raw))

    # length
    n = len(raw)
    if n > 75:
        findings.append(_f("long_url", f"URL is {n} characters long; long URLs hide the real domain", 20 if n > 200 else 14 if n > 120 else 8, raw))

    # percent-encoding / odd port
    if "%" in sp.netloc:
        findings.append(_f("percent_encoded_host", "Host contains %-encoded characters to disguise the address", 25, _sub(raw, sp.netloc)))
    elif re.search(r"%(?:2[de]|3\d|4[1-9a-f]|5[0-9a]|6[1-9a-f]|7[0-9a])", sp.path, re.I) and len(re.findall(r"%[0-9a-f]{2}", sp.path, re.I)) >= 3:
        findings.append(_f("percent_encoded_path", "Path hides readable letters/digits behind %-encoding", 12, raw))
    if port not in (None, 80, 443):
        findings.append(_f("unusual_port", f"Uses non-standard port {port}", 10, _sub(raw, f":{port}")))

    return findings


def analyze_text_urls(text: str) -> list[Finding]:
    """Extract every URL from `text` and analyse each one."""
    out: list[Finding] = []
    for u in extract_urls(text):
        out.extend(analyze_url(u))
    return out
