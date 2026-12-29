"""Raw-email parsing and header/link impersonation checks."""
from __future__ import annotations

import html as htmllib
import re
from dataclasses import dataclass
from email import message_from_string, policy
from email.utils import parseaddr

from .schemas import Finding
from .url_analyzer import (
    analyze_domain,
    brands_mentioned,
    extract_urls,
    is_official_domain,
    registered_domain,
    BRANDS,
)

FREEMAIL = {"gmail.com", "yahoo.com", "yahoo.co.in", "outlook.com", "hotmail.com", "live.com", "rediffmail.com", "proton.me", "protonmail.com", "aol.com", "icloud.com", "mail.com", "ymail.com"}
_HEADER_RE = re.compile(r"^(from|to|subject|reply-to|date|received|return-path|message-id)\s*:", re.I | re.M)


@dataclass
class ParsedEmail:
    from_name: str = ""
    from_addr: str = ""
    reply_to: str = ""
    subject: str = ""
    body: str = ""
    html: str = ""
    auth_results: str = ""

    @property
    def from_domain(self) -> str:
        return self.from_addr.rpartition("@")[2].lower()

    @property
    def reply_domain(self) -> str:
        return self.reply_to.rpartition("@")[2].lower()


def looks_like_email(text: str) -> bool:
    head = "\n".join(text.strip().splitlines()[:15])
    names = {m.group(1).lower() for m in _HEADER_RE.finditer(head)}
    return ("from" in names and len(names) >= 2) or len(names) >= 3


def _strip_html(s: str) -> str:
    s = re.sub(r"(?is)<(script|style).*?</\1>", " ", s)
    s = re.sub(r"(?s)<[^>]+>", " ", s)
    return re.sub(r"[ \t]+", " ", htmllib.unescape(s)).strip()


def parse_email(raw: str) -> ParsedEmail:
    msg = message_from_string(raw.strip() + "\n", policy=policy.default)
    p = ParsedEmail()
    p.from_name, p.from_addr = parseaddr(str(msg.get("From", "")))
    p.reply_to = parseaddr(str(msg.get("Reply-To", "")))[1]
    p.subject = str(msg.get("Subject", "")).strip()
    p.auth_results = " ".join(str(v) for v in msg.get_all("Authentication-Results", []) + msg.get_all("Received-SPF", []))
    plain, html_parts = "", []
    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        try:
            content = part.get_content()
        except Exception:
            content = str(part.get_payload())
        if not isinstance(content, str):
            continue
        if ctype == "text/plain" and not plain:
            plain = content
        elif ctype == "text/html":
            html_parts.append(content)
    p.html = "\n".join(html_parts)
    p.body = plain.strip() or _strip_html(p.html)
    return p


def analyze_email_headers(p: ParsedEmail) -> list[Finding]:
    out: list[Finding] = []
    dom = p.from_domain
    reg = registered_domain(dom) if dom else ""
    layer = "email_header"
    name = p.from_name.strip()

    if not p.from_addr:
        out.append(Finding(layer=layer, indicator="missing_sender", evidence="No parseable From address", weight=15))

    # 1. display name claims a brand the sender domain does not belong to
    if name and reg:
        for brand in brands_mentioned(name):
            if not any(reg == d for d in BRANDS[brand][1]):
                free = reg in FREEMAIL
                out.append(Finding(
                    layer=layer, indicator="display_name_brand_mismatch",
                    evidence=f'Display name "{name}" claims to be {brand}, but the email was sent from {p.from_addr}' + (" (a free mail account)" if free else f" ({reg} is not an official {brand} domain)"),
                    weight=55 if free else 45, match=name))
                break
        # 2. display name contains a domain / address that differs from the real sender
        for u in extract_urls(name) + re.findall(r"[\w.+-]+@[\w.-]+\.\w+", name):
            shown = registered_domain(u.split("@")[-1].split("/")[0].replace("www.", ""))
            if shown and shown != reg:
                out.append(Finding(layer=layer, indicator="display_name_domain_mismatch", evidence=f'Display name shows "{u}" but the real sender domain is {reg}', weight=40, match=name))
                break

    # 3. Reply-To differs from From
    if p.reply_to and dom:
        rreg = registered_domain(p.reply_domain)
        if rreg and rreg != reg:
            free = rreg in FREEMAIL and reg not in FREEMAIL
            out.append(Finding(
                layer=layer, indicator="reply_to_mismatch",
                evidence=f"Replies go to {p.reply_to} ({rreg}), not to the sender domain {reg}" + (" - a free mail account" if free else ""),
                weight=38 if free else 30, match=p.reply_to))

    # 4. lookalike / punycode sender domain (reuses URL host checks)
    if dom and not is_official_domain(reg):
        out.extend(analyze_domain(dom, layer))

    # 5. failed authentication, if the headers are present
    if re.search(r"\b(spf|dkim|dmarc)\s*=\s*(fail|softfail|permerror)", p.auth_results, re.I):
        m = re.search(r"\b(?:spf|dkim|dmarc)\s*=\s*(?:fail|softfail|permerror)", p.auth_results, re.I)
        out.append(Finding(layer=layer, indicator="authentication_failed", evidence=f"Sender authentication failed ({m.group(0)})", weight=30, match=None))
    return out


_ANCHOR_RE = re.compile(r"<a\s[^>]*?href\s*=\s*[\"']?([^\"'\s>]+)[^>]*>(.*?)</a>", re.I | re.S)


def analyze_html_links(html: str) -> list[Finding]:
    """Flag links whose visible text shows one domain but whose href goes to another."""
    out: list[Finding] = []
    for href, inner in _ANCHOR_RE.findall(html or ""):
        shown_urls = extract_urls(_strip_html(inner))
        href_urls = extract_urls(href)
        if not shown_urls or not href_urls:
            continue
        def host(u: str) -> str:
            return registered_domain(re.sub(r"^[a-z]+://", "", u, flags=re.I).split("@")[-1].split("/")[0].split(":")[0].split("?")[0])
        shown, real = host(shown_urls[0]), host(href_urls[0])
        if shown and real and shown != real:
            out.append(Finding(layer="link", indicator="link_text_mismatch", evidence=f'Link text shows "{shown_urls[0]}" but it actually goes to {real}', weight=45, match=href_urls[0]))
    return out
