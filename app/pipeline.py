"""Orchestrates the layers: detect type -> run analysers -> score."""
from __future__ import annotations

import logging
import re

from . import email_parser, message_analyzer, url_analyzer
from .schemas import AnalysisResult, Finding
from .scoring import Thresholds, score_findings

log = logging.getLogger("phishguard")


def detect_type(text: str) -> str:
    t = text.strip()
    if email_parser.looks_like_email(t):
        return "email"
    if " " not in t and "\n" not in t and (url_analyzer.extract_urls(t) or re.match(r"^[\w.-]+\.[a-z]{2,}(/\S*)?$", t, re.I)):
        return "url"
    return "sms"


def resolve_type(text: str, requested: str = "auto") -> str:
    """Honour a forced input_type only when the text plausibly matches it; otherwise auto-detect."""
    detected = detect_type(text)
    if requested == "auto" or requested == detected:
        return detected
    if requested == "email":
        return "email" if email_parser.looks_like_email(text.strip()) else detected   # no headers -> not an email
    if requested == "url":
        return detected                                                                 # multi-word text isn't a bare URL
    if requested == "sms":
        return "email" if detected == "email" else "sms"                                # SMS is the catch-all text type
    return detected


def _message_findings(text: str, input_type: str) -> list[Finding]:
    try:
        return list(message_analyzer.analyze_message(text, input_type) or [])
    except Exception:  # a bug in one layer must not take the whole analysis down
        log.exception("message_analyzer failed")
        return []


def analyze(text: str, input_type: str = "auto", thresholds: Thresholds | None = None) -> AnalysisResult:
    input_type = resolve_type(text, input_type)

    findings: list[Finding] = []
    if input_type == "url":
        findings += url_analyzer.analyze_text_urls(text) or url_analyzer.analyze_url(text.strip())  # bare URL / domain
    elif input_type == "email":
        p = email_parser.parse_email(text)
        findings += email_parser.analyze_email_headers(p)
        findings += email_parser.analyze_html_links(p.html)
        findings += url_analyzer.analyze_text_urls(p.body + "\n" + p.html)
        findings += _message_findings(f"{p.subject}\n\n{p.body}", "email")
    else:
        findings += url_analyzer.analyze_text_urls(text)
        findings += _message_findings(text, "sms")
    return score_findings(findings, text, input_type, thresholds)
