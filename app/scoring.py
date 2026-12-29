"""Combine Findings into a 0-100 risk score, a verdict and highlighted text."""
from __future__ import annotations

import html
import os
import re
from dataclasses import dataclass

from .schemas import AnalysisResult, Finding


@dataclass(frozen=True)
class Thresholds:
    suspicious: float = 30.0   # score >= this -> "suspicious"
    malicious: float = 65.0    # score >= this -> "malicious"

    @classmethod
    def from_env(cls) -> "Thresholds":
        """Override with PHISHGUARD_SUSPICIOUS / PHISHGUARD_MALICIOUS environment variables."""
        d = cls()
        return cls(
            float(os.environ.get("PHISHGUARD_SUSPICIOUS", d.suspicious)),
            float(os.environ.get("PHISHGUARD_MALICIOUS", d.malicious)),
        )


def dedupe(findings: list[Finding]) -> list[Finding]:
    seen, out = set(), []
    for f in sorted(findings, key=lambda f: -f.weight):
        key = (f.layer, f.indicator, f.evidence)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def combine_weights(findings: list[Finding]) -> float:
    """Noisy-OR: independent signals reinforce each other, can never exceed 100,
    and one strong finding is not diluted by many absent ones."""
    p_safe = 1.0
    for f in findings:
        p_safe *= 1 - min(max(f.weight, 0), 100) / 100
    return 100 * (1 - p_safe)


def verdict_for(score: float, th: Thresholds) -> str:
    if score >= th.malicious:
        return "malicious"
    if score >= th.suspicious:
        return "suspicious"
    return "safe"


def build_highlight(text: str, findings: list[Finding]) -> str:
    """HTML-escaped copy of `text` with <mark title="indicators"> around every suspicious span."""
    spans: list[tuple[int, int, str]] = []
    for f in findings:
        needle = f.match
        if not needle and 3 <= len(f.evidence) <= 200:
            needle = f.evidence  # teammate convenience: evidence that quotes the text
        if not needle:
            continue
        for m in re.finditer(re.escape(needle), text, re.I):
            spans.append((m.start(), m.end(), f.indicator))
    spans.sort()
    merged: list[list] = []
    for s, e, ind in spans:
        if merged and s < merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
            if ind not in merged[-1][2]:
                merged[-1][2].append(ind)
        else:
            merged.append([s, e, [ind]])
    out, pos = [], 0
    for s, e, inds in merged:
        out.append(html.escape(text[pos:s]))
        out.append(f'<mark title="{html.escape(", ".join(inds), quote=True)}">{html.escape(text[s:e])}</mark>')
        pos = e
    out.append(html.escape(text[pos:]))
    return "".join(out)


REPORT_TIP = "Report it at cybercrime.gov.in or call 1930 (National Cyber Crime Helpline)."
SAFE_TIPS = [
    "No tool is perfect: \"Safe\" means we found no warning signs, not a guarantee.",
    "If anything still feels off, check with the company through its official app or website before you act.",
]
_SECRET_RE = re.compile(r"\b(otp|pin|cvv|cvc|password|passcode|card (?:number|details))\b", re.I)
_URGENT_RE = re.compile(r"urgen|threat|block|suspend|deadline|expire|within \d+|last warning", re.I)
_CONTACT_TIP = "Contact the company through its official app or website, or the number on your card, not through this message."
_FALLBACKS = [_CONTACT_TIP, "Don't click any links or call any numbers in this message."]


def build_advice(findings: list[Finding], verdict: str) -> list[str]:
    """2-4 plain-language action tips chosen from the findings (most relevant first)."""
    if verdict == "safe":
        return list(SAFE_TIPS)
    layers = {f.layer for f in findings}
    inds = {f.indicator for f in findings}
    text = " ".join(f"{f.indicator} {f.evidence}" for f in findings if f.layer in ("message_content", "impersonation"))
    rules = [
        (bool(_SECRET_RE.search(text)), "Never share your OTP, PIN, CVV or password with anyone. Banks and genuine companies never ask for them."),
        (bool(layers & {"email_header"}), "Check the sender's real email address, not just the name shown, and don't reply to it."),
        ("link_text_mismatch" in inds, "The link shows one address but goes to another. Don't click it; hover to see where it really leads."),
        (any(i.startswith("lookalike") or i == "idn_homoglyph" for i in inds), "Check the web address letter by letter: scammers swap look-alike characters (1 for l, 0 for o)."),
        (bool(layers & {"url", "link"}) and "link_text_mismatch" not in inds, "Don't click the link. If you need the site, type its address yourself or use the official app."),
        (bool(_URGENT_RE.search(text)), "Urgency and threats are pressure tactics. Real companies don't make you act within hours."),
        (bool(inds & {"display_name_brand_mismatch", "display_name_domain_mismatch"}) or "impersonation" in layers, _CONTACT_TIP),
    ]
    tips = [t for hit, t in rules if hit][:3]
    for t in _FALLBACKS:
        if len(tips) >= 2:
            break
        if t not in tips:
            tips.append(t)
    return tips + [REPORT_TIP]


def score_findings(findings: list[Finding], text: str, input_type: str, thresholds: Thresholds | None = None) -> AnalysisResult:
    th = thresholds or Thresholds.from_env()
    findings = dedupe(findings)
    score = round(combine_weights(findings))
    verdict = verdict_for(score, th)
    return AnalysisResult(
        input_type=input_type,
        verdict=verdict,
        risk_score=score,
        findings=findings,
        advice=build_advice(findings, verdict),
        highlighted_text=build_highlight(text, findings),
    )
