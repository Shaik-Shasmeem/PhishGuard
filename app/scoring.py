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


def score_findings(findings: list[Finding], text: str, input_type: str, thresholds: Thresholds | None = None) -> AnalysisResult:
    th = thresholds or Thresholds.from_env()
    findings = dedupe(findings)
    score = round(combine_weights(findings))
    return AnalysisResult(
        input_type=input_type,
        verdict=verdict_for(score, th),
        risk_score=score,
        findings=findings,
        highlighted_text=build_highlight(text, findings),
    )
