"""Shared contract between all PhishGuard modules. Change with care: both of us import this."""
from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field

InputType = Literal["url", "email", "sms"]
Verdict = Literal["safe", "suspicious", "malicious"]


class Finding(BaseModel):
    """One piece of evidence found by one analysis layer."""

    layer: str = Field(description="Which layer produced it: url | email_header | link | message_content | impersonation ...")
    indicator: str = Field(description="Short machine name, e.g. 'ip_address_host', 'urgency_language'")
    evidence: str = Field(description="Human-readable explanation that quotes what was found")
    weight: float = Field(ge=0, le=100, description="How strongly this alone suggests fraud (0-100). See docs/CONTRACT.md")
    # Optional helper for the report: exact substring of the analysed text to highlight.
    match: Optional[str] = Field(default=None, description="Substring of the input to highlight (case-insensitive)")


class AnalysisResult(BaseModel):
    input_type: InputType
    verdict: Verdict
    risk_score: int = Field(ge=0, le=100)
    findings: list[Finding]
    highlighted_text: str = Field(description="Input text, HTML-escaped, with <mark title='reasons'>…</mark> around suspicious spans")
