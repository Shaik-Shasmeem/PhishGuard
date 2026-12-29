"""Message-content analysis (teammate's module).

Contract: see docs/CONTRACT.md. The pipeline calls this for every email and SMS.
URL checks, email-header checks and scoring are done elsewhere - do NOT repeat them here.
"""
from __future__ import annotations

from .schemas import Finding


def analyze_message(text: str, input_type: str) -> list[Finding]:
    """Analyse the *wording* of a message and return zero or more Findings.

    Args:
        text: for "sms" the raw message; for "email" the subject, a blank line, then the plain-text body.
        input_type: "email" or "sms" (never "url").

    Returns:
        A list of Finding(layer="message_content" | "impersonation", indicator, evidence, weight, match).
        Return [] when nothing is suspicious. Never raise for odd input.

    TODO(teammate): replace this stub. Ideas, roughly in value order:
      - urgency / threats ("account blocked in 24 hours", "last warning")
      - requests for OTP / PIN / CVV / password / Aadhaar / PAN / card details
      - prize / lottery / refund / KYC-update lures
      - impersonation of bank, UPI app, courier, government, employer
      - payment asks (gift cards, crypto, "pay a small fee to release")
      - generic greeting, grammar oddities, ALL CAPS, excess "!!!"
    Set `match` to the exact phrase in `text` so the report can highlight it.
    """
    return []
