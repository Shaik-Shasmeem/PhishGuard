from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Optional

from .schemas import Finding

try:
    import joblib
except ImportError:  # pragma: no cover
    joblib = None

DEFAULT_MODEL_PATH = (
    Path(__file__).resolve().parent.parent / "models" / "phish_tfidf_lr.joblib"
)

_RULES: list[tuple[str, str, float, str, re.Pattern[str]]] = [
    (
        "message_content",
        "credential_request",
        40.0,
        "Asks for sensitive credentials or OTP",
        re.compile(
            r"\b(?:(?:share|enter|submit|send|confirm|provide|verify)\s+(?:your\s+)?(?:otp|one[- ]time password|pin|cvv|mpin|password|passcode|seed phrase|private key|aadhaar|pan)|otp|one[- ]time password|cvv|mpin|seed phrase|private key|kyc\s*(?:update|verify|expire\w*|pending))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "message_content",
        "threat_action",
        38.0,
        "Threatens account suspension, legal action, or service cut-off",
        re.compile(
            r"\b(?:account\s+(?:will\s+be\s+)?(?:blocked|suspended|locked|deactivated|closed)|legal\s+action|arrest\s+warrant|court\s+(?:notice|summons)|police\s+(?:notice|case)|power\s+cut|freeze\s+account|penalty)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "message_content",
        "payment_request",
        32.0,
        "Requests money, UPI payment, fee, or gift card",
        re.compile(
            r"\b(?:pay\s+(?:rs\.?|inr|\$)?\s*\d+|processing\s+fee|registration\s+fee|gift\s*card|wire\s+transfer|upi\s+(?:pin|link)|crypto\s+airdrop|wallet\s+connect|scan\s+qr)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "message_content",
        "urgency",
        20.0,
        "Uses urgency or deadline pressure",
        re.compile(
            r"\b(?:urgent(?:ly)?|immediately|within\s+\d+\s+(?:hours?|mins?|minutes?)|last\s+warning|final\s+notice|expires?\s+(?:today|tonight|soon)|act\s+now)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "message_content",
        "prize_or_job_bait",
        25.0,
        "Offers an unrealistic prize, lottery, cashback, or job",
        re.compile(
            r"\b(?:won\s+(?:a\s+|an\s+)?(?:iphone|lottery|prize|reward)|lucky\s+draw|congratulations.*(?:claim|won)|work\s+from\s+home.*(?:earn|daily)|cashback\s+of\s+(?:rs\.?|inr)?\s*\d+)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "message_content",
        "generic_greeting",
        8.0,
        "Uses a generic greeting instead of your name",
        re.compile(
            r"\b(?:dear\s+(?:customer|user|valued\s+member|account\s+holder))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "message_content",
        "regional_scam_phrase",
        35.0,
        "Contains a common Hindi/Telugu/Hinglish scam phrase",
        re.compile(
            r"\b(?:khata\s+(?:band|block)|turant\s+otp|upi\s+pin\s+darj|paise\s+bhejo|account\s+block\s+avthundi|ventane\s+otp|lottery\s+lo|fee\s+kattandi|refund\s+kosam)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "impersonation",
        "brand_impersonation",
        18.0,
        "References a commonly impersonated bank, brand, or authority",
        re.compile(
            r"\b(?:sbi|hdfc|icici|axis|paytm|phonepe|gpay|amazon|flipkart|income\s+tax|india\s+post|dhl|fedex|bluedart|netflix|microsoft|apple|cyber\s+police|police)\b",
            re.IGNORECASE,
        ),
    ),
]

_SAFE_CONTEXT_RE = re.compile(
    r"\b(?:do\s+not\s+share|never\s+share|out\s+for\s+delivery|delivered|invoice\s+#|form\s+26as|bbps|calendar\s+invite|received\s+a\s+password\s+reset\s+request|credited\s+to|debited\s+at|available\s+balance)\b",
    re.IGNORECASE,
)

_MODEL_CACHE: dict[str, object] = {}


def _clamp_weight(value: float, cap: float = 100.0) -> float:
    return max(0.0, min(cap, round(value, 2)))


def _resolve_model_path(model_path: Optional[Path] = None) -> Path:
    if model_path is not None:
        return Path(model_path)
    env_path = os.getenv("PHISHGUARD_MODEL_PATH")
    if env_path:
        return Path(env_path)
    return DEFAULT_MODEL_PATH


def _load_model(model_path: Path):
    if joblib is None:
        return None
    key = str(model_path.resolve())
    if key in _MODEL_CACHE:
        return _MODEL_CACHE[key]
    if not model_path.exists():
        _MODEL_CACHE[key] = None
        return None
    try:
        bundle = joblib.load(model_path)
        _MODEL_CACHE[key] = bundle
        return bundle
    except Exception:
        _MODEL_CACHE[key] = None
        return None


def _ml_finding(text: str, model_path: Path) -> Optional[Finding]:
    bundle = _load_model(model_path)
    if not bundle or not isinstance(bundle, dict):
        return None

    vectorizer = bundle.get("vectorizer")
    classifier = bundle.get("classifier")
    if vectorizer is None or classifier is None:
        return None

    try:
        X = vectorizer.transform([text])
        prob_phishing = float(classifier.predict_proba(X)[0][1])

        feature_names = vectorizer.get_feature_names_out()
        coef = classifier.coef_[0]
        nz_indices = X.nonzero()[1]
        scored = sorted(
            ((float(X[0, idx] * coef[idx]), str(feature_names[idx])) for idx in nz_indices),
            reverse=True,
        )
        top_terms = [term for score, term in scored if score > 0][:4]
    except Exception:
        return None

    weight = _clamp_weight(prob_phishing * 50.0, cap=50.0)
    if weight <= 0.0:
        return None

    pct = int(round(prob_phishing * 100))
    matched_str = ", ".join(top_terms)
    evidence = (
        f'ML classifier estimates {pct}% phishing risk based on: "{matched_str}"'
        if matched_str
        else f"ML classifier estimates {pct}% phishing risk"
    )
    return Finding(
        layer="ml",
        indicator="ml_phishing_probability",
        evidence=evidence,
        weight=weight,
        match=None,
    )


def analyze_message(
    text: str,
    input_type: str = "sms",
    model_path: Optional[Path] = None,
) -> list[Finding]:
    try:
        if not isinstance(text, str) or not text.strip():
            return []

        normalized_type = (input_type or "sms").strip().lower()
        if normalized_type not in {"email", "sms"}:
            normalized_type = "sms"

        findings: list[Finding] = []
        has_safe_context = bool(_SAFE_CONTEXT_RE.search(text))
        matched_indicators: set[str] = set()

        for layer, indicator, base_weight, reason, pattern in _RULES:
            match = pattern.search(text)
            if not match:
                continue

            matched_text = match.group(0).strip()
            weight = base_weight

            if indicator == "brand_impersonation" and has_safe_context:
                weight *= 0.35
            elif indicator == "credential_request" and has_safe_context:
                weight *= 0.25
            elif indicator == "urgency" and normalized_type == "sms" and has_safe_context:
                weight *= 0.5

            clamped = _clamp_weight(weight)
            if clamped > 0.0:
                findings.append(
                    Finding(
                        layer=layer,
                        indicator=indicator,
                        evidence=f'{reason}: "{matched_text}"',
                        weight=clamped,
                        match=matched_text,
                    )
                )
                matched_indicators.add(indicator)

        resolved_model = _resolve_model_path(model_path)
        ml_item = _ml_finding(text, resolved_model)
        if ml_item is not None:
            if not matched_indicators and has_safe_context and ml_item.weight < 25.0:
                ml_item.weight = _clamp_weight(ml_item.weight * 0.4, cap=50.0)
            if ml_item.weight > 0.0:
                findings.append(ml_item)

        return findings
    except Exception:
        return []
