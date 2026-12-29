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
            r"\b(?:(?:share|enter|submit|send|confirm|provide|verify)\s+(?:your\s+)?(?:otps?|one[- ]time\s+passwords?|pins?|cvvs?|mpins?|passwords?|passcodes?|seed\s+phrases?|private\s+keys?|aadhaar|pan)|otps?|one[- ]time\s+passwords?|cvvs?|mpins?|seed\s+phrases?|private\s+keys?|kyc\s*(?:updates?|verif\w*|expire\w*|pending))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "message_content",
        "threat_action",
        38.0,
        "Threatens account suspension, legal action, or service cut-off",
        re.compile(
            r"\b(?:(?:accounts?|numbers?|sims?|connections?|mobile\s+numbers?)\s+(?:(?:will\s+(?:be|get)|is|has\s+been)\s+)?(?:blocked|suspended|locked|deactivated|closed|disconnected|on\s+hold)|legal\s+actions?|arrest\s+warrants?|court\s+(?:notices?|summons)|police\s+(?:notices?|cases?)|power\s+(?:(?:will\s+(?:be|get)|is\s+being|has\s+been)\s+)?(?:cut|disconnected)|freeze\s+accounts?|penalt(?:y|ies))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "message_content",
        "payment_request",
        32.0,
        "Requests money, UPI payment, fee, or gift card",
        re.compile(
            r"\b(?:pay\s+(?:rs\.?|inr|\$)?\s*\d+|processing\s+fees?|registration\s+fees?|(?:buy|send|purchase|share|redeem|provide)\s+(?:me\s+|us\s+)?(?:\w+\s+){0,2}(?:gift\s*cards?|gift\s+codes?|card\s+codes?|vouchers?)|wire\s+transfers?|upi\s+(?:pins?|links?)|crypto\s+airdrops?|wallet\s+connect|scan\s+qrs?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "message_content",
        "urgency",
        20.0,
        "Uses urgency or deadline pressure",
        re.compile(
            r"\b(?:urgent(?:ly)?|immediately|within\s+\d+\s+(?:hours?|mins?|minutes?)|last\s+warnings?|final\s+notices?|expires?\s+(?:today|tonight|soon)|act\s+now)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "message_content",
        "prize_or_job_bait",
        25.0,
        "Offers an unrealistic prize, lottery, cashback, or job",
        re.compile(
            r"\b(?:won\s+(?:a\s+|an\s+)?(?:iphones?|lotter(?:y|ies)|prizes?|rewards?)|lucky\s+draws?|congratulations.*(?:claim|won)|work\s+from\s+home.*(?:earn|daily)|earn\s+(?:rs\.?|inr|\$)?\s*\d[\d,]*\s*(?:per\s+day|daily|a\s+day)\b.{0,40}\b(?:liking|videos?|tasks?|rating|reviews?|telegram)|cashbacks?\s+of\s+(?:rs\.?|inr)?\s*\d+)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "message_content",
        "generic_greeting",
        8.0,
        "Uses a generic greeting instead of your name",
        re.compile(
            r"\b(?:dear\s+(?:customers?|users?|valued\s+members?|account\s+holders?))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "message_content",
        "regional_scam_phrase",
        35.0,
        "Contains a common Hindi/Telugu/Hinglish scam phrase",
        re.compile(
            r"\b(?:khata\s+(?:band|block)|turant\s+otps?|upi\s+pin\s+darj|paise\s+bhejo|account\s+block\s+avthundi|ventane\s+otps?|lottery\s+lo|fee\s+kattandi|refund\s+kosam)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "message_content",
        "digital_arrest",
        42.0,
        "Digital-arrest / courier-authority coercion scam pattern",
        re.compile(
            r"\b(?:digital\s+arrest|do\s+not\s+disconnect|don'?t\s+disconnect|stay\s+on\s+(?:the\s+)?(?:video\s+)?call|(?:fedex|dhl|bluedart|parcel|courier)\b.{0,80}\b(?:illegal|drugs|narcotics|customs)\b|(?:mumbai|delhi|cyber)?\s*police\b.{0,40}\b(?:will\s+call|calling|case|arrest|warrant)|(?:cbi|ed|narcotics)\b.{0,40}\b(?:will\s+call|case|arrest|investigation|warrant))\b",
            re.IGNORECASE | re.DOTALL,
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

_HIGH_RISK_INDICATORS = {"threat_action", "payment_request", "urgency"}

_MAINTENANCE_POWER_CUT_RE = re.compile(
    r"\b(?:scheduled|maintenance|planned|repair|shutdown)\b.{0,60}\bpower\s+cut\b|\bpower\s+cut\b.{0,60}\b(?:scheduled|maintenance|planned|repair|shutdown)\b",
    re.IGNORECASE | re.DOTALL,
)
_ACTION_REQUEST_RE = re.compile(
    r"\b(?:pay|payment|bill|billing|update|link|click|verify|call\s+us|call\s+\+?\d|otp|pin|cvv|disconnect|suspended|blocked)\b",
    re.IGNORECASE,
)
_INFO_OTP_RE = re.compile(
    r"\b(?:(?:your\s+)?otps?\s+(?:for\s+[\w\s.&-]{1,30}\s+)?is\s+\d{4,8}|(?:use\s+)?(?:otp|code|pin)\s+\d{4,8}\s+to\s+(?:complete|verify|log\s*in|login|sign\s*in|confirm|authenticate))\b",
    re.IGNORECASE,
)
_OTP_SHARE_REQUEST_RE = re.compile(
    r"\b(?:share|send|tell|give|forward|enter|submit|provide|read\s+out|verify)\b.{0,25}\b(?:otp|code|pin)\b|\b(?:otp|code|pin)\b.{0,20}\b(?:share|send|tell|give|forward|enter|submit|provide)\b",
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

    if prob_phishing < 0.65:
        return None

    weight = _clamp_weight((prob_phishing - 0.5) * 100.0, cap=50.0)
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

        # Pass 1: collect all rule matches with base weights
        for layer, indicator, base_weight, reason, pattern in _RULES:
            match = pattern.search(text)
            if not match:
                continue

            matched_text = match.group(0).strip()
            clamped = _clamp_weight(base_weight)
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
        # Exempt scheduled/maintenance power cuts with no payment/update/call request
        is_scheduled_power_cut = bool(
            _MAINTENANCE_POWER_CUT_RE.search(text) and not _ACTION_REQUEST_RE.search(text)
        )
        if is_scheduled_power_cut:
            findings = [f for f in findings if f.indicator != "threat_action"]
            matched_indicators.discard("threat_action")
        # Exempt informational OTPs ("Your OTP for Zomato is 4567") unless it asks to share/send/tell it
        is_info_otp = bool(
            _INFO_OTP_RE.search(text) and not _OTP_SHARE_REQUEST_RE.search(text)
        )
        if is_info_otp:
            findings = [f for f in findings if f.indicator != "credential_request"]
            matched_indicators.discard("credential_request")
        
        # Pass 2: apply safe-context dampening ONLY if no high-risk indicator is present
        has_high_risk = bool(matched_indicators & _HIGH_RISK_INDICATORS)
        if has_safe_context and not has_high_risk:
            for f in findings:
                if f.indicator == "brand_impersonation":
                    f.weight = _clamp_weight(f.weight * 0.35)
                elif f.indicator == "credential_request":
                    f.weight = _clamp_weight(f.weight * 0.25)

        # Pass 3: combo finding for credential_request + (threat_action or payment_request)
        if "credential_request" in matched_indicators and (
            "threat_action" in matched_indicators or "payment_request" in matched_indicators
        ):
            findings.append(
                Finding(
                    layer="message_content",
                    indicator="combo",
                    evidence="Combines a credential request with a threat or payment demand",
                    weight=30.0,
                    match=None,
                )
            )

        # Pass 4: optional ML layer
        resolved_model = _resolve_model_path(model_path)
        ml_item = _ml_finding(text, resolved_model)
        if ml_item is not None:
            only_brand = matched_indicators == {"brand_impersonation"}
            if (not matched_indicators and has_safe_context and ml_item.weight < 25.0) or (only_brand and ml_item.weight < 25.0):
                ml_item.weight = _clamp_weight(ml_item.weight * 0.4, cap=50.0)
            if ml_item.weight > 0.0:
                findings.append(ml_item)

        return findings
    except Exception:
        return []