from __future__ import annotations

import json
from pathlib import Path

from app.message_analyzer import analyze_message

ROOT = Path(__file__).resolve().parent.parent
DATASET_PATH = ROOT / "tests" / "dataset.json"
TRAIN_DATA_PATH = ROOT / "train_data.json"


def _risk_score(findings: list) -> float:
    return min(100.0, sum(f.weight for f in findings))


def test_schema_and_contract_bounds():
    findings = analyze_message(
        "URGENT: Your SBI account will be blocked. Share the OTP sent to your phone.",
        "sms",
    )
    assert len(findings) >= 1
    for f in findings:
        assert f.layer in {"message_content", "impersonation", "ml"}
        assert isinstance(f.indicator, str) and f.indicator
        assert isinstance(f.evidence, str) and f.evidence
        assert 0.0 <= f.weight <= 100.0
        if f.layer == "ml":
            assert f.weight <= 50.0


def test_graceful_missing_model(tmp_path: Path):
    missing = tmp_path / "does_not_exist.joblib"
    findings = analyze_message(
        "URGENT: Verify KYC and OTP immediately.",
        "email",
        model_path=missing,
    )
    assert all(f.layer in {"message_content", "impersonation"} for f in findings)


def test_empty_input():
    assert analyze_message("   ", "email") == []


def test_regional_scam_detection():
    hindi_findings = analyze_message(
        "Aapka bank khata band ho jayega. Turant OTP bhejein.", "sms"
    )
    telugu_findings = analyze_message(
        "Mee SBI bank account block avthundi. Ventane OTP cheppandi.", "sms"
    )
    assert any(f.indicator == "regional_scam_phrase" for f in hindi_findings)
    assert any(f.indicator == "regional_scam_phrase" for f in telugu_findings)


def test_no_train_eval_leakage():
    train_rows = json.loads(TRAIN_DATA_PATH.read_text(encoding="utf-8"))
    eval_rows = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
    train_set = {r["text"].strip().lower() for r in train_rows}
    eval_set = {r["input"].strip().lower() for r in eval_rows}
    assert train_set.isdisjoint(eval_set)


def test_evaluation_metrics_and_report(capsys):
    rows = json.loads(DATASET_PATH.read_text(encoding="utf-8"))
    msg_rows = [r for r in rows if r["input_type"] in {"email", "sms"}]
    assert len([r for r in rows if r["label"] == "phishing"]) >= 40
    assert len([r for r in rows if r["label"] == "legit"]) >= 40

    threshold = 35.0
    tp = fp = tn = fn = 0

    for row in msg_rows:
        findings = analyze_message(row["input"], row["input_type"])
        pred_phishing = _risk_score(findings) >= threshold
        actual_phishing = row["label"] == "phishing"

        if pred_phishing and actual_phishing:
            tp += 1
        elif pred_phishing and not actual_phishing:
            fp += 1
        elif not pred_phishing and actual_phishing:
            fn += 1
        else:
            tn += 1

    total = tp + fp + tn + fn
    accuracy = (tp + tn) / total if total else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0
    fnr = fn / (fn + tp) if (fn + tp) else 0.0

    print(
        f"\nEVAL (threshold={threshold}, n={total}): "
        f"acc={accuracy:.3f} prec={precision:.3f} rec={recall:.3f} f1={f1:.3f} "
        f"fpr={fpr:.3f} fnr={fnr:.3f} (TP={tp}, FP={fp}, TN={tn}, FN={fn})"
    )

    assert accuracy >= 0.85
    assert fpr <= 0.15
def test_digital_arrest_scam_flagged():
    from app.pipeline import analyze

    msg = "FedEx: your parcel contains illegal items. Mumbai police will call you. Do not disconnect."
    r = analyze(msg)
    assert r.verdict in {"suspicious", "malicious"}, [(f.indicator, f.weight) for f in r.findings]
    indicators = {f.indicator for f in r.findings}
    assert "digital_arrest" in indicators, indicators


def test_scheduled_power_cut_is_safe():
    from app.pipeline import analyze

    msg = "Scheduled power cut tomorrow 10 AM–2 PM for maintenance in your area. - APSPDCL"
    r = analyze(msg)
    assert r.verdict == "safe", [(f.indicator, f.weight) for f in r.findings]
    indicators = {f.indicator for f in r.findings}
    assert "threat_action" not in indicators, indicators

def test_scheduled_power_cut_routine_transformer_maintenance_is_safe():
    msg = (
        "APSPDCL Update: There will be a scheduled power cut tomorrow between "
        "10:00 AM and 1:30 PM in Kanuru for routine transformer maintenance. "
        "Inconvenience regretted."
    )
    findings = analyze_message(msg)
    assert not any(f.indicator == "threat_action" for f in findings)
    assert sum(f.weight for f in findings) < 35.0