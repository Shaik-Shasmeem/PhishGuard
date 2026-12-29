from __future__ import annotations

import json
from pathlib import Path

import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report

ROOT = Path(__file__).resolve().parent
TRAIN_PATH = ROOT / "train_data.json"
EVAL_PATH = ROOT / "tests" / "dataset.json"
MODEL_OUT = ROOT / "models" / "phish_tfidf_lr.joblib"


def _normalize(text: str) -> str:
    return " ".join(text.lower().split())


def main() -> None:
    if not TRAIN_PATH.exists():
        raise FileNotFoundError(f"Training data not found at {TRAIN_PATH}")

    train_rows = json.loads(TRAIN_PATH.read_text(encoding="utf-8-sig"))
    eval_texts: set[str] = set()
    if EVAL_PATH.exists():
        eval_rows = json.loads(EVAL_PATH.read_text(encoding="utf-8-sig"))
        eval_texts = {_normalize(r["text"]) for r in eval_rows if isinstance(r, dict) and r.get("text")}

    # Leakage guard: skip any row whose normalized text appears in the eval set
    filtered = [
        r for r in train_rows
        if isinstance(r, dict) and r.get("text") and _normalize(r["text"]) not in eval_texts
    ]
    skipped = len(train_rows) - len(filtered)
    if skipped:
        print(f"Leakage guard skipped {skipped} overlapping row(s).")

    texts = [r["text"] for r in filtered]
    labels = [1 if str(r["label"]).lower() in {"phishing", "spam", "malicious", "1", "true"} else 0 for r in filtered]

    vectorizer = TfidfVectorizer(
        ngram_range=(1, 2),
        min_df=1,
        max_features=5000,
        sublinear_tf=True,
    )
    X = vectorizer.fit_transform(texts)

    classifier = LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42)
    classifier.fit(X, labels)

    preds = classifier.predict(X)
    print(f"Trained on {len(texts)} samples | Train accuracy: {accuracy_score(labels, preds):.3f}")
    print(classification_report(labels, preds, target_names=["legit", "phishing"], zero_division=0))

    MODEL_OUT.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"vectorizer": vectorizer, "classifier": classifier}, MODEL_OUT)
    size_kb = MODEL_OUT.stat().st_size / 1024
    print(f"Saved model to {MODEL_OUT} ({size_kb:.1f} KB)")


if __name__ == "__main__":
    main()