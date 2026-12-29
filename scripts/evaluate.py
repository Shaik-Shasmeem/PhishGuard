"""Evaluate the pipeline on a labelled dataset and write docs/evaluation.md.

    python scripts/evaluate.py [--dataset tests/dataset.json] [--out docs/evaluation.md]

Dataset: JSON list of {id, input, input_type, label: "phishing"|"legit", technique}.
Two readings: "lenient" (suspicious + malicious = phishing) and "strict" (only malicious = phishing).
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.pipeline import analyze  # noqa: E402

READINGS = {"lenient": {"suspicious", "malicious"}, "strict": {"malicious"}}


def ratio(n: float, d: float) -> float:
    return n / d if d else 0.0


def metrics(rows: list[dict], flagged: set[str]) -> dict:
    tp = fp = tn = fn = 0
    for r in rows:
        pred, actual = r["verdict"] in flagged, r["label"] == "phishing"
        tp += pred and actual
        fp += pred and not actual
        tn += (not pred) and (not actual)
        fn += (not pred) and actual
    p, rec = ratio(tp, tp + fp), ratio(tp, tp + fn)
    return dict(tp=tp, fp=fp, tn=tn, fn=fn, accuracy=ratio(tp + tn, len(rows)), precision=p, recall=rec,
                f1=ratio(2 * p * rec, p + rec), fpr=ratio(fp, fp + tn), fnr=ratio(fn, fn + tp))


def load(path: Path) -> list[dict]:
    data = json.loads(path.read_text(encoding="utf-8"))
    for i, d in enumerate(data):
        for k in ("id", "input", "input_type", "label", "technique"):
            if k not in d:
                raise SystemExit(f"{path}: item {i} is missing '{k}'")
        if d["label"] not in ("phishing", "legit"):
            raise SystemExit(f"{path}: item {d['id']} has label {d['label']!r}; expected phishing|legit")
    return data


def pct(x: float) -> str:
    return f"{x * 100:.1f}%"


def md_escape(s: str) -> str:
    return s.replace("|", "\\|").replace("\n", " ")


def section(name: str, rows: list[dict], flagged: set[str]) -> list[str]:
    m = metrics(rows, flagged)
    out = [f"## {name.capitalize()} reading: {' + '.join(sorted(flagged, reverse=True))} counts as phishing", "",
           "| | Predicted phishing | Predicted legit |", "|---|---:|---:|",
           f"| **Actually phishing** | {m['tp']} (TP) | {m['fn']} (FN) |",
           f"| **Actually legit** | {m['fp']} (FP) | {m['tn']} (TN) |", "",
           "| Metric | Value |", "|---|---:|"]
    for label, key in [("Accuracy", "accuracy"), ("Precision", "precision"), ("Recall", "recall"), ("F1", "f1"),
                       ("False-positive rate", "fpr"), ("False-negative rate", "fnr")]:
        out.append(f"| {label} | {pct(m[key])} |")
    out += ["", "### Per technique", "", "| Technique | N | Correct | Accuracy |", "|---|---:|---:|---:|"]
    by = defaultdict(list)
    for r in rows:
        by[r["technique"]].append(r)
    for t, rs in sorted(by.items()):
        ok = sum((r["verdict"] in flagged) == (r["label"] == "phishing") for r in rs)
        out.append(f"| {md_escape(t)} | {len(rs)} | {ok} | {pct(ratio(ok, len(rs)))} |")
    wrong = [r for r in rows if (r["verdict"] in flagged) != (r["label"] == "phishing")]
    out += ["", f"### Misclassified ({len(wrong)})", ""]
    if not wrong:
        out.append("None.")
    for r in wrong:
        kind = "false negative (missed phishing)" if r["label"] == "phishing" else "false positive (legit flagged)"
        top = ", ".join(f"`{f.indicator}` ({f.weight:g})" for f in sorted(r["findings"], key=lambda f: -f.weight)[:3]) or "none"
        out += [f"- **{r['id']}**, {kind}: technique `{r['technique']}`, verdict **{r['verdict']}**, score **{r['score']}**, top findings: {top}",
                f"  > {md_escape(r['input'].strip())[:160]}"]
    return out + [""]


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dataset", default=str(ROOT / "tests" / "dataset.json"))
    ap.add_argument("--out", default=str(ROOT / "docs" / "evaluation.md"))
    a = ap.parse_args()
    path = Path(a.dataset)
    if not path.exists():
        raise SystemExit(f"Dataset not found: {path}. Use --dataset tests/dataset_sample.json until the real one arrives.")
    data = load(path)
    rows = []
    for d in data:
        r = analyze(d["input"], d["input_type"])
        rows.append({**d, "verdict": r.verdict, "score": r.risk_score, "findings": r.findings})

    n_p = sum(r["label"] == "phishing" for r in rows)
    try:
        shown = path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        shown = str(path)
    md = ["# PhishGuard evaluation", "",
          f"Generated {date.today()} by `scripts/evaluate.py` from `{shown}`.", "",
          f"**Dataset size: {len(rows)} examples** ({n_p} phishing, {len(rows) - n_p} legit).", "",
          "> **Caveats.** Finding weights and verdict thresholds were **hand-tuned**, not learned from data, "
          "and the tuning was done while looking at similar examples, so these numbers are optimistic. "
          + ("With a dataset this small, one example moves a rate by several points: treat the figures as a smoke test, not a benchmark. " if len(rows) < 100 else "")
          + "Report results on data the weights were never tuned on.", ""]
    for name, flagged in READINGS.items():
        md += section(name, rows, flagged)
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(md), encoding="utf-8")
    lm, sm = metrics(rows, READINGS["lenient"]), metrics(rows, READINGS["strict"])
    print(f"{len(rows)} examples | lenient acc {pct(lm['accuracy'])} F1 {pct(lm['f1'])} | strict acc {pct(sm['accuracy'])} F1 {pct(sm['f1'])} | wrote {out}")


if __name__ == "__main__":
    main()
