# PhishGuard

PhishGuard is an offline, explainable phishing detector for URLs, emails and SMS messages. You paste suspicious text into a web console (or call the API) and get back a verdict (**Safe**, **Suspicious** or **Malicious**), a 0-100 risk score, and the exact evidence behind it, with the suspicious phrases highlighted in your own text. It runs entirely on your machine with FastAPI and SQLite, and it never sends your messages to a third party.

## The problem

Phishing is the most common way people lose money and accounts, and in India it often arrives by SMS ("your SBI KYC expires today") or a spoofed email that looks like Amazon or a bank. Most tools either give a bare yes/no that nobody trusts, or they upload your message to a cloud service. People need to know **why** something is risky so they can learn to spot it themselves, and they need a check that keeps private messages private.

## How it works: four analysis layers

Each layer returns *findings* (indicator, human-readable evidence, weight 0-100). The scorer combines them like independent probabilities, `score = 100 * (1 - prod(1 - w/100))`, so several weak signals add up and the total never exceeds 100. Default thresholds: Suspicious from 30, Malicious from 65.

| # | Layer | What it checks | Status |
|---|---|---|---|
| 1 | **URL** | lookalike and typosquatted domains (`paypa1`), IP-address hosts, suspicious TLDs, link shorteners, punycode / odd characters, misleading paths, plain HTTP | working |
| 2 | **Email sender** | display name vs. real sender domain, Reply-To mismatch, link text that shows one address but points to another, failed SPF/DKIM/DMARC results | working |
| 3 | **Message content** | urgency and threats, requests for OTP/PIN/CVV, KYC and prize lures, impersonation wording, **digital-arrest scams** (fake police/CBI/courier "stay on the call" threats), **Telugu/Hindi scam phrases** (including Hinglish) | working (`app/message_analyzer.py`, contract in `docs/CONTRACT.md`) |
| 4 | **ML** | a TF-IDF + logistic-regression text classifier (`models/phish_tfidf_lr.joblib`) whose output joins the other findings as the `ml` layer; its weight is capped at 50, so it can never outweigh the rules on its own | **experimental**: wired in and loads, but trained on a small set, so at the 0.65 threshold it currently changes no verdict; all reported results come from the rule layers |

If you force an input type that clearly doesn't match the text (a bare URL sent as "email", or an "email" without headers), PhishGuard falls back to auto-detection, and URL checks always run on every URL found.

### Who built what

| Person | Parts |
|---|---|
| **Shaik Shasmeem** | backend (FastAPI, SQLite history), URL analyser, email parser, scoring, dashboard |
| **S. Bhavyasri** | message analyser, ML model, dataset, evaluation |

## Explainable verdict

Every result contains:

- a **verdict** in words (Safe / Suspicious / Malicious), not colour alone;
- a **risk score** from 0 to 100, shown as a meter with the two thresholds marked;
- **highlighted reasons**: the analysed text with `<mark>` spans you can hover for the reason;
- a **findings table** grouped by layer, with evidence and weight for each finding;
- a **"What should I do?"** box with 2-4 plain-language tips chosen from the findings (also returned as `advice` by the API). Suspicious and Malicious results always include the cybercrime.gov.in / 1930 reporting tip; Safe results carry a reminder that no tool is perfect;
- **EN / తెలుగు / हिंदी** switch for the tips, the verdict sentence and the helpline line (the choice is remembered in the browser; default English). `advice` stays English and `advice_ids` lets clients translate;
- a **"Download report"** button that opens a print-friendly report page (also available from history entries): use the browser's Print, then Save as PDF;
- a **"Spot the difference"** view for lookalike domains, showing the fake and real domain side by side with the differing characters marked (`paypa[1]` vs `paypa[l]`).

## Run it (Windows PowerShell)

Requires Python 3.10 or newer.

```powershell
cd C:\Users\User\phishguard
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload
```

Then open:

- **Console:** http://127.0.0.1:8000/dashboard/
- **Interactive API docs:** http://127.0.0.1:8000/docs

Optional settings (see `.env.example`; set them in the shell before starting, they are not read from a file):

```powershell
$env:PHISHGUARD_SUSPICIOUS = "30"     # score at or above which = Suspicious
$env:PHISHGUARD_MALICIOUS  = "65"     # score at or above which = Malicious
$env:PHISHGUARD_DB         = "phishguard.db"
```

## Dashboard

Static files in `dashboard/` served by FastAPI. There is no build step and no external CDN, so it works offline.

**Analyse page**
- large input box with an auto / url / email / sms selector;
- verdict stamp, risk meter, highlighted text with hover reasons, findings table grouped by layer;
- seven one-click examples: a lookalike-domain URL, an IP-address URL, an SBI KYC SMS, a no-link SBI OTP scam SMS (shows the message layer working without any URL), a fake Amazon email with a display-name mismatch, a legitimate bank OTP SMS and a legitimate delivery email.

**Dashboard page**
- verdict counts, average risk and a risk-score distribution chart (plain SVG);
- top indicators across all analyses;
- history table with a verdict filter; click a row to reopen the full analysis;
- **Clear history**: a danger button in a separate "Danger zone". It opens an in-page dialog that states how many analyses will be permanently deleted and requires you to type `CLEAR` before the Delete button enables. Cancel or Escape closes it. Afterwards it shows "History cleared (N analyses deleted)" and refreshes the stats and table.

## API

| Endpoint | Purpose |
|---|---|
| `POST /analyze` | body `{"input": "...", "input_type": "auto\|url\|email\|sms"}`; returns verdict, score, findings, highlighted text; saves to history |
| `GET /history` | recent analyses; query `limit`, `offset`, `verdict` |
| `GET /history/{id}` | one saved analysis in full (404 if missing) |
| `DELETE /history?confirm=CLEAR` | deletes all history and returns `{"deleted": N}`; any other `confirm` value returns 400 and deletes nothing |
| `GET /advice/i18n` | all advice tips, verdict sentences and labels in English / Telugu / Hindi, keyed by stable id (`advice_ids` in an analysis result) |
| `GET /stats` | totals, verdict counts, risk-score distribution, top indicators |
| `GET /dashboard/` | the web console |

```powershell
$body = @{ input = "http://paypa1-secure-login.top/verify/account" } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/analyze -ContentType "application/json" -Body $body
```

For emails, send the raw text including `From:`, `Reply-To:` and `Subject:` headers.

## Tests and evaluation

```powershell
python -m pytest -q                                            # unit + API tests (83 tests)
python scripts/evaluate.py --dataset tests/dataset_sample.json # writes docs/evaluation.md
python scripts/evaluate.py                                     # uses tests/dataset.json (86 examples)
```

The evaluation script runs every labelled example through the pipeline and writes `docs/evaluation.md`: confusion matrix, accuracy, precision, recall, F1, false-positive and false-negative rates, results per technique, and every misclassified example with its score and top findings. It reports two readings: *lenient* (Suspicious and Malicious both count as phishing) and *strict* (only Malicious counts).

## Results

Measured by `python scripts/evaluate.py` on `tests/dataset.json`: **86 examples** (43 phishing, 43 legit). Full per-technique results and every misclassified example are in [`docs/evaluation.md`](docs/evaluation.md).

| Metric | Lenient (Suspicious + Malicious = phishing) | Strict (only Malicious = phishing) |
|---|---:|---:|
| Accuracy | 95.3% | 64.0% |
| Precision | 97.6% | 100.0% |
| Recall | 93.0% | 27.9% |
| F1 | 95.2% | 43.6% |
| False-positive rate | 2.3% | 0.0% |
| False-negative rate | 7.0% | 72.1% |
| Confusion matrix (TP / FN / FP / TN) | 40 / 3 / 1 / 42 | 12 / 31 / 0 / 43 |

How to read this:

- **One legitimate message was flagged** (lenient reading only): `Use OTP 334812 to complete your IRCTC ticket booking. Valid for 15 minutes.` scored 40 (Suspicious) because the rules read "OTP" as a credential request. It is a genuine information-only OTP, so this is a false positive. No legitimate example reached Malicious.
- **The strict reading is low on recall** because most phishing lands in *Suspicious* (score 30-64) rather than *Malicious* (65+), so it measures how often we are fully confident, not how often we notice something.
- **Three phishing examples were missed** in the lenient reading: a "confirm your account password within 24 hours" message, a cashback/prize lure, and a "login approval, enter your verification code" notice. All three are short and have no link.
- **Most verdicts come from the rules, not the ML layer.** The ML finding is only added when the model's phishing probability is at least 0.65, and its weight is capped at 50. On this dataset the model's highest probability for any example was 0.60, so it did not fire on any of the 86 examples: every number above is driven by the rule layers.
- **Honest caveat:** the dataset was written by the team, not collected from real traffic, and the finding weights and thresholds were tuned while looking at similar examples. These numbers are therefore optimistic and should not be read as accuracy on real-world messages.

## Limitations

- **Offline only.** There are no reputation lookups: no Google Safe Browsing, VirusTotal, WHOIS/domain-age or live DNS. A brand-new malicious domain with no lookalike or structural tell will not be caught by the URL layer, and a long-lived bad domain is not recognised as bad.
- **Hand-tuned weights.** Finding weights and the 30 / 65 thresholds were set by hand, not learned from data, and were adjusted while looking at examples similar to the ones in the sample set. Treat reported accuracy as optimistic.
- **Phishing on legitimate platforms passes the URL layer.** A credential-harvesting page on Google Forms, a Notion or GitHub page, or a Microsoft/Firebase-hosted site has a trustworthy domain, so URL checks find nothing. Only the message wording or sender checks can flag it.
- **Small, self-written dataset.** The evaluation set has 86 examples written by the team, not real-world traffic, and the weights were tuned on similar examples. With so few examples one case moves a rate by more than a point, so the results are a smoke test and not a benchmark.
- **Language coverage is partial.** Wording checks cover English plus a list of common Hindi, Telugu and Hinglish scam phrases. Free-form sentences in other languages, or in Telugu/Hindi outside those phrases, are not understood, and the brand list is India-focused.
- **Email handling is basic.** It parses pasted raw text. It does not fetch attachments or follow redirects, and it can't verify SPF/DKIM/DMARC itself, only read the results already recorded in the headers.

## Layout

| path | role |
|---|---|
| `app/schemas.py` | shared Pydantic contract (`Finding`, `AnalysisResult`) |
| `app/url_analyzer.py` | URL extraction and all URL checks |
| `app/email_parser.py` | raw-email parsing; display-name, Reply-To and link-text mismatch |
| `app/message_analyzer.py` | message-content layer (rules plus the ML classifier), see `docs/CONTRACT.md` |
| `app/scoring.py` | findings to score, verdict and highlighted text |
| `app/pipeline.py` | type detection, runs the layers, scores |
| `app/db.py`, `app/main.py` | SQLite history and FastAPI endpoints |
| `dashboard/` | static web console |
| `scripts/evaluate.py` | evaluation report generator |
| `tests/` | tests and sample dataset |
