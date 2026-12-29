# PhishGuard

Offline phishing detector for URLs, emails and SMS. FastAPI + SQLite, no external lookups.

## Run (Windows PowerShell)

```powershell
cd C:\Users\User\phishguard
python -m pip install -r requirements.txt
python -m uvicorn app.main:app --reload      # http://127.0.0.1:8000/docs
python -m pytest -q                          # tests
```

## Try it

```powershell
$body = @{ input = "http://paypa1-secure-login.xyz/verify" } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8000/analyze -ContentType "application/json" -Body $body
Invoke-RestMethod http://127.0.0.1:8000/history
Invoke-RestMethod http://127.0.0.1:8000/stats
```

`input_type` is `auto` (default), `url`, `email` or `sms`. Email = raw text with `From:`, `Reply-To:`, `Subject:` headers.

## Layout

| file | role |
|---|---|
| `app/schemas.py` | shared Pydantic contract (`Finding`, `AnalysisResult`) |
| `app/url_analyzer.py` | URL extraction + all URL checks |
| `app/email_parser.py` | raw-email parsing, display-name / Reply-To / link-text mismatch |
| `app/message_analyzer.py` | **teammate's stub**, see `docs/CONTRACT.md` |
| `app/scoring.py` | findings -> score, verdict, highlighted text |
| `app/pipeline.py` | auto-detect type, run layers, score |
| `app/db.py`, `app/main.py` | SQLite history, FastAPI endpoints |

Thresholds: `PHISHGUARD_SUSPICIOUS` (default 30), `PHISHGUARD_MALICIOUS` (default 65). DB file: `PHISHGUARD_DB` (default `phishguard.db`).
