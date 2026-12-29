# Message analyser contract

Your file: `app/message_analyzer.py`. You only need to implement one function:

```python
def analyze_message(text: str, input_type: str) -> list[Finding]
```

## Input

| `input_type` | `text` is |
|---|---|
| `"sms"` | the raw SMS, exactly as pasted |
| `"email"` | the subject, a blank line, then the plain-text body (HTML already stripped; headers already removed) |

Never called with `"url"`.

## Output: a list of `Finding` (`app/schemas.py`)

```python
Finding(
    layer="message_content",        # or "impersonation"
    indicator="otp_request",        # short snake_case id, stable (the dashboard counts these)
    evidence='Asks for your OTP: "share the OTP sent to your phone"',   # human sentence, quote the text
    weight=40,                      # 0-100, see below
    match="share the OTP sent to your phone",   # OPTIONAL exact substring of `text` to highlight
)
```

Return `[]` if nothing is suspicious. Don't raise: if you do, the pipeline logs it and carries on without your findings.

### What NOT to do
- URLs, link shorteners, lookalike domains: already done by `url_analyzer.py`.
- Sender / Reply-To / display-name checks: already done by `email_parser.py`.
- Scoring, verdict, highlighting: done by `scoring.py`. You just return findings.

## Choosing `weight`

`weight` = "how strongly does this alone suggest fraud". The scorer combines all findings like independent
probabilities (`score = 100 * (1 - Π(1 - w/100))`), so several weak signals add up and the total never exceeds 100.

| weight | meaning | example |
|---|---|---|
| 5-12 | weak, common in legit mail too | generic greeting, ALL CAPS, many `!` |
| 15-25 | suggestive | urgency ("within 24 hours"), prize/refund lure |
| 30-45 | strong | asks for OTP/PIN/CVV/password, threat of account block, KYC-update demand |
| 50+ | near-conclusive | asks for card number + CVV + OTP together, gift-card/crypto payment demand |

Default verdict thresholds: **suspicious ≥ 30, malicious ≥ 65** (override with env vars
`PHISHGUARD_SUSPICIOUS`, `PHISHGUARD_MALICIOUS`). Roughly: two 35s ≈ 58, three 35s ≈ 73.

## `match` (highlighting)

If you set `match`, every case-insensitive occurrence of it in the original input is wrapped in
`<mark title="indicator">…</mark>` in `highlighted_text`. Keep it short and exact (the phrase, not the sentence).
Leave it `None` if there is nothing specific to point at.

## Testing your function

```powershell
python -c "from app.message_analyzer import analyze_message; print(analyze_message('Share your OTP now or account blocked', 'sms'))"
python -m pytest -q          # whole suite
```
End to end: `POST /analyze` with `{"input": "<your sms>", "input_type": "sms"}`; your findings appear in `findings`.
Add tests in `tests/test_message_analyzer.py`.
