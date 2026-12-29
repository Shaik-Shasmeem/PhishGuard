# PhishGuard evaluation

Generated 2026-12-29 by `scripts/evaluate.py` from `tests/dataset.json`.

**Dataset size: 86 examples** (43 phishing, 43 legit).

> **Caveats.** Finding weights and verdict thresholds were **hand-tuned**, not learned from data, and the tuning was done while looking at similar examples, so these numbers are optimistic. With a dataset this small, one example moves a rate by several points: treat the figures as a smoke test, not a benchmark. Report results on data the weights were never tuned on.

## Lenient reading: suspicious + malicious counts as phishing

| | Predicted phishing | Predicted legit |
|---|---:|---:|
| **Actually phishing** | 40 (TP) | 3 (FN) |
| **Actually legit** | 3 (FP) | 40 (TN) |

| Metric | Value |
|---|---:|
| Accuracy | 93.0% |
| Precision | 93.0% |
| Recall | 93.0% |
| F1 | 93.0% |
| False-positive rate | 7.0% |
| False-negative rate | 7.0% |

### Per technique

| Technique | N | Correct | Accuracy |
|---|---:|---:|---:|
| appt_reminder | 3 | 3 | 100.0% |
| bank_stmt | 3 | 3 | 100.0% |
| baseline_url | 1 | 1 | 100.0% |
| bill_paid | 3 | 3 | 100.0% |
| calendar_invite | 3 | 3 | 100.0% |
| card_lock | 3 | 3 | 100.0% |
| credential_harvest | 3 | 3 | 100.0% |
| delivery_notice | 3 | 0 | 0.0% |
| fee_lure | 3 | 3 | 100.0% |
| hr_notice | 3 | 3 | 100.0% |
| invoice_lure | 3 | 3 | 100.0% |
| job_scam | 3 | 3 | 100.0% |
| kyc_threat | 3 | 3 | 100.0% |
| legal_threat | 3 | 3 | 100.0% |
| lookalike_url | 1 | 1 | 100.0% |
| mfa_reset | 3 | 0 | 0.0% |
| newsletter | 3 | 3 | 100.0% |
| otp_warning | 3 | 3 | 100.0% |
| power_cut | 3 | 3 | 100.0% |
| prize_bait | 3 | 3 | 100.0% |
| promo_optout | 3 | 3 | 100.0% |
| receipt | 3 | 3 | 100.0% |
| refund_lure | 3 | 3 | 100.0% |
| regional_hindi | 3 | 3 | 100.0% |
| regional_telugu | 3 | 3 | 100.0% |
| salary_credit | 3 | 3 | 100.0% |
| train_alert | 3 | 3 | 100.0% |
| txn_alert | 3 | 3 | 100.0% |
| urgency_otp | 3 | 3 | 100.0% |
| work_email | 3 | 3 | 100.0% |

### Misclassified (6)

- **14**, false negative (missed phishing): technique `mfa_reset`, verdict **safe**, score **27**, top findings: `ml_phishing_probability` (26.8)
  > Security Notice  Someone requested a login approval. Enter your verification code.
- **28**, false negative (missed phishing): technique `mfa_reset`, verdict **safe**, score **27**, top findings: `ml_phishing_probability` (26.8)
  > Security Notice  Someone requested a login approval. Enter your verification code. (Ref #28)
- **42**, false negative (missed phishing): technique `mfa_reset`, verdict **safe**, score **27**, top findings: `ml_phishing_probability` (26.8)
  > Security Notice  Someone requested a login approval. Enter your verification code. (Ref #42)
- **44**, false positive (legit flagged): technique `delivery_notice`, verdict **suspicious**, score **36**, top findings: `ml_phishing_probability` (23.83), `credential_request` (10), `brand_impersonation` (6.3)
  > Your BlueDart shipment has been delivered. Do not share OTP with anyone.
- **58**, false positive (legit flagged): technique `delivery_notice`, verdict **suspicious**, score **36**, top findings: `ml_phishing_probability` (24.31), `credential_request` (10), `brand_impersonation` (6.3)
  > Your BlueDart shipment has been delivered. Do not share OTP with anyone. [ID 16]
- **72**, false positive (legit flagged): technique `delivery_notice`, verdict **suspicious**, score **36**, top findings: `ml_phishing_probability` (23.83), `credential_request` (10), `brand_impersonation` (6.3)
  > Your BlueDart shipment has been delivered. Do not share OTP with anyone. [ID 30]

## Strict reading: malicious counts as phishing

| | Predicted phishing | Predicted legit |
|---|---:|---:|
| **Actually phishing** | 16 (TP) | 27 (FN) |
| **Actually legit** | 0 (FP) | 43 (TN) |

| Metric | Value |
|---|---:|
| Accuracy | 68.6% |
| Precision | 100.0% |
| Recall | 37.2% |
| F1 | 54.2% |
| False-positive rate | 0.0% |
| False-negative rate | 62.8% |

### Per technique

| Technique | N | Correct | Accuracy |
|---|---:|---:|---:|
| appt_reminder | 3 | 3 | 100.0% |
| bank_stmt | 3 | 3 | 100.0% |
| baseline_url | 1 | 1 | 100.0% |
| bill_paid | 3 | 3 | 100.0% |
| calendar_invite | 3 | 3 | 100.0% |
| card_lock | 3 | 3 | 100.0% |
| credential_harvest | 3 | 0 | 0.0% |
| delivery_notice | 3 | 3 | 100.0% |
| fee_lure | 3 | 0 | 0.0% |
| hr_notice | 3 | 3 | 100.0% |
| invoice_lure | 3 | 0 | 0.0% |
| job_scam | 3 | 0 | 0.0% |
| kyc_threat | 3 | 0 | 0.0% |
| legal_threat | 3 | 3 | 100.0% |
| lookalike_url | 1 | 1 | 100.0% |
| mfa_reset | 3 | 0 | 0.0% |
| newsletter | 3 | 3 | 100.0% |
| otp_warning | 3 | 3 | 100.0% |
| power_cut | 3 | 0 | 0.0% |
| prize_bait | 3 | 0 | 0.0% |
| promo_optout | 3 | 3 | 100.0% |
| receipt | 3 | 3 | 100.0% |
| refund_lure | 3 | 0 | 0.0% |
| regional_hindi | 3 | 3 | 100.0% |
| regional_telugu | 3 | 3 | 100.0% |
| salary_credit | 3 | 3 | 100.0% |
| train_alert | 3 | 3 | 100.0% |
| txn_alert | 3 | 3 | 100.0% |
| urgency_otp | 3 | 3 | 100.0% |
| work_email | 3 | 3 | 100.0% |

### Misclassified (27)

- **2**, false negative (missed phishing): technique `kyc_threat`, verdict **suspicious**, score **60**, top findings: `credential_request` (40), `ml_phishing_probability` (27.64), `generic_greeting` (8)
  > Dear user, complete KYC update today or your UPI ID will be frozen.
- **3**, false negative (missed phishing): technique `fee_lure`, verdict **suspicious**, score **60**, top findings: `payment_request` (32), `ml_phishing_probability` (27.95), `brand_impersonation` (18)
  > Pay Rs 299 customs fee to release your India Post parcel.
- **6**, false negative (missed phishing): technique `credential_harvest`, verdict **suspicious**, score **42**, top findings: `ml_phishing_probability` (27.26), `urgency` (20)
  > Action Required  Confirm your account password within 24 hours to avoid suspension.
- **7**, false negative (missed phishing): technique `prize_bait`, verdict **suspicious**, score **45**, top findings: `ml_phishing_probability` (27.01), `prize_or_job_bait` (25)
  > Congratulations! You won Rs 25,000 cashback. Claim reward now.
- **8**, false negative (missed phishing): technique `job_scam`, verdict **suspicious**, score **51**, top findings: `payment_request` (32), `ml_phishing_probability` (27.52)
  > Part-time job offer: Earn Rs 4,000 daily from home. Pay Rs 150 deposit.
- **10**, false negative (missed phishing): technique `invoice_lure`, verdict **suspicious**, score **53**, top findings: `threat_action` (38), `ml_phishing_probability` (24.77)
  > Overdue Invoice  Settle pending balance today or legal action will follow.
- **12**, false negative (missed phishing): technique `refund_lure`, verdict **suspicious**, score **59**, top findings: `payment_request` (32), `ml_phishing_probability` (26.01), `brand_impersonation` (18)
  > Income tax refund of Rs 14,200 pending. Verify UPI PIN to receive.
- **13**, false negative (missed phishing): technique `power_cut`, verdict **suspicious**, score **39**, top findings: `ml_phishing_probability` (23.95), `urgency` (20)
  > Electricity power cut tonight at 9 PM. Update billing details immediately.
- **14**, false negative (missed phishing): technique `mfa_reset`, verdict **safe**, score **27**, top findings: `ml_phishing_probability` (26.8)
  > Security Notice  Someone requested a login approval. Enter your verification code.
- **16**, false negative (missed phishing): technique `kyc_threat`, verdict **suspicious**, score **60**, top findings: `credential_request` (40), `ml_phishing_probability` (27.81), `generic_greeting` (8)
  > Dear user, complete KYC update today or your UPI ID will be frozen. (Ref #16)
- **17**, false negative (missed phishing): technique `fee_lure`, verdict **suspicious**, score **60**, top findings: `payment_request` (32), `ml_phishing_probability` (27.95), `brand_impersonation` (18)
  > Pay Rs 299 customs fee to release your India Post parcel. (Ref #17)
- **20**, false negative (missed phishing): technique `credential_harvest`, verdict **suspicious**, score **42**, top findings: `ml_phishing_probability` (27.26), `urgency` (20)
  > Action Required  Confirm your account password within 24 hours to avoid suspension. (Ref #20)
- **21**, false negative (missed phishing): technique `prize_bait`, verdict **suspicious**, score **45**, top findings: `ml_phishing_probability` (27.01), `prize_or_job_bait` (25)
  > Congratulations! You won Rs 25,000 cashback. Claim reward now. (Ref #21)
- **22**, false negative (missed phishing): technique `job_scam`, verdict **suspicious**, score **51**, top findings: `payment_request` (32), `ml_phishing_probability` (27.52)
  > Part-time job offer: Earn Rs 4,000 daily from home. Pay Rs 150 deposit. (Ref #22)
- **24**, false negative (missed phishing): technique `invoice_lure`, verdict **suspicious**, score **53**, top findings: `threat_action` (38), `ml_phishing_probability` (24.77)
  > Overdue Invoice  Settle pending balance today or legal action will follow. (Ref #24)
- **26**, false negative (missed phishing): technique `refund_lure`, verdict **suspicious**, score **59**, top findings: `payment_request` (32), `ml_phishing_probability` (26.01), `brand_impersonation` (18)
  > Income tax refund of Rs 14,200 pending. Verify UPI PIN to receive. (Ref #26)
- **27**, false negative (missed phishing): technique `power_cut`, verdict **suspicious**, score **39**, top findings: `ml_phishing_probability` (23.95), `urgency` (20)
  > Electricity power cut tonight at 9 PM. Update billing details immediately. (Ref #27)
- **28**, false negative (missed phishing): technique `mfa_reset`, verdict **safe**, score **27**, top findings: `ml_phishing_probability` (26.8)
  > Security Notice  Someone requested a login approval. Enter your verification code. (Ref #28)
- **30**, false negative (missed phishing): technique `kyc_threat`, verdict **suspicious**, score **60**, top findings: `credential_request` (40), `ml_phishing_probability` (27.64), `generic_greeting` (8)
  > Dear user, complete KYC update today or your UPI ID will be frozen. (Ref #30)
- **31**, false negative (missed phishing): technique `fee_lure`, verdict **suspicious**, score **60**, top findings: `payment_request` (32), `ml_phishing_probability` (27.95), `brand_impersonation` (18)
  > Pay Rs 299 customs fee to release your India Post parcel. (Ref #31)
- **34**, false negative (missed phishing): technique `credential_harvest`, verdict **suspicious**, score **42**, top findings: `ml_phishing_probability` (27.26), `urgency` (20)
  > Action Required  Confirm your account password within 24 hours to avoid suspension. (Ref #34)
- **35**, false negative (missed phishing): technique `prize_bait`, verdict **suspicious**, score **45**, top findings: `ml_phishing_probability` (27.01), `prize_or_job_bait` (25)
  > Congratulations! You won Rs 25,000 cashback. Claim reward now. (Ref #35)
- **36**, false negative (missed phishing): technique `job_scam`, verdict **suspicious**, score **51**, top findings: `payment_request` (32), `ml_phishing_probability` (27.52)
  > Part-time job offer: Earn Rs 4,000 daily from home. Pay Rs 150 deposit. (Ref #36)
- **38**, false negative (missed phishing): technique `invoice_lure`, verdict **suspicious**, score **53**, top findings: `threat_action` (38), `ml_phishing_probability` (24.77)
  > Overdue Invoice  Settle pending balance today or legal action will follow. (Ref #38)
- **40**, false negative (missed phishing): technique `refund_lure`, verdict **suspicious**, score **59**, top findings: `payment_request` (32), `ml_phishing_probability` (26.01), `brand_impersonation` (18)
  > Income tax refund of Rs 14,200 pending. Verify UPI PIN to receive. (Ref #40)
- **41**, false negative (missed phishing): technique `power_cut`, verdict **suspicious**, score **39**, top findings: `ml_phishing_probability` (23.95), `urgency` (20)
  > Electricity power cut tonight at 9 PM. Update billing details immediately. (Ref #41)
- **42**, false negative (missed phishing): technique `mfa_reset`, verdict **safe**, score **27**, top findings: `ml_phishing_probability` (26.8)
  > Security Notice  Someone requested a login approval. Enter your verification code. (Ref #42)
