# PhishGuard evaluation

Generated 2026-12-29 by `scripts/evaluate.py` from `tests/dataset.json`.

**Dataset size: 86 examples** (43 phishing, 43 legit).

> **Caveats.** Finding weights and verdict thresholds were **hand-tuned**, not learned from data, and the tuning was done while looking at similar examples, so these numbers are optimistic. With a dataset this small, one example moves a rate by several points: treat the figures as a smoke test, not a benchmark. Report results on data the weights were never tuned on.

## Lenient reading: suspicious + malicious counts as phishing

| | Predicted phishing | Predicted legit |
|---|---:|---:|
| **Actually phishing** | 42 (TP) | 1 (FN) |
| **Actually legit** | 3 (FP) | 40 (TN) |

| Metric | Value |
|---|---:|
| Accuracy | 95.3% |
| Precision | 93.3% |
| Recall | 97.7% |
| F1 | 95.5% |
| False-positive rate | 7.0% |
| False-negative rate | 2.3% |

### Per technique

| Technique | N | Correct | Accuracy |
|---|---:|---:|---:|
| account_hold | 1 | 1 | 100.0% |
| account_suspension | 1 | 1 | 100.0% |
| appt_reminder | 3 | 3 | 100.0% |
| bank_otp | 1 | 1 | 100.0% |
| bank_stmt | 3 | 3 | 100.0% |
| baseline_url | 1 | 1 | 100.0% |
| bill_paid | 3 | 3 | 100.0% |
| calendar_invite | 3 | 3 | 100.0% |
| card_lock | 1 | 1 | 100.0% |
| ceo_fraud | 1 | 1 | 100.0% |
| credential_harvest | 1 | 1 | 100.0% |
| credential_phish | 1 | 1 | 100.0% |
| credit_card | 1 | 1 | 100.0% |
| crypto_scam | 1 | 1 | 100.0% |
| delivery_notice | 3 | 0 | 0.0% |
| delivery_scam | 1 | 1 | 100.0% |
| fee_lure | 1 | 1 | 100.0% |
| gift_card_scam | 2 | 2 | 100.0% |
| hr_notice | 3 | 3 | 100.0% |
| invoice_lure | 1 | 1 | 100.0% |
| invoice_threat | 1 | 1 | 100.0% |
| job_scam | 2 | 2 | 100.0% |
| kyc_scam | 1 | 1 | 100.0% |
| kyc_threat | 1 | 1 | 100.0% |
| legal_threat | 2 | 2 | 100.0% |
| lookalike_url | 1 | 1 | 100.0% |
| mfa_reset | 1 | 0 | 0.0% |
| newsletter | 3 | 3 | 100.0% |
| otp_warning | 3 | 3 | 100.0% |
| parcel_scam | 1 | 1 | 100.0% |
| password_reset | 1 | 1 | 100.0% |
| power_cut | 2 | 2 | 100.0% |
| prize_bait | 2 | 2 | 100.0% |
| promo_optout | 3 | 3 | 100.0% |
| receipt | 3 | 3 | 100.0% |
| refund_lure | 1 | 1 | 100.0% |
| refund_scam | 1 | 1 | 100.0% |
| regional_hindi | 3 | 3 | 100.0% |
| regional_telugu | 3 | 3 | 100.0% |
| salary_credit | 3 | 3 | 100.0% |
| sim_swap | 1 | 1 | 100.0% |
| tax_scam | 1 | 1 | 100.0% |
| train_alert | 3 | 3 | 100.0% |
| txn_alert | 3 | 3 | 100.0% |
| upi_scam | 1 | 1 | 100.0% |
| urgency_otp | 1 | 1 | 100.0% |
| wallet_phish | 1 | 1 | 100.0% |
| wire_transfer | 1 | 1 | 100.0% |
| work_email | 3 | 3 | 100.0% |

### Misclassified (4)

- **14**, false negative (missed phishing): technique `mfa_reset`, verdict **safe**, score **27**, top findings: `ml_phishing_probability` (26.8)
  > Security Notice  Someone requested a login approval. Enter your verification code.
- **16**, false positive (legit flagged): technique `delivery_notice`, verdict **suspicious**, score **36**, top findings: `ml_phishing_probability` (23.83), `credential_request` (10), `brand_impersonation` (6.3)
  > Your BlueDart shipment has been delivered. Do not share OTP with anyone.
- **30**, false positive (legit flagged): technique `delivery_notice`, verdict **suspicious**, score **36**, top findings: `ml_phishing_probability` (24.31), `credential_request` (10), `brand_impersonation` (6.3)
  > Your BlueDart shipment has been delivered. Do not share OTP with anyone. [ID 16]
- **44**, false positive (legit flagged): technique `delivery_notice`, verdict **suspicious**, score **36**, top findings: `ml_phishing_probability` (23.83), `credential_request` (10), `brand_impersonation` (6.3)
  > Your BlueDart shipment has been delivered. Do not share OTP with anyone. [ID 30]

## Strict reading: malicious counts as phishing

| | Predicted phishing | Predicted legit |
|---|---:|---:|
| **Actually phishing** | 27 (TP) | 16 (FN) |
| **Actually legit** | 0 (FP) | 43 (TN) |

| Metric | Value |
|---|---:|
| Accuracy | 81.4% |
| Precision | 100.0% |
| Recall | 62.8% |
| F1 | 77.1% |
| False-positive rate | 0.0% |
| False-negative rate | 37.2% |

### Per technique

| Technique | N | Correct | Accuracy |
|---|---:|---:|---:|
| account_hold | 1 | 1 | 100.0% |
| account_suspension | 1 | 1 | 100.0% |
| appt_reminder | 3 | 3 | 100.0% |
| bank_otp | 1 | 1 | 100.0% |
| bank_stmt | 3 | 3 | 100.0% |
| baseline_url | 1 | 1 | 100.0% |
| bill_paid | 3 | 3 | 100.0% |
| calendar_invite | 3 | 3 | 100.0% |
| card_lock | 1 | 1 | 100.0% |
| ceo_fraud | 1 | 0 | 0.0% |
| credential_harvest | 1 | 0 | 0.0% |
| credential_phish | 1 | 1 | 100.0% |
| credit_card | 1 | 1 | 100.0% |
| crypto_scam | 1 | 1 | 100.0% |
| delivery_notice | 3 | 3 | 100.0% |
| delivery_scam | 1 | 1 | 100.0% |
| fee_lure | 1 | 0 | 0.0% |
| gift_card_scam | 2 | 1 | 50.0% |
| hr_notice | 3 | 3 | 100.0% |
| invoice_lure | 1 | 0 | 0.0% |
| invoice_threat | 1 | 0 | 0.0% |
| job_scam | 2 | 0 | 0.0% |
| kyc_scam | 1 | 1 | 100.0% |
| kyc_threat | 1 | 0 | 0.0% |
| legal_threat | 2 | 2 | 100.0% |
| lookalike_url | 1 | 1 | 100.0% |
| mfa_reset | 1 | 0 | 0.0% |
| newsletter | 3 | 3 | 100.0% |
| otp_warning | 3 | 3 | 100.0% |
| parcel_scam | 1 | 1 | 100.0% |
| password_reset | 1 | 1 | 100.0% |
| power_cut | 2 | 1 | 50.0% |
| prize_bait | 2 | 0 | 0.0% |
| promo_optout | 3 | 3 | 100.0% |
| receipt | 3 | 3 | 100.0% |
| refund_lure | 1 | 0 | 0.0% |
| refund_scam | 1 | 1 | 100.0% |
| regional_hindi | 3 | 3 | 100.0% |
| regional_telugu | 3 | 2 | 66.7% |
| salary_credit | 3 | 3 | 100.0% |
| sim_swap | 1 | 0 | 0.0% |
| tax_scam | 1 | 1 | 100.0% |
| train_alert | 3 | 3 | 100.0% |
| txn_alert | 3 | 3 | 100.0% |
| upi_scam | 1 | 1 | 100.0% |
| urgency_otp | 1 | 1 | 100.0% |
| wallet_phish | 1 | 1 | 100.0% |
| wire_transfer | 1 | 1 | 100.0% |
| work_email | 3 | 3 | 100.0% |

### Misclassified (16)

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
- **13**, false negative (missed phishing): technique `power_cut`, verdict **suspicious**, score **62**, top findings: `threat_action` (38), `ml_phishing_probability` (23.95), `urgency` (20)
  > Electricity power cut tonight at 9 PM. Update billing details immediately.
- **14**, false negative (missed phishing): technique `mfa_reset`, verdict **safe**, score **27**, top findings: `ml_phishing_probability` (26.8)
  > Security Notice  Someone requested a login approval. Enter your verification code.
- **63**, false negative (missed phishing): technique `regional_telugu`, verdict **suspicious**, score **52**, top findings: `regional_scam_phrase` (35), `ml_phishing_probability` (26.47)
  > Meeru lottery lo Rs 50,000 gelicharu. Refund kosam fee kattandi ventane.
- **65**, false negative (missed phishing): technique `invoice_threat`, verdict **suspicious**, score **64**, top findings: `threat_action` (38), `ml_phishing_probability` (27.14), `urgency` (20)
  > Final Notice  Unpaid tax penalty of Rs 8,500 is due. Pay immediately to avoid arrest warrant and legal action.
- **66**, false negative (missed phishing): technique `job_scam`, verdict **suspicious**, score **63**, top findings: `payment_request` (32), `ml_phishing_probability` (27.87), `prize_or_job_bait` (25)
  > Congratulations! Selected for work from home data entry job, earn Rs 3500 daily. Pay Rs 500 registration fee now.
- **73**, false negative (missed phishing): technique `ceo_fraud`, verdict **suspicious**, score **60**, top findings: `payment_request` (32), `ml_phishing_probability` (25.92), `urgency` (20)
  > Urgent Request  Can you purchase 5 Google Play gift cards and send the card codes right away? Will reimburse tomorrow.
- **76**, false negative (missed phishing): technique `sim_swap`, verdict **suspicious**, score **60**, top findings: `credential_request` (40), `ml_phishing_probability` (27.89), `generic_greeting` (8)
  > Dear user, your SIM card will be deactivated in 3 hours. Verify your Aadhaar and OTP to keep service active.
- **80**, false negative (missed phishing): technique `gift_card_scam`, verdict **suspicious**, score **63**, top findings: `payment_request` (32), `ml_phishing_probability` (26.8), `prize_or_job_bait` (25)
  > Lucky draw winner! To release your iPhone prize, buy gift cards worth Rs 2000 and share the codes.
- **85**, false negative (missed phishing): technique `prize_bait`, verdict **suspicious**, score **63**, top findings: `payment_request` (32), `ml_phishing_probability` (28.04), `prize_or_job_bait` (25)
  > Congratulations! You won a reward in our lucky draw. Pay Rs 350 processing fee to claim your prize today.
