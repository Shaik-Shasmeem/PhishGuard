# PhishGuard evaluation

Generated 2026-12-29 by `scripts/evaluate.py` from `tests/dataset.json`.

**Dataset size: 86 examples** (43 phishing, 43 legit).

> **Caveats.** Finding weights and verdict thresholds were **hand-tuned**, not learned from data, and the tuning was done while looking at similar examples, so these numbers are optimistic. With a dataset this small, one example moves a rate by several points: treat the figures as a smoke test, not a benchmark. Report results on data the weights were never tuned on.

## Lenient reading: suspicious + malicious counts as phishing

| | Predicted phishing | Predicted legit |
|---|---:|---:|
| **Actually phishing** | 42 (TP) | 1 (FN) |
| **Actually legit** | 0 (FP) | 43 (TN) |

| Metric | Value |
|---|---:|
| Accuracy | 98.8% |
| Precision | 100.0% |
| Recall | 97.7% |
| F1 | 98.8% |
| False-positive rate | 0.0% |
| False-negative rate | 2.3% |

### Per technique

| Technique | N | Correct | Accuracy |
|---|---:|---:|---:|
| account_hold | 1 | 1 | 100.0% |
| account_suspension | 1 | 1 | 100.0% |
| appointment | 1 | 1 | 100.0% |
| appt_reminder | 1 | 1 | 100.0% |
| bank_alert | 5 | 5 | 100.0% |
| bank_otp | 1 | 1 | 100.0% |
| bank_stmt | 1 | 1 | 100.0% |
| baseline_url | 1 | 1 | 100.0% |
| bill_paid | 1 | 1 | 100.0% |
| calendar | 1 | 1 | 100.0% |
| calendar_invite | 1 | 1 | 100.0% |
| card_lock | 1 | 1 | 100.0% |
| ceo_fraud | 1 | 1 | 100.0% |
| college_notice | 5 | 5 | 100.0% |
| credential_harvest | 1 | 1 | 100.0% |
| credential_phish | 1 | 1 | 100.0% |
| credit_card | 1 | 1 | 100.0% |
| crypto_scam | 1 | 1 | 100.0% |
| delivery | 5 | 5 | 100.0% |
| delivery_notice | 1 | 1 | 100.0% |
| delivery_scam | 1 | 1 | 100.0% |
| fee_lure | 1 | 1 | 100.0% |
| gift_card_scam | 2 | 2 | 100.0% |
| hr_notice | 1 | 1 | 100.0% |
| invoice_lure | 1 | 1 | 100.0% |
| invoice_threat | 1 | 1 | 100.0% |
| job_scam | 2 | 2 | 100.0% |
| kyc_scam | 1 | 1 | 100.0% |
| kyc_threat | 1 | 1 | 100.0% |
| legal_threat | 2 | 2 | 100.0% |
| lookalike_url | 1 | 1 | 100.0% |
| mfa_reset | 1 | 0 | 0.0% |
| newsletter | 1 | 1 | 100.0% |
| otp_info | 4 | 4 | 100.0% |
| otp_warning | 1 | 1 | 100.0% |
| parcel_scam | 1 | 1 | 100.0% |
| password_reset | 1 | 1 | 100.0% |
| personal | 1 | 1 | 100.0% |
| power_cut | 2 | 2 | 100.0% |
| prize_bait | 2 | 2 | 100.0% |
| promo_optout | 1 | 1 | 100.0% |
| receipt | 2 | 2 | 100.0% |
| refund_lure | 1 | 1 | 100.0% |
| refund_scam | 1 | 1 | 100.0% |
| regional_hindi | 3 | 3 | 100.0% |
| regional_telugu | 3 | 3 | 100.0% |
| reward_info | 1 | 1 | 100.0% |
| salary_credit | 1 | 1 | 100.0% |
| sim_swap | 1 | 1 | 100.0% |
| tax_scam | 1 | 1 | 100.0% |
| train_alert | 1 | 1 | 100.0% |
| txn_alert | 1 | 1 | 100.0% |
| upi_scam | 1 | 1 | 100.0% |
| urgency_otp | 1 | 1 | 100.0% |
| utility_bill | 4 | 4 | 100.0% |
| wallet_phish | 1 | 1 | 100.0% |
| wire_transfer | 1 | 1 | 100.0% |
| work_email | 1 | 1 | 100.0% |

### Misclassified (1)

- **14**, false negative (missed phishing): technique `mfa_reset`, verdict **safe**, score **25**, top findings: `ml_phishing_probability` (24.8)
  > Security Notice  Someone requested a login approval. Enter your verification code.

## Strict reading: malicious counts as phishing

| | Predicted phishing | Predicted legit |
|---|---:|---:|
| **Actually phishing** | 30 (TP) | 13 (FN) |
| **Actually legit** | 0 (FP) | 43 (TN) |

| Metric | Value |
|---|---:|
| Accuracy | 84.9% |
| Precision | 100.0% |
| Recall | 69.8% |
| F1 | 82.2% |
| False-positive rate | 0.0% |
| False-negative rate | 30.2% |

### Per technique

| Technique | N | Correct | Accuracy |
|---|---:|---:|---:|
| account_hold | 1 | 1 | 100.0% |
| account_suspension | 1 | 1 | 100.0% |
| appointment | 1 | 1 | 100.0% |
| appt_reminder | 1 | 1 | 100.0% |
| bank_alert | 5 | 5 | 100.0% |
| bank_otp | 1 | 1 | 100.0% |
| bank_stmt | 1 | 1 | 100.0% |
| baseline_url | 1 | 1 | 100.0% |
| bill_paid | 1 | 1 | 100.0% |
| calendar | 1 | 1 | 100.0% |
| calendar_invite | 1 | 1 | 100.0% |
| card_lock | 1 | 1 | 100.0% |
| ceo_fraud | 1 | 0 | 0.0% |
| college_notice | 5 | 5 | 100.0% |
| credential_harvest | 1 | 0 | 0.0% |
| credential_phish | 1 | 1 | 100.0% |
| credit_card | 1 | 1 | 100.0% |
| crypto_scam | 1 | 1 | 100.0% |
| delivery | 5 | 5 | 100.0% |
| delivery_notice | 1 | 1 | 100.0% |
| delivery_scam | 1 | 1 | 100.0% |
| fee_lure | 1 | 0 | 0.0% |
| gift_card_scam | 2 | 1 | 50.0% |
| hr_notice | 1 | 1 | 100.0% |
| invoice_lure | 1 | 0 | 0.0% |
| invoice_threat | 1 | 1 | 100.0% |
| job_scam | 2 | 1 | 50.0% |
| kyc_scam | 1 | 1 | 100.0% |
| kyc_threat | 1 | 0 | 0.0% |
| legal_threat | 2 | 2 | 100.0% |
| lookalike_url | 1 | 1 | 100.0% |
| mfa_reset | 1 | 0 | 0.0% |
| newsletter | 1 | 1 | 100.0% |
| otp_info | 4 | 4 | 100.0% |
| otp_warning | 1 | 1 | 100.0% |
| parcel_scam | 1 | 1 | 100.0% |
| password_reset | 1 | 1 | 100.0% |
| personal | 1 | 1 | 100.0% |
| power_cut | 2 | 1 | 50.0% |
| prize_bait | 2 | 1 | 50.0% |
| promo_optout | 1 | 1 | 100.0% |
| receipt | 2 | 2 | 100.0% |
| refund_lure | 1 | 0 | 0.0% |
| refund_scam | 1 | 1 | 100.0% |
| regional_hindi | 3 | 3 | 100.0% |
| regional_telugu | 3 | 2 | 66.7% |
| reward_info | 1 | 1 | 100.0% |
| salary_credit | 1 | 1 | 100.0% |
| sim_swap | 1 | 1 | 100.0% |
| tax_scam | 1 | 1 | 100.0% |
| train_alert | 1 | 1 | 100.0% |
| txn_alert | 1 | 1 | 100.0% |
| upi_scam | 1 | 1 | 100.0% |
| urgency_otp | 1 | 1 | 100.0% |
| utility_bill | 4 | 4 | 100.0% |
| wallet_phish | 1 | 1 | 100.0% |
| wire_transfer | 1 | 0 | 0.0% |
| work_email | 1 | 1 | 100.0% |

### Misclassified (13)

- **2**, false negative (missed phishing): technique `kyc_threat`, verdict **suspicious**, score **64**, top findings: `credential_request` (40), `ml_phishing_probability` (35.53), `generic_greeting` (8)
  > Dear user, complete KYC update today or your UPI ID will be frozen.
- **3**, false negative (missed phishing): technique `fee_lure`, verdict **suspicious**, score **64**, top findings: `ml_phishing_probability` (35.23), `payment_request` (32), `brand_impersonation` (18)
  > Pay Rs 299 customs fee to release your India Post parcel.
- **6**, false negative (missed phishing): technique `credential_harvest`, verdict **suspicious**, score **46**, top findings: `ml_phishing_probability` (32.59), `urgency` (20)
  > Action Required  Confirm your account password within 24 hours to avoid suspension.
- **7**, false negative (missed phishing): technique `prize_bait`, verdict **suspicious**, score **47**, top findings: `ml_phishing_probability` (29.72), `prize_or_job_bait` (25)
  > Congratulations! You won Rs 25,000 cashback. Claim reward now.
- **8**, false negative (missed phishing): technique `job_scam`, verdict **suspicious**, score **57**, top findings: `ml_phishing_probability` (36.87), `payment_request` (32)
  > Part-time job offer: Earn Rs 4,000 daily from home. Pay Rs 150 deposit.
- **10**, false negative (missed phishing): technique `invoice_lure`, verdict **suspicious**, score **38**, top findings: `threat_action` (38)
  > Overdue Invoice  Settle pending balance today or legal action will follow.
- **12**, false negative (missed phishing): technique `refund_lure`, verdict **suspicious**, score **61**, top findings: `payment_request` (32), `ml_phishing_probability` (30.5), `brand_impersonation` (18)
  > Income tax refund of Rs 14,200 pending. Verify UPI PIN to receive.
- **13**, false negative (missed phishing): technique `power_cut`, verdict **suspicious**, score **59**, top findings: `threat_action` (38), `urgency` (20), `ml_phishing_probability` (17.06)
  > Electricity power cut tonight at 9 PM. Update billing details immediately.
- **14**, false negative (missed phishing): technique `mfa_reset`, verdict **safe**, score **25**, top findings: `ml_phishing_probability` (24.8)
  > Security Notice  Someone requested a login approval. Enter your verification code.
- **32**, false negative (missed phishing): technique `gift_card_scam`, verdict **suspicious**, score **55**, top findings: `payment_request` (32), `urgency` (20), `brand_impersonation` (18)
  > Hi, I am stuck in a meeting. Please buy 3 Amazon gift cards of Rs 5000 each and send the codes urgently.
- **35**, false negative (missed phishing): technique `regional_telugu`, verdict **suspicious**, score **58**, top findings: `regional_scam_phrase` (35), `ml_phishing_probability` (34.99)
  > Meeru lottery lo Rs 50,000 gelicharu. Refund kosam fee kattandi ventane.
- **45**, false negative (missed phishing): technique `ceo_fraud`, verdict **suspicious**, score **58**, top findings: `payment_request` (32), `ml_phishing_probability` (23.25), `urgency` (20)
  > Urgent Request  Can you purchase 5 Google Play gift cards and send the card codes right away? Will reimburse tomorrow.
- **53**, false negative (missed phishing): technique `wire_transfer`, verdict **suspicious**, score **58**, top findings: `threat_action` (38), `payment_request` (32)
  > Updated Bank Details  Please clear the overdue invoice via wire transfer of Rs 45,000 today to avoid penalty.
