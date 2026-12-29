# PhishGuard evaluation

Generated 2026-12-29 by `scripts/evaluate.py` from `tests/dataset.json`.

**Dataset size: 86 examples** (43 phishing, 43 legit).

> **Caveats.** Finding weights and verdict thresholds were **hand-tuned**, not learned from data, and the tuning was done while looking at similar examples, so these numbers are optimistic. With a dataset this small, one example moves a rate by several points: treat the figures as a smoke test, not a benchmark. Report results on data the weights were never tuned on.

## Lenient reading: suspicious + malicious counts as phishing

| | Predicted phishing | Predicted legit |
|---|---:|---:|
| **Actually phishing** | 40 (TP) | 3 (FN) |
| **Actually legit** | 2 (FP) | 41 (TN) |

| Metric | Value |
|---|---:|
| Accuracy | 94.2% |
| Precision | 95.2% |
| Recall | 93.0% |
| F1 | 94.1% |
| False-positive rate | 4.7% |
| False-negative rate | 7.0% |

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
| credential_harvest | 1 | 0 | 0.0% |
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
| otp_info | 4 | 2 | 50.0% |
| otp_warning | 1 | 1 | 100.0% |
| parcel_scam | 1 | 1 | 100.0% |
| password_reset | 1 | 1 | 100.0% |
| personal | 1 | 1 | 100.0% |
| power_cut | 2 | 2 | 100.0% |
| prize_bait | 2 | 1 | 50.0% |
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

### Misclassified (5)

- **6**, false negative (missed phishing): technique `credential_harvest`, verdict **safe**, score **20**, top findings: `urgency` (20)
  > Action Required  Confirm your account password within 24 hours to avoid suspension.
- **7**, false negative (missed phishing): technique `prize_bait`, verdict **safe**, score **25**, top findings: `prize_or_job_bait` (25)
  > Congratulations! You won Rs 25,000 cashback. Claim reward now.
- **14**, false negative (missed phishing): technique `mfa_reset`, verdict **safe**, score **0**, top findings: none
  > Security Notice  Someone requested a login approval. Enter your verification code.
- **60**, false positive (legit flagged): technique `otp_info`, verdict **suspicious**, score **40**, top findings: `credential_request` (40)
  > Your OTP for Swiggy login is 892341. Valid 5 min.
- **62**, false positive (legit flagged): technique `otp_info`, verdict **suspicious**, score **40**, top findings: `credential_request` (40)
  > Use OTP 334812 to complete your IRCTC ticket booking. Valid for 15 minutes.

## Strict reading: malicious counts as phishing

| | Predicted phishing | Predicted legit |
|---|---:|---:|
| **Actually phishing** | 12 (TP) | 31 (FN) |
| **Actually legit** | 0 (FP) | 43 (TN) |

| Metric | Value |
|---|---:|
| Accuracy | 64.0% |
| Precision | 100.0% |
| Recall | 27.9% |
| F1 | 43.6% |
| False-positive rate | 0.0% |
| False-negative rate | 72.1% |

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
| card_lock | 1 | 0 | 0.0% |
| ceo_fraud | 1 | 0 | 0.0% |
| college_notice | 5 | 5 | 100.0% |
| credential_harvest | 1 | 0 | 0.0% |
| credential_phish | 1 | 0 | 0.0% |
| credit_card | 1 | 0 | 0.0% |
| crypto_scam | 1 | 1 | 100.0% |
| delivery | 5 | 5 | 100.0% |
| delivery_notice | 1 | 1 | 100.0% |
| delivery_scam | 1 | 0 | 0.0% |
| fee_lure | 1 | 0 | 0.0% |
| gift_card_scam | 2 | 0 | 0.0% |
| hr_notice | 1 | 1 | 100.0% |
| invoice_lure | 1 | 0 | 0.0% |
| invoice_threat | 1 | 0 | 0.0% |
| job_scam | 2 | 0 | 0.0% |
| kyc_scam | 1 | 0 | 0.0% |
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
| prize_bait | 2 | 0 | 0.0% |
| promo_optout | 1 | 1 | 100.0% |
| receipt | 2 | 2 | 100.0% |
| refund_lure | 1 | 0 | 0.0% |
| refund_scam | 1 | 0 | 0.0% |
| regional_hindi | 3 | 0 | 0.0% |
| regional_telugu | 3 | 1 | 33.3% |
| reward_info | 1 | 1 | 100.0% |
| salary_credit | 1 | 1 | 100.0% |
| sim_swap | 1 | 0 | 0.0% |
| tax_scam | 1 | 0 | 0.0% |
| train_alert | 1 | 1 | 100.0% |
| txn_alert | 1 | 1 | 100.0% |
| upi_scam | 1 | 0 | 0.0% |
| urgency_otp | 1 | 1 | 100.0% |
| utility_bill | 4 | 4 | 100.0% |
| wallet_phish | 1 | 0 | 0.0% |
| wire_transfer | 1 | 0 | 0.0% |
| work_email | 1 | 1 | 100.0% |

### Misclassified (31)

- **2**, false negative (missed phishing): technique `kyc_threat`, verdict **suspicious**, score **45**, top findings: `credential_request` (40), `generic_greeting` (8)
  > Dear user, complete KYC update today or your UPI ID will be frozen.
- **3**, false negative (missed phishing): technique `fee_lure`, verdict **suspicious**, score **44**, top findings: `payment_request` (32), `brand_impersonation` (18)
  > Pay Rs 299 customs fee to release your India Post parcel.
- **4**, false negative (missed phishing): technique `regional_hindi`, verdict **suspicious**, score **61**, top findings: `credential_request` (40), `regional_scam_phrase` (35)
  > Aapka khata block ho raha hai, turant OTP share karein.
- **5**, false negative (missed phishing): technique `regional_telugu`, verdict **suspicious**, score **61**, top findings: `credential_request` (40), `regional_scam_phrase` (35)
  > Account block avthundi, ventane OTP cheppandi.
- **6**, false negative (missed phishing): technique `credential_harvest`, verdict **safe**, score **20**, top findings: `urgency` (20)
  > Action Required  Confirm your account password within 24 hours to avoid suspension.
- **7**, false negative (missed phishing): technique `prize_bait`, verdict **safe**, score **25**, top findings: `prize_or_job_bait` (25)
  > Congratulations! You won Rs 25,000 cashback. Claim reward now.
- **8**, false negative (missed phishing): technique `job_scam`, verdict **suspicious**, score **32**, top findings: `payment_request` (32)
  > Part-time job offer: Earn Rs 4,000 daily from home. Pay Rs 150 deposit.
- **10**, false negative (missed phishing): technique `invoice_lure`, verdict **suspicious**, score **38**, top findings: `threat_action` (38)
  > Overdue Invoice  Settle pending balance today or legal action will follow.
- **11**, false negative (missed phishing): technique `card_lock`, verdict **suspicious**, score **51**, top findings: `credential_request` (40), `brand_impersonation` (18)
  > Your ICICI debit card is locked. Enter CVV and PIN to unlock.
- **12**, false negative (missed phishing): technique `refund_lure`, verdict **suspicious**, score **44**, top findings: `payment_request` (32), `brand_impersonation` (18)
  > Income tax refund of Rs 14,200 pending. Verify UPI PIN to receive.
- **13**, false negative (missed phishing): technique `power_cut`, verdict **suspicious**, score **50**, top findings: `threat_action` (38), `urgency` (20)
  > Electricity power cut tonight at 9 PM. Update billing details immediately.
- **14**, false negative (missed phishing): technique `mfa_reset`, verdict **safe**, score **0**, top findings: none
  > Security Notice  Someone requested a login approval. Enter your verification code.
- **31**, false negative (missed phishing): technique `delivery_scam`, verdict **suspicious**, score **55**, top findings: `payment_request` (32), `urgency` (20), `brand_impersonation` (18)
  > BlueDart delivery failed due to incomplete address. Pay Rs 49 redelivery fee immediately.
- **32**, false negative (missed phishing): technique `gift_card_scam`, verdict **suspicious**, score **55**, top findings: `payment_request` (32), `urgency` (20), `brand_impersonation` (18)
  > Hi, I am stuck in a meeting. Please buy 3 Amazon gift cards of Rs 5000 each and send the codes urgently.
- **34**, false negative (missed phishing): technique `regional_hindi`, verdict **suspicious**, score **58**, top findings: `threat_action` (38), `payment_request` (32)
  > Bijli bill pending hai, aaj raat power cut ho jayega. Turant payment link par pay Rs 1200 karein.
- **35**, false negative (missed phishing): technique `regional_telugu`, verdict **suspicious**, score **35**, top findings: `regional_scam_phrase` (35)
  > Meeru lottery lo Rs 50,000 gelicharu. Refund kosam fee kattandi ventane.
- **36**, false negative (missed phishing): technique `kyc_scam`, verdict **suspicious**, score **55**, top findings: `credential_request` (40), `brand_impersonation` (18), `generic_greeting` (8)
  > Dear customer, your Paytm KYC is pending. Submit your PAN and OTP today or wallet will be blocked.
- **37**, false negative (missed phishing): technique `invoice_threat`, verdict **suspicious**, score **50**, top findings: `threat_action` (38), `urgency` (20)
  > Final Notice  Unpaid tax penalty of Rs 8,500 is due. Pay immediately to avoid arrest warrant and legal action.
- **38**, false negative (missed phishing): technique `job_scam`, verdict **suspicious**, score **49**, top findings: `payment_request` (32), `prize_or_job_bait` (25)
  > Congratulations! Selected for work from home data entry job, earn Rs 3500 daily. Pay Rs 500 registration fee now.
- **41**, false negative (missed phishing): technique `credential_phish`, verdict **suspicious**, score **61**, top findings: `credential_request` (40), `urgency` (20), `brand_impersonation` (18)
  > Netflix Billing Issue  Your subscription expires today. Update payment details and confirm your password immediately.
- **42**, false negative (missed phishing): technique `upi_scam`, verdict **suspicious**, score **58**, top findings: `payment_request` (32), `prize_or_job_bait` (25), `brand_impersonation` (18)
  > You received a cashback of Rs 2,500 on PhonePe. Enter your UPI PIN or scan QR to claim reward.
- **45**, false negative (missed phishing): technique `ceo_fraud`, verdict **suspicious**, score **46**, top findings: `payment_request` (32), `urgency` (20)
  > Urgent Request  Can you purchase 5 Google Play gift cards and send the card codes right away? Will reimburse tomorrow.
- **46**, false negative (missed phishing): technique `regional_hindi`, verdict **suspicious**, score **64**, top findings: `regional_scam_phrase` (35), `payment_request` (32), `brand_impersonation` (18)
  > GPay se Rs 5000 lottery jeeta hai. Paise bhejo mat, sirf apna UPI PIN darj karein claim karne ke liye.
- **48**, false negative (missed phishing): technique `sim_swap`, verdict **suspicious**, score **45**, top findings: `credential_request` (40), `generic_greeting` (8)
  > Dear user, your SIM card will be deactivated in 3 hours. Verify your Aadhaar and OTP to keep service active.
- **50**, false negative (missed phishing): technique `refund_scam`, verdict **suspicious**, score **61**, top findings: `credential_request` (40), `urgency` (20), `brand_impersonation` (18)
  > Amazon refund of Rs 3,200 approved. Provide your bank PIN and CVV within 1 hour to receive funds.
- **52**, false negative (missed phishing): technique `gift_card_scam`, verdict **suspicious**, score **49**, top findings: `payment_request` (32), `prize_or_job_bait` (25)
  > Lucky draw winner! To release your iPhone prize, buy gift cards worth Rs 2000 and share the codes.
- **53**, false negative (missed phishing): technique `wire_transfer`, verdict **suspicious**, score **58**, top findings: `threat_action` (38), `payment_request` (32)
  > Updated Bank Details  Please clear the overdue invoice via wire transfer of Rs 45,000 today to avoid penalty.
- **54**, false negative (missed phishing): technique `credit_card`, verdict **suspicious**, score **61**, top findings: `credential_request` (40), `urgency` (20), `brand_impersonation` (18)
  > Your ICICI credit card will get blocked tonight. Confirm your CVV and one-time password immediately.
- **55**, false negative (missed phishing): technique `tax_scam`, verdict **suspicious**, score **51**, top findings: `credential_request` (40), `brand_impersonation` (18)
  > Income Tax alert: Your PAN has an unverified mismatch. Account will be frozen unless you verify OTP now.
- **56**, false negative (missed phishing): technique `wallet_phish`, verdict **suspicious**, score **52**, top findings: `credential_request` (40), `urgency` (20)
  > Action Required  Your crypto wallet will be suspended. Provide your private key within 12 hours to secure assets.
- **57**, false negative (missed phishing): technique `prize_bait`, verdict **suspicious**, score **49**, top findings: `payment_request` (32), `prize_or_job_bait` (25)
  > Congratulations! You won a reward in our lucky draw. Pay Rs 350 processing fee to claim your prize today.
