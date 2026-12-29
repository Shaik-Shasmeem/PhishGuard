# PhishGuard evaluation

Generated 2026-12-29 by `scripts/evaluate.py` from `tests/dataset_sample.json`.

**Dataset size: 10 examples** (5 phishing, 5 legit).

> **Caveats.** Finding weights and verdict thresholds were **hand-tuned**, not learned from data, and the tuning was done while looking at similar examples, so these numbers are optimistic. With a dataset this small, one example moves a rate by several points: treat the figures as a smoke test, not a benchmark. Report results on data the weights were never tuned on.

## Lenient reading: suspicious + malicious counts as phishing

| | Predicted phishing | Predicted legit |
|---|---:|---:|
| **Actually phishing** | 5 (TP) | 0 (FN) |
| **Actually legit** | 0 (FP) | 5 (TN) |

| Metric | Value |
|---|---:|
| Accuracy | 100.0% |
| Precision | 100.0% |
| Recall | 100.0% |
| F1 | 100.0% |
| False-positive rate | 0.0% |
| False-negative rate | 0.0% |

### Per technique

| Technique | N | Correct | Accuracy |
|---|---:|---:|---:|
| bank_debit_alert | 1 | 1 | 100.0% |
| bank_otp | 1 | 1 | 100.0% |
| delivery_notice | 1 | 1 | 100.0% |
| display_name_spoof | 1 | 1 | 100.0% |
| friend_message | 1 | 1 | 100.0% |
| ip_address_url | 1 | 1 | 100.0% |
| kyc_sms | 1 | 1 | 100.0% |
| link_text_mismatch | 1 | 1 | 100.0% |
| lookalike_domain | 1 | 1 | 100.0% |
| plain_url | 1 | 1 | 100.0% |

### Misclassified (0)

None.

## Strict reading: malicious counts as phishing

| | Predicted phishing | Predicted legit |
|---|---:|---:|
| **Actually phishing** | 4 (TP) | 1 (FN) |
| **Actually legit** | 0 (FP) | 5 (TN) |

| Metric | Value |
|---|---:|
| Accuracy | 90.0% |
| Precision | 100.0% |
| Recall | 80.0% |
| F1 | 88.9% |
| False-positive rate | 0.0% |
| False-negative rate | 20.0% |

### Per technique

| Technique | N | Correct | Accuracy |
|---|---:|---:|---:|
| bank_debit_alert | 1 | 1 | 100.0% |
| bank_otp | 1 | 1 | 100.0% |
| delivery_notice | 1 | 1 | 100.0% |
| display_name_spoof | 1 | 1 | 100.0% |
| friend_message | 1 | 1 | 100.0% |
| ip_address_url | 1 | 0 | 0.0% |
| kyc_sms | 1 | 1 | 100.0% |
| link_text_mismatch | 1 | 1 | 100.0% |
| lookalike_domain | 1 | 1 | 100.0% |
| plain_url | 1 | 1 | 100.0% |

### Misclassified (1)

- **p2**, false negative (missed phishing): technique `ip_address_url`, verdict **suspicious**, score **54**, top findings: `ip_address_host` (38), `misleading_path` (18), `insecure_http` (10)
  > http://192.168.44.12/login/update.php
