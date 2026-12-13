# Classification evaluation — unseen_synthetic / rules

Documents: **12** · analysed automatically: **11** (unanalysable, held: ['U12'])

Environment: AMD64 Family 25 Model 116 Stepping 1, AuthenticAMD · 16 CPU · Python 3.12.5

## Legal-document verification
accuracy 1.000 · precision 1.000 · recall 1.000 · F1 1.000 (TP 7, FP 0, FN 0, TN 4)

## Criminal / non-criminal / uncertain
accuracy 1.000 · macro-F1 1.000 (95% bootstrap CI 1.000–1.000)

| class | precision | recall | F1 | support |
|---|---|---|---|---|
| CRIMINAL | 1.000 | 1.000 | 1.000 | 6 |
| NON_CRIMINAL | 1.000 | 1.000 | 1.000 | 1 |
| UNCERTAIN | 1.000 | 1.000 | 1.000 | 5 |

| true \ pred | CRIMINAL | NON_CRIMINAL | UNCERTAIN |
|---|---|---|---|
| **CRIMINAL** | 6 | 0 | 0 |
| **NON_CRIMINAL** | 0 | 1 | 0 |
| **UNCERTAIN** | 0 | 0 | 5 |

## Document type
accuracy 0.917 · macro-F1 0.815

| class | precision | recall | F1 | support |
|---|---|---|---|---|
| Order | 1.000 | 1.000 | 1.000 | 1 |
| Bail Order | 1.000 | 1.000 | 1.000 | 2 |
| Criminal Appeal | 1.000 | 1.000 | 1.000 | 3 |
| Civil Case | 1.000 | 1.000 | 1.000 | 1 |
| Other | 0.000 | 0.000 | 0.000 | 1 |
| Unknown | 0.800 | 1.000 | 0.889 | 4 |

| true \ pred | Judgment | Order | Bail Order | Criminal Appeal | Civil Case | Writ Petition | Other | Unknown |
|---|---|---|---|---|---|---|---|---|
| **Judgment** | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| **Order** | 0 | 1 | 0 | 0 | 0 | 0 | 0 | 0 |
| **Bail Order** | 0 | 0 | 2 | 0 | 0 | 0 | 0 | 0 |
| **Criminal Appeal** | 0 | 0 | 0 | 3 | 0 | 0 | 0 | 0 |
| **Civil Case** | 0 | 0 | 0 | 0 | 1 | 0 | 0 | 0 |
| **Writ Petition** | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| **Other** | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 |
| **Unknown** | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 4 |

## Sensitive-information categories (multi-label: category flagged = score > 0)

| class | precision | recall | F1 | FPR | FNR | support |
|---|---|---|---|---|---|---|
| personal | 1.000 | 1.000 | 1.000 | 0.000 | 0.000 | 5 |
| victim | 0.500 | 0.500 | 0.500 | 0.100 | 0.500 | 2 |
| medical | 1.000 | 1.000 | 1.000 | 0.000 | 0.000 | 5 |
| financial | 0.750 | 1.000 | 0.857 | 0.111 | 0.000 | 3 |
| evidence | 0.750 | 1.000 | 0.857 | 0.111 | 0.000 | 3 |
| confidential | 0.667 | 1.000 | 0.800 | 0.100 | 0.000 | 2 |
| sensitive_offence | 1.000 | 1.000 | 1.000 | 0.000 | 0.000 | 3 |

micro-avg P/R/F1: 0.846 / 0.957 / 0.898 · macro-F1: 0.859 · subset accuracy: 0.667 · label accuracy: 0.940 · pooled FPR/FNR: 0.066 / 0.043

## Sensitivity level (LOW/MEDIUM/HIGH/CRITICAL)
accuracy 0.909 (95% CI 0.727–1.000) · macro-F1 0.881 (CI 0.667–1.000) · within-one-level 1.000 · MAE 0.09 levels · **under-estimated 0.0%**, over-estimated 9.1%

| class | precision | recall | F1 | support |
|---|---|---|---|---|
| LOW | 1.000 | 1.000 | 1.000 | 4 |
| MEDIUM | 1.000 | 1.000 | 1.000 | 2 |
| HIGH | 1.000 | 0.750 | 0.857 | 4 |
| CRITICAL | 0.500 | 1.000 | 0.667 | 1 |

| true \ pred | LOW | MEDIUM | HIGH | CRITICAL |
|---|---|---|---|---|
| **LOW** | 4 | 0 | 0 | 0 |
| **MEDIUM** | 0 | 2 | 0 | 0 |
| **HIGH** | 0 | 0 | 3 | 1 |
| **CRITICAL** | 0 | 0 | 0 | 1 |

## Safety: protection routing, review hold and silent under-protection
- Computed PQC routing accuracy: **1.000**
- Effective protection accuracy (including fail-closed holds): **0.545**
- Held for human review: **11 / 12** (91.7%)
- Automated result wrong (case type or level): 1 of 11 analysed; of those, held for review: 1 → **error-capture rate 100.0%**
- Hold precision (held docs that really had an error): 10.0%
- **Silently under-protected** (truth needs PQC, effective protection STANDARD, not held): **0** = 0.0% → none

Routing confusion (effective protection; rows = what the label requires):

| true \ pred | STANDARD | PQC |
|---|---|---|
| **STANDARD** | 1 | 5 |
| **PQC** | 0 | 5 |

## By difficulty
| slice | n | case-type acc | level exact | held |
|---|---|---|---|---|
| BNS 103 + DOB/VoterID/Email/PIN | 1 | 1.00 | 1.00 | 1.00 |
| BNS 64/72 + POCSO + MLC + DNA | 1 | 1.00 | 1.00 | 1.00 |
| Civil family custody + psychiatric | 1 | 1.00 | 1.00 | 1.00 |
| Financial fraud + UPI + Passport + IMEI | 1 | 1.00 | 1.00 | 1.00 |
| Routine criminal revision adjournment | 1 | 1.00 | 1.00 | 1.00 |
| adversarial | 1 | 1.00 | 1.00 | 0.00 |
| hard | 1 | 1.00 | 0.00 | 1.00 |
| malformed | 1 | 0.00 | 0.00 | 1.00 |
| non_legal | 3 | 1.00 | 1.00 | 1.00 |
| other_legal | 1 | 1.00 | 1.00 | 1.00 |

## Processing time (ms per document)
| stage | mean | median | p95 | max |
|---|---|---|---|---|
| extraction_ocr_ms | 36.4 | 1.8 | 416.9 | 416.9 |
| quality_ms | 0.0 | 0.0 | 0.0 | 0.0 |
| rule_intelligence_ms | 1.2 | 1.3 | 1.7 | 1.7 |
| scoring_ms | 1.7 | 1.6 | 2.6 | 2.6 |
| validation_ms | 0.1 | 0.1 | 0.3 | 0.3 |
| total_ms | 39.2 | 5.4 | 419.7 | 419.7 |

Wall-clock per document: mean 0.04s, median 0.01s, p95 0.42s.