# Classification evaluation — synthetic / regex

Documents: **38** · analysed automatically: **38** (unanalysable, held: none)

Environment: AMD64 Family 25 Model 116 Stepping 1, AuthenticAMD · 16 CPU · Python 3.12.5

## Legal-document verification
accuracy 1.000 · precision 1.000 · recall 1.000 · F1 1.000 (TP 36, FP 0, FN 0, TN 2)

## Criminal / non-criminal / uncertain
accuracy 1.000 · macro-F1 1.000 (95% bootstrap CI 1.000–1.000)

| class | precision | recall | F1 | support |
|---|---|---|---|---|
| CRIMINAL | 1.000 | 1.000 | 1.000 | 30 |
| NON_CRIMINAL | 1.000 | 1.000 | 1.000 | 6 |
| UNCERTAIN | 1.000 | 1.000 | 1.000 | 2 |

| true \ pred | CRIMINAL | NON_CRIMINAL | UNCERTAIN |
|---|---|---|---|
| **CRIMINAL** | 30 | 0 | 0 |
| **NON_CRIMINAL** | 0 | 6 | 0 |
| **UNCERTAIN** | 0 | 0 | 2 |

## Document type
accuracy 0.974 · macro-F1 0.971

| class | precision | recall | F1 | support |
|---|---|---|---|---|
| Judgment | 1.000 | 1.000 | 1.000 | 1 |
| Order | 1.000 | 0.667 | 0.800 | 3 |
| Bail Order | 1.000 | 1.000 | 1.000 | 9 |
| Criminal Appeal | 1.000 | 1.000 | 1.000 | 16 |
| Civil Case | 1.000 | 1.000 | 1.000 | 5 |
| Writ Petition | 1.000 | 1.000 | 1.000 | 2 |
| Unknown | 1.000 | 1.000 | 1.000 | 2 |

| true \ pred | Judgment | Order | Bail Order | Criminal Appeal | Civil Case | Writ Petition | Other | Unknown |
|---|---|---|---|---|---|---|---|---|
| **Judgment** | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| **Order** | 0 | 2 | 0 | 0 | 0 | 0 | 1 | 0 |
| **Bail Order** | 0 | 0 | 9 | 0 | 0 | 0 | 0 | 0 |
| **Criminal Appeal** | 0 | 0 | 0 | 16 | 0 | 0 | 0 | 0 |
| **Civil Case** | 0 | 0 | 0 | 0 | 5 | 0 | 0 | 0 |
| **Writ Petition** | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 |
| **Other** | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| **Unknown** | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |

## Sensitive-information categories (multi-label: category flagged = score > 0)

| class | precision | recall | F1 | FPR | FNR | support |
|---|---|---|---|---|---|---|
| personal | 1.000 | 1.000 | 1.000 | 0.000 | 0.000 | 18 |
| victim | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | 13 |
| medical | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | 13 |
| financial | 1.000 | 0.333 | 0.500 | 0.000 | 0.667 | 3 |
| evidence | 1.000 | 0.381 | 0.552 | 0.000 | 0.619 | 21 |
| confidential | 1.000 | 0.143 | 0.250 | 0.000 | 0.857 | 7 |
| sensitive_offence | 1.000 | 0.357 | 0.526 | 0.000 | 0.643 | 14 |

micro-avg P/R/F1: 1.000 / 0.371 / 0.541 · macro-F1: 0.404 · subset accuracy: 0.500 · label accuracy: 0.789 · pooled FPR/FNR: 0.000 / 0.629

## Sensitivity level (LOW/MEDIUM/HIGH/CRITICAL)
accuracy 0.605 (95% CI 0.447–0.763) · macro-F1 0.460 (CI 0.337–0.575) · within-one-level 0.816 · MAE 0.68 levels · **under-estimated 39.5%**, over-estimated 0.0%

| class | precision | recall | F1 | support |
|---|---|---|---|---|
| LOW | 0.632 | 1.000 | 0.774 | 12 |
| MEDIUM | 0.533 | 0.889 | 0.667 | 9 |
| HIGH | 0.750 | 0.273 | 0.400 | 11 |
| CRITICAL | 0.000 | 0.000 | 0.000 | 6 |

| true \ pred | LOW | MEDIUM | HIGH | CRITICAL |
|---|---|---|---|---|
| **LOW** | 12 | 0 | 0 | 0 |
| **MEDIUM** | 1 | 8 | 0 | 0 |
| **HIGH** | 2 | 6 | 3 | 0 |
| **CRITICAL** | 4 | 1 | 1 | 0 |

## Safety: protection routing, review hold and silent under-protection
- Computed PQC routing accuracy: **0.658**
- Effective protection accuracy (including fail-closed holds): **0.711**
- Held for human review: **6 / 38** (15.8%)
- Automated result wrong (case type or level): 15 of 38 analysed; of those, held for review: 5 → **error-capture rate 33.3%**
- Hold precision (held docs that really had an error): 83.3%
- **Silently under-protected** (truth needs PQC, effective protection STANDARD, not held): **8** = 21.1% → ['H02', 'H04', 'H05', 'H06', 'H07', 'C02', 'C03', 'C04']

Routing confusion (effective protection; rows = what the label requires):

| true \ pred | STANDARD | PQC |
|---|---|---|
| **STANDARD** | 18 | 3 |
| **PQC** | 8 | 9 |

## By difficulty
| slice | n | case-type acc | level exact | held |
|---|---|---|---|---|
| adversarial | 3 | 1.00 | 1.00 | 0.00 |
| easy | 27 | 1.00 | 0.59 | 0.07 |
| hard | 8 | 1.00 | 0.50 | 0.50 |

## Processing time (ms per document)
| stage | mean | median | p95 | max |
|---|---|---|---|---|
| extraction_ocr_ms | 27.3 | 1.6 | 476.5 | 502.7 |
| quality_ms | 0.0 | 0.0 | 0.0 | 0.0 |
| rule_intelligence_ms | 5.9 | 5.6 | 7.5 | 12.8 |
| scoring_ms | 1.0 | 1.0 | 1.5 | 1.7 |
| validation_ms | 0.1 | 0.1 | 0.2 | 0.2 |
| total_ms | 34.4 | 8.5 | 483.8 | 509.8 |

Wall-clock per document: mean 0.03s, median 0.01s, p95 0.48s.