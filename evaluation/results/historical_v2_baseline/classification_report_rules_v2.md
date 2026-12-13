# Classification evaluation — synthetic / rules

Documents: **38** · analysed automatically: **38** (unanalysable, held: none)

Environment: Intel(R) Xeon(R) Processor @ 2.10GHz · 1 CPU · Python 3.12.3

## Legal-document verification
precision 1.000 · recall 1.000 · F1 1.000 (TP 36, FP 0, FN 0, TN 2)

## Criminal / non-criminal / uncertain
accuracy 0.974 · macro-F1 0.903 (95% bootstrap CI 0.717–1.000)

| class | precision | recall | F1 | support |
|---|---|---|---|---|
| CRIMINAL | 1.000 | 1.000 | 1.000 | 30 |
| NON_CRIMINAL | 1.000 | 0.833 | 0.909 | 6 |
| UNCERTAIN | 0.667 | 1.000 | 0.800 | 2 |

| true \ pred | CRIMINAL | NON_CRIMINAL | UNCERTAIN |
|---|---|---|---|
| **CRIMINAL** | 30 | 0 | 0 |
| **NON_CRIMINAL** | 0 | 5 | 1 |
| **UNCERTAIN** | 0 | 0 | 2 |

## Document type
accuracy 0.895 · macro-F1 0.774

| class | precision | recall | F1 | support |
|---|---|---|---|---|
| Judgment | 0.000 | 0.000 | 0.000 | 1 |
| Order | 0.667 | 0.667 | 0.667 | 3 |
| Bail Order | 1.000 | 1.000 | 1.000 | 9 |
| Criminal Appeal | 1.000 | 1.000 | 1.000 | 16 |
| Civil Case | 1.000 | 0.600 | 0.750 | 5 |
| Writ Petition | 1.000 | 1.000 | 1.000 | 2 |
| Unknown | 1.000 | 1.000 | 1.000 | 2 |

| true \ pred | Judgment | Order | Bail Order | Criminal Appeal | Civil Case | Writ Petition | Other | Unknown |
|---|---|---|---|---|---|---|---|---|
| **Judgment** | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| **Order** | 0 | 2 | 0 | 0 | 0 | 0 | 1 | 0 |
| **Bail Order** | 0 | 0 | 9 | 0 | 0 | 0 | 0 | 0 |
| **Criminal Appeal** | 0 | 0 | 0 | 16 | 0 | 0 | 0 | 0 |
| **Civil Case** | 0 | 1 | 0 | 0 | 3 | 0 | 1 | 0 |
| **Writ Petition** | 0 | 0 | 0 | 0 | 0 | 2 | 0 | 0 |
| **Other** | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| **Unknown** | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 |

## Sensitive-information categories (category flagged = category score > 0)

| class | precision | recall | F1 | support |
|---|---|---|---|---|
| personal | 1.000 | 1.000 | 1.000 | 18 |
| victim | 1.000 | 0.769 | 0.870 | 13 |
| medical | 1.000 | 0.846 | 0.917 | 13 |
| financial | 1.000 | 1.000 | 1.000 | 3 |
| evidence | 0.947 | 0.857 | 0.900 | 21 |
| confidential | 1.000 | 1.000 | 1.000 | 7 |
| sensitive_offence | 0.923 | 0.857 | 0.889 | 14 |

micro-avg P/R/F1: 0.975 / 0.888 / 0.929 · macro-F1: 0.939

## Sensitivity level (LOW/MEDIUM/HIGH/CRITICAL)
accuracy 0.316 (95% CI 0.184–0.474) · macro-F1 0.130 (CI 0.083–0.173) · within-one-level 0.579 · MAE 1.18 levels · **under-estimated 68.4%**, over-estimated 0.0%

| class | precision | recall | F1 | support |
|---|---|---|---|---|
| LOW | 0.353 | 1.000 | 0.522 | 12 |
| MEDIUM | 0.000 | 0.000 | 0.000 | 9 |
| HIGH | 0.000 | 0.000 | 0.000 | 11 |
| CRITICAL | 0.000 | 0.000 | 0.000 | 6 |

| true \ pred | LOW | MEDIUM | HIGH | CRITICAL |
|---|---|---|---|---|
| **LOW** | 12 | 0 | 0 | 0 |
| **MEDIUM** | 9 | 0 | 0 | 0 |
| **HIGH** | 10 | 1 | 0 | 0 |
| **CRITICAL** | 3 | 3 | 0 | 0 |

## Safety: routing, review hold and silent under-protection
- Held for human review: **3 / 38** (7.9%)
- Automated result wrong (case type or level): 27 of 38 analysed; of those, held for review: 1 → **error-capture rate 3.7%**
- Hold precision (held docs that really had an error): 33.3%
- **Silently under-protected** (truth needs PQC, effective protection STANDARD, not held): **17** = 44.7% → ['H01', 'H02', 'H03', 'H04', 'H05', 'H06', 'H07', 'H08', 'H09', 'C01', 'C02', 'C03', 'C04', 'C05', 'C06', 'N03', 'F01']

Routing confusion (effective protection; rows = what the label requires):

| true \ pred | STANDARD | PQC |
|---|---|---|
| **STANDARD** | 18 | 3 |
| **PQC** | 17 | 0 |

## By difficulty
| slice | n | case-type acc | level exact | held |
|---|---|---|---|---|
| adversarial | 3 | 1.00 | 1.00 | 0.00 |
| easy | 27 | 1.00 | 0.30 | 0.07 |
| hard | 8 | 0.88 | 0.12 | 0.12 |

## Processing time (ms per document)
| stage | mean | median | p95 | max |
|---|---|---|---|---|
| extraction_ocr_ms | 69.5 | 1.6 | 1237.1 | 1259.5 |
| quality_ms | 0.0 | 0.0 | 0.1 | 0.1 |
| rule_intelligence_ms | 0.9 | 0.8 | 2.2 | 3.3 |
| scoring_ms | 0.9 | 0.8 | 1.4 | 2.0 |
| validation_ms | 0.0 | 0.0 | 0.0 | 0.4 |
| total_ms | 71.4 | 3.3 | 1240.0 | 1262.8 |

Wall-clock per document: mean 0.07s, median 0.00s, p95 1.24s.