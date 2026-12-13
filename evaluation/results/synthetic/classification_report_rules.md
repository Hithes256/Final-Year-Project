# Classification evaluation — synthetic / rules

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
| victim | 0.923 | 0.923 | 0.923 | 0.040 | 0.077 | 13 |
| medical | 1.000 | 0.923 | 0.960 | 0.000 | 0.077 | 13 |
| financial | 1.000 | 1.000 | 1.000 | 0.000 | 0.000 | 3 |
| evidence | 1.000 | 0.905 | 0.950 | 0.000 | 0.095 | 21 |
| confidential | 1.000 | 1.000 | 1.000 | 0.000 | 0.000 | 7 |
| sensitive_offence | 1.000 | 0.929 | 0.963 | 0.000 | 0.071 | 14 |

micro-avg P/R/F1: 0.988 / 0.944 / 0.966 · macro-F1: 0.971 · subset accuracy: 0.868 · label accuracy: 0.977 · pooled FPR/FNR: 0.006 / 0.056

## Sensitivity level (LOW/MEDIUM/HIGH/CRITICAL)
accuracy 0.974 (95% CI 0.921–1.000) · macro-F1 0.975 (CI 0.917–1.000) · within-one-level 1.000 · MAE 0.03 levels · **under-estimated 2.6%**, over-estimated 0.0%

| class | precision | recall | F1 | support |
|---|---|---|---|---|
| LOW | 0.923 | 1.000 | 0.960 | 12 |
| MEDIUM | 1.000 | 0.889 | 0.941 | 9 |
| HIGH | 1.000 | 1.000 | 1.000 | 11 |
| CRITICAL | 1.000 | 1.000 | 1.000 | 6 |

| true \ pred | LOW | MEDIUM | HIGH | CRITICAL |
|---|---|---|---|---|
| **LOW** | 12 | 0 | 0 | 0 |
| **MEDIUM** | 1 | 8 | 0 | 0 |
| **HIGH** | 0 | 0 | 11 | 0 |
| **CRITICAL** | 0 | 0 | 0 | 6 |

## Safety: protection routing, review hold and silent under-protection
- Computed PQC routing accuracy: **1.000**
- Effective protection accuracy (including fail-closed holds): **0.711**
- Held for human review: **28 / 38** (73.7%)
- Automated result wrong (case type or level): 1 of 38 analysed; of those, held for review: 1 → **error-capture rate 100.0%**
- Hold precision (held docs that really had an error): 3.6%
- **Silently under-protected** (truth needs PQC, effective protection STANDARD, not held): **0** = 0.0% → none

Routing confusion (effective protection; rows = what the label requires):

| true \ pred | STANDARD | PQC |
|---|---|---|
| **STANDARD** | 10 | 11 |
| **PQC** | 0 | 17 |

## By difficulty
| slice | n | case-type acc | level exact | held |
|---|---|---|---|---|
| adversarial | 3 | 1.00 | 1.00 | 0.00 |
| easy | 27 | 1.00 | 0.96 | 0.78 |
| hard | 8 | 1.00 | 1.00 | 0.88 |

## Processing time (ms per document)
| stage | mean | median | p95 | max |
|---|---|---|---|---|
| extraction_ocr_ms | 29.3 | 1.6 | 507.1 | 539.0 |
| quality_ms | 0.0 | 0.0 | 0.0 | 0.0 |
| rule_intelligence_ms | 2.0 | 1.8 | 3.8 | 7.1 |
| scoring_ms | 2.3 | 2.2 | 3.9 | 4.5 |
| validation_ms | 0.1 | 0.1 | 0.2 | 0.2 |
| total_ms | 33.8 | 5.9 | 511.6 | 543.1 |

Wall-clock per document: mean 0.03s, median 0.01s, p95 0.51s.