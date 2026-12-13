# Detection-approach comparison (same PDFs, same labels, same scoring)

Documents: 38 · repeats per document: 3 · AMD64 Family 25 Model 116 Stepping 1, AuthenticAMD · Python 3.12.5


## Headline

| metric | 1. Regex only | 2. Regex + keywords | 2b. Regex + keywords, no ambiguity guard |
|---|---|---|---|
| Case type accuracy | 0.974 | 0.974 | 0.974 |
| Case type macro-F1 | 0.903 | 0.903 | 0.903 |
| Categories: micro precision | 1.000 | 0.975 | 0.975 |
| Categories: micro recall | 0.360 | 0.888 | 0.888 |
| Categories: micro F1 | 0.529 | 0.929 | 0.929 |
| **False-positive rate** (pooled) | 0.000 | 0.011 | 0.011 |
| **False-negative rate** (pooled) | 0.640 | 0.112 | 0.112 |
| Level accuracy | 0.316 | 0.316 | 0.316 |
| Level within one step | 0.553 | 0.579 | 0.579 |
| Level under-estimated | 0.684 | 0.684 | 0.684 |
| **Silently under-protected** (docs) | 13 | 15 | 17 |
| Held for human review | 7/38 | 5/38 | 3/38 |
| Error-capture rate of the hold | 0.185 | 0.111 | 0.037 |
| Wall-clock ms / document (mean · p95) | 45 · 772 | 42 · 708 | 44 · 746 |
| Run-to-run consistency (identical output) | 100.0% (3 runs) | 100.0% (3 runs) | 100.0% (3 runs) |

## Per-category false-positive / false-negative rates

| category | 1. Regex only FPR / FNR | 2. Regex + keywords FPR / FNR | 2b. Regex + keywords, no ambiguity guard FPR / FNR |
|---|---|---|---|
| personal | 0.00 / 0.00 | 0.00 / 0.00 | 0.00 / 0.00 |
| victim | 0.00 / 1.00 | 0.00 / 0.23 | 0.00 / 0.23 |
| medical | 0.00 / 1.00 | 0.00 / 0.15 | 0.00 / 0.15 |
| financial | 0.00 / 0.67 | 0.00 / 0.00 | 0.00 / 0.00 |
| evidence | 0.00 / 0.67 | 0.06 / 0.14 | 0.06 / 0.14 |
| confidential | 0.00 / 0.86 | 0.00 / 0.00 | 0.00 / 0.00 |
| sensitive_offence | 0.00 / 0.64 | 0.04 / 0.14 | 0.04 / 0.14 |

## Paired significance (exact McNemar; A vs B on the SAME items)

| A vs B | task | n | only A right | only B right | p-value |
|---|---|---|---|---|---|
| regex vs rules | case_type | 38 | 0 | 0 | 1.0000 |
| regex vs rules | level | 38 | 0 | 0 | 1.0000 |
| regex vs rules | category_decisions | 266 | 2 | 47 | 0.0000 |
| regex vs rules | needs_pqc_protected | 17 | 2 | 0 | 0.5000 |
| regex vs rules_noguard | case_type | 38 | 0 | 0 | 1.0000 |
| regex vs rules_noguard | level | 38 | 0 | 0 | 1.0000 |
| regex vs rules_noguard | category_decisions | 266 | 2 | 47 | 0.0000 |
| regex vs rules_noguard | needs_pqc_protected | 17 | 4 | 0 | 0.1250 |
| rules vs rules_noguard | case_type | 38 | 0 | 0 | 1.0000 |
| rules vs rules_noguard | level | 38 | 0 | 0 | 1.0000 |
| rules vs rules_noguard | category_decisions | 266 | 0 | 0 | 1.0000 |
| rules vs rules_noguard | needs_pqc_protected | 17 | 2 | 0 | 0.5000 |

## Agreement between approaches (Cohen's kappa)

| pair | field | n | agreement | kappa |
|---|---|---|---|---|
| regex vs rules | case_type | 38 | 1.000 | 1.000 |
| regex vs rules | level | 38 | 0.895 | 0.000 |
| regex vs rules_noguard | case_type | 38 | 1.000 | 1.000 |
| regex vs rules_noguard | level | 38 | 0.895 | 0.000 |
| rules vs rules_noguard | case_type | 38 | 1.000 | 1.000 |
| rules vs rules_noguard | level | 38 | 1.000 | 1.000 |

## Silent under-protection (documents whose label needs PQC but were routed STANDARD and not held)

- 1. Regex only: ['H01', 'H02', 'H03', 'H04', 'H05', 'H06', 'H07', 'C01', 'C02', 'C03', 'C04', 'C05', 'F01']
- 2. Regex + keywords: ['H01', 'H02', 'H03', 'H04', 'H05', 'H06', 'H07', 'H08', 'C01', 'C02', 'C03', 'C04', 'C05', 'N03', 'F01']
- 2b. Regex + keywords, no ambiguity guard: ['H01', 'H02', 'H03', 'H04', 'H05', 'H06', 'H07', 'H08', 'H09', 'C01', 'C02', 'C03', 'C04', 'C05', 'C06', 'N03', 'F01']