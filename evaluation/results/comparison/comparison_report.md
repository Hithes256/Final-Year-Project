# Detection-approach comparison (same PDFs, same labels, same scoring)

Documents: 38 · repeats per document: 3 · AMD64 Family 25 Model 116 Stepping 1, AuthenticAMD · Python 3.12.5

## Headline (newly measured v3.0)

| metric | New Regex only (v3) | New Regex + Keywords + Guard (v3) | New Regex + Keywords, no Guard (v3) |
|---|---|---|---|
| Legal verification accuracy | 1.000 | 1.000 | 1.000 |
| Case type accuracy | 1.000 | 1.000 | 1.000 |
| Case type macro-F1 | 1.000 | 1.000 | 1.000 |
| Categories: micro precision | 1.000 | 0.988 | 0.955 |
| Categories: micro recall | 0.371 | 0.944 | 0.944 |
| Categories: micro F1 | 0.541 | 0.966 | 0.949 |
| Categories: macro F1 | 0.404 | 0.971 | 0.957 |
| Categories: subset exact-match accuracy | 0.500 | 0.868 | 0.816 |
| **False-positive rate** (pooled) | 0.000 | 0.006 | 0.023 |
| **False-negative rate** (pooled) | 0.629 | 0.056 | 0.056 |
| Level accuracy | 0.605 | 0.974 | 0.947 |
| Level within one step | 0.816 | 1.000 | 1.000 |
| Level under-estimated | 0.395 | 0.026 | 0.026 |
| Computed PQC routing accuracy | 0.658 | 1.000 | 1.000 |
| Effective protection accuracy | 0.711 | 0.921 | 0.921 |
| **Silently under-protected** (docs) | 8 | 0 | 0 |
| Held for human review | 6/38 | 3/38 | 2/38 |
| Error-capture rate of the hold | 0.333 | 0.000 | 0.000 |
| Wall-clock ms / document (mean · p95) | 35 · 512 | 37 · 531 | 35 · 477 |
| Run-to-run consistency | 100.0% (3 runs) | 100.0% (3 runs) | 100.0% (3 runs) |

## Historical v2.0 vs Newly Measured v3.0 Comparison (38-doc shipped benchmark)

| Method | Category Micro P | Category Micro R | Category Micro F1 | Pooled FPR | Pooled FNR | Level Acc | PQC Routing Acc | Silent Under-Protected | Mean ms/doc |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Historical v2.0: Regex Only | 1.000 | 0.360 | 0.529 | 0.000 | 0.640 | 0.316 | 0.579 | 13 | 45.1 |
| Historical v2.0: Regex + Keywords + Guard | 0.975 | 0.888 | 0.929 | 0.011 | 0.112 | 0.316 | 0.526 | 15 | 42.3 |
| Historical v2.0: Regex + Keywords (no Guard) | 0.975 | 0.888 | 0.929 | 0.011 | 0.112 | 0.316 | 0.474 | 17 | 43.9 |
| **New v3.0: New Regex only (v3)** | 1.000 | 0.371 | 0.541 | 0.000 | 0.629 | 0.605 | 0.711 | 8 | 35.3 |
| **New v3.0: New Regex + Keywords + Guard (v3)** | 0.988 | 0.944 | 0.966 | 0.006 | 0.056 | 0.974 | 0.921 | 0 | 37.5 |
| **New v3.0: New Regex + Keywords, no Guard (v3)** | 0.955 | 0.944 | 0.949 | 0.023 | 0.056 | 0.947 | 0.921 | 0 | 35.1 |

## Per-category comparison (Precision / Recall / F1 / FPR / FNR)

| category | New Regex only (v3) (P / R / F1 · FPR / FNR) | New Regex + Keywords + Guard (v3) (P / R / F1 · FPR / FNR) | New Regex + Keywords, no Guard (v3) (P / R / F1 · FPR / FNR) |
|---|---|---|---|
| personal | 1.00 / 1.00 / 1.00 · 0.00 / 0.00 | 1.00 / 1.00 / 1.00 · 0.00 / 0.00 | 1.00 / 1.00 / 1.00 · 0.00 / 0.00 |
| victim | 0.00 / 0.00 / 0.00 · 0.00 / 1.00 | 0.92 / 0.92 / 0.92 · 0.04 / 0.08 | 0.92 / 0.92 / 0.92 · 0.04 / 0.08 |
| medical | 0.00 / 0.00 / 0.00 · 0.00 / 1.00 | 1.00 / 0.92 / 0.96 · 0.00 / 0.08 | 0.92 / 0.92 / 0.92 · 0.04 / 0.08 |
| financial | 1.00 / 0.33 / 0.50 · 0.00 / 0.67 | 1.00 / 1.00 / 1.00 · 0.00 / 0.00 | 1.00 / 1.00 / 1.00 · 0.00 / 0.00 |
| evidence | 1.00 / 0.38 / 0.55 · 0.00 / 0.62 | 1.00 / 0.90 / 0.95 · 0.00 / 0.10 | 0.95 / 0.90 / 0.93 · 0.06 / 0.10 |
| confidential | 1.00 / 0.14 / 0.25 · 0.00 / 0.86 | 1.00 / 1.00 / 1.00 · 0.00 / 0.00 | 1.00 / 1.00 / 1.00 · 0.00 / 0.00 |
| sensitive_offence | 1.00 / 0.36 / 0.53 · 0.00 / 0.64 | 1.00 / 0.93 / 0.96 · 0.00 / 0.07 | 0.93 / 0.93 / 0.93 · 0.04 / 0.07 |

## Paired significance (exact McNemar; A vs B on the SAME items)

| A vs B | task | n | only A right | only B right | p-value |
|---|---|---|---|---|---|
| regex vs rules | case_type | 38 | 0 | 0 | 1.0000 |
| regex vs rules | level | 38 | 0 | 14 | 0.0001 |
| regex vs rules | category_decisions | 266 | 1 | 51 | 0.0000 |
| regex vs rules | needs_pqc_protected | 17 | 0 | 8 | 0.0078 |
| regex vs rules_noguard | case_type | 38 | 0 | 0 | 1.0000 |
| regex vs rules_noguard | level | 38 | 1 | 14 | 0.0010 |
| regex vs rules_noguard | category_decisions | 266 | 4 | 51 | 0.0000 |
| regex vs rules_noguard | needs_pqc_protected | 17 | 0 | 8 | 0.0078 |
| rules vs rules_noguard | case_type | 38 | 0 | 0 | 1.0000 |
| rules vs rules_noguard | level | 38 | 1 | 0 | 1.0000 |
| rules vs rules_noguard | category_decisions | 266 | 3 | 0 | 0.2500 |
| rules vs rules_noguard | needs_pqc_protected | 17 | 0 | 0 | 1.0000 |

## Agreement between approaches (Cohen's kappa)

| pair | field | n | agreement | kappa |
|---|---|---|---|---|
| regex vs rules | case_type | 38 | 1.000 | 1.000 |
| regex vs rules | level | 38 | 0.632 | 0.485 |
| regex vs rules_noguard | case_type | 38 | 1.000 | 1.000 |
| regex vs rules_noguard | level | 38 | 0.605 | 0.450 |
| rules vs rules_noguard | case_type | 38 | 1.000 | 1.000 |
| rules vs rules_noguard | level | 38 | 0.974 | 0.964 |

## Silent under-protection (documents whose label needs PQC but were routed STANDARD and not held)

- New Regex only (v3): ['H02', 'H04', 'H05', 'H06', 'H07', 'C02', 'C03', 'C04']
- New Regex + Keywords + Guard (v3): none
- New Regex + Keywords, no Guard (v3): none