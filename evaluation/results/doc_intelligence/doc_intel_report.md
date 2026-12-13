# Document Intelligence Calibration & Unseen Evaluation

## 1. Development-Set Calibration (n=8)
- Selected thresholds: `{'min_legal_conf': 45, 'min_case_conf': 40, 'dev_route_accuracy': 1.0}`
- Applied config thresholds: `MIN_LEGAL_CONFIDENCE_AUTO=60`, `MIN_CASE_CONFIDENCE_AUTO=50`

## 2. Unseen Held-Out Evaluation (n=12)
- **Legal Judgment Identification:** Accuracy `1.000`, Precision `1.000`, Recall `1.000`, F1 `1.000`, FPR `0.000`, FNR `0.000`
- **Case Classification (CRIMINAL / CIVIL / OTHER / NON_LEGAL / UNCERTAIN):** Accuracy `1.000`, Macro-F1 `1.000`
- **Selective Routing Accuracy:** `1.000`
- **Invalid Date Leaks (`00/0.00` etc.):** `0`
- **Non-Legal Invented Metadata Count:** `0`

| Doc ID | Legal (True/Pred) | Case Cat (True/Pred) | Status (Expected/Actual) | Date Extracted |
|---|---|---|---|---|
| TST_SC_CRIM | True/True | CRIMINAL/CRIMINAL | ACTIVE/ACTIVE | 14-08-2024 |
| TST_HC_CRIM_BAIL | True/True | CRIMINAL/CRIMINAL | ACTIVE/ACTIVE | 02-09-2024 |
| TST_HC_CIVIL | True/True | CIVIL/CIVIL | ACTIVE/ACTIVE | 19-07-2024 |
| TST_HC_OTHER_TAX | True/True | OTHER/OTHER | ACTIVE/ACTIVE | 21-05-2024 |
| TST_FIR | False/False | CRIMINAL/CRIMINAL | PENDING_REVIEW/PENDING_REVIEW | 10-08-2024 |
| TST_CHARGESHEET | False/False | CRIMINAL/CRIMINAL | PENDING_REVIEW/PENDING_REVIEW | 15-09-2024 |
| TST_IEEE_PAPER | False/False | NON_LEGAL/NON_LEGAL | NON_LEGAL/NON_LEGAL | - |
| TST_RESEARCH_PAPER | False/False | NON_LEGAL/NON_LEGAL | NON_LEGAL/NON_LEGAL | - |
| TST_RESUME | False/False | NON_LEGAL/NON_LEGAL | NON_LEGAL/NON_LEGAL | - |
| TST_ORDINARY_PDF | False/False | NON_LEGAL/NON_LEGAL | NON_LEGAL/NON_LEGAL | - |
| TST_CONFLICT_DOUBTFUL | True/True | UNCERTAIN/UNCERTAIN | PENDING_REVIEW/PENDING_REVIEW | 18-08-2024 |
| TST_CORRUPTED | False/False | UNCERTAIN/UNCERTAIN | PENDING_REVIEW/PENDING_REVIEW | - |
