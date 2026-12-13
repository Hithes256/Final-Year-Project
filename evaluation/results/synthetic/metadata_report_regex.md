# Metadata extraction evaluation — regex

Documents: 38 (with any reference: 36) · micro exact-match over all reference fields: **0.983**

| field | n (with ref) | extracted | exact match | mean token-F1 | reference reliability |
|---|---|---|---|---|---|
| court | 36 | 1.00 | 1.00 | 1.00 | high (structured index field) |
| case_number | 36 | 1.00 | 1.00 | 1.00 | high (docket number) |
| cnr_number | 34 | 1.00 | 1.00 | 1.00 | high where present |
| date | 36 | 1.00 | 1.00 | 1.00 | high (decision date) |
| judge | 36 | 1.00 | 1.00 | 1.00 | lower (free text; verify) |
| petitioner | 36 | 0.94 | 0.94 | 0.94 | medium |
| respondent | 36 | 0.94 | 0.94 | 0.94 | medium |
| disposition | 36 | 1.00 | 0.97 | 0.97 | lower (free text; verify) |

Mismatches listed in metadata_mismatches.csv (5 rows) for error analysis.