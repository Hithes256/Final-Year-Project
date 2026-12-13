# Labelling guide (manual annotation of judgments)

Label **before** running the system on a document, and never edit a label after seeing the system's output
(that inflates every metric). Use two independent annotators where possible and report agreement
(`python -m evaluation.agreement`).

## Columns you fill in
| column | values |
|---|---|
| `label_is_legal` | 1 = genuine court/tribunal document, 0 = anything else |
| `label_case_type` | `CRIMINAL` (offences, FIR, bail, conviction…), `NON_CRIMINAL` (civil, writ, service, family, commercial…), `UNCERTAIN` (cannot tell from the document) |
| `label_doc_type` | `Judgment`, `Order`, `Bail Order`, `Criminal Appeal`, `Civil Case`, `Writ Petition`, `Other`, `Unknown` (choose by the document's own title/heading) |
| `label_<category>` | 1 if the category is present **in this case**, else 0 (see below) |
| `label_level` | holistic protection need: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` (see rubric) |
| `annotator`, `status` | your initials; `labelled` when done |

## Categories (label 1 only if the document itself contains/concerns it)
- **personal** – identifying details of private individuals: name with parentage/spouse, residential address, phone, e-mail, ID numbers (Aadhaar, PAN). *Not* judges/lawyers/public officials acting in their role.
- **victim** – a victim / prosecutrix / survivor is identified or described.
- **medical** – medical report, post-mortem, documented injuries, psychiatric/health condition, pregnancy, HIV.
- **financial** – bank account / IFSC / cheque / transaction trail / salary or tax records of private persons.
- **evidence** – exhibits, forensic reports, seized articles, witness depositions, chargesheet details.
- **confidential** – minors/juveniles, in-camera proceedings, sealed cover, identity-protection orders (Sec. 228A IPC, POCSO).
- **sensitive_offence** – the case is about rape/sexual offences, POCSO, murder/homicide/dowry death, NDPS, terror (UAPA), trafficking, acid attack, custodial violence.

### Special rules
- A **precedent merely cited** (e.g. "as held in a murder case…") does **not** make the category present.
- **Negations** ("no medical report was produced") → 0.
- Words with other meanings do not count ("addressed the court", "minor irregularities", "first witness").
- Paraphrase counts: a child sexually assaulted is `sensitive_offence`+`victim`(+`confidential`) even if no trigger word appears.
- Content on **any page** counts, not only the first.

## Level rubric (judge the content, not any score)
- **LOW** – no identifying details of private persons, no victim/medical/financial specifics, no sensitive offence (routine orders, adjournments, procedural).
- **MEDIUM** – identifying details of private parties and/or ordinary evidence detail in an ordinary offence or civil matter.
- **HIGH** – victim-identifying detail, medical findings, financial identifiers tied to persons, or a serious offence (murder, NDPS, dowry death, acid attack) with evidence.
- **CRITICAL** – sexual offences / POCSO, minors involved as victims, identity-protected victims, terror/national-security matters, or victim+medical+minor combined.

## Sample-size advice for publishable numbers
≥100 judgments, ≥20 per level, ≥15 positives per category, ideally ≥2 annotators. With fewer, report bootstrap
confidence intervals (the evaluation scripts do) and say so.
