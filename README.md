# Autonomous Cyber Defense for Criminal Court Judgments — v2.0

Document-ingestion half of the system: **PDF → page-wise extraction/OCR → quality check → chunked local-LLM + regex-rule
analysis → verified-evidence explainable score → LOW/MEDIUM/HIGH/CRITICAL → routed protection
(AES-256-GCM, plus ML-KEM-768 + ML-DSA-65 for HIGH/CRITICAL) → encrypted registry → human review for uncertain documents.**
Everything is local and free (Ollama + Qwen2.5:7b, Tesseract, SQLite). The access-control half (behaviour analytics,
Isolation Forest, risk fusion, autonomous agent) is intentionally **not** included.

> The sensitivity score is project-defined and heuristic. It is **not** an official legal classification.

---------------------------------------------------------------------------------------------------------------------

## 1. Setup

Python **3.10+**.

```bash
unzip criminal-judgment-cyber-defense-v2.zip && cd criminal-judgment-cyber-defense
python -m venv venv
source venv/bin/activate            # Windows: venv\Scripts\activate
pip install -r requirements.txt
```

**Tesseract OCR** (system program, not pip) — needed only for scanned pages:
Windows: https://github.com/UB-Mannheim/tesseract/wiki (default path `C:\Program Files\Tesseract-OCR\tesseract.exe` is
pre-configured in `modules/ocr_processor.py`) · Linux `sudo apt install tesseract-ocr` · macOS `brew install tesseract`.
Other languages: install the traineddata (e.g. Hindi) and set `JUDGMENT_OCR_LANG=eng+hin`.

**Ollama + model** (optional but recommended):
```bash
# install from https://ollama.com/download, then:
ollama pull qwen2.5:7b
ollama serve                         # keep running in its own terminal
```
Without Ollama the app falls back to the rule engine automatically (and says so in the UI).

### Run
```bash
streamlit run app.py
```
**First launch:** you are asked to choose a *keystore passphrase* (≥12 characters). It encrypts every key and is never
stored. There is **no default passphrase**. Write it down and back up `keys/keystore.json` (Admin page) — lose both
and stored documents are unrecoverable. For unattended runs set the environment variable
`JUDGMENT_KEYSTORE_PASSPHRASE` (PowerShell: `$env:JUDGMENT_KEYSTORE_PASSPHRASE="..."`).

Pages: **main** (analyse + store) · **Decrypt & Verify** · **Batch Processing** · **Review Queue** · **Admin**.

### Upgrading from v1 (existing keys / documents / registry)
1. Copy your old `keys/`, `secure_storage/` and `database/judgments.db` into the new project folder.
2. Start the app → "Keys from the previous version were found" → enter the **old** passphrase (v1's built-in default,
   if you never set `KEY_PASSPHRASE`, was `demo-only-change-me-in-production`) and choose a **new** passphrase.
3. Admin → *Migrate legacy rows* → verify → *Delete legacy plaintext table* (drops it and VACUUMs).
v1 documents stay readable (legacy reader); new documents use the v2 format.

### Local dataset sample (optional)
```bash
pip install huggingface_hub
python -c "from huggingface_hub import hf_hub_download as d; d('KanoonGPT/indian-case-laws', 'sample/v1/indian_case_laws_sample_v1.parquet', repo_type='dataset', local_dir='data')"
```

---------------------------------------------------------------------------------------------------------------------

## 2. What was implemented (and where)

| # | Requirement | Implementation | Tests |
|---|---|---|---|
| 1 | Page-wise OCR + text quality | `pdf_extractor.py` (OCR only the pages that need it; per-page failure never aborts), `ocr_processor.py`, `text_quality.py` (page + document verdicts) | test_extraction_pages |
| 2 | Chunk-based Qwen analysis of the whole document | `chunker.py`, `llm_document_analyzer.py` (header call on start+end, one call per chunk, merge, retries, `num_ctx`=8192, temperature 0, seed, Pydantic schemas) | test_chunker_evidence, test_llm_merge |
| 3 | Regex + context keyword rules | `keyword_rules.py` (word-bounded; `need_near`, `neg_before`, `neg_after`), `document_intelligence.py` rewritten the same way | test_keyword_rules, test_document_intelligence |
| 4 | Evidence validated before scoring, exact pages | `evidence.py` (normalised search over original pages; fabricated quotes ignored), used by merge + `sensitivity_engine.py` | test_chunker_evidence, test_sensitivity_engine, test_llm_merge |
| 5 | Encrypted SQLite metadata, no leaks in certificates | `metadata_vault.py` (AES-GCM, row-bound AAD), `database.py` (no identifying columns), `certificate.py` (whitelist) | test_vault_and_database, test_validation_certificate, test_pipeline_integration |
| 6 | HKDF for ML-KEM wrapping | `pqc_protection.py` (HKDF-SHA256, random 256-bit salt, info = label + KEM-ct hash + doc context; AAD-bound wrap) | test_crypto_primitives |
| 7 | Sign the complete canonical manifest; verify before decrypt | `pqc_protection.py` (canonical JSON, ML-DSA-65 with domain-separation context), `secure_storage.py` (verify → hash check → unwrap → decrypt) | test_secure_storage (44) |
| 8 | Key persistence/recovery, no hardcoded passphrase | `key_manager.py` (Argon2id, authenticated header, atomic 0600 writes, never regenerates, backup/restore, rotation, v1 migration) | test_key_manager |
| 9 | Hold uncertain documents | `validation.py`, `pipeline.py` (PENDING_REVIEW, fail-closed under PQC), `pages/3_Review_Queue.py` | test_validation_certificate, test_pipeline_integration |
| 10 | Better registry + centralised pipeline | `database.py` (v2 schema, WAL, constraints, duplicate detection, hash-chained audit log), `pipeline.py` | test_vault_and_database, test_pipeline_integration |
| 11 | Missing unit + integration tests | `tests/` — **315 tests**, incl. real Tesseract OCR and headless Streamlit (`AppTest`) runs of every page | all |
| 12 | Timing + explainable breakdowns | `timing.py`; per-stage ms stored per document; per-category explanation, rules fired with pages, verified quotes, contribution % | test_pipeline_integration, test_sensitivity_engine |
| 13 | Certificates without sensitive data | `certificate.py`: only ids, labels, scores, hashes, key fingerprints, sizes, timings | test_validation_certificate |
| – | Routing LOW/MEDIUM vs HIGH/CRITICAL | `pipeline.py` + `config.PQC_REQUIRED_LEVELS` | test_pipeline_integration |

### Design points worth knowing
* **The LLM never produces a score.** It supplies (present, confidence, quotes); a fixed formula turns *verified* signals
  into numbers: `category = min(weight, max(rule_score, LLM_ratio × weight × confidence))`, LLM ratio capped at 50%.
* **Held documents are stored fail-closed** (full PQC) with status `PENDING_REVIEW`; approval never downgrades protection.
* **STANDARD documents** have no signature (per the architecture) but their header is bound as AES-GCM associated data,
  so editing doc_id / level / protection / timestamp breaks decryption. PQC documents are fully ML-DSA-signed.
* Evidence quotes (verbatim text) live only in the encrypted registry blob and in the UI — never in certificates.

---------------------------------------------------------------------------------------------------------------------

## 3. Testing

```bash
pytest tests/ -q          # 315 tests, ~20 s (needs Tesseract for the OCR tests; they skip if it is missing)
```
Per file: chunker/evidence 13 · crypto primitives 22 · document intelligence 16 · eval metrics 26 · eval scripts 23 ·
extraction/OCR 12 · key manager 24 · keyword rules 33 · LLM merge 16 · pipeline integration 24 · secure storage 44 ·
sensitivity 14 · UI smoke 14 · validation/certificate 19 · vault/database 15.

What the tests do **not** cover: the real Qwen2.5:7b model. `test_llm_merge.py` uses a deterministic stub to test *our*
chunking/merging/verification code (including fabricated quotes, retries, partial failures) — it says nothing about
Qwen's accuracy. Measure that with the evaluation below on your machine.

---------------------------------------------------------------------------------------------------------------------

## 4. Research evaluation

```bash
python -m evaluation.run_all                       # shipped benchmark, rules-only, + encryption benchmark
python -m evaluation.run_all --modes rules,llm     # also rules+LLM (aborts if Ollama/model unavailable — by design)
```
Outputs go to `evaluation/results/` (reports `.md`, metrics `.json`, per-document `.csv`, raw benchmark timings).

| tool | purpose |
|---|---|
| `build_labeled_dataset.py` | the shipped **hand-authored, hand-labelled** benchmark (38 documents) |
| `prepare_labeling_sheet.py` | builds a labelling workspace from **real KanoonGPT** judgments: downloads PDFs, pre-fills `ref_*` metadata from the dataset's own fields, leaves `label_*` blank for you |
| `LABELING_GUIDE.md`, `agreement.py` | annotation rules; Cohen's kappa between two annotators |
| `evaluate_classification.py` | P/R/F1 + confusion matrices (legal, case type, doc type, 7 categories, level), bootstrap CIs, review-hold & under-protection analysis, timings |
| `evaluate_metadata.py` | court/case no./CNR/date/judge/parties/disposition vs reference fields |
| `calibrate_thresholds.py` | threshold-free ranking quality + cross-validated cut-off fitting (never edits config) |
| `benchmark_encryption.py` | STANDARD vs PQC time and storage overhead (real code paths) |

### Doing it on real judgments (what a paper needs)
```bash
python -m evaluation.prepare_labeling_sheet --sample data/indian_case_laws_sample_v1.parquet --n 100 --out evaluation/data/kanoon_real
# label evaluation/data/kanoon_real/labels_template.csv by hand (see LABELING_GUIDE.md) -> save as labels.csv
python -m evaluation.run_all --labels evaluation/data/kanoon_real/labels.csv --pdf-dir evaluation/data/kanoon_real/pdfs --name kanoon_real --modes rules,llm
```
The script prints which dataset columns it matched to each reference field; correct any wrong guess with `--map field=column`.
Metadata `ref_*` fields are expected to be most reliable for court, docket number and decision date (structured index
fields) and least for judge/disposition free text — spot-check them.

### Results from this build (measured here; read the caveats)
Benchmark = **38 synthetic documents, hand-labelled before the system was run** (12 LOW / 9 MEDIUM / 11 HIGH / 6 CRITICAL;
30 criminal, 6 civil, 2 non-legal; 11 deliberately hard/adversarial; 2 scanned → real OCR). **Rules-only; the LLM was not
available in the build environment, so there are no LLM numbers yet.** Same author wrote rules and documents, so treat these
as a *development check*, not real-world accuracy. Full tables: `evaluation/results/synthetic/*.md`.

| task | result |
|---|---|
| Legal-document verification | P/R/F1 = 1.00 / 1.00 / 1.00 |
| Criminal / non-criminal / uncertain | accuracy 0.974, macro-F1 0.903 (95% bootstrap CI 0.717–1.000) |
| Document type | accuracy 0.895 |
| 7 sensitive categories | micro P/R/F1 = 0.975 / 0.888 / 0.929; macro-F1 0.939 (weakest: victim recall 0.77, medical 0.85, evidence 0.86, offence 0.86) |
| Metadata (exact match) | court 0.97 · date 1.00 · CNR 1.00 · judge 1.00 · petitioner/respondent 0.94 · disposition 0.94 · **case number 0.78** · micro 0.948 |
| **Sensitivity level** | **accuracy 0.316** (CI 0.18–0.47), 68% under-estimated |
| **Safety** | **17 of 38 documents silently under-protected** (label needs PQC, routed STANDARD); review hold caught only 1 of 27 automated errors |

**Main finding — read this.** The score *ranks* documents well (Spearman ρ = 0.877: median score LOW 0 → MEDIUM 13 → HIGH 24 →
CRITICAL 34.5) but the fixed cut-offs 30/60/80 sit far above where realistic documents land, so almost everything is LOW.
`calibrate_thresholds.py` fits cut-offs on training folds and scores them on held-out folds: accuracy 0.579, within-one-level
0.947, under-estimated 13%, PQC-required-but-not-routed 17.6% (cut-offs ≈ 3/8/24, stable across folds). **I did not change
the shipped defaults:** you asked to keep the scoring, and fitting them on this small synthetic set would be circular. The
cut-offs also depend on document length (long judgments fire more distinct rules), so calibrate on real labelled judgments.
Until then, a conservative option that costs almost nothing (see below) is `PQC_REQUIRED_LEVELS = {"LOW","MEDIUM","HIGH","CRITICAL"}`
in `config.py` (everything PQC).

**Metadata failures** (see `metadata_mismatches_rules.csv`): the case-number pattern only knows some prefixes (misses "CIVIL SUIT
No.", "FAMILY COURT APPEAL No."…), district-court headers aren't recognised, and OCR noise cost two scanned documents their
party names. I deliberately did not tune the extractor on this set.

**STANDARD vs PQC cost** (1 CPU Xeon 2.1 GHz, Python 3.12, cryptography 50.0.2; disk writes with fsync included;
`evaluation/results/encryption/`):

| size | seal STANDARD → PQC (ms) | open STANDARD → PQC (ms) | extra stored bytes |
|---|---|---|---|
| 0.1 MB | 0.91 → 2.46 | 0.22 → 0.69 | +6,380 (6.1%) |
| 1 MB | 2.58 → 4.41 | 1.11 → 1.58 | +6,380 (0.6%) |
| 20 MB | 42.5 → 42.5 (within noise) | 24.5 → 25.0 | +6,380 (0.03%) |

The PQC layer costs ≈1–2 ms and a fixed ≈6.4 KB per document (ML-DSA-65 signature 3,309 B + ML-KEM ciphertext 1,088 B, base64 in
JSON); ML-DSA signing (~1 ms) dominates. This is negligible next to OCR (~1.2 s/page) or LLM analysis. Re-run on the hardware you
will report; a real disk's fsync cost will dominate even more.

---------------------------------------------------------------------------------------------------------------------

## 5. Security notes and limits
* Keys: Argon2id (64 MiB, t=3, 4 lanes) → AES-256-GCM keystore, authenticated header, atomic 0600 writes, wrong passphrase never
  regenerates. Unlocked keys live in Streamlit session memory only; **there is no user authentication in the UI** (that belongs to
  the access-control half).
* The PDF is plaintext in memory while analysed; uploaded files are held by Streamlit during the session. Evidence quotes are shown
  in the UI to the local operator.
* Registry: only non-identifying columns are plaintext (type, level, score, protection, status, sizes, timings, hashes). Verified
  by tests scanning the raw SQLite file and WAL for names/numbers. `content_hmac` is keyed (no known-document oracle).
* Audit log is hash-chained (tamper-evident, not tamper-proof: someone who can rewrite the whole file can rewrite the chain).
* Batch results CSV contains the file names you uploaded — they may identify cases.

## 6. Known limitations
* **Qwen2.5:7b accuracy is unmeasured** (no GPU/Ollama in the build environment). Run the evaluation with `--modes rules,llm`.
* **Level cut-offs are uncalibrated** (see main finding). Length-dependence of the distinct-rule score is a design weakness.
* Evidence verification proves a quote *exists* and where; it does not prove the quote *supports* the category.
* Rules are English; the OCR language defaults to English. Very long documents beyond `LLM_MAX_CHUNKS` (30) are flagged for review.
* Metadata extraction is regex-based (see mismatches above).
* Held documents stay under PQC after approval (by design); there is no "re-protect at a lower level" flow.

## 7. Project layout
```
app.py  ui_common.py  config.py
pages/      1_Decrypt_and_Verify  2_Batch_Processing  3_Review_Queue  4_Admin
modules/    pipeline  pdf_extractor  ocr_processor  text_quality  chunker  keyword_rules  evidence
            llm_document_analyzer  document_intelligence  sensitivity_engine  validation
            key_manager  encryption  pqc_protection  secure_storage  metadata_vault  certificate  timing
database/   database.py
evaluation/ metrics  common  build_labeled_dataset  prepare_labeling_sheet  evaluate_classification
            evaluate_metadata  calibrate_thresholds  benchmark_encryption  agreement  run_all
            LABELING_GUIDE.md  data/labeled/{labels.csv,pdfs/}  results/
tests/      15 files, 315 tests
keys/  secure_storage/  data/        (runtime; git-ignored)
```
