# Changelog — v1 → v2.0

## New files
modules/: chunker.py · keyword_rules.py · evidence.py · metadata_vault.py · timing.py · (llm_document_analyzer.py, validation.py, pipeline.py, certificate.py, key_manager.py are new implementations)
pages/: 3_Review_Queue.py · 4_Admin.py · ui_common.py
evaluation/: metrics, common, build_labeled_dataset, prepare_labeling_sheet, evaluate_classification, evaluate_metadata, calibrate_thresholds, benchmark_encryption, agreement, run_all, LABELING_GUIDE.md, data/labeled (38 PDFs + labels.csv), results/
tests/: 15 test files (315 tests)  ·  README.md, CHANGELOG.md, .gitignore

## Rewritten
app.py · config.py (hardcoded passphrase removed) · pages/1_Decrypt_and_Verify.py · pages/2_Batch_Processing.py ·
modules/pdf_extractor.py · ocr_processor.py · text_quality.py · document_intelligence.py · sensitivity_engine.py · validation.py ·
encryption.py (AAD) · pqc_protection.py (HKDF, canonical manifest signing; v1 unwrap kept read-only) · secure_storage.py (v2 manifests + v1 legacy reader) ·
key_manager.py (unified Argon2id keystore) · database/database.py (schema v2, audit chain, legacy migration)

## Behaviour changes you may notice
* Manifest/ciphertext format v2; v1 documents remain readable. Key files migrate through the UI.
* `court` is no longer a plaintext DB column (moved into the encrypted blob).
* Documents that need review are stored under PQC with status PENDING_REVIEW and are blocked from normal access.
* Sensitivity keywords are now regex rules; scores for the same text can differ from v1 (fewer false positives, e.g. "addressed", "minor irregularities", "first").
* Case-number extraction no longer returns the first line as `case_title`; title = "petitioner vs respondent" when found.

## Fixed
* LLM saw only the first 8,000 characters AND Ollama's default 2,048-token context silently truncated long prompts → chunked analysis with explicit `num_ctx`.
* `"FIR" in text` matched "first"; `"SUIT"` matched "suitable"; "address"/"minor" matched ordinary words.
* Plaintext evidence quotes/party names in SQLite and in certificates.
* Signature covered only the ciphertext; v1 wrap key was a bare SHA-256 of the KEM secret.
* Page-quality heuristic scored pure symbol garbage as usable (found by a test).
* Per-stage timings were not fully persisted (found by a test).
