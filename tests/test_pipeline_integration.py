import json
import os
import sqlite3

import pytest

import config
from database import database as db
from helpers import CRIMINAL_HEADER, HIGH_SENSITIVITY_BODY, LOW_SENSITIVITY_BODY, make_pdf
from modules import metadata_vault as vault
from modules import pipeline as pl
from modules.secure_storage import SecurityError

try:
    import pymupdf as fitz
except ImportError:
    import fitz

LOW_PDF = make_pdf(CRIMINAL_HEADER + LOW_SENSITIVITY_BODY)
HIGH_PDF = make_pdf(CRIMINAL_HEADER + HIGH_SENSITIVITY_BODY)
UNCERTAIN_PDF = make_pdf(
    "IN THE HIGH COURT OF JUDICATURE AT PATNA\nJudgment. Petitioner versus Respondent. "
    "Matter adjourned to the next date. Dated: 01-01-2021"
)
NAMES = [b"Rambabu", b"Patna", b"4828", b"Bihar", b"BRHC0100"]


def process(pdf, ks, **kw):
    return pl.process_pdf(pdf, ks, **kw)


def raw_db_bytes():
    out = open(config.DB_PATH, "rb").read()
    wal = config.DB_PATH + "-wal"
    return out + (open(wal, "rb").read() if os.path.exists(wal) else b"")


# ------------------------------------------------------------------ routing
def test_low_sensitivity_routes_to_standard_and_is_active(sandbox, ks):
    r = process(LOW_PDF, ks)
    a, s = r["analysis"], r["stored"]
    assert a["sensitivity"]["sensitivity_level"] in ("LOW", "MEDIUM")
    assert (s["status"], s["protection_level"]) == ("ACTIVE", "STANDARD")
    assert pl.decrypt_document(s["doc_id"], ks)[0] == LOW_PDF


def test_high_sensitivity_requires_human_approval_before_release_and_certificate(sandbox, ks):
    r = process(HIGH_PDF, ks, filename="high_case.pdf")
    doc_id = r["stored"]["doc_id"]
    assert r["analysis"]["sensitivity"]["sensitivity_level"] in ("HIGH", "CRITICAL")
    # Sensitive documents must NEVER silently bypass review
    assert (r["stored"]["status"], r["stored"]["protection_level"]) == ("PENDING_REVIEW", "PQC")
    assert pl.get_record(doc_id, ks)["sensitive"]["document_name"] == "high_case.pdf"

    # Normal access and certificate generation are blocked until authorized human approval
    with pytest.raises(PermissionError, match="review"):
        pl.decrypt_document(doc_id, ks, purpose="access")
    with pytest.raises(PermissionError, match="approval"):
        pl.certificate_for(doc_id, ks)

    # Approve and verify final protection, decryption, certificate, and audit log
    pl.review_document(doc_id, ks, "APPROVE", "Justice Review", "Verified sensitive findings")
    row = db.get_document(doc_id)
    assert (row["status"], row["protection_level"]) == ("APPROVED", "PQC")
    pt, rep = pl.decrypt_document(doc_id, ks, purpose="access")
    assert pt == HIGH_PDF and rep["steps"][0]["step"] == "ML-DSA-65 signature"
    cert = pl.certificate_for(doc_id, ks)
    assert cert[:4] == b"%PDF"
    events = [e["event"] for e in reversed(db.list_audit(doc_id))]
    assert events == ["HELD_FOR_REVIEW", "REVIEW_APPROVED", "DECRYPT_OK"] and db.verify_audit_chain()["ok"]


def test_routing_threshold_is_configurable(sandbox, ks, monkeypatch):
    monkeypatch.setattr(config, "PQC_REQUIRED_LEVELS", {"LOW", "MEDIUM", "HIGH", "CRITICAL"})
    assert process(LOW_PDF, ks)["stored"]["protection_level"] == "PQC"


# ------------------------------------------------------------------ hold for human review (fail-closed)
def test_uncertain_document_is_held_under_pqc_even_if_score_is_low(sandbox, ks):
    r = process(UNCERTAIN_PDF, ks)
    assert r["analysis"]["validation"]["review_required"]
    assert r["analysis"]["sensitivity"]["sensitivity_level"] == "LOW"
    s = r["stored"]
    assert (s["status"], s["protection_level"]) == ("PENDING_REVIEW", "PQC")
    assert db.get_document(s["doc_id"])["review_required"] == 1


def test_unreadable_pdf_is_held_not_dropped(sandbox, ks):
    junk = b"%PDF-1.4 this is corrupted garbage" * 10
    a = pl.analyze_pdf(junk)
    assert a["ok"] is False and a["reason"] == "unreadable_pdf"
    s = pl.store_analysis(a, junk, ks)
    assert (s["status"], s["protection_level"]) == ("PENDING_REVIEW", "PQC")
    assert pl.decrypt_document(s["doc_id"], ks, purpose="review")[0] == junk
    assert "unreadable" in pl.get_record(s["doc_id"], ks)["sensitive"]["analysis_error"].lower()


def test_noise_only_document_fails_quality_and_is_held(sandbox, ks):
    pdf = make_pdf("%%% ### @@@ !!! $$$ ^^^ &&& *** ((( ))) ~~~ +++ === ??? " * 5)
    a = pl.analyze_pdf(pdf)
    assert a["ok"] is False and a["reason"] == "text_quality_failed"
    assert pl.store_analysis(a, pdf, ks)["status"] == "PENDING_REVIEW"


def test_held_document_blocked_from_normal_access_until_approved(sandbox, ks):
    doc_id = process(UNCERTAIN_PDF, ks)["stored"]["doc_id"]
    with pytest.raises(PermissionError, match="review"):
        pl.decrypt_document(doc_id, ks, purpose="access")
    assert pl.decrypt_document(doc_id, ks, purpose="review")[0] == UNCERTAIN_PDF
    pl.review_document(doc_id, ks, "APPROVE", "Judge Dredd", "Looks fine", final_case_type="CRIMINAL", final_level="LOW")
    row = db.get_document(doc_id)
    assert (row["status"], row["review_decision"], row["final_case_type"]) == ("APPROVED", "APPROVE", "CRIMINAL")
    assert row["protection_level"] == "PQC"
    assert pl.decrypt_document(doc_id, ks, purpose="access")[0] == UNCERTAIN_PDF


def test_rejected_document_stays_blocked(sandbox, ks):
    doc_id = process(UNCERTAIN_PDF, ks)["stored"]["doc_id"]
    pl.review_document(doc_id, ks, "REJECT", "Reviewer A", "not a judgment")
    assert db.get_document(doc_id)["status"] == "REJECTED"
    with pytest.raises(PermissionError, match="rejected"):
        pl.decrypt_document(doc_id, ks)


def test_review_rules(sandbox, ks):
    held = process(UNCERTAIN_PDF, ks)["stored"]["doc_id"]
    active = process(LOW_PDF, ks)["stored"]["doc_id"]
    with pytest.raises(ValueError, match="reviewer"):
        pl.review_document(held, ks, "APPROVE", "  ")
    with pytest.raises(ValueError, match="APPROVE, REJECT, or RE_EVALUATE"):
        pl.review_document(held, ks, "MAYBE", "x")
    with pytest.raises(ValueError, match="not pending"):
        pl.review_document(active, ks, "APPROVE", "x")
    pl.review_document(held, ks, "APPROVE", "x")
    with pytest.raises(ValueError, match="not pending"):
        pl.review_document(held, ks, "REJECT", "y")


def test_reviewer_identity_and_notes_are_encrypted_not_plaintext(sandbox, ks):
    doc_id = process(UNCERTAIN_PDF, ks)["stored"]["doc_id"]
    pl.review_document(doc_id, ks, "APPROVE", "Reviewer Zorblax", "confidential note about the matter")
    raw = raw_db_bytes()
    assert b"Zorblax" not in raw and b"confidential note" not in raw
    assert pl.get_record(doc_id, ks)["sensitive"]["review"]["reviewer"] == "Reviewer Zorblax"


# ------------------------------------------------------------------ privacy of the registry
def test_no_identifying_strings_reach_sqlite_but_are_recoverable_with_key(sandbox, ks):
    doc_id = process(HIGH_PDF, ks)["stored"]["doc_id"]
    raw = raw_db_bytes()
    for n in NAMES:
        assert n not in raw, n
    meta = pl.get_record(doc_id, ks)["sensitive"]["metadata"]
    assert "Rambabu" in meta["petitioner"] and meta["cnr_number"] == "BRHC010033212020"


def test_registry_cannot_be_decrypted_with_a_different_keystore(sandbox, ks, other_ks):
    doc_id = process(LOW_PDF, ks)["stored"]["doc_id"]
    with pytest.raises(Exception):
        pl.get_record(doc_id, other_ks)


def test_request_reevaluation_updates_analysis_and_records_audit(sandbox, ks):
    doc_id = process(HIGH_PDF, ks, filename="reeval.pdf")["stored"]["doc_id"]
    res = pl.review_document(doc_id, ks, "RE_EVALUATE", "Reviewer B", "Re-run with regex profile", reeval_mode="regex")
    assert res["status"] == "PENDING_REVIEW" and res["decision"] == "RE_EVALUATE"
    row = db.get_document(doc_id)
    assert row["status"] == "PENDING_REVIEW" and row["protection_level"] == "PQC" and row["review_decision"] == "RE_EVALUATE"
    events = [e["event"] for e in reversed(db.list_audit(doc_id))]
    assert "REVIEW_RE_EVALUATION_REQUESTED" in events and "RE_EVALUATION_COMPLETED" in events
    assert db.verify_audit_chain()["ok"]
    rec = pl.get_record(doc_id, ks)
    assert rec["sensitive"]["document_name"] == "reeval.pdf" and len(rec["sensitive"]["re_evaluations"]) == 1


def test_certificate_for_stored_document_has_no_sensitive_content(sandbox, ks):
    doc_id = process(HIGH_PDF, ks)["stored"]["doc_id"]
    pl.review_document(doc_id, ks, "APPROVE", "Approver", "ok")
    cert = pl.certificate_for(doc_id, ks)
    text = "\n".join(p.get_text() for p in fitz.open(stream=cert, filetype="pdf"))
    for leak in ("Rambabu", "Patna", "4828", "Bihar", "BRHC0100", "Aadhaar", "1234 5678", "Ram Lal", "24-02-2020", "Kumar"):
        assert leak not in text, leak
    assert "ML-KEM-768" in text and "PROCESSING TIME" in text and doc_id in text


# ------------------------------------------------------------------ integrity, audit, duplicates, cleanup
def test_tampered_package_blocks_decryption_and_is_audited(sandbox, ks):
    doc_id = process(HIGH_PDF, ks)["stored"]["doc_id"]
    p = os.path.join(config.STORAGE_DIR, doc_id, "manifest.json")
    d = json.load(open(p))
    d["manifest"]["sensitivity_level"] = "LOW"
    json.dump(d, open(p, "w"))
    with pytest.raises(SecurityError):
        pl.decrypt_document(doc_id, ks, purpose="review")
    events = [e["event"] for e in db.list_audit(doc_id)]
    assert "DECRYPT_FAILED_INTEGRITY" in events and db.verify_audit_chain()["ok"]


def test_registry_protection_downgrade_is_detected(sandbox, ks):
    doc_id = process(HIGH_PDF, ks)["stored"]["doc_id"]
    c = sqlite3.connect(config.DB_PATH)
    c.execute("UPDATE documents SET protection_level='STANDARD' WHERE doc_id=?", (doc_id,))
    c.commit()
    c.close()
    with pytest.raises(SecurityError, match="registry"):
        pl.decrypt_document(doc_id, ks, purpose="review")


def test_audit_trail_records_lifecycle(sandbox, ks):
    doc_id = process(UNCERTAIN_PDF, ks)["stored"]["doc_id"]
    pl.decrypt_document(doc_id, ks, purpose="review")
    pl.review_document(doc_id, ks, "APPROVE", "R")
    ev = [e["event"] for e in reversed(db.list_audit(doc_id))]
    assert ev == ["HELD_FOR_REVIEW", "DECRYPT_OK", "REVIEW_APPROVED"] and db.verify_audit_chain()["ok"]
    detail = vault.open_blob(db.list_audit(doc_id)[-1]["detail_blob"], ks.metadata_key, doc_id, "audit")
    assert detail["flags"] and detail["protection"] == "PQC"


def test_duplicate_pdf_detected_and_overridable(sandbox, ks):
    first = process(LOW_PDF, ks)["stored"]["doc_id"]
    with pytest.raises(db.DuplicateDocumentError) as e:
        process(LOW_PDF, ks)
    assert e.value.existing_doc_id == first
    second = process(LOW_PDF, ks, allow_duplicate=True)["stored"]["doc_id"]
    assert second != first and len(db.list_documents()) == 2
    with pytest.raises(db.DuplicateDocumentError):
        process(LOW_PDF, ks)


def test_db_failure_leaves_no_orphaned_encrypted_package(sandbox, ks, monkeypatch):
    def boom(row):
        raise RuntimeError("disk full")

    monkeypatch.setattr(db, "insert_document", boom)
    with pytest.raises(RuntimeError):
        process(LOW_PDF, ks)
    assert not os.path.exists(config.STORAGE_DIR) or os.listdir(config.STORAGE_DIR) == []


# ------------------------------------------------------------------ measurements
def test_timings_cover_every_stage_and_are_persisted(sandbox, ks):
    r = process(HIGH_PDF, ks)
    t = r["analysis"]["timings_ms"]
    assert {"extraction_ocr_ms", "quality_ms", "rule_intelligence_ms", "scoring_ms", "validation_ms", "total_ms"} <= set(t)
    stored = json.loads(db.get_document(r["stored"]["doc_id"])["timings_json"])
    assert {"aes_encrypt_ms", "kem_wrap_ms", "sign_ms", "write_ms", "registry_ms"} <= set(stored)
    assert all(v >= 0 for v in stored.values())
    row = db.get_document(r["stored"]["doc_id"])
    assert row["plaintext_bytes"] == len(HIGH_PDF) and row["stored_bytes"] > row["plaintext_bytes"]
    assert row["llm_used"] == 0


# ------------------------------------------------------------------ legacy registry migration
def test_legacy_plaintext_registry_migrates_into_encrypted_registry(tmp_path, monkeypatch, ks):
    monkeypatch.setattr(config, "DB_DIR", str(tmp_path))
    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "j.db"))
    c = sqlite3.connect(config.DB_PATH)
    c.execute(
        """CREATE TABLE documents (doc_id TEXT PRIMARY KEY, case_title TEXT, petitioner TEXT, respondent TEXT,
        case_number TEXT, cnr_number TEXT, court TEXT, bench TEXT, judge TEXT, date TEXT, disposition TEXT,
        is_legal_document INTEGER, legal_confidence INTEGER, document_type TEXT, case_type TEXT,
        sensitivity_score INTEGER, sensitivity_level TEXT, sensitivity_breakdown TEXT, protection_level TEXT,
        review_required INTEGER, review_reasons TEXT, storage_folder TEXT, created_at TEXT)"""
    )
    c.execute(
        "INSERT INTO documents VALUES ('11111111-1111-4111-8111-111111111111','Old Title','Old Petitioner','R','CN1',"
        "'CNR1','Old High Court','b','Judge X','2020-01-01','Dismissed',1,90,'Judgment','CRIMINAL',70,'HIGH','{}',"
        "'PQC',1,'[\"old reason\"]','f','2024-01-01T00:00:00+00:00')"
    )
    c.commit()
    c.close()
    db.init_db()
    assert pl.migrate_legacy_registry(ks) == 1
    row = db.get_document("11111111-1111-4111-8111-111111111111")
    assert row["status"] == "PENDING_REVIEW" and row["sensitivity_level"] == "HIGH"
    rec = pl.get_record(row["doc_id"], ks)
    assert rec["sensitive"]["metadata"]["petitioner"] == "Old Petitioner" and rec["sensitive"]["validation"]["reasons"] == ["old reason"]
    db.drop_legacy_table()
    assert b"Old Petitioner" not in open(config.DB_PATH, "rb").read() and not db.legacy_table_exists()
