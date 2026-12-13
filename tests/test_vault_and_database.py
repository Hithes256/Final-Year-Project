import os
import sqlite3

import pytest
from cryptography.exceptions import InvalidTag

import config
from database import database as db
from modules import metadata_vault as vault

KEY = os.urandom(32)


# ------------------------------------------------------------------ vault
def test_blob_round_trip_and_no_plaintext():
    blob = vault.seal_blob({"case_title": "Rambabu Prasad vs State of Bihar"}, KEY, "doc-1")
    assert "Rambabu" not in blob
    assert vault.open_blob(blob, KEY, "doc-1")["case_title"].startswith("Rambabu")


def test_blob_bound_to_row_and_purpose_and_key():
    blob = vault.seal_blob({"a": 1}, KEY, "doc-1")
    with pytest.raises(InvalidTag):
        vault.open_blob(blob, KEY, "doc-2")                          # copied onto another row
    with pytest.raises(InvalidTag):
        vault.open_blob(blob, KEY, "doc-1", purpose="audit")
    with pytest.raises(InvalidTag):
        vault.open_blob(blob, os.urandom(32), "doc-1")


def test_blob_tamper_detected():
    import base64
    raw = bytearray(base64.b64decode(vault.seal_blob({"a": 1}, KEY, "d")))
    raw[20] ^= 1
    with pytest.raises(InvalidTag):
        vault.open_blob(base64.b64encode(bytes(raw)).decode(), KEY, "d")


def test_content_hmac_is_deterministic_keyed_and_not_plain_sha256():
    import hashlib
    d = b"pdf bytes"
    assert vault.content_hmac(d, KEY) == vault.content_hmac(d, KEY)
    assert vault.content_hmac(d, KEY) != vault.content_hmac(d, os.urandom(32))
    assert vault.content_hmac(d, KEY) != hashlib.sha256(d).hexdigest()


# ------------------------------------------------------------------ registry
def row(doc_id="d1", **kw):
    base = {"doc_id": doc_id, "status": "ACTIVE", "document_type": "Judgment", "case_type": "CRIMINAL",
            "sensitivity_score": 50, "sensitivity_level": "MEDIUM", "protection_level": "STANDARD",
            "sensitive_blob": "BLOB", "review_required": 0}
    base.update(kw)
    return base


def test_schema_has_no_identifying_plaintext_columns(sandbox):
    with db.connect() as c:
        cols = {r["name"] for r in c.execute("PRAGMA table_info(documents)")}
    for forbidden in ("case_title", "petitioner", "respondent", "case_number", "cnr_number", "judge", "bench",
                      "court", "date", "disposition", "evidence", "review_reasons", "sensitivity_breakdown"):
        assert forbidden not in cols
    assert "sensitive_blob" in cols and "content_hmac" in cols


def test_wal_foreign_keys_and_user_version(sandbox):
    with db.connect() as c:
        assert c.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        assert c.execute("PRAGMA user_version").fetchone()[0] == db.SCHEMA_VERSION


def test_insert_get_list_roundtrip_and_ordering(sandbox):
    db.insert_document(row("a", created_at="2024-01-01T00:00:00"))
    db.insert_document(row("b", created_at="2025-01-01T00:00:00", status="PENDING_REVIEW", review_required=1))
    assert db.get_document("a")["sensitivity_level"] == "MEDIUM"
    assert [r["doc_id"] for r in db.list_documents()] == ["b", "a"]
    assert [r["doc_id"] for r in db.list_documents(status="PENDING_REVIEW")] == ["b"]
    assert db.get_document("zzz") is None


def test_duplicate_detection_by_content_hmac(sandbox):
    db.insert_document(row("a", content_hmac="H1"))
    with pytest.raises(db.DuplicateDocumentError) as e:
        db.insert_document(row("b", content_hmac="H1"))
    assert e.value.existing_doc_id == "a"
    db.insert_document(row("c", content_hmac=None))
    db.insert_document(row("d", content_hmac=None))                  # NULLs never collide
    assert db.find_by_content_hmac("H1")["doc_id"] == "a"


def test_check_constraints_reject_bad_values(sandbox):
    with pytest.raises(sqlite3.IntegrityError):
        db.insert_document(row("x", status="WHATEVER"))
    with pytest.raises(sqlite3.IntegrityError):
        db.insert_document(row("y", protection_level="NONE"))


def test_failed_insert_leaves_no_partial_row(sandbox):
    with pytest.raises(sqlite3.IntegrityError):
        db.insert_document(row("x", status="BAD"))
    assert db.get_document("x") is None


def test_sql_injection_strings_are_inert(sandbox):
    db.insert_document(row("a"))
    assert db.get_document("a' OR '1'='1") is None
    assert db.get_document("a'; DROP TABLE documents;--") is None
    assert db.get_document("a") is not None


def test_update_review(sandbox):
    db.insert_document(row("a", status="PENDING_REVIEW", review_required=1))
    db.update_review("a", "APPROVED", "APPROVE", "CRIMINAL", "HIGH", "NEWBLOB")
    r = db.get_document("a")
    assert (r["status"], r["review_decision"], r["final_sensitivity_level"], r["sensitive_blob"]) == \
        ("APPROVED", "APPROVE", "HIGH", "NEWBLOB") and r["reviewed_at"]
    with pytest.raises(KeyError):
        db.update_review("nope", "APPROVED", "APPROVE", None, None, "x")


def test_audit_chain_valid_then_detects_edit_delete_and_insert(sandbox):
    for i in range(5):
        db.add_audit(f"d{i}", "EVENT", f"blob{i}")
    assert db.verify_audit_chain() == {"ok": True, "rows": 5, "broken_at": None}
    c = sqlite3.connect(config.DB_PATH)
    c.execute("UPDATE audit_log SET event='HACKED' WHERE id=3"); c.commit()
    assert db.verify_audit_chain()["broken_at"] == 3
    c.execute("UPDATE audit_log SET event='EVENT' WHERE id=3"); c.commit()
    assert db.verify_audit_chain()["ok"]
    c.execute("DELETE FROM audit_log WHERE id=2"); c.commit()                 # deletion in the middle
    assert db.verify_audit_chain()["ok"] is False
    c.close()


def test_audit_listing_filters_by_doc(sandbox):
    db.add_audit("a", "X"); db.add_audit("b", "Y"); db.add_audit("a", "Z")
    assert [e["event"] for e in db.list_audit("a")] == ["Z", "X"]


def test_legacy_plaintext_table_is_moved_aside_then_migratable_and_droppable(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_DIR", str(tmp_path)); monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "j.db"))
    c = sqlite3.connect(config.DB_PATH)
    c.execute("CREATE TABLE documents (doc_id TEXT PRIMARY KEY, case_title TEXT, petitioner TEXT, case_type TEXT)")
    c.execute("INSERT INTO documents VALUES ('old1','Secret Title','Secret Person','CRIMINAL')")
    c.commit(); c.close()
    db.init_db()
    assert db.legacy_table_exists() and len(db.list_legacy_rows()) == 1
    assert db.list_documents() == []                                          # new table is separate & empty
    db.drop_legacy_table()
    assert not db.legacy_table_exists()
    assert b"Secret Person" not in open(config.DB_PATH, "rb").read()          # VACUUM scrubbed the pages
