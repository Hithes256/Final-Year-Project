"""SQLite registry (schema v2).

Plaintext columns hold only non-identifying facts needed to filter/sort (type, level, score,
protection, status, timings, hashes). Everything identifying lives in `sensitive_blob`, encrypted by
modules/metadata_vault.py. This module never sees keys: callers pass already-sealed blobs.

Also: WAL mode, foreign keys, parameterised queries only, UNIQUE keyed content fingerprint for
duplicate detection, and a hash-chained audit log (each row commits to the previous row's hash, so
edits/deletions in the middle of the log are detectable by verify_audit_chain()).
"""
from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone

import config

SCHEMA_VERSION = 2

STATUSES = ("ACTIVE", "PENDING_REVIEW", "APPROVED", "REJECTED")

DOC_COLUMNS = [
    "doc_id", "status", "document_type", "case_type", "is_legal_document", "legal_confidence",
    "sensitivity_score", "sensitivity_level", "protection_level", "review_required",
    "review_decision", "final_case_type", "final_sensitivity_level", "reviewed_at",
    "page_count", "extraction_summary", "llm_used", "timings_json",
    "plaintext_bytes", "stored_bytes", "content_hmac", "kem_key_id", "sig_key_id",
    "manifest_sha256", "ciphertext_sha256", "software_version", "sensitive_blob",
    "created_at", "updated_at",
]

_SCHEMA = """
CREATE TABLE IF NOT EXISTS documents (
    doc_id TEXT PRIMARY KEY,
    status TEXT NOT NULL CHECK (status IN ('ACTIVE','PENDING_REVIEW','APPROVED','REJECTED')),
    document_type TEXT, case_type TEXT,
    is_legal_document INTEGER, legal_confidence INTEGER,
    sensitivity_score INTEGER, sensitivity_level TEXT,
    protection_level TEXT NOT NULL CHECK (protection_level IN ('PQC','STANDARD')),
    review_required INTEGER NOT NULL DEFAULT 0,
    review_decision TEXT, final_case_type TEXT, final_sensitivity_level TEXT, reviewed_at TEXT,
    page_count INTEGER, extraction_summary TEXT, llm_used INTEGER, timings_json TEXT,
    plaintext_bytes INTEGER, stored_bytes INTEGER,
    content_hmac TEXT UNIQUE, kem_key_id TEXT, sig_key_id TEXT,
    manifest_sha256 TEXT, ciphertext_sha256 TEXT, software_version TEXT,
    sensitive_blob TEXT NOT NULL,
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_docs_status ON documents(status);
CREATE INDEX IF NOT EXISTS idx_docs_level ON documents(sensitivity_level);
CREATE INDEX IF NOT EXISTS idx_docs_created ON documents(created_at);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL, doc_id TEXT, event TEXT NOT NULL,
    detail_blob TEXT, prev_hash TEXT NOT NULL, row_hash TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_doc ON audit_log(doc_id);
"""


class DuplicateDocumentError(Exception):
    def __init__(self, existing_doc_id: str):
        super().__init__(f"This PDF is already stored as document {existing_doc_id}")
        self.existing_doc_id = existing_doc_id


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


@contextmanager
def connect():
    os.makedirs(config.DB_DIR, exist_ok=True)
    conn = sqlite3.connect(config.DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    try:
        yield conn
        conn.commit()
    except BaseException:
        conn.rollback()
        raise
    finally:
        conn.close()


def _columns(conn, table: str) -> list:
    return [r["name"] for r in conn.execute(f"PRAGMA table_info({table})")]


def init_db():
    """Create/upgrade the schema. A v1 plaintext `documents` table is moved aside to
    `documents_legacy` (never silently dropped) so it can be migrated into encrypted form."""
    with connect() as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        cols = _columns(conn, "documents")
        if cols and "sensitive_blob" not in cols:
            conn.execute("ALTER TABLE documents RENAME TO documents_legacy")
        conn.executescript(_SCHEMA)
        conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")


# ---------------------------------------------------------------- documents
def insert_document(row: dict):
    row = {**row}
    row.setdefault("created_at", _now())
    row.setdefault("updated_at", row["created_at"])
    cols = [c for c in DOC_COLUMNS if c in row]
    with connect() as conn:
        if row.get("content_hmac"):
            dup = conn.execute("SELECT doc_id FROM documents WHERE content_hmac=?", (row["content_hmac"],)).fetchone()
            if dup:
                raise DuplicateDocumentError(dup["doc_id"])
        conn.execute(f"INSERT INTO documents ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})",
                     [row[c] for c in cols])


def get_document(doc_id: str) -> dict | None:
    with connect() as conn:
        r = conn.execute("SELECT * FROM documents WHERE doc_id=?", (doc_id,)).fetchone()
    return dict(r) if r else None


def list_documents(status: str | None = None, limit: int = 1000) -> list:
    q, args = "SELECT * FROM documents", []
    if status:
        q += " WHERE status=?"
        args.append(status)
    q += " ORDER BY created_at DESC LIMIT ?"
    args.append(limit)
    with connect() as conn:
        return [dict(r) for r in conn.execute(q, args)]


def find_by_content_hmac(h: str) -> dict | None:
    with connect() as conn:
        r = conn.execute("SELECT * FROM documents WHERE content_hmac=?", (h,)).fetchone()
    return dict(r) if r else None


def update_review(doc_id: str, status: str, decision: str, final_case_type: str | None,
                  final_level: str | None, sensitive_blob: str):
    assert status in STATUSES
    with connect() as conn:
        cur = conn.execute(
            "UPDATE documents SET status=?, review_decision=?, final_case_type=?, final_sensitivity_level=?, "
            "reviewed_at=?, updated_at=?, sensitive_blob=? WHERE doc_id=?",
            (status, decision, final_case_type, final_level, _now(), _now(), sensitive_blob, doc_id))
        if cur.rowcount != 1:
            raise KeyError(doc_id)


def update_reevaluation(doc_id: str, document_type: str | None, case_type: str | None,
                        is_legal_document: int | None, legal_confidence: int | None,
                        sensitivity_score: int | None, sensitivity_level: str | None,
                        protection_level: str, review_required: int, review_decision: str,
                        timings_json: str, sensitive_blob: str):
    """Persist refreshed analysis on a PENDING_REVIEW document after human-requested re-evaluation."""
    with connect() as conn:
        cur = conn.execute(
            "UPDATE documents SET status='PENDING_REVIEW', document_type=?, case_type=?, is_legal_document=?, "
            "legal_confidence=?, sensitivity_score=?, sensitivity_level=?, protection_level=?, "
            "review_required=?, review_decision=?, timings_json=?, updated_at=?, sensitive_blob=? WHERE doc_id=?",
            (document_type, case_type, is_legal_document, legal_confidence, sensitivity_score,
             sensitivity_level, protection_level, review_required, review_decision, timings_json,
             _now(), sensitive_blob, doc_id))
        if cur.rowcount != 1:
            raise KeyError(doc_id)


def update_timings(doc_id: str, timings_json: str):
    with connect() as conn:
        conn.execute("UPDATE documents SET timings_json=? WHERE doc_id=?", (timings_json, doc_id))


def fetch_all() -> list:
    """Backward-compatible alias used by older code."""
    return list_documents()


# ---------------------------------------------------------------- audit log (hash chained)
GENESIS = "0" * 64


def _row_hash(prev: str, ts: str, doc_id: str | None, event: str, detail: str | None) -> str:
    return hashlib.sha256("|".join([prev, ts, doc_id or "", event, detail or ""]).encode()).hexdigest()


def add_audit(doc_id: str | None, event: str, detail_blob: str | None = None):
    with connect() as conn:
        conn.execute("BEGIN IMMEDIATE")
        last = conn.execute("SELECT row_hash FROM audit_log ORDER BY id DESC LIMIT 1").fetchone()
        prev = last["row_hash"] if last else GENESIS
        ts = _now()
        conn.execute("INSERT INTO audit_log (ts, doc_id, event, detail_blob, prev_hash, row_hash) VALUES (?,?,?,?,?,?)",
                     (ts, doc_id, event, detail_blob, prev, _row_hash(prev, ts, doc_id, event, detail_blob)))


def list_audit(doc_id: str | None = None, limit: int = 500) -> list:
    q, args = "SELECT * FROM audit_log", []
    if doc_id:
        q += " WHERE doc_id=?"
        args.append(doc_id)
    q += " ORDER BY id DESC LIMIT ?"
    args.append(limit)
    with connect() as conn:
        return [dict(r) for r in conn.execute(q, args)]


def verify_audit_chain() -> dict:
    """Recompute the chain. Returns {'ok': bool, 'rows': n, 'broken_at': id|None}."""
    with connect() as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM audit_log ORDER BY id ASC")]
    prev = GENESIS
    for r in rows:
        if r["prev_hash"] != prev or r["row_hash"] != _row_hash(prev, r["ts"], r["doc_id"], r["event"], r["detail_blob"]):
            return {"ok": False, "rows": len(rows), "broken_at": r["id"]}
        prev = r["row_hash"]
    return {"ok": True, "rows": len(rows), "broken_at": None}


# ---------------------------------------------------------------- legacy plaintext table
def legacy_table_exists() -> bool:
    with connect() as conn:
        return bool(_columns(conn, "documents_legacy"))


def list_legacy_rows() -> list:
    with connect() as conn:
        return [dict(r) for r in conn.execute("SELECT * FROM documents_legacy")]


def drop_legacy_table():
    """Drop the plaintext table and VACUUM so its pages are rewritten out of the file."""
    with connect() as conn:
        conn.execute("DROP TABLE IF EXISTS documents_legacy")
    conn = sqlite3.connect(config.DB_PATH)
    try:
        conn.execute("VACUUM")
    finally:
        conn.close()
