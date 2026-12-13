"""Executes the real Streamlit scripts headlessly (streamlit.testing.v1.AppTest)."""
import os

import pytest

pytest.importorskip("streamlit.testing.v1")
from streamlit.testing.v1 import AppTest

import config
from database import database as db
from helpers import CRIMINAL_HEADER, LOW_SENSITIVITY_BODY, make_pdf
from modules import key_manager as km
from modules import pipeline as pl

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PASSPHRASE = "ui-test-passphrase-123"
LOW_PDF = make_pdf(CRIMINAL_HEADER + LOW_SENSITIVITY_BODY)
UNCERTAIN_PDF = make_pdf(
    "IN THE HIGH COURT OF JUDICATURE AT PATNA\nJudgment. Petitioner versus Respondent. "
    "Matter adjourned to the next date. Dated: 01-01-2021"
)


def run(page, **session):
    at = AppTest.from_file(os.path.join(ROOT, page), default_timeout=60)
    for k, v in session.items():
        at.session_state[k] = v
    return at.run()


@pytest.fixture
def unlocked(sandbox, monkeypatch):
    monkeypatch.setenv(config.KEYSTORE_PASSPHRASE_ENV, PASSPHRASE)
    return km.load_or_create(PASSPHRASE)


def no_errors(at):
    assert not at.exception, [e.value for e in at.exception]


def texts(at):
    return " ".join(
        str(x.value)
        for x in list(at.markdown) + list(at.success) + list(at.error) + list(at.warning) + list(at.info)
    )


def test_locked_app_shows_unlock_gate_not_the_pipeline(sandbox, monkeypatch):
    monkeypatch.delenv(config.KEYSTORE_PASSPHRASE_ENV, raising=False)
    at = run("app.py")
    no_errors(at)
    assert any("Unlock the keystore" in t.value for t in at.title)
    assert not any("Document intelligence" in str(m.value) for m in at.markdown)


def test_first_run_creates_keystore_through_the_form_with_validation(sandbox, monkeypatch):
    monkeypatch.delenv(config.KEYSTORE_PASSPHRASE_ENV, raising=False)
    at = run("app.py")
    at.text_input[0].set_value("short")
    at.text_input[1].set_value("short")
    at.button[0].click().run()
    assert any("at least" in e.value for e in at.error) and not km.keystore_exists()
    at.text_input[0].set_value("one long passphrase!")
    at.text_input[1].set_value("a different passphrase")
    at.button[0].click().run()
    assert any("do not match" in e.value for e in at.error) and not km.keystore_exists()
    at.text_input[0].set_value(PASSPHRASE)
    at.text_input[1].set_value(PASSPHRASE)
    at.button[0].click().run()
    no_errors(at)
    assert km.keystore_exists()


def test_wrong_passphrase_is_rejected_by_the_gate(sandbox, monkeypatch):
    monkeypatch.delenv(config.KEYSTORE_PASSPHRASE_ENV, raising=False)
    km.create_keystore(PASSPHRASE)
    at = run("app.py")
    at.text_input[0].set_value("definitely the wrong one")
    at.button[0].click().run()
    assert any("Wrong passphrase" in e.value for e in at.error)
    assert km.unlock_keystore(PASSPHRASE)


def test_main_page_analyses_and_stores_a_document(unlocked):
    at = run("app.py", pdf_bytes=LOW_PDF, pdf_name="low.pdf")
    at.run()
    no_errors(at)
    t = texts(at)
    assert "Page-wise extraction" in t and "Explainable sensitivity score" in t and "Protection routing" in t
    at.button(key="store_btn").click().run()
    no_errors(at)
    rows = db.list_documents()
    assert len(rows) == 1 and rows[0]["status"] == "ACTIVE" and rows[0]["protection_level"] == "STANDARD"
    assert any("Stored as" in s.value for s in at.success)


def test_main_page_shows_review_banner_and_holds_uncertain_document(unlocked):
    at = run("app.py", pdf_bytes=UNCERTAIN_PDF, pdf_name="u.pdf")
    no_errors(at)
    t = texts(at)
    assert "This document could not be verified as a criminal legal document. It has been sent for human approval." in t
    # Must be automatically staged in encrypted temporary storage and NOT in SQL
    assert db.list_documents() == []
    pending = pl.list_pending_reviews(unlocked)
    assert len(pending) == 1 and pending[0]["protection_level"] == "PQC"


def test_non_legal_document_shows_notice_and_stages_without_sql(unlocked, monkeypatch):
    resume = make_pdf("CURRICULUM VITAE - JANE DOE\nTechnical Skills: Python, Data Science\nWork Experience: 3 yrs\nEmail: jane@example.com")
    # Default selective policy: mark NON-LEGAL and skip both SQL registry and Review Queue
    at = run("app.py", pdf_bytes=resume, pdf_name="resume.pdf")
    no_errors(at)
    t = texts(at)
    assert "NON-LEGAL DOCUMENT" in t
    assert db.list_documents() == []
    assert pl.list_pending_reviews(unlocked) == []

    # Policy enabled: route NON-LEGAL document into encrypted Review Queue without SQL
    monkeypatch.setattr(config, "REQUIRE_HUMAN_REVIEW_FOR_NON_LEGAL", True)
    at2 = run("app.py", pdf_bytes=resume, pdf_name="resume_pol.pdf")
    no_errors(at2)
    assert "This document could not be verified as a criminal legal document. It has been sent for human approval." in texts(at2)
    assert db.list_documents() == []
    assert len(pl.list_pending_reviews(unlocked)) == 1


def test_unreadable_pdf_offers_hold(unlocked):
    at = run("app.py", pdf_bytes=b"not a pdf", pdf_name="bad.pdf")
    no_errors(at)
    assert any("Cannot read this document reliably" in e.value for e in at.error)
    assert db.list_documents() == []
    pending = pl.list_pending_reviews(unlocked)
    assert len(pending) == 1 and pending[0]["protection_level"] == "PQC"


def test_duplicate_upload_warns_instead_of_storing_twice(unlocked):
    pl.process_pdf(LOW_PDF, unlocked)
    at = run("app.py", pdf_bytes=LOW_PDF, pdf_name="low.pdf")
    at.run()
    at.button(key="store_btn").click().run()
    no_errors(at)
    assert any("already stored" in w.value for w in at.warning) and len(db.list_documents()) == 1


def test_decrypt_page_verifies_and_decrypts(unlocked):
    pl.process_pdf(LOW_PDF, unlocked)
    at = run("pages/1_Decrypt_and_Verify.py")
    at.button[0].click().run()
    no_errors(at)
    assert any("AES-256-GCM decryption" in s.value for s in at.success)


def test_decrypt_page_reports_tampering_and_does_not_crash(unlocked):
    doc_id = pl.process_pdf(LOW_PDF, unlocked)["stored"]["doc_id"]
    p = os.path.join(config.STORAGE_DIR, doc_id, "document.enc")
    b = bytearray(open(p, "rb").read())
    b[10] ^= 1
    open(p, "wb").write(bytes(b))
    at = run("pages/1_Decrypt_and_Verify.py")
    at.button[0].click().run()
    no_errors(at)
    assert any("TAMPERING" in e.value for e in at.error)


def test_review_queue_approve_flow(unlocked):
    doc_id = pl.process_pdf(UNCERTAIN_PDF, unlocked, filename="uncertain_case.pdf")["stored"]["doc_id"]
    at = run("pages/3_Review_Queue.py")
    no_errors(at)
    t = texts(at)
    assert "Why it was sent for human approval" in t
    assert "Detected sensitive information & evidence" in t
    assert "Uncertain or potentially missed information" in t
    assert "What happens after your decision" in t
    at.text_input[0].set_value("Reviewer One")
    approve = next(b for b in at.button if "Approve" in b.label)
    approve.click().run()
    no_errors(at)
    assert db.get_document(doc_id)["status"] == "APPROVED"


def test_review_queue_reject_flow(unlocked):
    doc_id = pl.process_pdf(UNCERTAIN_PDF, unlocked, filename="reject_ui.pdf")["stored"]["doc_id"]
    at = run("pages/3_Review_Queue.py")
    no_errors(at)
    at.text_input[0].set_value("Reviewer Rejector")
    reject = next(b for b in at.button if "Reject" in b.label)
    reject.click().run()
    no_errors(at)
    assert db.get_document(doc_id) is None
    assert pl.list_pending_reviews(unlocked) == []


def test_review_queue_request_reevaluation_flow(unlocked):
    doc_id = pl.process_pdf(UNCERTAIN_PDF, unlocked, filename="reeval_ui.pdf")["stored"]["doc_id"]
    at = run("pages/3_Review_Queue.py")
    no_errors(at)
    at.text_input[0].set_value("Reviewer Two")
    reeval = next(b for b in at.button if "Re-evaluation" in b.label)
    reeval.click().run()
    no_errors(at)
    assert db.get_document(doc_id) is None
    rec = pl.get_record(doc_id, unlocked)
    assert rec["status"] == "PENDING_REVIEW" and rec["sensitive"]["review"]["decision"] == "RE_EVALUATE"


def test_review_queue_requires_reviewer_name(unlocked):
    doc_id = pl.process_pdf(UNCERTAIN_PDF, unlocked)["stored"]["doc_id"]
    at = run("pages/3_Review_Queue.py")
    next(b for b in at.button if "Approve" in b.label).click().run()
    assert any("reviewer" in e.value.lower() for e in at.error)
    assert db.get_document(doc_id) is None and len(pl.list_pending_reviews(unlocked)) == 1


def test_review_queue_empty_state(unlocked):
    at = run("pages/3_Review_Queue.py")
    no_errors(at)
    assert any("Nothing is waiting" in s.value for s in at.success)


def test_batch_and_admin_pages_load(unlocked):
    pl.process_pdf(LOW_PDF, unlocked)
    for page in ("pages/2_Batch_Processing.py", "pages/4_Admin.py"):
        no_errors(run(page))
    at = run("pages/4_Admin.py")
    assert any("Hash chain valid" in s.value for s in at.success)


def test_every_page_is_gated_by_the_keystore(sandbox, monkeypatch):
    monkeypatch.delenv(config.KEYSTORE_PASSPHRASE_ENV, raising=False)
    km.create_keystore(PASSPHRASE)
    for page in (
        "pages/1_Decrypt_and_Verify.py",
        "pages/2_Batch_Processing.py",
        "pages/3_Review_Queue.py",
        "pages/4_Admin.py",
    ):
        at = run(page)
        no_errors(at)
        assert any("Unlock the keystore" in t.value for t in at.title), page


def test_offline_deterministic_banner_shown_in_sidebar_and_main(unlocked):
    at = run("app.py", pdf_bytes=LOW_PDF, pdf_name="low.pdf")
    no_errors(at)
    assert any("100% Offline & Deterministic" in s.value for s in at.sidebar.success)
    assert any("Offline deterministic analysis" in i.value for i in at.info)


def test_sensitive_document_held_in_main_ui_and_unlocked_after_approval(unlocked, monkeypatch):
    from helpers import HIGH_SENSITIVITY_BODY

    # 1. Clear criminal judgment proceeds automatically with PQC protection
    high_pdf = make_pdf(CRIMINAL_HEADER + HIGH_SENSITIVITY_BODY)
    at_auto = run("app.py", pdf_bytes=high_pdf, pdf_name="clear_sensitive.pdf")
    no_errors(at_auto)
    assert any("Verified legal judgment" in s.value for s in at_auto.success)
    at_auto.button(key="store_btn").click().run()
    no_errors(at_auto)
    rows = db.list_documents()
    assert len(rows) == 1 and (rows[0]["status"], rows[0]["protection_level"]) == ("ACTIVE", "PQC")

    # 2. When REQUIRE_HUMAN_REVIEW_FOR_SENSITIVE is enabled (distinct PDF), hold & approve via Review Queue
    monkeypatch.setattr(config, "REQUIRE_HUMAN_REVIEW_FOR_SENSITIVE", True)
    high_pdf_2 = make_pdf(CRIMINAL_HEADER + HIGH_SENSITIVITY_BODY + "\nReview Queue policy hold copy.")
    at = run("app.py", pdf_bytes=high_pdf_2, pdf_name="sensitive_case.pdf")
    no_errors(at)
    assert any("sent for human approval" in e.value.lower() for e in at.error)
    pending = pl.list_pending_reviews(unlocked)
    assert len(pending) == 1 and pending[0]["protection_level"] == "PQC"
    doc_id = pending[0]["doc_id"]
    assert any("blocked until an authorized reviewer approves" in i.value for i in at.info)

    rv = run("pages/3_Review_Queue.py")
    no_errors(rv)
    assert "sensitive_case.pdf" in texts(rv) or "Why it was sent for human approval" in texts(rv)
    rv.text_input[0].set_value("Chief Reviewer")
    next(b for b in rv.button if "Approve" in b.label).click().run()
    no_errors(rv)
    assert db.get_document(doc_id)["status"] == "APPROVED"
    assert any("approved under" in s.value.lower() for s in rv.success)
