import pytest

import config
from helpers import CRIMINAL_HEADER, LOW_SENSITIVITY_BODY
from modules.certificate import build_certificate_data, generate_certificate
from modules.document_intelligence import (
    classify_case_type,
    classify_document_type,
    extract_metadata,
    verify_legal_document,
)
from modules.sensitivity_engine import compute_sensitivity, redact_breakdown
from modules.validation import validate_analysis

try:
    import pymupdf as fitz
except ImportError:
    fitz = __import__("fitz")

TEXT = CRIMINAL_HEADER + LOW_SENSITIVITY_BODY
OK_QUALITY = {"partial": False, "poor_pages": [], "blank_pages": [], "ocr_pages": []}


def kw(text=TEXT):
    return (verify_legal_document(text), classify_case_type(text), classify_document_type(text), extract_metadata(text))


def validate(quality=OK_QUALITY, text=TEXT, sens=None):
    legal, case, dtype, meta = kw(text)
    return validate_analysis(
        text,
        legal,
        case,
        dtype,
        quality=quality,
        sensitivity=sens or compute_sensitivity(text),
        keyword_metadata=meta,
    )


def test_clean_document_needs_no_review():
    v = validate()
    assert v["review_required"] is False and v["status_recommendation"] == "ACTIVE"


def test_partial_poor_quality_forces_review():
    v = validate(quality={**OK_QUALITY, "partial": True, "poor_pages": [4]})
    assert v["review_required"] and "poor text quality" in " ".join(v["reasons"]).lower()


def test_uncertain_case_type_forces_review():
    v = validate(text=CRIMINAL_HEADER.replace("CR. MISC.", "ORD.") + "Matter adjourned. Dated: 24-02-2020")
    assert v["review_required"] and v["non_criminal_or_non_legal"] is True
    assert v["notice_message"] == "This document could not be verified as a criminal legal document. It has been sent for human approval."


def test_non_legal_text_respects_selective_policy(monkeypatch):
    shopping = "Shopping list: milk, eggs, bread and some tomatoes for the weekend dinner party."
    v_default = validate(text=shopping)
    assert v_default["non_legal_blocked"] is True
    assert v_default["review_required"] is False
    assert v_default["status_recommendation"] == "NON_LEGAL"

    monkeypatch.setattr(config, "REQUIRE_HUMAN_REVIEW_FOR_NON_LEGAL", True)
    v_hold = validate(text=shopping)
    assert v_hold["review_required"] is True
    assert v_hold["non_criminal_or_non_legal"] is True
    assert v_hold["status_recommendation"] == "PENDING_REVIEW"


def test_other_legal_document_forces_review():
    v = validate(text="LEGAL NOTICE: This legal notice is issued on behalf of our client under Section 138 NI Act.")
    assert v["review_required"] and any("formal court judgment" in r.lower() for r in v["reasons"])
    assert v["non_criminal_or_non_legal"] is True


def test_clear_civil_judgment_auto_proceeds_unless_policy_holds(monkeypatch):
    civil_text = (
        "IN THE HIGH COURT OF JUDICATURE AT MADRAS\n"
        "CIVIL SUIT No. 45 of 2024\n"
        "A. Kumar ... Plaintiff\nVersus\nB. Rao ... Defendant\n"
        "CORAM: HON'BLE JUSTICE M. SUNDAR\n"
        "JUDGMENT\nDated: 12-03-2024\n"
        "Suit for permanent injunction and specific performance of agreement. Order XLI Rule 1 CPC decree passed.\nAllowed."
    )
    v = validate(text=civil_text)
    assert v["review_required"] is False
    assert v["status_recommendation"] == "ACTIVE"

    monkeypatch.setattr(config, "REQUIRE_HUMAN_REVIEW_FOR_NON_CRIMINAL", True)
    v_hold = validate(text=civil_text)
    assert v_hold["review_required"] is True
    assert v_hold["non_criminal_or_non_legal"] is True


def test_low_rule_strength_forces_review():
    sens = compute_sensitivity(TEXT)
    sens["breakdown"]["personal"]["category_score"] = 3.3
    sens["breakdown"]["personal"]["rule_strength"] = 0.40
    v = validate(sens=sens)
    assert v["review_required"] and any("weak surrounding context" in r.lower() for r in v["reasons"])


def test_missing_metadata_forces_review_when_nearly_everything_missing():
    mostly_missing = "The accused FIR bail. Petitioner. Respondent. Judgment."
    v = validate(text=mostly_missing)
    assert v["review_required"] and any("case details" in r.lower() for r in v["reasons"])


def test_reasons_never_embed_document_text():
    v = validate(text=CRIMINAL_HEADER + "Matter adjourned. Dated: 24-02-2020")
    blob = " ".join(v["reasons"] + v["conflicts"] + v["notes"])
    assert "Rambabu" not in blob and "Patna" not in blob


# ------------------------------------------------------------------ certificate
def fake_row(**kw):
    return {
        "doc_id": "7f3a91c2-0000-4000-8000-000000000001",
        "created_at": "2026-01-01T00:00:00+00:00",
        "document_type": "Bail Order",
        "case_type": "CRIMINAL",
        "status": "ACTIVE",
        "sensitivity_score": 55,
        "sensitivity_level": "MEDIUM",
        "protection_level": "STANDARD",
        "review_required": 0,
        "page_count": 3,
        "extraction_summary": "direct:3",
        "llm_used": 0,
        "ciphertext_sha256": "ab" * 32,
        "manifest_sha256": "cd" * 32,
        "kem_key_id": None,
        "sig_key_id": None,
        "plaintext_bytes": 1000,
        "stored_bytes": 1600,
        "timings_json": '{"extraction_ocr_ms": 12.5, "total_ms": 40.0}',
        **kw,
    }


def cert_text(cert_bytes):
    d = fitz.open(stream=cert_bytes, filetype="pdf")
    return "\n".join(p.get_text() for p in d)


def test_certificate_is_a_valid_pdf_with_expected_fields():
    sens = compute_sensitivity(TEXT)
    data = build_certificate_data(fake_row(), redact_breakdown(sens["breakdown"]), review_flag_count=0)
    t = cert_text(generate_certificate(data))
    for expect in ("DOCUMENT PROCESSING CERTIFICATE", "7f3a91c2", "Score: 55/100", "MEDIUM", "AES-256-GCM", "Offline deterministic"):
        assert expect in t


def test_certificate_whitelist_drops_sensitive_fields_even_if_passed_in():
    data = build_certificate_data(
        fake_row(
            case_title="Rambabu Prasad vs State",
            petitioner="Rambabu",
            judge="Justice Kumar",
            case_number="CR. MISC. 4828/2020",
            sensitive_blob="SECRETBLOB",
        ),
        {},
        0,
    )
    for k in ("case_title", "petitioner", "judge", "case_number", "sensitive_blob"):
        assert k not in data
    data["evidence_quote"] = "the victim Sita Devi"
    t = cert_text(generate_certificate(data))
    assert "Sita" not in t and "Rambabu" not in t and "SECRETBLOB" not in t


def test_pqc_certificate_shows_suite_and_key_ids_not_secrets():
    data = build_certificate_data(fake_row(protection_level="PQC", kem_key_id="k" * 32, sig_key_id="s" * 32), {}, 2)
    t = cert_text(generate_certificate(data))
    assert "ML-KEM-768" in t and "ML-DSA-65" in t and "HKDF" in t and "k" * 32 in t


def test_extreme_timing_dict_is_truncated_and_does_not_crash():
    big = redact_breakdown(compute_sensitivity("victim")["breakdown"])
    many = "{" + ",".join(f'"stage{i}_ms": {i}' for i in range(200)) + "}"
    out = generate_certificate(build_certificate_data(fake_row(timings_json=many), big, 1))
    d = fitz.open(stream=out, filetype="pdf")
    assert out[:4] == b"%PDF" and len(d) >= 1
    assert all(len(line) <= 110 for page in d for line in page.get_text().splitlines())
