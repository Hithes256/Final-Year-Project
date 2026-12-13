"""Comprehensive unit, edge-case, non-legal/malformed, false-positive, false-negative,
and integration tests for the offline Regex + Domain Keywords + Context Rules + Ambiguity Guard engine.
"""
from __future__ import annotations

import pytest

import config
from helpers import CRIMINAL_HEADER, make_pdf
from modules import pipeline as pl
from modules.detection.engine import run_detection
from modules.document_intelligence import verify_legal_document
from modules.sensitivity_engine import compute_sensitivity


def _cats(text: str) -> set[str]:
    r = run_detection(text, mode="rules")
    return {c for c, rules in r.hits_by_category().items() if rules}


def _rules_fired(text: str) -> set[str]:
    r = run_detection(text, mode="rules")
    return {f.rule_id for f in r.accepted}


# ================================================================== A. Regex Tests (all 7 categories)
@pytest.mark.parametrize(
    "text,expected_rule,expected_cat",
    [
        ("Contact mobile +91 9876543210 immediately.", "phone_number", "personal"),
        ("Landline telephone 011-23456789 at residence.", "landline_number", "personal"),
        ("Email ID: witness.user@example.co.in", "email_address", "personal"),
        ("Aadhaar No. 2345 6789 0123 produced.", "aadhaar_number", "personal"),
        ("Masked Aadhaar XXXX-XXXX-9012 submitted.", "aadhaar_number", "personal"),
        ("PAN ABCDE1234F belongs to accused.", "pan_number", "personal"),
        ("Passport number Z1234567 was impounded.", "passport_number", "personal"),
        ("Voter ID card ABC1234567 verified.", "voter_id", "personal"),
        ("Driving licence DL14 20110012345 seized.", "driving_licence", "personal"),
        ("Resident of Sector 15, Noida, PIN 201301.", "pin_code", "personal"),
        ("Date of birth: 14-05-1998 as per school record.", "dob_date", "personal"),
        ("R/o Village Rampur, S/o Mohan Lal.", "residence_syntax", "personal"),
        ("R/o Village Rampur, S/o Mohan Lal.", "relation_name", "personal"),
        ("The victim, aged 14 years, deposed.", "minor_victim_age_syntax", "victim"),
        ("MLC No. 452/2023 prepared at Civil Hospital.", "mlc_reference", "medical"),
        ("Patient UHID No: AIIMS-982341 admitted.", "patient_hospital_id", "medical"),
        ("IFSC code HDFC0001234 verified.", "ifsc_code", "financial"),
        ("Savings account number 301234567890 frozen.", "bank_account_number", "financial"),
        ("Debit card 4111-XXXX-XXXX-1111 used at ATM.", "card_number", "financial"),
        ("Paid via UPI ID ramesh@okicici to accused.", "upi_id", "financial"),
        ("Bank UTR No. UTR202401019988 confirmed.", "transaction_ref", "financial"),
        ("Exhibit Ex. P-5 and MO-2 marked.", "exhibit_code", "evidence"),
        ("PW-7 and DW-2 were cross-examined.", "witness_code", "evidence"),
        ("FSL Report No. FSL/2022/991 received.", "forensic_ref_code", "evidence"),
        ("Mobile IMEI No: 356789012345678 seized.", "device_identifier", "evidence"),
        ("Statement under Section 164 CrPC and Section 183 BNSS recorded.", "statute_witness_statement", "evidence"),
        ("Identity protected under Section 228A IPC and Section 72 of the BNS.", "statute_identity_protection", "confidential"),
        ("Convicted under Section 376D IPC and Section 64 of BNS.", "statute_sexual_offence", "sensitive_offence"),
        ("Charged under Section 302 IPC and Section 103 of BNS.", "statute_homicide", "sensitive_offence"),
        ("Section 326A IPC and Section 124 BNS invoked.", "statute_acid_attack", "sensitive_offence"),
        ("Section 370 IPC and Section 143 BNS trafficking.", "statute_trafficking", "sensitive_offence"),
    ],
)
def test_regex_rules_cover_all_categories(text, expected_rule, expected_cat):
    rep = run_detection(text, mode="regex")
    assert expected_rule in {f.rule_id for f in rep.accepted}
    assert rep.hits_by_category()[expected_cat]


# ================================================================== B. Keyword & Variation Tests
@pytest.mark.parametrize(
    "text,expected_rule",
    [
        ("Aadhar card copy produced.", "aadhaar"),
        ("Postmortem examination conducted.", "postmortem"),
        ("Post-mortem autopsy report exhibited.", "postmortem"),
        ("Charge sheet filed under Section 193 BNSS.", "chargesheet"),
        ("Bonded labor and immoral traffic rescued.", "trafficking"),
        ("Genital examination showed hymen ruptured.", "sexual_assault_exam"),
        ("FSL vaginal swab confirmed DNA profile.", "dna_fingerprint"),
        ("Spot mahazar and seizure panchnama proved.", "seizure"),
        ("Call detail records and tower location exhibited.", "digital_evidence"),
        ("Child in conflict with law before JJB.", "juvenile"),
        ("Witness protection order passed for protected witness.", "witness_protection"),
        ("Penetrative sexual assault under POCSO.", "pocso_offence"),
        ("Custodial torture and custodial death alleged.", "custodial_violence"),
    ],
)
def test_keywords_variations_and_abbreviations(text, expected_rule):
    assert expected_rule in _rules_fired(text)


# ================================================================== C & D. Ambiguity Guard & False-Positive Tests
@pytest.mark.parametrize(
    "benign_legal_text",
    [
        "The Appeal is filed under Section 374 of the Act before this Hon'ble Court.",
        "Order of the State Government taking into account the administrative report.",
        "On account of delay, the number of adjournments increased.",
        "Learned counsel addressed the court on the charge framed against the appellant.",
        "The address of the court registry is printed on the notice.",
        "Minor irregularities and minor discrepancies do not vitiate the order.",
        "The minority view of the bench was noted in the judgment.",
        "No medical report was produced and no injury certificate was filed.",
        "The prosecution has not placed any exhibit and no forensic report exists.",
        "The transaction was completed smoothly without any dispute.",
        "The doctor found the premises unsafe for habitation and noted the date.",
        "Case No. 9876543210 and Order No. 8765432109 were listed for hearing.",
        "A compensation of Rs. 9876543210 was claimed in the suit.",
        "Evidence on record was appreciated; however no evidence connects the accused.",
        "Reliance was placed on an earlier decision in a murder trial. That case concerned different facts and is cited only for the general principle.",
    ],
)
def test_ambiguity_guard_prevents_false_positives_on_ordinary_legal_text(benign_legal_text):
    rep = run_detection(benign_legal_text, mode="rules", guard_enabled=True)
    assert rep.accepted == [], f"Unexpected detections: {rep.accepted}"


def test_ambiguity_guard_records_suppression_reasons():
    text = (
        "No medical report was produced. The doctor found the premises unsafe for habitation. "
        "On account of delay, no injury certificate was filed."
    )
    rep = run_detection(text, mode="rules", guard_enabled=True)
    assert len(rep.accepted) == 0
    assert len(rep.suppressed) >= 2
    assert all(f.guard_decision == "SUPPRESSED" and f.guard_reason for f in rep.suppressed)


# ================================================================== E. False-Negative Tests
def test_sensitive_contexts_are_not_suppressed():
    text = (
        "The prosecutrix, a minor girl aged 12 years, R/o Village Sonpur, PIN 801101, "
        "was examined at AIIMS hospital where the doctor recorded findings of tears and bleeding after sexual assault. "
        "Her identity is protected under Section 228A IPC and trial was held behind closed doors. "
        "DNA profile and Exhibit P-1 were proved; money was transferred to UPI ramesh@okicici."
    )
    cats = _cats(text)
    assert {"personal", "victim", "medical", "financial", "evidence", "confidential", "sensitive_offence"} <= cats
    sens = compute_sensitivity(text)
    assert sens["sensitivity_level"] == "CRITICAL"


# ================================================================== F. Edge-Case & Non-Legal / Malformed Document Tests
def test_edge_cases_empty_none_unicode_long_repeated_overlapping():
    assert compute_sensitivity("")["sensitivity_score"] == 0
    assert compute_sensitivity([])["sensitivity_score"] == 0
    assert compute_sensitivity(None)["sensitivity_score"] == 0  # type: ignore[arg-type]

    # Unicode + broken hyphenation/whitespace
    uni = "भारत गणराज्य — The victim, S/o श्री राम, R/o पटना, mobile +91 98765-43210, Aadhaar 2345 6789 0123."
    cats = _cats(uni)
    assert "personal" in cats and "victim" in cats

    # Very long document (> 60,000 chars) with sensitive detail only at the very end
    long_text = ("The court heard routine procedural submissions on adjournment. " * 1000) + (
        " In camera proceedings for POCSO minor victim; DNA report Ex. P-9 exhibited."
    )
    rep = run_detection(long_text, mode="rules")
    assert {"victim", "evidence", "confidential", "sensitive_offence"} <= {f.category for f in rep.accepted}

    # Repeated identifiers do not inflate beyond single rule weight
    rep_one = compute_sensitivity("PAN ABCDE1234F")
    rep_many = compute_sensitivity("PAN ABCDE1234F " * 40)
    assert rep_one["breakdown"]["personal"]["category_score"] == rep_many["breakdown"]["personal"]["category_score"]


@pytest.mark.parametrize(
    "doc_text,expected_category,expected_subtype",
    [
        (
            "CURRICULUM VITAE\nResume of Rahul Verma\nMobile: 9876543210\nEmail: rahul@example.com\n"
            "Work Experience: Software Engineer\nEducational Qualifications: B.Tech\nTechnical Skills: Python",
            "NON_LEGAL_DOCUMENT",
            "Resume/CV",
        ),
        (
            "CITY DIAGNOSTIC CENTRE & PATHOLOGY LAB\nPatient Name: Anita Devi\nUHID: HSP-99102\n"
            "Complete Blood Count: Haemoglobin 11.2 g/dL, Reference Range 12-15.\nDischarge Summary.",
            "NON_LEGAL_DOCUMENT",
            "Medical Report",
        ),
        (
            "TAX INVOICE\nGSTIN: 27ABCDE1234F1Z5\nAccount Statement\nOpening Balance: Rs 50,000\n"
            "Closing Balance: Rs 42,000\nIFSC: SBIN0001234\nAccount No. 123456789012",
            "NON_LEGAL_DOCUMENT",
            "Financial Document",
        ),
        (
            "LEGAL NOTICE\nUnder Section 138 of the Negotiable Instruments Act, this legal notice is issued "
            "regarding dishonour of cheque no. 445566.",
            "OTHER_LEGAL_DOCUMENT",
            None,
        ),
    ],
)
def test_non_legal_and_other_legal_documents_are_distinguished_and_held(sandbox, ks, monkeypatch, doc_text, expected_category, expected_subtype):
    v = verify_legal_document(doc_text)
    assert v["document_category"] == expected_category
    assert v["non_legal_subtype"] == expected_subtype
    assert v["is_legal_document"] is False

    res = pl.process_pdf(make_pdf(doc_text), ks)
    assert res["analysis"]["ok"] is True
    assert res["stored"]["in_sql_registry"] is False
    if expected_category == "OTHER_LEGAL_DOCUMENT":
        assert res["stored"]["status"] == "PENDING_REVIEW"
        assert res["stored"]["protection_level"] == "PQC"
    else:
        assert res["stored"]["status"] == "NON_LEGAL"
        assert res["stored"]["in_review_queue"] is False
        # When policy requires review for non-legal docs, queue under PQC without SQL
        monkeypatch.setattr(config, "REQUIRE_HUMAN_REVIEW_FOR_NON_LEGAL", True)
        res2 = pl.process_pdf(make_pdf(doc_text), ks, allow_duplicate=True)
        assert res2["stored"]["status"] == "PENDING_REVIEW"
        assert res2["stored"]["protection_level"] == "PQC"
        assert res2["stored"]["in_sql_registry"] is False


def test_empty_and_corrupted_pdfs_held_fail_closed_under_pqc(sandbox, ks):
    for bad in (b"", b"not a pdf", b"%PDF-1.4\n%%EOF"):
        a = pl.analyze_pdf(bad)
        assert a["ok"] is False
        s = pl.store_analysis(a, bad, ks)
        assert s["status"] == "PENDING_REVIEW"
        assert s["protection_level"] == "PQC"


def test_random_sensitive_looking_identifiers_without_legal_context_are_held(sandbox, ks, monkeypatch):
    txt = "Random export dump: ABCDE1234F 9876543210 SBIN0001234 1234 5678 9012 test@example.com."
    res = pl.process_pdf(make_pdf(txt), ks)
    assert res["stored"]["status"] == "NON_LEGAL"
    assert res["stored"]["in_sql_registry"] is False
    monkeypatch.setattr(config, "REQUIRE_HUMAN_REVIEW_FOR_NON_LEGAL", True)
    res_hold = pl.process_pdf(make_pdf(txt), ks, allow_duplicate=True)
    assert res_hold["stored"]["status"] == "PENDING_REVIEW"
    assert res_hold["stored"]["protection_level"] == "PQC"


# ================================================================== G. Unusual Formats, OCR Tolerance & Missed Patterns
@pytest.mark.parametrize(
    "text,expected_rule,expected_cat",
    [
        ("GSTIN: 29ABCDE1234F1Z5 of supplier.", "pan_number", "personal"),
        ("Call mobile 9876 543 210 or 98XXXXXX10.", "phone_number", "personal"),
        ("Aadhaar VID 1234-5678-9012-3456 and UID 987654321012.", "aadhaar_number", "personal"),
        ("Old EPIC Voter Card MH/01/002/123456 verified.", "voter_id", "personal"),
        ("H.No. 14/B, Tehsil Sadar, ordinarily residing at Patna.", "residence_syntax", "personal"),
        ("DL MH-01-2018-0012345 verified by RTO.", "driving_licence", "personal"),
        ("MICR code 400002011 on dishonoured cheque.", "micr_code", "financial"),
        ("NRE account no. 5010099887766 attached.", "bank_account_number", "financial"),
        ("P.W. 1 and D.W. 2 examined; Ext. P-1/A marked.", "witness_code", "evidence"),
        ("Ext. P-1/A and M.O. 3 seized.", "exhibit_code", "evidence"),
        ("Login IP address 192.168.10.45 seized from server.", "device_identifier", "evidence"),
        ("Certificate under Section 65B of the Indian Evidence Act filed.", "statute_witness_statement", "evidence"),
        ("Identity of Victim 'X' concealed under Section 74 of the JJ Act.", "anonymized_label", "confidential"),
        ("Section 33(7) of the POCSO Act protects minor identity.", "statute_identity_protection", "confidential"),
        ("Convicted under Section 376DB IPC and Section 6 POCSO Act.", "statute_sexual_offence", "sensitive_offence"),
        ("Wound certificate and bed head ticket produced.", "medical_report", "medical"),
        ("Ossification test and dental age report exhibited.", "sexual_assault_exam", "medical"),
        ("Inquest panchnama and naksha mauka prepared.", "postmortem", "medical"),
        ("Fard beyan and test identification parade conducted.", "witness_testimony", "evidence"),
    ],
)
def test_unusual_formats_and_extended_indian_legal_patterns(text, expected_rule, expected_cat):
    rep = run_detection(text, mode="rules")
    assert expected_rule in {f.rule_id for f in rep.accepted}
    assert rep.hits_by_category()[expected_cat]


def test_ocr_line_break_hyphenation_is_recovered_with_exact_offsets():
    raw = "The prosecu-\ntrix was examined; the post-\nmortem and medi-\ncal report were placed in-\ncamera."
    rep = run_detection(raw, mode="rules")
    rules = {f.rule_id for f in rep.accepted}
    assert {"prosecutrix", "postmortem", "medical_report", "in_camera"} <= rules
    for f in rep.accepted:
        assert raw[f.start:f.end]


def test_strict_false_positive_guards_for_new_patterns():
    benign = (
        "Version 999.999.999.999 and release 1.2.3.4 deployed. "
        "Ref number 123456789012 in register. "
        "X-ray and Miss Y. discussed in general report. "
        "Code 9999999999 in table."
    )
    rep = run_detection(benign, mode="rules", guard_enabled=True)
    assert rep.accepted == []


def test_evidence_highlighting_helper_escapes_html_and_marks_match():
    from ui_common import highlight_evidence_html

    out = highlight_evidence_html("Victim <script>alert(1)</script> Aadhaar 1234 5678 9012 shown", "1234 5678 9012")
    assert "<script>" not in out and "&lt;script&gt;" in out
    assert "<mark" in out and "1234 5678 9012</mark>" in out

