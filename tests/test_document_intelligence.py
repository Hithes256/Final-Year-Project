import pytest

from helpers import CRIMINAL_HEADER
from modules.document_intelligence import (classify_case_type, classify_document_type, extract_metadata,
                                           verify_legal_document)

TEXT = CRIMINAL_HEADER + """The petitioner is accused under IPC sections. The FIR was registered and a chargesheet filed.
The application for bail is under consideration.
Dated: 24-02-2020
The application is DISMISSED."""


def test_legal_document_detected_and_non_legal_rejected():
    assert verify_legal_document(TEXT)["is_legal_document"] is True
    assert verify_legal_document("Shopping list: milk, eggs and bread.")["is_legal_document"] is False


def test_ordinary_words_are_not_legal_markers():
    assert verify_legal_document("In order to bench-test the new firmware we ordered parts.")["is_legal_document"] is False


def test_criminal_classification_and_word_boundaries():
    assert classify_case_type(TEXT)["case_type"] == "CRIMINAL"
    # substrings that previously triggered: FIR in "first/firm", SUIT in "suitable"
    assert classify_case_type("The first suitable firm confirmed the arrangement.")["case_type"] == "UNCERTAIN"


def test_civil_classification():
    assert classify_case_type("The plaintiff filed a suit for specific performance of the contract; decree passed.")[
        "case_type"] == "NON_CRIMINAL"


def test_uncertain_on_empty_or_mixed():
    assert classify_case_type("")["case_type"] == "UNCERTAIN"


@pytest.mark.parametrize("head,expected", [
    ("CRIMINAL APPEAL No. 12 of 2021 against conviction", "Criminal Appeal"),
    ("WRIT PETITION (C) No. 55 of 2020", "Writ Petition"),
    ("IN THE HIGH COURT. Anticipatory bail application No. 7", "Bail Order"),
    ("CIVIL SUIT No. 3 of 2019. The plaintiff submits", "Civil Case"),
    ("JUDGMENT delivered on 5 May", "Judgment"),
    ("Nothing to see here at all", "Unknown"),
])
def test_document_type(head, expected):
    assert classify_document_type(head)["document_type"] == expected


def test_metadata_extraction_from_head_and_tail():
    m = extract_metadata(TEXT)
    assert m["cnr_number"] == "BRHC010033212020"
    assert "Patna" in m["court"]
    assert m["petitioner"] == "Rambabu Prasad" and m["respondent"] == "The State of Bihar"
    assert m["case_number"].startswith("CR. MISC.")
    assert "KUMAR" in m["judge"].upper() and m["judge"].count("\n") == 0       # no newline bleed into next line
    assert m["date"] == "24-02-2020" and m["disposition"] == "Dismissed"
    assert m["case_title"] == "Rambabu Prasad vs The State of Bihar"


def test_disposition_comes_from_the_end_not_the_first_mention():
    text = "The earlier application was dismissed in 2015.\n" + "x " * 4000 + "\nFinally, the appeal is ALLOWED."
    assert extract_metadata(text)["disposition"] == "Allowed"


def test_labelled_date_preferred_over_incidental_dates():
    text = "On 01-01-1999 the incident occurred.\n" + "x " * 3000 + "\nPronounced on: 15-03-2021"
    assert extract_metadata(text)["date"] == "15-03-2021"


def test_cnr_with_hyphens_normalised():
    assert extract_metadata("CNR: BRHC01-003321-2020 in the matter")["cnr_number"] == "BRHC010033212020"


def test_missing_fields_are_none():
    m = extract_metadata("Some unrelated text with no legal structure at all.")
    assert m["cnr_number"] is None and m["court"] is None and m["judge"] is None


# ------------------------------------------------------------------ strengthened non-legal, FIR/chargesheet, dates & case category
def test_ieee_and_research_papers_never_classified_as_legal_judgments():
    ieee_paper = (
        "IEEE Access Preprint\n"
        "Automated Classification of Indian Supreme Court and High Court Judgments\n"
        "Abstract—This paper evaluates precision, recall, and F1-score on petitioner and respondent entities.\n"
        "Index Terms—IEEE, Legal NLP, Confusion Matrix.\n"
        "I. INTRODUCTION\nIn order to bench-test models, Table I reports experimental results.\n"
        "References\n[1] A. Verma et al., Proceedings of IEEE ICDM, 2023. DOI: 10.1109/ACCESS.2023.111"
    )
    research_report = (
        "Department of Computer Science, IIT Delhi\n"
        "Research Paper: Privacy Evaluation of Court Orders\n"
        "Abstract: We propose a methodology for redacting medical terms. Experimental Results shown in Fig. 2.\n"
        "Keywords: Methodology, Related Work, Literature Review, BERT.\n"
        "References\n[1] R. Singh et al., Springer LNCS, 2022."
    )
    for txt in (ieee_paper, research_report):
        v = verify_legal_document(txt)
        assert v["is_legal_document"] is False
        assert v["document_category"] == "NON_LEGAL_DOCUMENT"
        assert v["non_legal_subtype"] == "Academic / IEEE Paper"
        c = classify_case_type(txt)
        assert c["case_category"] == "NON_LEGAL"
        m = extract_metadata(txt)
        assert m["court"] is None and m["petitioner"] is None and m["case_number"] is None


def test_firs_and_charge_sheets_marked_other_legal_not_judgments():
    fir = (
        "FIRST INFORMATION REPORT\nUnder Section 154 Cr.P.C.\n"
        "Police Station: Kotwali\nFIR No. 204 of 2024\n"
        "Station House Officer recorded complaint by Ramesh against Unknown Accused under Section 379 IPC."
    )
    cs = (
        "CHARGE SHEET / FINAL REPORT\nUnder Section 173(2) Cr.P.C. (Section 193 BNSS)\n"
        "Investigating Officer: Inspector S. Rao\nP.S. Civil Lines\n"
        "Accused Rajesh Kumar is chargesheeted for offences under Sections 420, 468 IPC."
    )
    for txt, sub in ((fir, "FIR"), (cs, "Charge Sheet")):
        v = verify_legal_document(txt)
        assert v["is_legal_document"] is False
        assert v["document_category"] == "OTHER_LEGAL_DOCUMENT"
        assert v["other_legal_subtype"] == sub
        assert classify_document_type(txt)["document_type"] == "Other"
        assert classify_document_type(txt)["document_subtype"] == sub


def test_case_type_distinguishes_criminal_civil_and_other_with_conflict_guard():
    civil_doc = (
        "IN THE HIGH COURT OF BOMBAY\nCIVIL SUIT No. 89 of 2023\n"
        "Plaintiff versus Defendant\n"
        "Suit under Code of Civil Procedure for specific performance of contract, permanent injunction, and decree."
    )
    other_doc = (
        "IN THE HIGH COURT OF DELHI\nW.P.(C) No. 1122 of 2024\n"
        "Petitioner versus Union of India\n"
        "Writ petition under Article 226 of the Constitution challenging departmental enquiry and seniority; writ of mandamus."
    )
    mixed_conflict = (
        "IN THE HIGH COURT OF KERALA\nA. Menon ... Appellant\nVersus\nState ... Respondent\n"
        "Plaintiff seeks civil injunction decree under CPC while prosecution pursues FIR and chargesheet u/s 420 IPC for bail."
    )
    c_civ = classify_case_type(civil_doc)
    assert c_civ["case_category"] == "CIVIL" and c_civ["case_type"] == "NON_CRIMINAL"
    c_oth = classify_case_type(other_doc)
    assert c_oth["case_category"] == "OTHER" and c_oth["case_type"] == "NON_CRIMINAL"
    c_mix = classify_case_type(mixed_conflict)
    assert c_mix["case_conflict"] is True and c_mix["case_type"] == "UNCERTAIN"


def test_invalid_dates_like_00_0_00_are_rejected():
    txt_only_bad = (
        "IN THE HIGH COURT OF JUDICATURE AT PATNA\nCR. MISC. No. 10 of 2024\n"
        "Rohan ... Petitioner\nVersus\nState of Bihar ... Respondent\n"
        "Dated: 00/0.00\nAlso seen: 31-02-2024 and 99/99/9999\nJudgment."
    )
    assert extract_metadata(txt_only_bad)["date"] is None

    txt_bad_then_good = txt_only_bad + "\nPronounced on: 14-08-2024\nDismissed."
    assert extract_metadata(txt_bad_then_good)["date"] == "14-08-2024"
