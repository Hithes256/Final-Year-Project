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
