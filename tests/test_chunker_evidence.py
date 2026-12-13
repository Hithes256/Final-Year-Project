from modules.evidence import EvidenceIndex, TextPage, as_text_pages, pages_label, verify_snippets

PAGES = [
    TextPage(1, "IN THE HIGH COURT. The petitioner Ram Lal resides at Patna."),
    TextPage(2, "The medical report was exhibited as Ex. P-3. The vic-\ntim was a minor girl."),
    TextPage(3, "The sealed cover was opened. Bail is granted."),
]


def test_exact_quote_gets_exact_page():
    idx = EvidenceIndex(PAGES)
    assert idx.locate("The sealed cover was opened") == (3, 3)
    assert idx.locate("petitioner Ram Lal resides at Patna") == (1, 1)


def test_quote_tolerates_case_punctuation_hyphenation_whitespace():
    idx = EvidenceIndex(PAGES)
    assert idx.locate("THE VICTIM WAS A MINOR GIRL") == (2, 2)
    assert idx.locate("medical   report was exhibited as ex p3") == (2, 2)


def test_quote_spanning_a_page_boundary_reports_both_pages():
    idx = EvidenceIndex(PAGES)
    assert idx.locate("minor girl. The sealed cover was opened") == (2, 3)
    assert pages_label({"page_start": 2, "page_end": 3}) == "pp.2-3"
    assert pages_label({"page_start": 2, "page_end": 2}) == "p.2"


def test_fabricated_and_paraphrased_quotes_are_rejected():
    idx = EvidenceIndex(PAGES)
    assert idx.locate("The accused confessed to the crime in court") is None
    assert idx.locate("the report from the doctor was shown") is None


def test_too_short_quotes_unverifiable():
    assert EvidenceIndex(PAGES).locate("minor") is None


def test_verify_snippets_splits_and_dedupes():
    ver, unver = verify_snippets(
        ["The sealed cover was opened", "THE SEALED COVER WAS OPENED!", "made up quote text"],
        EvidenceIndex(PAGES),
    )
    assert len(ver) == 1 and ver[0]["page_start"] == 3 and unver == ["made up quote text"]


def test_as_text_pages_accepts_string_list_and_objects():
    assert as_text_pages("abc")[0].page == 1
    assert [p.page for p in as_text_pages(["a", "b"])] == [1, 2]
    assert as_text_pages(PAGES)[2].page == 3
