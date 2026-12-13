import pytest

from helpers import CRIMINAL_HEADER, make_encrypted_pdf, make_mixed_pdf, make_pdf
from modules.ocr_processor import tesseract_available
from modules.pdf_extractor import PDFProcessingError, extract_pages, extract_text_pymupdf
from modules.text_quality import check_page_quality, check_text_quality, summarize_document_quality

needs_tesseract = pytest.mark.skipif(not tesseract_available(), reason="Tesseract not installed")
BODY = ("This is a proper page of a judgment. The accused was arrested and the FIR registered under the "
        "Indian Penal Code. The prosecution examined several witnesses and exhibits were marked.")


@needs_tesseract
def test_mixed_pdf_uses_ocr_only_where_needed():
    pages = extract_pages(make_mixed_pdf(CRIMINAL_HEADER + BODY, "Bail application is dismissed by this court today"))
    assert [p.method for p in pages] == ["direct", "ocr", "blank"]
    assert pages[0].usable and pages[1].usable and pages[2].blank
    assert "bail" in pages[1].text.lower()          # real OCR output, not injected


def test_text_layer_pages_never_trigger_ocr():
    calls = []
    pages = extract_pages(make_pdf(pages=[BODY, BODY]), ocr_fn=lambda page: calls.append(1) or "x")
    assert calls == [] and all(p.method == "direct" for p in pages)


def test_blank_vector_page_is_blank_without_ocr_attempt():
    calls = []
    pages = extract_pages(make_pdf(pages=[BODY, ""]), ocr_fn=lambda page: calls.append(1) or "")
    assert pages[1].blank and calls == []


def test_ocr_failure_degrades_instead_of_crashing():
    def boom(page):
        raise RuntimeError("tesseract is not installed")
    from helpers import render_text_as_png
    import pymupdf as fitz
    doc = fitz.open()
    doc.new_page().insert_image(fitz.Rect(30, 30, 565, 450), stream=render_text_as_png("scanned words here"))
    pages = extract_pages(doc.write(), ocr_fn=boom)
    assert pages[0].ocr_error and "not installed" in pages[0].ocr_error
    assert pages[0].usable is False and pages[0].blank is False      # a FAILED page, not an empty one


def test_encrypted_pdf_rejected():
    with pytest.raises(PDFProcessingError, match="password"):
        extract_pages(make_encrypted_pdf())


def test_garbage_bytes_rejected():
    with pytest.raises(PDFProcessingError):
        extract_pages(b"this is not a pdf at all")


def test_size_and_page_limits(monkeypatch):
    import config
    monkeypatch.setattr(config, "MAX_PDF_BYTES", 100)
    with pytest.raises(PDFProcessingError, match="limit"):
        extract_pages(make_pdf(BODY))
    monkeypatch.setattr(config, "MAX_PDF_BYTES", 10 ** 8)
    monkeypatch.setattr(config, "MAX_PDF_PAGES", 1)
    with pytest.raises(PDFProcessingError, match="pages"):
        extract_pages(make_pdf(pages=[BODY, BODY]))


def test_legacy_extract_text_pymupdf_still_works():
    assert "judgment" in extract_text_pymupdf(make_pdf(BODY)).lower()


def test_page_quality_classification():
    assert check_page_quality("")["blank"] is True
    assert check_page_quality(BODY)["usable"] is True
    noisy = check_page_quality("@#$%^&*()_+{}|:<>? ~~~ ### $$$ %%% ^^^ &&& *** ((( )))")
    assert noisy["usable"] is False and noisy["issues"]


def test_document_quality_partial_but_usable():
    noise = "%%% ### @@@ !!! $$$ ^^^ &&& *** ((( ))) ~~~ +++ === ???"
    s = summarize_document_quality(extract_pages(make_pdf(pages=[BODY, BODY, noise])))
    assert s["partial"] is True and s["poor_pages"] == [3]
    assert s["is_usable"] is True and round(s["usable_page_fraction"], 2) == 0.67


def test_document_quality_unusable_when_most_pages_bad():
    noise = "%%% ### @@@ !!! $$$ ^^^ &&& *** ((( ))) ~~~ +++ === ???"
    s = summarize_document_quality(extract_pages(make_pdf(pages=[BODY, noise])))
    assert s["is_usable"] is False            # 50% usable < 60% threshold


def test_numeric_table_page_is_readable_not_garbage():
    q = check_page_quality("Annexure A  1  2  3  4  5  6  7  8  9  10  11  12  13  14  15  16  17  18  19  20 12345 67890")
    assert q["usable"] is True
