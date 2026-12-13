"""Page-wise PDF text extraction with per-page OCR fallback.

Flow for every page:
  1. read the embedded text layer (fast);
  2. score it (modules.text_quality.check_page_quality);
  3. if the page is poor/empty (or nearly empty but image-bearing = scanned), OCR THAT page only;
  4. keep whichever result scores better; record which method produced the final text.

A failure on one page (e.g. Tesseract missing) never aborts the document: the page is
marked unusable and the document-level quality summary decides what happens next.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Optional

try:
    import pymupdf as fitz
except ImportError:  # older PyMuPDF
    import fitz

import config
from modules.ocr_processor import ocr_page
from modules.text_quality import check_page_quality


class PDFProcessingError(Exception):
    """The PDF cannot be processed (unreadable, encrypted, too large)."""


@dataclass
class PageResult:
    page: int                       # 1-based page number
    text: str
    method: str                     # "direct" | "ocr" | "blank" | "failed"
    quality_score: int
    usable: bool
    blank: bool
    direct_chars: int = 0
    ocr_chars: Optional[int] = None
    issues: list = field(default_factory=list)
    ocr_error: Optional[str] = None
    elapsed_ms: float = 0.0


def extract_pages(pdf_bytes: bytes, ocr: bool = True,
                  ocr_fn: Optional[Callable] = None) -> list[PageResult]:
    """Extract every page. `ocr_fn(page)->str` can be injected (tests); default is Tesseract."""
    import time
    if len(pdf_bytes) > config.MAX_PDF_BYTES:
        raise PDFProcessingError(f"PDF exceeds the {config.MAX_PDF_BYTES // (1024 * 1024)} MB limit")
    try:
        doc = fitz.open(stream=pdf_bytes, filetype="pdf")
    except Exception as e:
        raise PDFProcessingError(f"Unreadable PDF: {e}") from e

    with doc:
        if doc.needs_pass:
            raise PDFProcessingError("PDF is password-protected")
        if len(doc) == 0:
            raise PDFProcessingError("PDF has no pages")
        if len(doc) > config.MAX_PDF_PAGES:
            raise PDFProcessingError(f"PDF has {len(doc)} pages (limit {config.MAX_PDF_PAGES})")

        ocr_fn = ocr_fn or ocr_page
        results: list[PageResult] = []
        for i, page in enumerate(doc):
            t0 = time.perf_counter()
            direct = page.get_text().strip()
            dq = check_page_quality(direct)
            text, method, q = direct, "direct", dq
            ocr_chars, ocr_error = None, None

            has_images = bool(page.get_images())
            if dq["blank"]:
                needs_ocr = ocr and has_images          # truly empty vector page: nothing to OCR
            else:
                needs_ocr = ocr and (not dq["usable"] or
                                     (len(direct) < config.MIN_PAGE_CHARS and has_images))
            if needs_ocr:
                try:
                    ocr_text = ocr_fn(page)
                    ocr_chars = len(ocr_text)
                    oq = check_page_quality(ocr_text)
                    if oq["score"] > dq["score"] or (dq["blank"] and not oq["blank"]):
                        text, method, q = ocr_text, "ocr", oq
                except Exception as e:           # OCR engine missing / failed: degrade, don't crash
                    ocr_error = f"{type(e).__name__}: {e}"

            blank = q["blank"]
            if blank:
                method = "blank" if ocr_error is None else "failed"
            results.append(PageResult(
                page=i + 1, text=text, method=method, quality_score=q["score"], usable=q["usable"],
                blank=blank and ocr_error is None, direct_chars=len(direct), ocr_chars=ocr_chars,
                issues=q["issues"], ocr_error=ocr_error,
                elapsed_ms=round((time.perf_counter() - t0) * 1000, 1),
            ))
        return results


def join_pages(pages: list[PageResult]) -> str:
    return "\n\n".join(p.text for p in pages if p.text)


# ---- backward-compatible helpers --------------------------------------------------------
def extract_text_pymupdf(pdf_bytes: bytes) -> str:
    """Direct text layer only, no OCR (legacy API)."""
    return join_pages(extract_pages(pdf_bytes, ocr=False)).strip()


def get_page_count(pdf_bytes: bytes) -> int:
    with fitz.open(stream=pdf_bytes, filetype="pdf") as doc:
        return len(doc)
