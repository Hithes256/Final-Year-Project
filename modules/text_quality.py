"""Text-quality checking: whole-text (legacy API) and page-wise (used by the pipeline).

Page-wise checking matters because a judgment PDF is often MIXED: some pages have a real
text layer, others are scanned images, a few are blank separators. Judging the whole
document by one number hides a bad page; judging each page lets us OCR only the pages
that need it and flag the pages that stay unreadable.
"""
import config


def check_text_quality(text: str) -> dict:
    """Whole-text quality check (kept for backward compatibility)."""
    length = len(text)
    reasons = []
    score = 100

    if length == 0:
        return {"is_usable": False, "quality_score": 0, "reasons": ["No text extracted at all"],
                "char_count": 0, "word_count": 0}

    if length < 200:
        score -= 40
        reasons.append(f"Very short extracted text ({length} characters)")

    alpha_ratio = sum(c.isalpha() for c in text) / length
    if alpha_ratio < 0.5:
        score -= 30
        reasons.append(f"Low alphabetic-character ratio ({alpha_ratio:.0%}) — possible OCR noise")

    whitespace_ratio = sum(c.isspace() for c in text) / length
    if whitespace_ratio > 0.5:
        score -= 15
        reasons.append("Excessive whitespace / broken line structure")

    words = text.split()
    word_count = len(words)
    avg_word_len = length / max(word_count, 1)
    if avg_word_len > 12 or avg_word_len < 2:
        score -= 15
        reasons.append(f"Unusual average word length ({avg_word_len:.1f} chars/word) — possible garbled OCR")

    score = max(0, score)
    is_usable = score >= config.MIN_TEXT_QUALITY_SCORE and length >= config.MIN_TEXT_LEN
    return {"is_usable": is_usable, "quality_score": score, "reasons": reasons,
            "char_count": length, "word_count": word_count}


def check_page_quality(text: str) -> dict:
    """Quality of ONE page. Returns blank/usable flags, a 0-100 score and the reasons."""
    stripped = text.strip()
    n = len(stripped)
    if n <= config.BLANK_PAGE_MAX_CHARS:
        return {"blank": True, "usable": False, "score": 0, "issues": ["blank page / no text"], "chars": n}

    score, issues = 100, []
    if n < config.MIN_PAGE_CHARS:
        score -= 40
        issues.append(f"very little text ({n} characters)")

    non_space = [c for c in stripped if not c.isspace()]
    total = max(len(non_space), 1)
    alnum_ratio = sum(c.isalnum() for c in non_space) / total
    alpha_ratio = sum(c.isalpha() for c in non_space) / total
    if alnum_ratio < 0.5:                       # mostly symbols: garbage, not text
        score -= 60
        issues.append(f"mostly symbols ({alnum_ratio:.0%} letters/digits) — likely garbled OCR")
    elif alpha_ratio < 0.3:                     # mostly digits (tables/annexures): readable but suspicious
        score -= 25
        issues.append(f"low alphabetic ratio ({alpha_ratio:.0%}) — mostly numbers")

    odd = sum(1 for c in non_space if not (c.isalnum() or c in ".,;:()[]{}'\"-/&%@#*!?_+=<>|\\₹"))
    if odd / max(len(non_space), 1) > 0.2:
        score -= 20
        issues.append("many unusual symbols — likely garbled text")

    words = stripped.split()
    avg_word_len = n / max(len(words), 1)
    if avg_word_len > 14 or avg_word_len < 2:
        score -= 15
        issues.append(f"unusual average word length ({avg_word_len:.1f})")

    score = max(0, score)
    return {"blank": False, "usable": score >= config.MIN_PAGE_QUALITY_SCORE, "score": score,
            "issues": issues, "chars": n}


def summarize_document_quality(pages) -> dict:
    """Roll page-level results into a document-level verdict.

    `pages` are PageResult objects (modules.pdf_extractor). A document is analysable when it
    has enough text and enough of its non-blank pages are individually usable. Any poor page
    makes the document `partial` (the pipeline then holds it for human review, because content
    on an unreadable page could change the sensitivity assessment).
    """
    non_blank = [p for p in pages if not p.blank]
    total_chars = sum(len(p.text) for p in pages)
    word_count = sum(len(p.text.split()) for p in pages)
    poor_pages = [p.page for p in non_blank if not p.usable]
    blank_pages = [p.page for p in pages if p.blank]
    ocr_pages = [p.page for p in pages if p.method == "ocr"]

    reasons = []
    if not non_blank:
        reasons.append("All pages are blank / contain no extractable text")
        usable_fraction = 0.0
    else:
        usable_fraction = (len(non_blank) - len(poor_pages)) / len(non_blank)
        if poor_pages:
            reasons.append(f"Poor text quality on page(s): {_fmt_pages(poor_pages)}")
    if blank_pages:
        reasons.append(f"Blank page(s): {_fmt_pages(blank_pages)}")
    if ocr_pages:
        reasons.append(f"OCR used on page(s): {_fmt_pages(ocr_pages)}")

    score = round(sum(p.quality_score for p in non_blank) / len(non_blank)) if non_blank else 0
    is_usable = bool(non_blank) and total_chars >= config.MIN_TEXT_LEN \
        and usable_fraction >= config.MIN_USABLE_PAGE_FRACTION

    return {
        "is_usable": is_usable, "quality_score": score, "reasons": reasons,
        "char_count": total_chars, "word_count": word_count,
        "page_count": len(pages), "poor_pages": poor_pages, "blank_pages": blank_pages,
        "ocr_pages": ocr_pages, "usable_page_fraction": round(usable_fraction, 3),
        "partial": bool(poor_pages),
    }


def _fmt_pages(nums: list[int], limit: int = 12) -> str:
    shown = ", ".join(str(n) for n in nums[:limit])
    return shown + (f" … (+{len(nums) - limit} more)" if len(nums) > limit else "")
