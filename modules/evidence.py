"""Evidence verification: is a quote the LLM returned really in the document, and on which page?

The LLM is asked for short VERBATIM quotes, but models paraphrase and invent. Before any LLM
signal may influence a score, every quote is searched for in the ORIGINAL page texts. A quote
is accepted only if it is found; its exact page number(s) come from OUR search, never from the
model's own claim. Matching ignores case, punctuation, hyphenation and whitespace differences
(OCR and line-wrapping vary) but is otherwise exact on the letters/digits.
"""
from __future__ import annotations

import unicodedata
from bisect import bisect_right
from typing import NamedTuple, Optional

import config


class TextPage(NamedTuple):
    page: int
    text: str


def as_text_pages(source) -> list:
    """Accept None, a plain string, a list of strings, or PageResult/TextPage objects."""
    if source is None:
        return []
    if isinstance(source, str):
        return [TextPage(1, source)]
    if not isinstance(source, (list, tuple)):
        raise TypeError(f"Unsupported source type {type(source).__name__}; expected str or sequence of pages.")
    pages = []
    for i, p in enumerate(source):
        pages.append(TextPage(1 + i, p) if isinstance(p, str) else TextPage(p.page, p.text))
    return pages


def _alnum(s: str) -> str:
    s = unicodedata.normalize("NFKC", s or "").lower()
    return "".join(c for c in s if c.isalnum())


class EvidenceIndex:
    """Searchable index over page texts, mapping a match back to page numbers."""

    def __init__(self, pages):
        pages = as_text_pages(pages)
        parts, self._starts, self._page_nums, pos = [], [], [], 0
        for p in pages:
            a = _alnum(p.text)
            self._starts.append(pos)
            self._page_nums.append(p.page)
            parts.append(a)
            pos += len(a)
        self._hay = "".join(parts)

    def _page_at(self, pos: int) -> int:
        return self._page_nums[max(0, bisect_right(self._starts, pos) - 1)]

    def locate(self, snippet: str) -> Optional[tuple]:
        """Return (page_start, page_end) if the snippet occurs verbatim, else None."""
        needle = _alnum(snippet)
        if len(needle) < config.EVIDENCE_MIN_CHARS:
            return None
        i = self._hay.find(needle)
        if i < 0:
            return None
        return self._page_at(i), self._page_at(i + len(needle) - 1)


def verify_snippets(snippets: list, index: EvidenceIndex) -> tuple:
    """Split snippets into (verified, unverified). Verified items carry exact page numbers."""
    verified, unverified, seen = [], [], set()
    for sn in snippets or []:
        key = _alnum(sn)
        if not key or key in seen:
            continue
        seen.add(key)
        loc = index.locate(sn)
        if loc:
            verified.append({"snippet": sn.strip(), "page_start": loc[0], "page_end": loc[1]})
        else:
            unverified.append(sn.strip())
    return verified, unverified


def pages_label(item: dict) -> str:
    a, b = item["page_start"], item["page_end"]
    return f"p.{a}" if a == b else f"pp.{a}-{b}"
