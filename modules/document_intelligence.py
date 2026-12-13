"""Deterministic rule-based Document Intelligence for Indian court judgments and general documents.

1. Verify legal-document status & domain category:
     VALID_LEGAL_JUDGMENT | OTHER_LEGAL_DOCUMENT | NON_LEGAL_DOCUMENT (Resume/CV, Medical Report,
     Financial Document, General Document)
2. Classify case type: CRIMINAL | NON_CRIMINAL | UNCERTAIN
3. Classify document type: Judgment | Order | Bail Order | Criminal Appeal | Civil Case | Writ Petition | Other | Unknown
4. Extract case metadata from the right structural regions (HEAD for title/parties/case/court/judge,
   TAIL for operative disposition, labelled phrases for date).

All matching uses word-bounded regexes. Heuristic only — NOT an official legal determination.
"""
from __future__ import annotations

import re

from modules.detection.keywords import NON_LEGAL_DOMAIN_KEYWORDS, OTHER_LEGAL_DOCUMENT_MARKERS

I = re.IGNORECASE
HEAD_CHARS = 4000
TAIL_CHARS = 3000

_LEGAL_MARKERS = [
    ("PETITIONER", re.compile(r"\bpetitioners?\b", I)),
    ("RESPONDENT", re.compile(r"\brespondents?\b", I)),
    ("APPELLANT", re.compile(r"\bappellants?\b", I)),
    ("JUDGMENT", re.compile(r"\bjudg(?:e)?ment\b", I)),
    ("VERSUS", re.compile(r"\b(?:versus|vs\.?|v/s)\b", I)),
    ("CORAM", re.compile(r"\bcoram\b", I)),
    ("HON'BLE", re.compile(r"\bhon'?ble\b", I)),
    ("BENCH", re.compile(r"\bbench\b", I)),
    ("IN THE COURT", re.compile(r"\bin\s+the\s+(?:high|supreme|district|sessions|court\s+of)\b", I)),
]
_COURTS = [
    ("HIGH COURT", re.compile(r"\bhigh\s+court\b", I)),
    ("SUPREME COURT", re.compile(r"\bsupreme\s+court\b", I)),
    ("DISTRICT COURT", re.compile(r"\bdistrict\s+(?:and\s+sessions\s+)?court\b", I)),
    ("SESSIONS COURT", re.compile(r"\bsessions\s+(?:court|judge)\b", I)),
    ("TRIBUNAL", re.compile(r"\btribunal\b", I)),
]
_CRIMINAL = [
    ("ACCUSED", re.compile(r"\baccused\b", I)),
    ("FIR", re.compile(r"\bF\.?I\.?R\.?\b")),
    ("BAIL", re.compile(r"\bbail\b", I)),
    ("CONVICTION", re.compile(r"\bconvict(?:ion|ed)\b", I)),
    ("IMPRISONMENT", re.compile(r"\bimprisonment\b", I)),
    ("CHARGESHEET", re.compile(r"\bcharge[- ]?sheet\b", I)),
    ("PROSECUTION", re.compile(r"\bprosecution\b", I)),
    ("MURDER", re.compile(r"\bmurder\b", I)),
    ("OFFENCE", re.compile(r"\boffences?\b", I)),
    ("ARREST", re.compile(r"\barrest(?:ed)?\b", I)),
    ("CRIMINAL", re.compile(r"\bcriminal\b|\bcrl\.?\b", I)),
    ("IPC/CRPC/BNS", re.compile(r"\b(?:IPC|I\.P\.C|BNSS?|BSA|Cr\.?P\.?C|NDPS|POCSO|UAPA)\b")),
]
_CIVIL = [
    ("PLAINTIFF", re.compile(r"\bplaintiffs?\b", I)),
    ("SUIT", re.compile(r"\bsuit\b", I)),
    ("DECREE", re.compile(r"\bdecree[d]?\b", I)),
    ("ARBITRATION", re.compile(r"\barbitrat(?:ion|or|al)\b", I)),
    ("CONTRACT", re.compile(r"\bcontract(?:ual)?\b", I)),
    ("TENANCY", re.compile(r"\btenan(?:cy|t)\b", I)),
    ("DIVORCE", re.compile(r"\bdivorce\b", I)),
    ("CIVIL", re.compile(r"\bcivil\s+(?:suit|appeal|revision|court)\b|\bW\.?P\.?\s*\(\s*C\s*\)", I)),
    ("SERVICE DISPUTE", re.compile(r"\bservice\s+dispute\b|\bconsumer\s+appeal\b|\bfamily\s+court\s+appeal\b", I)),
    ("COMPENSATION CLAIM", re.compile(r"\bcompensation\s+claim\b", I)),
]
_DISPOSITIONS = [
    ("Dismissed", re.compile(r"\bdismissed\b", I)),
    ("Allowed", re.compile(r"\ballowed\b|\bdecreed\b", I)),
    ("Disposed", re.compile(r"\bdisposed\s+of\b|\bdisposed\b", I)),
    ("Bail Granted", re.compile(r"\bbail\s+(?:is\s+)?granted\b|\bgranted\s+bail\b|\benlarged\s+on\s+bail\b", I)),
    ("Rejected", re.compile(r"\brejected\b", I)),
    ("Withdrawn", re.compile(r"\bwithdrawn\b", I)),
    ("Convicted", re.compile(r"\bconvicted\b", I)),
    ("Acquitted", re.compile(r"\bacquitted\b", I)),
    ("Set Aside", re.compile(r"\bset\s+aside\b", I)),
    ("Quashed", re.compile(r"\bquashed\b", I)),
    ("Remanded", re.compile(r"\bremanded\b", I)),
]

_NON_LEGAL_RX = {
    subtype: [re.compile(p, I) for p in pats]
    for subtype, pats in NON_LEGAL_DOMAIN_KEYWORDS.items()
}
_OTHER_LEGAL_RX = [re.compile(p, I) for p in OTHER_LEGAL_DOCUMENT_MARKERS]


def _labels(text: str, table: list[tuple[str, re.Pattern]]) -> list[str]:
    return [label for label, rx in table if rx.search(text)]


def _detect_non_legal_subtype(text: str) -> tuple[str | None, int]:
    best_sub, best_hits = None, 0
    for subtype, rxs in _NON_LEGAL_RX.items():
        hits = sum(1 for rx in rxs if rx.search(text))
        if hits > best_hits:
            best_sub, best_hits = subtype, hits
    return best_sub, best_hits


def verify_legal_document(text: str) -> dict:
    """Distinguish valid court judgments from other legal documents and non-legal documents."""
    markers = _labels(text, _LEGAL_MARKERS)
    courts = _labels(text, _COURTS)
    other_legal_hits = sum(1 for rx in _OTHER_LEGAL_RX if rx.search(text))
    non_legal_sub, non_legal_hits = _detect_non_legal_subtype(text)

    has_judgment_structure = len(markers) >= 2 or len(courts) >= 1
    # Guard against medical/financial/resume docs accidentally mentioning "court" once without judgment structure
    if non_legal_hits >= 2 and not (len(courts) >= 1 and len(markers) >= 2):
        has_judgment_structure = False

    if has_judgment_structure:
        doc_category = "VALID_LEGAL_JUDGMENT"
        is_legal = True
    elif other_legal_hits >= 1 or (len(markers) == 1 and non_legal_hits == 0):
        doc_category = "OTHER_LEGAL_DOCUMENT"
        is_legal = False
    else:
        doc_category = "NON_LEGAL_DOCUMENT"
        is_legal = False

    confidence = min(100, len(markers) * 15 + len(courts) * 25) if is_legal else max(
        0, min(40, len(markers) * 10)
    )
    return {
        "is_legal_document": is_legal,
        "legal_confidence": confidence,
        "matched_markers": markers + courts,
        "document_category": doc_category,
        "non_legal_subtype": non_legal_sub if (doc_category == "NON_LEGAL_DOCUMENT" and non_legal_hits >= 1) else (
            "General Document" if doc_category == "NON_LEGAL_DOCUMENT" else None
        ),
    }


def classify_case_type(text: str) -> dict:
    legal_info = verify_legal_document(text)
    if legal_info["non_legal_subtype"] in ("Resume/CV", "Medical Report", "Financial Document"):
        return {"case_type": "UNCERTAIN", "criminal_keywords_found": [], "non_criminal_keywords_found": []}
    crim, civil = _labels(text, _CRIMINAL), _labels(text, _CIVIL)
    if not crim and not civil:
        label = "UNCERTAIN"
    elif len(crim) > len(civil):
        label = "CRIMINAL"
    elif len(civil) > len(crim):
        label = "NON_CRIMINAL"
    else:
        label = "UNCERTAIN"
    return {"case_type": label, "criminal_keywords_found": crim, "non_criminal_keywords_found": civil}


def classify_document_type(text: str) -> dict:
    """Document type from the heading region (first ~3000 chars), checked in priority order."""
    legal_info = verify_legal_document(text)
    if legal_info["non_legal_subtype"] in ("Resume/CV", "Medical Report", "Financial Document"):
        return {"document_type": "Unknown", "signals": []}

    head = text[:3000]
    checks = [
        ("Criminal Appeal", r"\b(?:criminal\s+appeal|crl\.?\s?a\.?|cr\.?\s?a\.?)\b"),
        ("Writ Petition", r"\b(?:writ\s+petition|cwjc|w\.?p\.?\s?\(?(?:c|crl)\)?)\b"),
        ("Bail Order", r"\b(?:anticipatory\s+bail|regular\s+bail|bail\s+(?:application|petition|order|matter))\b|\bbail\b"),
        (
            "Civil Case",
            r"\b(?:civil\s+(?:suit|appeal|revision|miscellaneous)|commercial\s+arbitration|"
            r"family\s+court\s+appeal|consumer\s+appeal|arbitral\s+award|plaintiff|decree)\b",
        ),
        ("Judgment", r"\bjudg(?:e)?ment\b"),
        ("Order", r"\border\b"),
    ]
    for label, rx in checks:
        m = re.search(rx, head, I)
        if m:
            return {"document_type": label, "signals": [m.group(0).strip()]}
    if re.search(r"\bsessions\s+case\b", head, I) and re.search(r"\b(?:convicted|acquitted|sentenced)\b", text[-TAIL_CHARS:], I):
        return {"document_type": "Judgment", "signals": ["Sessions Case final verdict"]}
    if legal_info["is_legal_document"]:
        return {"document_type": "Other", "signals": []}
    return {"document_type": "Unknown", "signals": []}


_NOISE_PARTY = re.compile(
    r"(?:[.…\s]*\b(?:petitioners?|respondents?|appellants?|applicants?|opposite\s+part(?:y|ies))\b[.\s()]*$)|^\s*\d+[.)]\s*",
    I,
)


def _clean_party(s: str) -> str:
    s = re.sub(r"\s+", " ", s).strip(" .,-:\u2026")
    prev = None
    while prev != s:
        prev = s
        s = _NOISE_PARTY.sub("", s).strip(" .,-:\u2026")
    return s[:150]


def extract_metadata(text: str) -> dict:
    head, tail = text[:HEAD_CHARS], text[-TAIL_CHARS:]
    meta = {
        k: None
        for k in (
            "case_title",
            "petitioner",
            "respondent",
            "case_number",
            "cnr_number",
            "court",
            "bench",
            "judge",
            "date",
            "disposition",
        )
    }

    vs = re.search(
        r"([^\n]{3,150}?)[ \t]*\n?[ \t]*(?:\bversus\b|\bvs\.?|\bv/s\b)[ \t]*\n?[ \t]*([^\n]{3,150})",
        head,
        I,
    )
    if vs:
        meta["petitioner"] = _clean_party(vs.group(1)) or None
        meta["respondent"] = _clean_party(vs.group(2)) or None

    case_no = re.search(
        r"\b(?:CR\.?\s?MISC\.?|CRL\.?\s?(?:MISC|A|REV)\.?|"
        r"CRIMINAL\s+(?:APPEAL|PETITION|MISC\w*|REVISION)|"
        r"SESSIONS\s+CASE|SPECIAL\s+(?:CASE|POCSO|NDPS)\s*(?:CASE)?|"
        r"BAIL\s+APPLICATION|"
        r"CIVIL\s+(?:SUIT|APPEAL|REVISION|MISC\w*)|"
        r"COMMERCIAL\s+ARBITRATION\s+PETITION|FAMILY\s+COURT\s+APPEAL|CONSUMER\s+APPEAL|"
        r"WRIT\s+PETITION(?:\s*\([A-Z.]+\))?|CWJC|W\.?P\.?(?:\([A-Z.]+\))?|S\.?L\.?P\.?(?:\([A-Z.]+\))?)"
        r"[^\n]{0,40}?(?:\d+\s?/\s?\d{4}|No\.?\s?\d+\s?of\s?\d{4})",
        head,
        I,
    )
    meta["case_number"] = case_no.group(0).strip() if case_no else None

    cnr = re.search(r"\b[A-Z]{4}\d{2}-?\d{6}-?\d{4}\b", text)
    meta["cnr_number"] = cnr.group(0).replace("-", "") if cnr else None

    court = re.search(
        r"\b(HIGH\s+COURT[^\n]{0,60}|SUPREME\s+COURT[^\n]{0,30}|"
        r"COURT\s+OF\s+THE\s+(?:ADDITIONAL\s+)?(?:SESSIONS|DISTRICT|CHIEF\s+JUDICIAL|METROPOLITAN)[^\n]{0,60}|"
        r"(?:DISTRICT|SESSIONS|CITY\s+CIVIL)[^\n]{0,30}COURT[^\n]{0,40})",
        head,
        I,
    )
    if court:
        meta["court"] = re.sub(r"\s+", " ", court.group(1)).strip(" .,:-").title()

    bench = re.search(r"\bBENCH[ \t]*[:\-]?[ \t]*([A-Za-z][A-Za-z0-9 \t.,'\-]{2,60})", head, I)
    meta["bench"] = bench.group(1).strip() if bench else None

    judge = re.search(
        r"\b(?:HON'?BLE[ \t]+)?(?:(?:MR|MRS|MS|DR)\.?[ \t]+)?JUSTICE[ \t]+([A-Z][A-Za-z.'\- \t]{2,60})",
        head,
        I,
    )
    meta["judge"] = re.sub(r"\s+", " ", judge.group(0)).strip(" .") if judge else None

    labelled = re.compile(
        r"\b(?:dated|date|decided\s+on|pronounced\s+on|judg(?:e)?ment\s+dated|order\s+dated)\s*[:\-]?\s*"
        r"(\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4}|\d{1,2}(?:st|nd|rd|th)?\s+[A-Za-z]+,?\s+\d{4})",
        I,
    )
    plain = re.compile(r"\b\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4}\b|\b\d{4}-\d{2}-\d{2}\b")
    m = labelled.search(tail) or labelled.search(head) or plain.search(head) or plain.search(text)
    meta["date"] = m.group(1) if m and m.lastindex else (m.group(0) if m else None)

    if meta["petitioner"] and meta["respondent"]:
        meta["case_title"] = f"{meta['petitioner']} vs {meta['respondent']}"
    else:
        meta["case_title"] = meta["case_number"]

    best_pos, best = -1, None
    for label, rx in _DISPOSITIONS:
        for mm in rx.finditer(tail):
            if mm.start() > best_pos:
                best_pos, best = mm.start(), label
    meta["disposition"] = best
    return meta
