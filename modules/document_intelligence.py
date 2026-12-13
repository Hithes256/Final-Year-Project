"""Deterministic rule-based Document Intelligence for Indian court judgments and general documents.

1. Verify legal-document status & domain category (multi-signal + counter-signal guard):
     VALID_LEGAL_JUDGMENT | OTHER_LEGAL_DOCUMENT | NON_LEGAL_DOCUMENT
     (distinguishing court judgments from FIRs, Charge Sheets, Legal Notices, IEEE/research papers,
     resumes, medical lab reports, financial statements, and ordinary PDFs).
2. Classify case category accurately with multiple supporting signals:
     Fine-grained `case_category`: CRIMINAL | CIVIL | OTHER | NON_LEGAL | UNCERTAIN
     Backward-compatible `case_type`: CRIMINAL | NON_CRIMINAL | UNCERTAIN
3. Classify document type (compatible with evaluation DOC_TYPES + `document_subtype`).
4. Extract strictly verified metadata (HEAD/TAIL structural regions, valid calendar dates only).

All matching uses word-bounded regexes. Heuristic only — NOT an official legal determination.
"""
from __future__ import annotations

import re
from datetime import datetime

from modules.detection.keywords import (
    NON_LEGAL_DOMAIN_KEYWORDS,
    OTHER_LEGAL_DOCUMENT_MARKERS,
    OTHER_LEGAL_SUBTYPE_PATTERNS,
)

I = re.IGNORECASE
HEAD_CHARS = 4500
TAIL_CHARS = 3500

# --------------------------------------------------------------------------- legal verification signals
_LEGAL_MARKERS = [
    ("PETITIONER", re.compile(r"\bpetitioners?\b", I)),
    ("RESPONDENT", re.compile(r"\brespondents?\b", I)),
    ("APPELLANT", re.compile(r"\bappellants?\b", I)),
    ("PLAINTIFF", re.compile(r"\bplaintiffs?\b", I)),
    ("DEFENDANT", re.compile(r"\bdefendants?\b", I)),
    ("JUDGMENT", re.compile(r"\bjudg(?:e)?ment\b", I)),
    ("VERSUS", re.compile(r"\b(?:versus|vs\.?|v/s)\b", I)),
    ("CORAM", re.compile(r"\bcoram\b", I)),
    ("HON'BLE", re.compile(r"\bhon'?ble\b|\bhonourable\b", I)),
    ("BENCH", re.compile(r"\b(?:division|full|larger|constitution)?\s*bench\b", I)),
    ("IN THE COURT", re.compile(r"\bin\s+the\s+(?:high|supreme|district|sessions|special|family|court\s+of)\b", I)),
    ("PRONOUNCED/RESERVED", re.compile(r"\b(?:pronounced|reserved|delivered)\s+on\b|\bheard\s+(?:learned\s+)?counsel\b", I)),
]

_COURTS = [
    ("SUPREME COURT", re.compile(r"\bsupreme\s+court(?:\s+of\s+india)?\b", I)),
    ("HIGH COURT", re.compile(r"\bhigh\s+court(?:\s+of\s+(?:judicature|[a-z ]+))?\b", I)),
    ("SESSIONS COURT", re.compile(r"\b(?:court\s+of\s+(?:the\s+)?)?(?:additional\s+)?sessions\s+(?:court|judge)\b", I)),
    ("DISTRICT COURT", re.compile(r"\bdistrict\s+(?:and\s+sessions\s+)?(?:court|judge)\b", I)),
    ("MAGISTRATE COURT", re.compile(r"\b(?:chief\s+judicial|metropolitan|judicial)\s+magistrate\b|\bJ\.?M\.?F\.?C\.?\b|\bC\.?J\.?M\.?\b", I)),
    ("SPECIAL COURT", re.compile(r"\bspecial\s+(?:court|judge)\s*(?:\(|for|under|\b)", I)),
    ("TRIBUNAL", re.compile(r"\b(?:tribunal|N\.?C\.?L\.?T\.?|N\.?C\.?L\.?A\.?T\.?|I\.?T\.?A\.?T\.?|C\.?A\.?T\.?|N\.?G\.?T\.?|M\.?A\.?C\.?T\.?)\b", I)),
]

_COURT_DOCKET_RX = re.compile(
    r"\b(?:CR\.?\s?MISC\.?|CRL\.?\s?(?:M\.?C\.?|A\.?|REV\.?(?:\s*P\.?)?|O\.?P\.?|APPEAL)|"
    r"CRIMINAL\s+(?:APPEAL|PETITION|MISC\w*|REVISION)|"
    r"SESSIONS\s+CASE|SPECIAL\s+(?:CASE|POCSO|NDPS|CBI)\s*(?:CASE)?|"
    r"BAIL\s+(?:APPLICATION|APPL\.?)|B\.?A\.?\s*No\.|"
    r"CIVIL\s+(?:SUIT|APPEAL|REVISION|MISC\w*)|C\.?S\.?\s*\(?OS\)?|O\.?S\.?\s*No\.|"
    r"R\.?F\.?A\.?|F\.?A\.?O\.?|R\.?S\.?A\.?|ARB\.?P\.?|MAT\.?APP\.?|MAC\.?APP\.?|"
    r"COMMERCIAL\s+ARBITRATION\s+PETITION|FAMILY\s+COURT\s+APPEAL|CONSUMER\s+APPEAL|"
    r"INCOME\s+TAX\s+APPEAL|I\.?T\.?A\.?\s*No\.|CONT\.?\s*CAS|"
    r"WRIT\s+PETITION(?:\s*\([A-Z.]+\))?|CWJC|W\.?P\.?(?:\s*\([A-Z.]+\))?|"
    r"S\.?L\.?P\.?(?:\s*\([A-Z.]+\))?|SPECIAL\s+LEAVE\s+PETITION)"
    r"[^\n]{0,45}?(?:\d+\s?/\s?\d{4}|No\.?\s?\d+\s?of\s?\d{4}|\d+\s+of\s+\d{4})",
    I,
)
_NEUTRAL_CITATION_RX = re.compile(
    r"\b(?:20\d{2}\s*:\s*[A-Z]{2,6}\s*:\s*\d+|20\d{2}\s+INSC\s+\d+|\(\d{4}\)\s+\d+\s+SCC\s+\d+|AIR\s+\d{4}\s+(?:SC|[A-Z]{2,5})\s+\d+)\b"
)
_CNR_RX = re.compile(r"\b[A-Z]{4}\d{2}-?\d{6}-?\d{4}\b")
_CAUSE_TITLE_RX = re.compile(
    r"(?:\bpetitioners?|appellants?|applicants?|plaintiffs?|complainants?|state\s+of\b)"
    r"[\s\S]{0,160}?\b(?:versus|vs\.?|v/s)\b"
    r"[\s\S]{0,160}?\b(?:respondents?|defendants?|opposite\s+part(?:y|ies)|accused|state\s+of\b|union\s+of\s+india)\b",
    I,
)
_STATUTE_CONTEXT_RX = re.compile(
    r"\b(?:section|sec\.?|s\.|sections|article|art\.?|order\s+[ivxlcdm]+\s+rule)\s+\d+"
    r"(?:\([a-z0-9]+\))*\s*(?:of\s+(?:the\s+)?)?"
    r"(?:I\.?P\.?C\.?|B\.?N\.?S\.?|Cr\.?P\.?C\.?|B\.?N\.?S\.?S\.?|B\.?S\.?A\.?|C\.?P\.?C\.?|"
    r"POCSO|NDPS|NI\s+Act|Constitution|Evidence\s+Act|Contract\s+Act|Transfer\s+of\s+Property|"
    r"Hindu\s+Marriage\s+Act|Arbitration|IBC)\b",
    I,
)

# --------------------------------------------------------------------------- weighted case-type signals
# Each tuple: (label, weight, signal_group, compiled_regex)
_CRIMINAL_SIGNALS: list[tuple[str, int, str, re.Pattern]] = [
    ("CRIMINAL_DOCKET", 3, "docket", re.compile(
        r"\b(?:CRL\.?\s*(?:A\.?|M\.?C\.?|MISC\.?|REV\.?|O\.?P\.?)|CR\.?\s*MISC\.?|"
        r"CRIMINAL\s+(?:APPEAL|PETITION|REVISION|MISC\w*)|SESSIONS\s+CASE|"
        r"SPECIAL\s+(?:POCSO|NDPS|CBI)\s*(?:CASE)?|BAIL\s+(?:APPLICATION|APPL\.?)|"
        r"ANTICIPATORY\s+BAIL|REGULAR\s+BAIL|W\.?P\.?\s*\(\s*CRL\.?\s*\)|S\.?L\.?P\.?\s*\(\s*CRL\.?\s*\))(?=\W|$)",
        I,
    )),
    ("CRIMINAL_STATUTE", 3, "statute", re.compile(
        r"\b(?:IPC|I\.P\.C\.?|Indian\s+Penal\s+Code|BNS|B\.N\.S\.?|Bharatiya\s+Nyaya\s+Sanhita|"
        r"Cr\.?P\.?C\.?|Code\s+of\s+Criminal\s+Procedure|BNSS|B\.N\.S\.?S\.?|BSA|B\.S\.?A\.?|"
        r"POCSO|NDPS|UAPA|PMLA|Arms\s+Act|Dowry\s+Prohibition\s+Act)\b",
        I,
    )),
    ("FIR", 2, "procedure", re.compile(r"\bF\.?I\.?R\.?\b|\bfirst\s+information\s+report\b")),
    ("CHARGESHEET", 2, "procedure", re.compile(r"\bcharge[- ]?sheet(?:ed)?\b|\bfinal\s+report\s+u/?s\s*173\b", I)),
    ("BAIL", 2, "procedure", re.compile(r"\bbail\b|\bremand\b|\bjudicial\s+custody\b|\bpolice\s+custody\b", I)),
    ("CONVICTION_SENTENCE", 2, "procedure", re.compile(
        r"\bconvict(?:ion|ed)\b|\bacquitt(?:ed|al)\b|\bimprisonment\b|\bsentence[d]?\b|\bframing\s+of\s+charge\b|\bcognizance\b",
        I,
    )),
    ("PROSECUTION", 2, "role", re.compile(r"\bprosecut(?:ion|rix)\b|\bpublic\s+prosecutor\b|\bA\.?P\.?P\.?\b|\binformant\b", I)),
    ("ACCUSED", 2, "role", re.compile(r"\baccused\b", I)),
    ("CRIMINAL_WORD", 1, "context", re.compile(r"\bcriminal\b|\bcrl\.?\b|\barrest(?:ed)?\b|\boffences?\b", I)),
    ("CRIMINAL_OFFENCE", 2, "offence", re.compile(
        r"\bmurder\b|\bculpable\s+homicide\b|\brape\b|\bsexual\s+assault\b|\brobbery\b|\bdacoity\b|\bkidnapping\b|\bcheating\b",
        I,
    )),
]

_CIVIL_SIGNALS: list[tuple[str, int, str, re.Pattern]] = [
    ("CIVIL_DOCKET", 3, "docket", re.compile(
        r"\b(?:CIVIL\s+(?:SUIT|APPEAL|REVISION|MISC\w*)|C\.?S\.?\s*\(?OS\)?|O\.?S\.?\s*No\.|"
        r"R\.?F\.?A\.?|F\.?A\.?O\.?|R\.?S\.?A\.?|S\.?A\.?\s*No\.|ARB\.?\s*P\.?|"
        r"COMMERCIAL\s+ARBITRATION|MAT\.?\s*APP\.?|MAC\.?\s*APP\.?|FAMILY\s+COURT\s+APPEAL|CONSUMER\s+APPEAL)(?=\W|$)",
        I,
    )),
    ("CIVIL_STATUTE", 3, "statute", re.compile(
        r"\b(?:C\.?P\.?C\.?|Code\s+of\s+Civil\s+Procedure|Order\s+(?:VII|XXXIX|XLI)\s+Rule|"
        r"Specific\s+Relief\s+Act|Indian\s+Contract\s+Act|Transfer\s+of\s+Property\s+Act|"
        r"Arbitration\s+and\s+Conciliation\s+Act|Hindu\s+Marriage\s+Act|Motor\s+Vehicles\s+Act|"
        r"Consumer\s+Protection\s+Act|Indian\s+Succession\s+Act)\b",
        I,
    )),
    ("PLAINTIFF_DEFENDANT", 2, "role", re.compile(
        r"\bplaintiffs?\b|\bdefendants?\b|\bclaimants?\b|\bdecree[- ]holder\b|\bjudgment[- ]debtor\b",
        I,
    )),
    ("SUIT_DECREE", 2, "procedure", re.compile(
        r"\bcivil\s+suit\b|\bsuit\s+for\b|\bdecree[d]?\b|\bplaint\b|\bwritten\s+statement\b|\bmesne\s+profits\b",
        I,
    )),
    ("INJUNCTION_RELIEF", 2, "relief", re.compile(
        r"\binjunction\b|\bspecific\s+performance\b|\bpartition\b|\beviction\b|\btenan(?:cy|t)\b|"
        r"\barbitrat(?:ion|or|al)\b|\bdivorce\b|\balimony\b|\bmaintenance\b|\bcompensation\s+claim\b|\bdamages\b",
        I,
    )),
    ("CONTRACT", 1, "context", re.compile(r"\bcontract(?:ual)?\b|\bsuit\b", I)),
]

_OTHER_LEGAL_SIGNALS: list[tuple[str, int, str, re.Pattern]] = [
    ("WRIT_TAX_SERVICE_DOCKET", 3, "docket", re.compile(
        r"\b(?:W\.?P\.?\s*\(\s*C\s*\)|WRIT\s+PETITION\s*\(\s*CIVIL\s*\)|CWJC|"
        r"P\.?I\.?L\.?|PUBLIC\s+INTEREST\s+LITIGATION|I\.?T\.?A\.?\s*No\.|INCOME\s+TAX\s+APPEAL|"
        r"CONT\.?\s*CAS|COMPANY\s+PETITION|O\.?A\.?\s*No\.|"
        r"N\.?C\.?L\.?T\.?|N\.?C\.?L\.?A\.?T\.?|I\.?T\.?A\.?T\.?|C\.?A\.?T\.?|N\.?G\.?T\.?)(?=\W|$)",
        I,
    )),
    ("CONSTITUTIONAL_WRIT", 2, "statute", re.compile(
        r"\bArticle\s+(?:14|19|21|32|226|227)\s+of\s+(?:the\s+)?Constitution\b|"
        r"\bwrit\s+of\s+(?:mandamus|certiorari|prohibition|quo\s+warranto)\b",
        I,
    )),
    ("TAX_SERVICE_IBC", 2, "procedure", re.compile(
        r"\b(?:Income\s+Tax\s+Act|Assessing\s+Officer|CGST|IGST|GST\s+Act|"
        r"departmental\s+enquiry|disciplinary\s+authority|seniority|pensionary\s+benefits|"
        r"Insolvency\s+and\s+Bankruptcy\s+Code|Corporate\s+Debtor|Committee\s+of\s+Creditors|"
        r"Contempt\s+of\s+Courts\s+Act|writ\s+petition)\b",
        I,
    )),
]

_PRECEDENT_CONTEXT_RX = re.compile(
    r"\b(?:relied\s+(?:upon|on)|cited\s+(?:in|decision|judgment|case)|earlier\s+decision|precedent|"
    r"distinguished\s+the\s+case)\b",
    I,
)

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
_OTHER_LEGAL_SUBTYPE_RX = {
    subtype: [re.compile(p, I) for p in pats]
    for subtype, pats in OTHER_LEGAL_SUBTYPE_PATTERNS.items()
}


def _labels(text: str, table: list[tuple[str, re.Pattern]]) -> list[str]:
    return [label for label, rx in table if rx.search(text)]


def _detect_non_legal_subtype(text: str) -> tuple[str | None, int, dict[str, int]]:
    counts: dict[str, int] = {}
    best_sub, best_hits = None, 0
    for subtype, rxs in _NON_LEGAL_RX.items():
        hits = sum(1 for rx in rxs if rx.search(text))
        if hits:
            counts[subtype] = hits
        if hits > best_hits:
            best_sub, best_hits = subtype, hits
    return best_sub, best_hits, counts


def _detect_other_legal_subtype(text: str) -> tuple[str | None, int]:
    best_sub, best_hits = None, 0
    for subtype, rxs in _OTHER_LEGAL_SUBTYPE_RX.items():
        hits = sum(1 for rx in rxs if rx.search(text))
        if hits > best_hits:
            best_sub, best_hits = subtype, hits
    return best_sub, best_hits


def verify_legal_document(text: str) -> dict:
    """Distinguish genuine Indian court judgments from other legal instruments & non-legal documents."""
    if not text or not text.strip():
        return {
            "is_legal_document": False,
            "legal_confidence": 0,
            "matched_markers": [],
            "document_category": "NON_LEGAL_DOCUMENT",
            "non_legal_subtype": "General Document",
            "other_legal_subtype": None,
            "counter_signals": ["empty_text"],
            "signal_breakdown": {},
        }

    head = text[:HEAD_CHARS]
    tail = text[-TAIL_CHARS:]
    markers = _labels(text, _LEGAL_MARKERS)
    courts = _labels(text, _COURTS)
    has_docket = bool(_COURT_DOCKET_RX.search(head))
    has_neutral = bool(_NEUTRAL_CITATION_RX.search(head))
    has_cnr = bool(_CNR_RX.search(head))
    has_cause_title = bool(_CAUSE_TITLE_RX.search(head))
    has_bench = bool(re.search(r"\bcoram\b|\bhon'?ble\b.*\bjustice\b|\bpresiding\s+officer\b", head, I))
    has_judgment_heading = bool(re.search(r"\b(?:judg(?:e)?ment|oral\s+judgment|order)\b", head, I))
    has_disposition = any(rx.search(tail) for _, rx in _DISPOSITIONS)
    has_statutes = bool(_STATUTE_CONTEXT_RX.search(text))

    other_legal_hits = sum(1 for rx in _OTHER_LEGAL_RX if rx.search(text))
    other_legal_sub, other_sub_hits = _detect_other_legal_subtype(text)
    non_legal_sub, non_legal_hits, non_legal_counts = _detect_non_legal_subtype(text)

    # Multi-signal positive score (0..100) for genuine Indian court judgment structure
    score = 0
    breakdown: dict[str, int] = {}
    if courts:
        breakdown["court_header"] = 25
        score += 25
    if has_docket or has_neutral:
        breakdown["docket_or_citation"] = 22
        score += 22
    if has_cnr:
        breakdown["cnr_number"] = 18
        score += 18
    if has_cause_title:
        breakdown["cause_title"] = 20
        score += 20
    elif len([m for m in markers if m in ("PETITIONER", "RESPONDENT", "APPELLANT", "PLAINTIFF", "DEFENDANT")]) >= 2:
        breakdown["party_labels"] = 12
        score += 12
    if has_bench:
        breakdown["bench_or_judge"] = 15
        score += 15
    if has_judgment_heading and (has_disposition or courts or has_cause_title):
        breakdown["judgment_structure"] = 15
        score += 15
    elif has_judgment_heading:
        breakdown["judgment_heading_only"] = 6
        score += 6
    if has_statutes:
        breakdown["statutory_citations"] = 8
        score += 8

    # Fallback compatibility for compact legal snippet texts used in unit tests
    if not breakdown and len(markers) >= 2:
        pts = min(45, len(markers) * 14)
        breakdown["compact_legal_markers"] = pts
        score += pts

    counter_signals: list[str] = []
    # 1. Academic / IEEE / Research paper counter-signal (never treat as a legal judgment)
    acad_hits = non_legal_counts.get("Academic / IEEE Paper", 0)
    strong_judicial_header = bool(courts and (has_docket or has_cnr) and has_cause_title)
    academic_override = (acad_hits >= 3 and not (strong_judicial_header and has_bench)) or (
        acad_hits >= 2 and not strong_judicial_header
    )
    if acad_hits:
        counter_signals.append(f"academic_ieee_signals:{acad_hits}")

    # 2. Other non-legal domains (Resume/CV, Medical Lab Report, Financial Statement/Invoice, Technical Manual)
    non_acad_hits = sum(v for k, v in non_legal_counts.items() if k != "Academic / IEEE Paper")
    non_legal_override = non_acad_hits >= 2 and not (strong_judicial_header or (courts and len(markers) >= 3))
    if non_acad_hits:
        counter_signals.append(f"non_legal_domain_signals:{non_acad_hits}")

    # 3. Non-judgment legal instruments (FIR, Charge Sheet, Legal Notice, Affidavit, Contract/Deed)
    # A genuine judgment narrating "an FIR / chargesheet was filed" has formal court/cause-title/docket anchors,
    # so only mark as OTHER_LEGAL_DOCUMENT when judicial judgment structure is absent or a standalone non-judgment header dominates.
    has_court_order_structure = bool(courts and (has_docket or has_cnr or has_cause_title or has_bench))
    standalone_instrument_rx = re.compile(
        r"(?:^\s*(?:FIRST\s+INFORMATION\s+REPORT|CHARGE[- ]?SHEET|FINAL\s+REPORT|LEGAL\s+NOTICE|"
        r"AFFIDAVIT|VAKALATNAMA|MEMORANDUM\s+OF\s+UNDERSTANDING|POWER\s+OF\s+ATTORNEY|DEED\s+OF\s+)|"
        r"\bu/?s\s*(?:154|173(?:\(\d+\))?)\s*cr\.?p\.?c|\bsection\s+(?:154|173|193)\s+(?:cr\.?p\.?c|b\.?n\.?s\.?s)|"
        r"\bstation\s+house\s+officer\b|\bgeneral\s+diary\s+entry\b)",
        I | re.MULTILINE,
    )
    standalone_instrument = bool(standalone_instrument_rx.search(head[:2000]))
    other_legal_override = (
        (standalone_instrument or other_legal_hits >= 1)
        and not has_court_order_structure
    )
    if other_legal_hits or standalone_instrument:
        counter_signals.append(f"other_legal_markers:{max(other_legal_hits, int(standalone_instrument))}")

    # Apply counter penalties to confidence score
    penalty = 0
    if academic_override:
        penalty = max(penalty, 60)
    if non_legal_override:
        penalty = max(penalty, 50)
    raw_conf = max(0, min(100, score - penalty))

    # Final classification decision
    has_judgment_anchor = bool(courts or has_docket or has_cnr or (has_cause_title and len(markers) >= 2))
    # Tiny valid snippets (e.g. "Petitioner versus Respondent" without non-legal cues) still preserve structural check
    minimal_snippet_valid = (len(markers) >= 2 or len(courts) >= 1) and not academic_override and not non_legal_override and not other_legal_override

    if (not academic_override) and (not non_legal_override) and (not other_legal_override) and (
        (score >= 35 and has_judgment_anchor) or (minimal_snippet_valid and score >= 28)
    ):
        doc_category = "VALID_LEGAL_JUDGMENT"
        is_legal = True
        confidence = max(raw_conf, min(100, len(markers) * 14 + len(courts) * 24 + (15 if has_docket else 0)))
    elif other_legal_override or (other_legal_hits >= 1 and not academic_override and not non_legal_override) or (
        len(markers) >= 1 and non_legal_hits == 0 and not academic_override
    ):
        doc_category = "OTHER_LEGAL_DOCUMENT"
        is_legal = False
        confidence = min(50, max(20, raw_conf))
    else:
        doc_category = "NON_LEGAL_DOCUMENT"
        is_legal = False
        confidence = min(35, raw_conf)

    return {
        "is_legal_document": is_legal,
        "legal_confidence": int(confidence),
        "matched_markers": markers + courts + (["DOCKET"] if has_docket else []) + (["CNR"] if has_cnr else []),
        "document_category": doc_category,
        "non_legal_subtype": (
            non_legal_sub if (doc_category == "NON_LEGAL_DOCUMENT" and non_legal_hits >= 1)
            else ("General Document" if doc_category == "NON_LEGAL_DOCUMENT" else None)
        ),
        "other_legal_subtype": (
            other_legal_sub if (doc_category == "OTHER_LEGAL_DOCUMENT" and other_sub_hits >= 1) else None
        ),
        "counter_signals": counter_signals,
        "signal_breakdown": breakdown,
    }


def _score_case_signals(text: str, table: list[tuple[str, int, str, re.Pattern]]) -> tuple[int, list[str], set[str]]:
    score = 0
    matched: list[str] = []
    groups: set[str] = set()
    for label, weight, grp, rx in table:
        matches = list(rx.finditer(text))
        if not matches:
            continue
        # Dampen isolated CRIMINAL_OFFENCE mention when it appears strictly inside cited precedent text
        if label == "CRIMINAL_OFFENCE":
            non_prec = False
            for m in matches:
                win = text[max(0, m.start() - 120) : m.end() + 40]
                if not _PRECEDENT_CONTEXT_RX.search(win):
                    non_prec = True
                    break
            if not non_prec:
                continue
        matched.append(label)
        groups.add(grp)
        score += weight
    return score, matched, groups


def classify_case_type(text: str) -> dict:
    """Multi-signal case classification for CRIMINAL, CIVIL, and OTHER legal cases.

    Returns both backward-compatible `case_type` (CRIMINAL | NON_CRIMINAL | UNCERTAIN)
    and fine-grained `case_category` (CRIMINAL | CIVIL | OTHER | NON_LEGAL | UNCERTAIN).
    """
    legal_info = verify_legal_document(text)
    if legal_info["document_category"] == "NON_LEGAL_DOCUMENT":
        return {
            "case_type": "UNCERTAIN",
            "case_category": "NON_LEGAL",
            "case_confidence": 0,
            "case_conflict": False,
            "criminal_keywords_found": [],
            "non_criminal_keywords_found": [],
            "other_keywords_found": [],
            "criminal_score": 0,
            "civil_score": 0,
            "other_score": 0,
        }

    crim_score, crim_hits, crim_groups = _score_case_signals(text, _CRIMINAL_SIGNALS)
    civil_score, civil_hits, civil_groups = _score_case_signals(text, _CIVIL_SIGNALS)
    other_score, other_hits, other_groups = _score_case_signals(text, _OTHER_LEGAL_SIGNALS)

    # Multi-signal qualification: need either >=2 independent signal groups or a docket/statute+supporting signal (score >= 3)
    crim_qualified = crim_score >= 3 and (len(crim_groups) >= 2 or "docket" in crim_groups or "statute" in crim_groups)
    civil_qualified = civil_score >= 3 and (len(civil_groups) >= 2 or "docket" in civil_groups or "statute" in civil_groups)
    other_qualified = other_score >= 3 and (len(other_groups) >= 2 or "docket" in other_groups)

    scores = [
        ("CRIMINAL", crim_score, crim_qualified),
        ("CIVIL", civil_score, civil_qualified),
        ("OTHER", other_score, other_qualified),
    ]
    scores_sorted = sorted(scores, key=lambda x: x[1], reverse=True)
    top_cat, top_sc, top_qual = scores_sorted[0]
    second_cat, second_sc, second_qual = scores_sorted[1]

    # Genuine conflict when Criminal competes closely with Civil/Other and both have real support
    # (unless a specific criminal/civil docket explicitly establishes the primary proceeding).
    has_crim_docket = "CRIMINAL_DOCKET" in crim_hits
    has_civil_docket = "CIVIL_DOCKET" in civil_hits
    competing_score = max(civil_score, other_score)
    conflict = False
    if crim_qualified and (civil_qualified or other_qualified):
        if abs(crim_score - competing_score) < 2:
            conflict = True
        elif (
            not (has_crim_docket ^ has_civil_docket)
            and min(crim_score, competing_score) >= 5
            and (min(crim_score, competing_score) / max(crim_score, competing_score)) >= 0.65
        ):
            conflict = True

    if conflict or not top_qual or (top_sc - second_sc < 1):
        case_category = "UNCERTAIN"
        case_type = "UNCERTAIN"
        conf = max(0, min(45, top_sc * 8))
    elif top_cat == "CRIMINAL":
        case_category = "CRIMINAL"
        case_type = "CRIMINAL"
        conf = min(100, 45 + (top_sc - second_sc) * 10 + len(crim_groups) * 6)
    elif top_cat == "CIVIL":
        case_category = "CIVIL"
        case_type = "NON_CRIMINAL"
        conf = min(100, 45 + (top_sc - second_sc) * 10 + len(civil_groups) * 6)
    else:
        case_category = "OTHER"
        case_type = "NON_CRIMINAL"
        conf = min(100, 45 + (top_sc - second_sc) * 10 + len(other_groups) * 6)

    return {
        "case_type": case_type,
        "case_category": case_category,
        "case_confidence": int(conf),
        "case_conflict": conflict,
        "criminal_keywords_found": crim_hits,
        "non_criminal_keywords_found": civil_hits + other_hits,
        "other_keywords_found": other_hits,
        "criminal_score": crim_score,
        "civil_score": civil_score,
        "other_score": other_score,
    }


def classify_document_type(text: str) -> dict:
    """Document type from heading region, compatible with evaluation DOC_TYPES plus granular subtype."""
    legal_info = verify_legal_document(text)
    if legal_info["document_category"] == "NON_LEGAL_DOCUMENT" and legal_info.get("non_legal_subtype") != "General Document":
        return {
            "document_type": "Unknown",
            "document_subtype": legal_info.get("non_legal_subtype") or "General Document",
            "signals": [],
        }
    if legal_info["document_category"] == "OTHER_LEGAL_DOCUMENT":
        # Standalone non-judgment legal instruments (FIR, Charge Sheet, Legal Notice, Affidavit)
        if legal_info.get("other_legal_subtype") or any("other_legal_markers" in c for c in legal_info.get("counter_signals", [])):
            return {
                "document_type": "Other",
                "document_subtype": legal_info.get("other_legal_subtype") or "Other Legal Instrument",
                "signals": [legal_info.get("other_legal_subtype") or "Other legal marker"],
            }

    head = text[:3500]
    checks = [
        ("Criminal Appeal", r"\b(?:criminal\s+appeal|crl\.?\s?a\.?|cr\.?\s?a\.?|s\.?l\.?p\.?\s*\(?crl\.?\)?)\b"),
        ("Writ Petition", r"\b(?:writ\s+petition|cwjc|w\.?p\.?\s?\(?(?:c|crl)\)?)\b"),
        ("Bail Order", r"\b(?:anticipatory\s+bail|regular\s+bail|bail\s+(?:application|petition|order|matter|appl\.?))\b|\bbail\b"),
        (
            "Civil Case",
            r"\b(?:civil\s+(?:suit|appeal|revision|miscellaneous)|c\.?s\.?\s*\(?os\)?|r\.?f\.?a\.?|arb\.?p\.?|mat\.?app\.?|mac\.?app\.?|"
            r"commercial\s+arbitration|family\s+court\s+appeal|consumer\s+appeal|arbitral\s+award|plaintiff|decree)\b",
        ),
        ("Judgment", r"\b(?:oral\s+)?judg(?:e)?ment\b"),
        ("Order", r"\border\b"),
    ]
    for label, rx in checks:
        m = re.search(rx, head, I)
        if m:
            return {"document_type": label, "document_subtype": label, "signals": [m.group(0).strip()]}
    if re.search(r"\bsessions\s+case\b", head, I) and re.search(r"\b(?:convicted|acquitted|sentenced)\b", text[-TAIL_CHARS:], I):
        return {"document_type": "Judgment", "document_subtype": "Judgment", "signals": ["Sessions Case final verdict"]}
    if legal_info["is_legal_document"]:
        return {"document_type": "Other", "document_subtype": "Other", "signals": []}
    return {"document_type": "Unknown", "document_subtype": "Unknown", "signals": []}


# --------------------------------------------------------------------------- strict metadata & date parsing
_NOISE_PARTY = re.compile(
    r"(?:[.…\s]*\b(?:petitioners?|respondents?|appellants?|applicants?|plaintiffs?|defendants?|opposite\s+part(?:y|ies))\b[.\s()]*$)|^\s*\d+[.)]\s*",
    I,
)
_BAD_PARTY_WORDS = re.compile(
    r"\b(?:abstract|methodology|experiment|benchmark|ieee|doi|dataset|precision|recall|f1[- ]?score|"
    r"skills|curriculum\s+vitae|haemoglobin|invoice|balance\s+sheet)\b",
    I,
)

# Strictly forbid mixed separators like `00/0.00` by requiring `\2` backreference, and forbid embedded decimals
_NUM_DATE_RX = re.compile(r"(?<![\d.])(\d{1,2})([-/.])(\d{1,2})\2(\d{2,4})(?![\d.])")
_ISO_DATE_RX = re.compile(r"(?<![\d.])(\d{4})-(\d{2})-(\d{2})(?![\d.])")
_TEXT_DATE_RX = re.compile(
    r"\b(?:(\d{1,2})(?:st|nd|rd|th)?\s+(January|February|March|April|May|June|July|August|September|October|November|December|"
    r"Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)[.,]?\s+(\d{4})|"
    r"(January|February|March|April|May|June|July|August|September|October|November|December|"
    r"Jan|Feb|Mar|Apr|Jun|Jul|Aug|Sep|Sept|Oct|Nov|Dec)\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(\d{4}))\b",
    I,
)
_LABELLED_DATE_PREFIX_RX = re.compile(
    r"\b(?:dated|date\s+of\s+(?:judgment|order|decision)|decided\s+on|pronounced\s+on|judg(?:e)?ment\s+dated|order\s+dated|date)\s*[:\-]?\s*$",
    I,
)


def is_valid_calendar_date(raw: str) -> bool:
    """Validate that `raw` represents a real calendar date between 1947 and 2035."""
    if not raw or not raw.strip():
        return False
    cleaned = re.sub(r"(\d)(?:st|nd|rd|th)\b", r"\1", raw.strip(), flags=I).replace(",", " ")
    cleaned = re.sub(r"\s+", " ", cleaned)
    for fmt in ("%d-%m-%Y", "%d/%m/%Y", "%d.%m.%Y", "%Y-%m-%d", "%d %B %Y", "%d %b %Y", "%B %d %Y", "%b %d %Y"):
        try:
            dt = datetime.strptime(cleaned, fmt)
            if 1947 <= dt.year <= 2035:
                return True
        except ValueError:
            continue
    # 2-digit year allowed ONLY with explicit valid day (1..31) & month (1..12) and non-zero separator-consistent digits
    for fmt in ("%d-%m-%y", "%d/%m/%y", "%d.%m.%y"):
        try:
            dt = datetime.strptime(cleaned, fmt)
            if 1947 <= dt.year <= 2035:
                return True
        except ValueError:
            continue
    return False


def _extract_valid_date(text: str, head: str, tail: str) -> str | None:
    """Find the most authoritative valid calendar date (labelled judgment/order dates first)."""
    def _candidates(chunk: str):
        for rx in (_TEXT_DATE_RX, _ISO_DATE_RX, _NUM_DATE_RX):
            for m in rx.finditer(chunk):
                raw = m.group(0).strip()
                if is_valid_calendar_date(raw):
                    yield m.start(), raw

    # 1. Labelled dates in tail then head
    for chunk in (tail, head):
        for pos, raw in _candidates(chunk):
            prefix = chunk[max(0, pos - 40) : pos]
            if _LABELLED_DATE_PREFIX_RX.search(prefix):
                return raw

    # 2. Any valid unlabelled date in head then full text
    for chunk in (head, text):
        cands = sorted(_candidates(chunk), key=lambda x: x[0])
        if cands:
            return cands[0][1]
    return None


def _clean_party(s: str) -> str:
    s = re.sub(r"\s+", " ", s).strip(" .,-:\u2026")
    prev = None
    while prev != s:
        prev = s
        s = _NOISE_PARTY.sub("", s).strip(" .,-:\u2026")
    if len(s) < 2 or _BAD_PARTY_WORDS.search(s):
        return ""
    return s[:120]


def extract_metadata(text: str) -> dict:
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
    if not text or not text.strip():
        return meta

    legal_info = verify_legal_document(text)
    head, tail = text[:HEAD_CHARS], text[-TAIL_CHARS:]

    # Never invent legal metadata for clearly non-legal domain documents (IEEE papers, resumes, invoices, lab reports)
    if legal_info["document_category"] == "NON_LEGAL_DOCUMENT" and legal_info["counter_signals"]:
        return meta

    vs = re.search(
        r"([^\n]{2,120}?)[ \t]*\n?[ \t]*(?:\bversus\b|\bvs\.?|\bv/s\b)[ \t]*\n?[ \t]*([^\n]{2,120})",
        head,
        I,
    )
    if vs:
        pet = _clean_party(vs.group(1))
        res = _clean_party(vs.group(2))
        if pet and res:
            meta["petitioner"] = pet
            meta["respondent"] = res

    case_no = _COURT_DOCKET_RX.search(head)
    meta["case_number"] = re.sub(r"\s+", " ", case_no.group(0)).strip() if case_no else None

    cnr = _CNR_RX.search(text)
    meta["cnr_number"] = cnr.group(0).replace("-", "") if cnr else None

    court = re.search(
        r"\b(HIGH\s+COURT[^\n]{0,65}|SUPREME\s+COURT(?:\s+OF\s+INDIA)?[^\n]{0,20}|"
        r"COURT\s+OF\s+THE\s+(?:ADDITIONAL\s+)?(?:SESSIONS|DISTRICT|CHIEF\s+JUDICIAL|METROPOLITAN)[^\n]{0,65}|"
        r"(?:DISTRICT|SESSIONS|CITY\s+CIVIL|SPECIAL|FAMILY)[^\n]{0,35}COURT[^\n]{0,40}|"
        r"NATIONAL\s+COMPANY\s+LAW\s+TRIBUNAL[^\n]{0,40}|INCOME\s+TAX\s+APPELLATE\s+TRIBUNAL[^\n]{0,30})",
        head,
        I,
    )
    if court:
        meta["court"] = re.sub(r"\s+", " ", court.group(1)).strip(" .,:-").title()

    bench = re.search(r"\bBENCH[ \t]*[:\-]?[ \t]*([A-Za-z][A-Za-z0-9 \t.,'\-]{2,60})", head, I)
    meta["bench"] = bench.group(1).strip() if bench else None

    judge = re.search(
        r"\b(?:HON'?BLE[ \t]+)?(?:(?:MR|MRS|MS|DR|SMT|SHRI)\.?[ \t]+)?JUSTICE[ \t]+([A-Z][A-Za-z.'\- \t]{2,60})",
        head,
        I,
    )
    if not judge:
        judge = re.search(
            r"\b(?:BEFORE|PRESENT)\s*[:\-]?\s*([A-Z][A-Za-z.'\- \t]{2,50},\s*(?:SESSIONS\s+JUDGE|A\.?S\.?J\.?|C\.?J\.?M\.?|J\.?M\.?F\.?C\.?))",
            head,
            I,
        )
    meta["judge"] = re.sub(r"\s+", " ", judge.group(0)).strip(" .") if judge else None

    meta["date"] = _extract_valid_date(text, head, tail)

    if meta["petitioner"] and meta["respondent"]:
        meta["case_title"] = f"{meta['petitioner']} vs {meta['respondent']}"
    elif meta["case_number"]:
        meta["case_title"] = meta["case_number"]

    best_pos, best = -1, None
    for label, rx in _DISPOSITIONS:
        for mm in rx.finditer(tail):
            if mm.start() > best_pos:
                best_pos, best = mm.start(), label
    meta["disposition"] = best
    return meta
