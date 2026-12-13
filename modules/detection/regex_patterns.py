"""Syntax-level regex rules for all seven sensitivity categories (Indian legal & PII formats).

Covers unusual formatting variations, spaced/hyphenated identifiers, masked numbers,
GSTIN-embedded PANs, old/new EPIC, Indian DL/Passport, dotted witness/exhibit codes,
IP/IMEI device identifiers, and both IPC/CrPC/IEA and BNS/BNSS/BSA 2023 statute citations.
"""
from __future__ import annotations

import re

from modules.detection.models import DetectionRule

I = re.IGNORECASE


def _rx(
    rule_id: str,
    category: str,
    pattern: str,
    description: str,
    *,
    flags: int = 0,
    strength: float = 0.90,
    need_near: str | None = None,
    corroborate_near: str | None = None,
    precedent_sensitive: bool = False,
    requires_context_in_guard: bool = False,
) -> DetectionRule:
    return DetectionRule(
        id=rule_id,
        category=category,
        pattern=re.compile(pattern, flags),
        description=description,
        match_type="regex",
        base_strength=strength,
        need_near=re.compile(need_near, I) if need_near else None,
        corroborate_near=re.compile(corroborate_near, I) if corroborate_near else None,
        precedent_sensitive=precedent_sensitive,
        requires_context_in_guard=requires_context_in_guard,
    )


REGEX_SYNTAX_RULES: list[DetectionRule] = [
    # ---------------- A. Personal Identifiable Information ----------------
    _rx(
        "aadhaar_number",
        "personal",
        r"(?<![A-Za-z0-9])(?:"
        r"\d{4}[\s-]\d{4}[\s-]\d{4}|"
        r"[Xx*]{4}[\s-][Xx*]{4}[\s-]\d{4}|"
        r"\d{4}[\s-]\d{4}[\s-]\d{4}[\s-]\d{4}|"
        r"\d{12}"
        r")(?![A-Za-z0-9])",
        "Aadhaar / Virtual ID (12-digit grouped, ungrouped, masked, or 16-digit VID)",
        strength=0.92,
        corroborate_near=r"\b(?:aadhaa?r|adhaar|uidai|uid|vid|enrolment|identity)\b",
        requires_context_in_guard=True,
    ),
    _rx(
        "pan_number",
        "personal",
        r"\b[A-Z]{5}\d{4}[A-Z]\b|\b\d{2}([A-Z]{5}\d{4}[A-Z])[0-9A-Z]Z[0-9A-Z]\b",
        "Indian PAN identifier (standalone or embedded in 15-char GSTIN)",
        strength=0.95,
    ),
    _rx(
        "passport_number",
        "personal",
        r"\b[A-Za-z]{1,2}[1-9]\d\s?\d{4}\d\b",
        "Indian passport number (requires passport/travel context)",
        flags=I,
        strength=0.92,
        need_near=r"\b(?:passport|travel\s+document|visa|impound)\b",
    ),
    _rx(
        "voter_id",
        "personal",
        r"\b(?:[A-Z]{3}\d{7}|[A-Z]{2}/\d{2}/\d{3}/\d{6})\b",
        "Indian Voter ID / EPIC number (new & legacy formats; requires election/voter context)",
        strength=0.90,
        need_near=r"\b(?:voter|epic|election|electoral|identity\s+card)\b",
    ),
    _rx(
        "driving_licence",
        "personal",
        r"\b[A-Z]{2}[- ]?\d{2}[- ]?(?:19|20)\d{2}[- ]?\d{7}\b",
        "Indian driving licence number",
        strength=0.92,
        corroborate_near=r"\b(?:driving|licen[cs]e|DL|RTO|transport)\b",
    ),
    _rx(
        "phone_number",
        "personal",
        r"(?<![A-Za-z0-9])(?:"
        r"(?:\(?\+?91\)?[\s.-]?|0)?[6-9]\d{4}[\s.-]?\d{5}|"
        r"(?:\(?\+?91\)?[\s.-]?)?[6-9]\d{3}[\s.-]\d{3}[\s.-]\d{3}|"
        r"[6-9]\d[Xx*]{6}\d{2}|"
        r"[Xx*]{6}\d{4}"
        r")(?![A-Za-z0-9])",
        "Indian mobile number (10-digit, grouped 5-5 / 4-3-3, +91, or masked)",
        strength=0.88,
        corroborate_near=r"\b(?:mobile|mob\.?|phone|contact|call|cell|tel|whatsapp|sms|sim)\b",
        requires_context_in_guard=True,
    ),
    _rx(
        "landline_number",
        "personal",
        r"(?<![A-Za-z0-9])(?:\+?91[\s.-]?|\(?0\d{2,4}\)?[\s.-]?)\d{3,4}[\s.-]?\d{4}(?![A-Za-z0-9])",
        "Indian landline telephone number (requires phone/contact context)",
        strength=0.84,
        need_near=r"\b(?:phone|tel|telephone|landline|contact|fax|residence)\b",
    ),
    _rx(
        "email_address",
        "personal",
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        "Email address",
        strength=0.93,
    ),
    _rx(
        "pin_code",
        "personal",
        r"\b[1-8]\d{5}\b",
        "Indian 6-digit PIN code (requires postal/address context)",
        strength=0.82,
        need_near=r"\b(?:pin\s*(?:code)?|postal|p\.?o\.?|r/o|resident|residing|address|village|district|tehsil|taluka|post)\b",
    ),
    _rx(
        "dob_date",
        "personal",
        r"\b(?:date\s+of\s+birth|d\.?\s*o\.?\s*b\.?|born\s+on)\s*[:\-]?\s*"
        r"(?:\d{1,2}[-/.]\d{1,2}[-/.]\d{2,4}|\d{1,2}(?:st|nd|rd|th)?\s+[A-Za-z]+,?\s+\d{4})",
        "Date of birth with explicit date value",
        flags=I,
        strength=0.90,
    ),
    _rx(
        "residence_syntax",
        "personal",
        r"\b(?:r/o|resident\s+of|residing\s+at|resident\s+at|ordinarily\s+residing\s+at|"
        r"permanent\s+address|present\s+address|address\s+for\s+correspondence|native\s+of|"
        r"(?:h\.?\s*no\.?|house\s+no\.?|flat\s+no\.?|door\s+no\.?)\s*[A-Z0-9/\-]+)\b",
        "Address prefix / house-number marker (R/o, residing at, H.No.)",
        flags=I,
        strength=0.84,
    ),
    _rx(
        "relation_name",
        "personal",
        r"\b(?:s/o|d/o|w/o|c/o|m/o|f/o|son\s+of|daughter\s+of|wife\s+of|husband\s+of)\b",
        "Parentage / relation prefix marker (S/o, D/o, W/o, C/o)",
        flags=I,
        strength=0.84,
    ),

    # ---------------- B. Victim & Witness ----------------
    _rx(
        "minor_victim_age_syntax",
        "victim",
        r"\b(?:victim|prosecutrix|survivor)\s*,?\s*aged?\s+(?:about\s+|around\s+|nearly\s+)?\d{1,2}\s*(?:years?|yrs?)\b",
        "Victim/prosecutrix with explicit age",
        flags=I,
        strength=0.88,
    ),

    # ---------------- C. Medical ----------------
    _rx(
        "mlc_reference",
        "medical",
        r"\bML[CR]\s*(?:No\.?|#)?\s*[:\-]?\s*[A-Z0-9/\-]{2,20}\b",
        "Medico-legal case / report reference number",
        flags=I,
        strength=0.90,
    ),
    _rx(
        "patient_hospital_id",
        "medical",
        r"\b(?:UHID|MRD|IPD|OPD|BHT|Patient\s*ID)\s*(?:No\.?|#)?\s*[:\-]?\s*[A-Z0-9/\-]{4,20}\b",
        "Hospital / patient record identifier",
        flags=I,
        strength=0.90,
    ),

    # ---------------- D. Financial ----------------
    _rx(
        "ifsc_code",
        "financial",
        r"\b[A-Z]{4}0[A-Z0-9]{6}\b",
        "Indian Bank IFSC code",
        strength=0.95,
    ),
    _rx(
        "micr_code",
        "financial",
        r"\b\d{9}\b",
        "Indian Bank MICR code (requires MICR context)",
        strength=0.88,
        need_near=r"\b(?:MICR|cheque|clearing|bank)\b",
    ),
    _rx(
        "bank_account_number",
        "financial",
        r"\b(?:bank\s+account|savings\s+account|current\s+account|NRE\s+account|NRO\s+account|FD\s+account|account|a/c)\s*"
        r"(?:no\.?|number|bearing|#)?\s*[:\-]?\s*(?:[Xx*]{4,14}\d{3,6}|\d{9,18})\b",
        "Bank account number (explicit or masked)",
        flags=I,
        strength=0.94,
    ),
    _rx(
        "card_number",
        "financial",
        r"(?<!\d)(?:\d{4}[\s-]\d{4}[\s-]\d{4}[\s-]\d{4}|(?:\d{4}|[Xx*]{4})[\s-][Xx*]{4}[\s-][Xx*]{4}[\s-]\d{4})(?!\d)",
        "Payment card number (requires card/ATM/bank context)",
        strength=0.92,
        need_near=r"\b(?:credit|debit|atm|card|visa|mastercard|rupay|bank)\b",
    ),
    _rx(
        "upi_id",
        "financial",
        r"\b[A-Za-z0-9._\-]{2,}@(?:ok(?:icici|axis|hdfcbank|sbi)|ybl|paytm|ibl|axl|upi|apl|pingpay|fbl|icici|sbi|hdfcbank|axisbank|kotak|waicici|wahdfcbank)\b",
        "UPI Virtual Payment Address (VPA)",
        flags=I,
        strength=0.94,
    ),
    _rx(
        "transaction_ref",
        "financial",
        r"\b(?:UTR|RRN|IMPS|NEFT|RTGS)\s*(?:ref\.?|no\.?|number|id)?\s*[:\-]?\s*[A-Z0-9]{8,22}\b",
        "Bank transaction / UTR / RRN reference",
        flags=I,
        strength=0.90,
    ),

    # ---------------- E. Evidence & Investigation ----------------
    _rx(
        "exhibit_code",
        "evidence",
        r"\bEx(?:h|t)?\.?\s?[PDMC]W?[-\s]?\d+(?:/[A-Za-z0-9]+)?\b|\bM\.?O\.?[-\s]?\d+\b",
        "Formal exhibit / material object code (Ex. P-3, Ext. P-1/A, M.O. 2)",
        strength=0.90,
    ),
    _rx(
        "witness_code",
        "evidence",
        r"\b(?:P\.?\s?W\.?|D\.?\s?W\.?|C\.?\s?W\.?)[-\s]?\d+\b",
        "Prosecution / Defence / Court witness code (PW-3, P.W. 1)",
        strength=0.88,
    ),
    _rx(
        "forensic_ref_code",
        "evidence",
        r"\b(?:FSL|CFSL|RFSL|SFSL)\s*(?:No\.?|Report\s*No\.?|Case\s*No\.?)?\s*[:\-/]?\s*[A-Z0-9/\-]{3,20}\b",
        "Forensic laboratory report identifier",
        flags=I,
        strength=0.90,
    ),
    _rx(
        "device_identifier",
        "evidence",
        r"\b(?:IMEI|IMSI)\s*(?:No\.?|number)?\s*[:\-]?\s*\d{14,16}\b|"
        r"\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b|"
        r"\b(?:\d{1,3}\.){3}\d{1,3}\b",
        "Device / network identifier (IMEI/IMSI/MAC/IP with forensic context)",
        flags=I,
        strength=0.92,
        corroborate_near=r"\b(?:imei|imsi|mac|ip\s+address|server|login|seized|cyber|mobile|handset|router)\b",
        requires_context_in_guard=True,
    ),
    _rx(
        "statute_witness_statement",
        "evidence",
        r"\b(?:section|sec\.?|u/?s)\s*16[14]\s*(?:of\s+)?(?:the\s+)?(?:Cr\.?\s?P\.?\s?C|CRPC)|"
        r"\b(?:section|sec\.?|u/?s)\s*18[03]\s*(?:of\s+)?(?:the\s+)?BNSS\b|"
        r"\b(?:section|sec\.?|u/?s)\s*65-?B\s*(?:of\s+)?(?:the\s+)?(?:Indian\s+)?Evidence\s+Act|"
        r"\b(?:section|sec\.?|u/?s)\s*63\s*(?:of\s+)?(?:the\s+)?BSA\b",
        "Statute citation: recorded statement / electronic evidence certificate",
        flags=I,
        strength=0.86,
    ),

    # ---------------- F. Confidential Legal ----------------
    _rx(
        "statute_identity_protection",
        "confidential",
        r"\b(?:section|sec\.?|u/?s)\s*228[- ]?A\b|"
        r"\b(?:section|sec\.?|u/?s)\s*72\s*(?:of\s+)?(?:the\s+)?BNS\b|"
        r"\b(?:section|sec\.?|u/?s)\s*(?:23|33\s*\(\s*7\s*\))\s*(?:of\s+)?(?:the\s+)?POCSO|"
        r"\b(?:section|sec\.?|u/?s)\s*327\s*\(\s*[23]\s*\)|"
        r"\b(?:section|sec\.?|u/?s)\s*366\s*(?:of\s+)?(?:the\s+)?BNSS\b|"
        r"\b(?:section|sec\.?|u/?s)\s*74\s*(?:of\s+)?(?:the\s+)?(?:JJ\s+Act|Juvenile\s+Justice)",
        "Statute citation: judicial identity protection / in-camera mandate",
        flags=I,
        strength=0.95,
    ),
    _rx(
        "anonymized_label",
        "confidential",
        r"\b(?:Victim|Prosecutrix|Witness|Miss|Ms\.?)\s+['\"]?[A-Z]['\"]?\b",
        "Judicial anonymised pseudonym label (e.g. Victim 'X', Witness 'A')",
        strength=0.88,
        need_near=r"\b(?:identity|protected|anonymi[sz]ed|concealed|withheld|pseudonym|prosecutrix|victim|witness)\b",
    ),

    # ---------------- G. Sensitive Offences (IPC + BNS + Special Acts) ----------------
    _rx(
        "statute_sexual_offence",
        "sensitive_offence",
        r"\b(?:section|sec\.?|u/?s|s\.)\s*(?:376(?:[A-E]{1,2}|AB|DA|DB)?|354[A-D]?|509|377)\b|"
        r"\b376(?:[A-E]{1,2}|AB|DA|DB)?\s*(?:of\s+)?(?:the\s+)?(?:I\.?\s?P\.?\s?C)|"
        r"\b(?:section|sec\.?|u/?s|s\.)\s*(?:6[3-9]|7[01]|7[4-9])\s*(?:of\s+)?(?:the\s+)?BNS\b|"
        r"\b(?:section|sec\.?|u/?s|s\.)\s*(?:3|4|5|6|7|8|9|10|11|12)\s*(?:of\s+)?(?:the\s+)?POCSO\b",
        "Statute citation: sexual offence (IPC 376/354/509/377, BNS 63-71/74-79, POCSO)",
        flags=I,
        strength=0.94,
        precedent_sensitive=True,
    ),
    _rx(
        "statute_homicide",
        "sensitive_offence",
        r"\b(?:section|sec\.?|u/?s|s\.)\s*(?:302|304-?B|304|306)\b|"
        r"\b(?:302|304-?B)\s*(?:of\s+)?(?:the\s+)?(?:I\.?\s?P\.?\s?C)|"
        r"\b(?:section|sec\.?|u/?s|s\.)\s*(?:103|105|80|108)\s*(?:of\s+)?(?:the\s+)?BNS\b",
        "Statute citation: murder / culpable homicide / dowry death (IPC 302/304/304B/306, BNS 103/105/80/108)",
        flags=I,
        strength=0.92,
        precedent_sensitive=True,
    ),
    _rx(
        "statute_acid_attack",
        "sensitive_offence",
        r"\b(?:section|sec\.?|u/?s|s\.)\s*326-?[AB]\b|\b(?:section|sec\.?|u/?s|s\.)\s*124\s*(?:of\s+)?(?:the\s+)?BNS\b",
        "Statute citation: acid attack (IPC 326A/326B, BNS 124)",
        flags=I,
        strength=0.94,
        precedent_sensitive=True,
    ),
    _rx(
        "statute_trafficking",
        "sensitive_offence",
        r"\b(?:section|sec\.?|u/?s|s\.)\s*(?:370[A]?|372|373)\s*(?:of\s+)?(?:the\s+)?(?:I\.?\s?P\.?\s?C)|"
        r"\b(?:section|sec\.?|u/?s|s\.)\s*(?:143|144)\s*(?:of\s+)?(?:the\s+)?BNS\b",
        "Statute citation: human trafficking (IPC 370/370A/372/373, BNS 143/144)",
        flags=I,
        strength=0.92,
        precedent_sensitive=True,
    ),
]

REGEX_ONLY_RULE_IDS = frozenset(r.id for r in REGEX_SYNTAX_RULES)
