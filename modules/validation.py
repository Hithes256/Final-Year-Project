"""Deterministic selective validation & human-review gate (fail-closed under PQC custody).

Selective Human Approval Policy:
  * Clearly identified legal documents (VALID_LEGAL_JUDGMENT with reliable case classification,
    sufficient legal & case confidence, usable text, adequate metadata, and strong rule support)
    proceed AUTOMATICALLY with sensitivity-based encryption (STANDARD or PQC).
  * Clearly identified NON-LEGAL documents (e.g. IEEE/research papers, resumes, lab reports,
    tax invoices, ordinary manuals/PDFs with no judicial structure) are marked as `NON_LEGAL` and
    sent for human approval ONLY when `config.REQUIRE_HUMAN_REVIEW_FOR_NON_LEGAL` is True
    (unless conflicting legal indicators make them genuinely doubtful).
  * Genuinely doubtful, low-confidence, conflicting, non-judgment legal instruments
    (OTHER_LEGAL_DOCUMENT like FIRs, Charge Sheets, Legal Notices), partially unreadable documents,
    missing-metadata judgments, weak rules, or unresolved Ambiguity Guard cues are escalated to
    the Human Review Queue under PQC temporary custody (never inserted into SQL before approval).
"""
from __future__ import annotations

import config

NON_CRIMINAL_OR_NON_LEGAL_NOTICE = (
    "This document could not be verified as a criminal legal document. "
    "It has been sent for human approval."
)
DOUBTFUL_DOCUMENT_NOTICE = (
    "This document has doubtful, conflicting, or incomplete classification signals and has been sent for human approval."
)
NON_LEGAL_BLOCKED_NOTICE = (
    "This document was classified as NON-LEGAL and was blocked from the legal document registry."
)


def validate_analysis(
    text: str,
    keyword_legal: dict,
    keyword_case_type: dict,
    keyword_doc_type: dict,
    quality: dict | None = None,
    sensitivity: dict | None = None,
    keyword_metadata: dict | None = None,
) -> dict:
    reasons: list[str] = []
    conflicts: list[str] = []
    notes: list[str] = []
    uncertain_items: list[str] = []
    what_missing: list[str] = []
    what_needs_verification: list[str] = []

    # ---- legal & criminal/civil/other classification signals ------------------------------
    doc_cat = keyword_legal.get("document_category")
    is_legal = bool(keyword_legal.get("is_legal_document"))
    legal_conf = int(keyword_legal.get("legal_confidence", 0))
    doc_type = keyword_doc_type.get("document_type", "Unknown")
    doc_subtype = keyword_doc_type.get("document_subtype") or keyword_legal.get("other_legal_subtype") or doc_type

    kw_case = keyword_case_type.get("case_type", "UNCERTAIN")
    case_cat = keyword_case_type.get("case_category", kw_case)
    case_conf = int(keyword_case_type.get("case_confidence", 0 if kw_case == "UNCERTAIN" else 70))
    case_conflict = bool(keyword_case_type.get("case_conflict", False))
    matched_markers = keyword_legal.get("matched_markers") or []

    # ---- 1. Clearly non-legal vs doubtful non-legal -------------------------------------
    if doc_cat == "NON_LEGAL_DOCUMENT":
        sub = keyword_legal.get("non_legal_subtype") or "General Document"
        what_identified = f"Non-legal document ({sub}, legal confidence {legal_conf}%)."
        # Doubtful only if genuine judicial/legal confusion exists inside what otherwise looks non-legal
        mixed_legal_doubt = (legal_conf >= 20 or len(matched_markers) >= 2) and sub == "General Document"
        if mixed_legal_doubt or config.REQUIRE_HUMAN_REVIEW_FOR_NON_LEGAL:
            msg = (
                f"The file appears to be a non-legal document ({sub}; legal confidence {legal_conf}%) "
                "and requires human approval under the configured policy."
                if config.REQUIRE_HUMAN_REVIEW_FOR_NON_LEGAL and not mixed_legal_doubt
                else f"The document has mixed or unclear legal vs non-legal signals ({sub}, confidence {legal_conf}%)."
            )
            reasons.append(msg)
            uncertain_items.append(msg)
            what_missing.append("Court header, formal case docket, and judicial pronouncement structure.")
            what_needs_verification.append("Confirm whether this non-legal file was uploaded intentionally and choose Approve or Reject.")
            return {
                "review_required": True,
                "non_legal_blocked": False,
                "non_criminal_or_non_legal": True,
                "notice_message": NON_CRIMINAL_OR_NON_LEGAL_NOTICE,
                "what_identified": what_identified,
                "what_missing": what_missing,
                "what_needs_verification": what_needs_verification,
                "reasons": reasons,
                "conflicts": conflicts,
                "notes": notes,
                "uncertain_items": uncertain_items,
                "missing_fields": ["court", "case_number", "date", "petitioner"],
                "status_recommendation": "PENDING_REVIEW",
            }

        # Policy does NOT require queuing clearly identified non-legal documents
        notes.append(f"Classified as NON-LEGAL ({sub}); legal confidence {legal_conf}% — not treated as a legal judgment.")
        return {
            "review_required": False,
            "non_legal_blocked": True,
            "non_criminal_or_non_legal": True,
            "notice_message": NON_LEGAL_BLOCKED_NOTICE,
            "what_identified": what_identified,
            "what_missing": ["Court header, legal case structure, and judicial disposition."],
            "what_needs_verification": [],
            "reasons": [f"Non-legal document ({sub}) excluded from judgment registry."],
            "conflicts": [],
            "notes": notes,
            "uncertain_items": [],
            "missing_fields": ["court", "case_number", "date", "petitioner"],
            "status_recommendation": "NON_LEGAL",
        }

    # ---- 2. Text readability & OCR quality ----------------------------------------------
    if quality:
        if quality.get("partial"):
            msg = (
                f"Some pages ({quality['poor_pages']}) had poor text quality, so sensitive details "
                "on those pages could not be read reliably."
            )
            reasons.append(msg)
            uncertain_items.append(msg)
            what_needs_verification.append("Manually inspect the low-quality/unreadable page(s).")
        if quality.get("blank_pages"):
            notes.append(f"Blank page(s): {quality['blank_pages']}")
        if quality.get("ocr_pages"):
            qscore = quality.get("quality_score", 100)
            if config.REQUIRE_HUMAN_REVIEW_FOR_CLEAN_OCR or qscore < 65:
                ocr_msg = (
                    f"Page(s) {quality['ocr_pages']} relied on OCR (quality score {qscore}/100) "
                    "— verify scanned text before final acceptance."
                )
                reasons.append(ocr_msg)
                uncertain_items.append(ocr_msg)
            else:
                notes.append(f"Page(s) {quality['ocr_pages']} processed cleanly via OCR (quality {qscore}/100).")

    # ---- 3. Non-judgment legal instruments vs Valid legal judgments ---------------------
    is_non_criminal_legal = is_legal and (kw_case != "CRIMINAL")
    if doc_cat == "OTHER_LEGAL_DOCUMENT" or not is_legal:
        what_identified = f"Non-judgment legal document ({doc_subtype}, legal confidence {legal_conf}%)."
        msg = (
            f"The file appears to be a legal instrument ({doc_subtype}) rather than a formal court judgment."
        )
        reasons.append(msg)
        uncertain_items.append(msg)
        what_missing.append("Formal court judgment header and judicial order/disposition.")
        what_needs_verification.append("Verify whether this non-judgment legal document should be admitted into the registry.")
    else:
        what_identified = f"Verified court document ({doc_type}, case category {case_cat}, legal confidence {legal_conf}%)."
        if legal_conf < config.MIN_LEGAL_CONFIDENCE_AUTO:
            msg = (
                f"Legal document verification confidence is low ({legal_conf}% < {config.MIN_LEGAL_CONFIDENCE_AUTO}% threshold)."
            )
            reasons.append(msg)
            uncertain_items.append(msg)
            what_needs_verification.append("Confirm whether this document is a valid Indian court judgment or order.")

    # ---- 4. Case classification reliability (CRIMINAL / CIVIL / OTHER / UNCERTAIN) ------
    if case_conflict:
        msg = "Conflicting criminal and civil case indicators make automated case classification unreliable."
        conflicts.append(msg)
        uncertain_items.append(msg)
        what_needs_verification.append("Confirm whether the primary proceeding is CRIMINAL, CIVIL, or OTHER.")
    elif kw_case == "UNCERTAIN":
        msg = "Insufficient supporting signals to classify the case reliably as CRIMINAL, CIVIL, or OTHER."
        reasons.append(msg)
        uncertain_items.append(msg)
        what_missing.append("Multiple consistent criminal, civil, or writ/tribunal indicators.")
        what_needs_verification.append("Confirm the exact case category before final indexing.")
    elif case_conf < config.MIN_CASE_CONFIDENCE_AUTO:
        msg = f"Case classification ({case_cat}) has low confidence ({case_conf}% < {config.MIN_CASE_CONFIDENCE_AUTO}%)."
        reasons.append(msg)
        uncertain_items.append(msg)
        what_needs_verification.append("Verify the automated case classification.")
    elif is_non_criminal_legal and config.REQUIRE_HUMAN_REVIEW_FOR_NON_CRIMINAL:
        msg = f"Non-criminal legal document ({case_cat}) requires human approval under the configured policy."
        reasons.append(msg)
        uncertain_items.append(msg)
        what_needs_verification.append("Confirm storage for non-criminal court document.")

    # ---- 5. Sensitivity rule strength & optional sensitivity-review policy --------------
    if sensitivity:
        breakdown = sensitivity.get("breakdown", {})
        detected_cats = [c for c, b in breakdown.items() if b.get("category_score", 0) > 0]
        if config.REQUIRE_HUMAN_REVIEW_FOR_SENSITIVE and (detected_cats or sensitivity.get("sensitivity_score", 0) > 0):
            reasons.append(
                f"Sensitive content detected in {len(detected_cats)} category(ies) "
                f"({', '.join(detected_cats)}) — policy requires reviewer confirmation."
            )
            what_needs_verification.append("Verify highlighted sensitive findings and confirm protection level.")

        suppressed_total = 0
        for cat, b in breakdown.items():
            suppressed_total += b.get("suppressed_count", 0)
            if b.get("category_score", 0) > 0 and 0 < b.get("rule_strength", 1.0) < config.MIN_RULE_STRENGTH_THRESHOLD:
                msg = (
                    f"Sensitive item in '{cat}' had weak surrounding context (strength {b['rule_strength']:.2f}); "
                    "verify whether it is genuine."
                )
                reasons.append(msg)
                uncertain_items.append(msg)
        if suppressed_total:
            notes.append(
                f"The Ambiguity Guard suppressed {suppressed_total} weak or ordinary-context match(es) "
                "(e.g. negated phrases or cited precedents)."
            )

    # ---- 6. Key metadata completeness ---------------------------------------------------
    meta = keyword_metadata or {}
    key_fields = ["court", "case_number", "date", "petitioner"]
    missing = [f for f in key_fields if not meta.get(f)]
    if missing:
        what_missing.append(f"Missing case fields: {', '.join(missing)}.")
    if (is_legal or doc_cat == "OTHER_LEGAL_DOCUMENT") and len(missing) >= 3:
        msg = f"Most key case details could not be extracted ({', '.join(missing)})."
        reasons.append(msg)
        uncertain_items.append(msg)
        what_needs_verification.append("Inspect missing court/case/party details.")
    elif missing:
        notes.append(f"Missing metadata: {', '.join(missing)}")

    review_required = bool(reasons or conflicts)
    notice = None
    if review_required:
        notice = (
            NON_CRIMINAL_OR_NON_LEGAL_NOTICE
            if (not is_legal or kw_case == "UNCERTAIN")
            else DOUBTFUL_DOCUMENT_NOTICE
        )

    return {
        "review_required": review_required,
        "non_legal_blocked": False,
        "non_criminal_or_non_legal": not (is_legal and kw_case == "CRIMINAL"),
        "notice_message": notice,
        "what_identified": what_identified,
        "what_missing": what_missing,
        "what_needs_verification": what_needs_verification,
        "reasons": reasons,
        "conflicts": conflicts,
        "notes": notes,
        "uncertain_items": uncertain_items,
        "missing_fields": missing,
        "status_recommendation": "PENDING_REVIEW" if review_required else "ACTIVE",
    }
