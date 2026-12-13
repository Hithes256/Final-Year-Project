"""Deterministic validation & human-review gate (fail-closed under PQC protection).

Human approval is REQUIRED (never silently bypassed) whenever ANY of these hold:
  * sensitive information is detected in any category (sensitivity_score > 0 or category_score > 0);
  * the document text is only partly readable (poor pages) or relied heavily on OCR;
  * the document is non-legal (Resume/CV, Medical Report, Financial Document, general text)
    or a non-judgment legal document (OTHER_LEGAL_DOCUMENT);
  * the case type is UNCERTAIN (or criminal vs civil signals are tied);
  * nearly all key metadata (court, case_number, date, petitioner) is missing;
  * a sensitive category relies solely on weak/low-strength rules (< MIN_RULE_STRENGTH_THRESHOLD);
  * the Ambiguity Guard detects unconfirmed paraphrase cues or uncorroborated identifier patterns.

Reasons NEVER contain quoted document text, so they are safe for logs and audits.
"""
from __future__ import annotations

import config


def validate_analysis(
    text: str,
    keyword_legal: dict,
    keyword_case_type: dict,
    keyword_doc_type: dict,
    quality: dict | None = None,
    sensitivity: dict | None = None,
    keyword_metadata: dict | None = None,
) -> dict:
    reasons, conflicts, notes = [], [], []
    uncertain_items: list[str] = []

    # ---- text readability ---------------------------------------------------------------
    if quality:
        if quality.get("partial"):
            msg = (
                f"Poor text quality on page(s) {quality['poor_pages']}: content there was not "
                f"reliably read, so sensitive details on those pages could be missed."
            )
            reasons.append(msg)
            uncertain_items.append(msg)
        if quality.get("blank_pages"):
            notes.append(f"Blank page(s): {quality['blank_pages']}")
        if quality.get("ocr_pages"):
            ocr_note = f"OCR used on page(s) {quality['ocr_pages']} — verify scanned text accuracy."
            notes.append(ocr_note)
            uncertain_items.append(ocr_note)

    # ---- document-type & legal validation -----------------------------------------------
    doc_cat = keyword_legal.get("document_category")
    is_legal = bool(keyword_legal.get("is_legal_document"))
    if doc_cat == "NON_LEGAL_DOCUMENT":
        sub = keyword_legal.get("non_legal_subtype") or "General Document"
        msg = f"Document classified as non-legal ({sub}); cannot assume criminal judgment."
        reasons.append(msg)
        uncertain_items.append(msg)
    elif doc_cat == "OTHER_LEGAL_DOCUMENT":
        msg = "Document classified as other legal document (non-judgment); human review required."
        reasons.append(msg)
        uncertain_items.append(msg)
    elif not is_legal:
        msg = "The document does not appear to be a valid court judgment."
        reasons.append(msg)
        uncertain_items.append(msg)

    # ---- criminal vs non-criminal classification ----------------------------------------
    kw_case = keyword_case_type.get("case_type", "UNCERTAIN")
    crim_hits = keyword_case_type.get("criminal_keywords_found", [])
    civil_hits = keyword_case_type.get("non_criminal_keywords_found", [])
    if is_legal and kw_case == "UNCERTAIN":
        if crim_hits and civil_hits:
            msg = (
                f"Mixed criminal ({len(crim_hits)}) and civil ({len(civil_hits)}) legal markers; "
                f"case type is UNCERTAIN."
            )
            conflicts.append(msg)
            uncertain_items.append(msg)
        else:
            msg = "Deterministic rules could not determine criminal/non-criminal status (UNCERTAIN)."
            reasons.append(msg)
            uncertain_items.append(msg)

    # ---- sensitive-information detection gate & rule strength ---------------------------
    if sensitivity:
        breakdown = sensitivity.get("breakdown", {})
        detected_cats = [c for c, b in breakdown.items() if b.get("category_score", 0) > 0]
        if detected_cats or sensitivity.get("sensitivity_score", 0) > 0:
            reasons.append(
                f"Sensitive information detected in {len(detected_cats)} category(ies) "
                f"({', '.join(detected_cats)}); assigned {sensitivity.get('sensitivity_level', 'UNKNOWN')} "
                f"({sensitivity.get('sensitivity_score', 0)}/100) — human approval required before final release."
            )

        suppressed_total = 0
        for cat, b in breakdown.items():
            suppressed_total += b.get("suppressed_count", 0)
            if b.get("category_score", 0) > 0 and 0 < b.get("rule_strength", 1.0) < config.MIN_RULE_STRENGTH_THRESHOLD:
                msg = (
                    f"Category '{cat}' triggered only by low-strength signal ({b['rule_strength']:.2f}); "
                    f"human verification required."
                )
                reasons.append(msg)
                uncertain_items.append(msg)
        if suppressed_total:
            sup_note = f"Ambiguity Guard suppressed {suppressed_total} ambiguous/negated/precedent candidate(s)."
            notes.append(sup_note)
            uncertain_items.append(sup_note)

    # ---- metadata completeness ----------------------------------------------------------
    meta = keyword_metadata or {}
    key_fields = ["court", "case_number", "date", "petitioner"]
    missing = [f for f in key_fields if not meta.get(f)]
    if is_legal and len(missing) >= 3:
        msg = f"Nearly all key metadata is missing ({', '.join(missing)})."
        reasons.append(msg)
        uncertain_items.append(msg)
    elif missing:
        miss_note = f"Missing metadata: {', '.join(missing)}"
        notes.append(miss_note)
        uncertain_items.append(miss_note)

    review_required = bool(reasons or conflicts)
    return {
        "review_required": review_required,
        "reasons": reasons,
        "conflicts": conflicts,
        "notes": notes,
        "uncertain_items": uncertain_items,
        "missing_fields": missing,
        "status_recommendation": "PENDING_REVIEW" if review_required else "ACTIVE",
    }
