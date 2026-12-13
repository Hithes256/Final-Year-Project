"""Centralised offline pipeline — the ONE place where document analysis, routing, protection,
registry and review logic live.

    analyze_pdf()      PDF -> page-wise extraction/OCR -> text quality -> document validation ->
                       offline detection engine (Regex + Keywords + Context + Ambiguity Guard) ->
                       explainable sensitivity scoring -> deterministic validation
    store_analysis()   routing -> seal (AES-GCM [+ ML-KEM-768/HKDF + ML-DSA-65]) -> encrypted registry row
    process_pdf()      analyze + store
    decrypt_document() verify-then-decrypt + audit
    review_document()  human decision on a held document
    certificate_for()  privacy-preserving PDF certificate

Review policy: a document that needs human review (or fails extraction/quality) is stored FAIL-CLOSED
under full PQC protection with status PENDING_REVIEW; it is not released to normal access until a
reviewer approves it.
"""
from __future__ import annotations

import json
import shutil
import time
from datetime import datetime, timezone

import config
from database import database as db
from modules import detection_modes as dm
from modules import metadata_vault as vault
from modules.certificate import build_certificate_data, generate_certificate
from modules.detection.engine import run_detection
from modules.document_intelligence import (
    classify_case_type,
    classify_document_type,
    extract_metadata,
    verify_legal_document,
)
from modules.pdf_extractor import PDFProcessingError, extract_pages, join_pages
from modules.secure_storage import SecurityError, open_document, seal_document
from modules.sensitivity_engine import compute_sensitivity, redact_breakdown
from modules.text_quality import summarize_document_quality
from modules.timing import StageTimer
from modules.validation import validate_analysis


def _extraction_summary(pages) -> str:
    counts: dict[str, int] = {}
    for p in pages:
        counts[p.method] = counts.get(p.method, 0) + 1
    return ", ".join(f"{k}:{v}" for k, v in sorted(counts.items()))


def analyze_pdf(pdf_bytes: bytes, ocr_fn=None, progress=None, mode: str | None = None) -> dict:
    """Analyze a PDF completely offline using deterministic regex/keyword/context rules.

    `mode`: "rules" (default: Regex + Domain Keywords + Context + Ambiguity Guard)
            or "regex" (pure syntax patterns only).
    """
    timer = StageTimer()
    chosen_mode = dm.resolve_mode(mode)
    out = {"ok": False, "analysis_mode": chosen_mode}
    if progress:
        progress(0, 4)

    try:
        with timer.stage("extraction_ocr_ms"):
            pages = extract_pages(pdf_bytes, ocr=True, ocr_fn=ocr_fn)
    except PDFProcessingError as e:
        out.update(
            reason="unreadable_pdf",
            error=str(e),
            pages=[],
            display={"document_category": "UNREADABLE_DOCUMENT"},
            timings_ms=timer.as_dict(),
        )
        return out
    if progress:
        progress(1, 4)

    with timer.stage("quality_ms"):
        quality = summarize_document_quality(pages)
    text = join_pages(pages)
    out.update(
        pages=pages,
        text=text,
        quality=quality,
        page_count=len(pages),
        extraction_summary=_extraction_summary(pages),
    )
    if not quality["is_usable"]:
        out.update(
            reason="text_quality_failed",
            error="; ".join(quality["reasons"]) or "unusable text",
            display={"document_category": "UNREADABLE_DOCUMENT"},
            timings_ms=timer.as_dict(),
        )
        return out
    if progress:
        progress(2, 4)

    with timer.stage("rule_intelligence_ms"):
        legal_check = verify_legal_document(text)
        case_kw = classify_case_type(text)
        doctype_kw = classify_document_type(text)
        metadata_kw = extract_metadata(text)

    with timer.stage("scoring_ms"):
        detection_report = run_detection(pages, mode=chosen_mode)
        sens = compute_sensitivity(pages, detection_report=detection_report, mode=chosen_mode)
    if progress:
        progress(3, 4)

    with timer.stage("validation_ms"):
        validation = validate_analysis(
            text,
            legal_check,
            case_kw,
            doctype_kw,
            quality=quality,
            sensitivity=sens,
            keyword_metadata=metadata_kw,
        )
        validation = dm.apply_ambiguity_guard(validation, pages, sens)
    if progress:
        progress(4, 4)

    display = {
        "is_legal": legal_check["is_legal_document"],
        "legal_conf": legal_check["legal_confidence"],
        "document_category": legal_check.get("document_category", "VALID_LEGAL_JUDGMENT" if legal_check["is_legal_document"] else "NON_LEGAL_DOCUMENT"),
        "non_legal_subtype": legal_check.get("non_legal_subtype"),
        "doc_type": doctype_kw["document_type"],
        "case_type": case_kw["case_type"],
        "metadata": metadata_kw,
    }

    level = sens["sensitivity_level"]
    computed = "PQC" if level in config.PQC_REQUIRED_LEVELS else "STANDARD"
    held = validation["review_required"]
    out.update(
        ok=True,
        legal_check=legal_check,
        case_type_kw=case_kw,
        doc_type_kw=doctype_kw,
        metadata_kw=metadata_kw,
        detection_report=detection_report,
        display=display,
        sensitivity=sens,
        validation=validation,
        computed_protection=computed,
        protection_level=config.HOLD_PROTECTION_LEVEL if held else computed,
        status="PENDING_REVIEW" if held else "ACTIVE",
        timings_ms=timer.as_dict(),
    )
    return out


# ============================================================================ storage
def _public_flags(analysis: dict) -> list:
    if analysis["ok"]:
        v = analysis["validation"]
        return v["reasons"] + v["conflicts"]
    return [analysis.get("error") or analysis.get("reason", "analysis failed")]


def store_analysis(analysis: dict, pdf_bytes: bytes, ks, allow_duplicate: bool = False,
                   filename: str | None = None) -> dict:
    """Seal the PDF and write the encrypted registry row. Raises db.DuplicateDocumentError."""
    timer = StageTimer()
    chmac = vault.content_hmac(pdf_bytes, ks.metadata_key)
    dup = db.find_by_content_hmac(chmac)
    if dup and not allow_duplicate:
        raise db.DuplicateDocumentError(dup["doc_id"])

    ok = analysis["ok"]
    sens = analysis.get("sensitivity")
    level = sens["sensitivity_level"] if sens else "UNKNOWN"
    score = sens["sensitivity_score"] if sens else 0
    protection = analysis["protection_level"] if ok else config.HOLD_PROTECTION_LEVEL
    status = analysis["status"] if ok else "PENDING_REVIEW"

    seal = seal_document(pdf_bytes, ks, protection, level, score)
    doc_id = seal["doc_id"]
    try:
        d = analysis.get("display") or {}
        with timer.stage("metadata_encrypt_ms"):
            blob = vault.seal_blob(
                {
                    "document_name": filename,
                    "metadata": d.get("metadata") or {},
                    "document_category": d.get("document_category"),
                    "non_legal_subtype": d.get("non_legal_subtype"),
                    "recommended_protection": analysis.get("computed_protection") or config.HOLD_PROTECTION_LEVEL,
                    "breakdown": sens["breakdown"] if sens else {},
                    "policy_floor_level": sens.get("policy_floor_level") if sens else None,
                    "policy_reason": sens.get("policy_reason") if sens else None,
                    "validation": analysis.get("validation")
                    or {"reasons": _public_flags(analysis), "conflicts": [], "notes": [], "uncertain_items": []},
                    "quality": {k: v for k, v in (analysis.get("quality") or {}).items() if k != "reasons"},
                    "analysis_error": None if ok else analysis.get("error"),
                    "analysis_mode": analysis.get("analysis_mode"),
                },
                ks.metadata_key,
                doc_id,
            )
        timings = {
            **{k: v for k, v in analysis.get("timings_ms", {}).items() if k != "total_ms"},
            **seal["timings_ms"],
            **timer.stages_ms,
        }
        timings = {k: round(v, 2) for k, v in timings.items()}
        t0 = time.perf_counter()
        db.insert_document(
            {
                "doc_id": doc_id,
                "status": status,
                "document_type": d.get("doc_type"),
                "case_type": d.get("case_type"),
                "is_legal_document": int(bool(d.get("is_legal"))) if ok else None,
                "legal_confidence": d.get("legal_conf"),
                "sensitivity_score": score if sens else None,
                "sensitivity_level": level if sens else None,
                "protection_level": protection,
                "review_required": int(status == "PENDING_REVIEW"),
                "page_count": analysis.get("page_count"),
                "extraction_summary": analysis.get("extraction_summary"),
                "llm_used": 0,  # Preserved schema column; always 0 (LLM-free offline engine)
                "timings_json": json.dumps(timings),
                "plaintext_bytes": seal["sizes"]["plaintext"],
                "stored_bytes": seal["sizes"]["stored_total"],
                "content_hmac": None if dup else chmac,
                "kem_key_id": seal["kem_key_id"],
                "sig_key_id": seal["sig_key_id"],
                "manifest_sha256": seal["manifest_sha256"],
                "ciphertext_sha256": seal["ciphertext_sha256"],
                "software_version": config.SOFTWARE_VERSION,
                "sensitive_blob": blob,
                "created_at": seal["created_at"],
                "updated_at": seal["created_at"],
            }
        )
        db.add_audit(
            doc_id,
            "HELD_FOR_REVIEW" if status == "PENDING_REVIEW" else "PROCESSED",
            vault.seal_blob(
                {"flags": _public_flags(analysis), "protection": protection, "level": level},
                ks.metadata_key,
                doc_id,
                "audit",
            ),
        )
        timings["registry_ms"] = round((time.perf_counter() - t0) * 1000, 2)
        timings["total_ms"] = round(sum(v for k, v in timings.items() if k != "total_ms"), 2)
        db.update_timings(doc_id, json.dumps(timings))
    except BaseException:
        shutil.rmtree(seal["folder"], ignore_errors=True)
        raise
    return {
        "doc_id": doc_id,
        "status": status,
        "protection_level": protection,
        "seal": seal,
        "timings_ms": timings,
        "flags": _public_flags(analysis),
    }


def process_pdf(pdf_bytes: bytes, ks, allow_duplicate: bool = False, filename: str | None = None, **kw) -> dict:
    analysis = analyze_pdf(pdf_bytes, **kw)
    stored = store_analysis(analysis, pdf_bytes, ks, allow_duplicate=allow_duplicate, filename=filename)
    return {"analysis": analysis, "stored": stored}


# ============================================================================ retrieval
def get_record(doc_id: str, ks) -> dict:
    """Registry row with its encrypted section decrypted (key required)."""
    row = db.get_document(doc_id)
    if row is None:
        raise KeyError(doc_id)
    row["sensitive"] = vault.open_blob(row["sensitive_blob"], ks.metadata_key, doc_id)
    return row


def decrypt_document(doc_id: str, ks, purpose: str = "access") -> tuple:
    """Verify-then-decrypt with auditing. purpose='review' may open PENDING_REVIEW documents."""
    row = db.get_document(doc_id)
    if row is None:
        raise KeyError(doc_id)
    if row["status"] == "PENDING_REVIEW" and purpose != "review":
        raise PermissionError("Document is held for human review — resolve it in the Review Queue first.")
    if row["status"] == "REJECTED" and purpose != "review":
        raise PermissionError("Document was rejected at review and is not released.")
    try:
        plaintext, report = open_document(doc_id, ks, expected_protection=row["protection_level"])
    except SecurityError as e:
        db.add_audit(
            doc_id,
            "DECRYPT_FAILED_INTEGRITY",
            vault.seal_blob({"error": str(e)}, ks.metadata_key, doc_id, "audit"),
        )
        raise
    db.add_audit(doc_id, "DECRYPT_OK", vault.seal_blob({"purpose": purpose}, ks.metadata_key, doc_id, "audit"))
    return plaintext, report


def review_document(
    doc_id: str,
    ks,
    decision: str,
    reviewer: str,
    notes: str = "",
    final_case_type: str | None = None,
    final_level: str | None = None,
    reeval_mode: str | None = None,
) -> dict:
    """Record a human reviewer decision: APPROVE, REJECT, or RE_EVALUATE."""
    if decision not in ("APPROVE", "REJECT", "RE_EVALUATE"):
        raise ValueError("decision must be APPROVE, REJECT, or RE_EVALUATE")
    if not reviewer or not reviewer.strip():
        raise ValueError("reviewer name is required")
    rec = get_record(doc_id, ks)
    if rec["status"] != "PENDING_REVIEW":
        raise ValueError(f"document is not pending review (status={rec['status']})")
    blob = rec["sensitive"]
    now_iso = datetime.now(timezone.utc).isoformat()

    if decision == "RE_EVALUATE":
        db.add_audit(
            doc_id,
            "REVIEW_RE_EVALUATION_REQUESTED",
            vault.seal_blob(
                {"reviewer": reviewer.strip(), "notes": notes, "mode": reeval_mode or "rules"},
                ks.metadata_key,
                doc_id,
                "audit",
            ),
        )
        plaintext, _ = open_document(doc_id, ks, expected_protection=rec["protection_level"])
        refreshed = analyze_pdf(plaintext, mode=reeval_mode)
        ok = refreshed["ok"]
        sens = refreshed.get("sensitivity")
        d = refreshed.get("display") or {}
        history = list(blob.get("re_evaluations") or [])
        history.append({"requested_by": reviewer.strip(), "notes": notes, "mode": reeval_mode or "rules", "at": now_iso})
        new_blob = {
            "document_name": blob.get("document_name"),
            "metadata": d.get("metadata") or {},
            "document_category": d.get("document_category"),
            "non_legal_subtype": d.get("non_legal_subtype"),
            "recommended_protection": refreshed.get("computed_protection") or config.HOLD_PROTECTION_LEVEL,
            "breakdown": sens["breakdown"] if sens else {},
            "policy_floor_level": sens.get("policy_floor_level") if sens else None,
            "policy_reason": sens.get("policy_reason") if sens else None,
            "validation": refreshed.get("validation")
            or {"reasons": _public_flags(refreshed), "conflicts": [], "notes": [], "uncertain_items": []},
            "quality": {k: v for k, v in (refreshed.get("quality") or {}).items() if k != "reasons"},
            "analysis_error": None if ok else refreshed.get("error"),
            "analysis_mode": refreshed.get("analysis_mode"),
            "re_evaluations": history,
            "review": {
                "decision": "RE_EVALUATE",
                "reviewer": reviewer.strip(),
                "notes": notes,
                "at": now_iso,
            },
        }
        level = sens["sensitivity_level"] if sens else "UNKNOWN"
        score = sens["sensitivity_score"] if sens else 0
        db.update_reevaluation(
            doc_id,
            d.get("doc_type"),
            d.get("case_type"),
            int(bool(d.get("is_legal"))) if ok else None,
            d.get("legal_conf"),
            score if sens else None,
            level if sens else None,
            config.HOLD_PROTECTION_LEVEL,
            1,
            "RE_EVALUATE",
            json.dumps(refreshed.get("timings_ms") or {}),
            vault.seal_blob(new_blob, ks.metadata_key, doc_id),
        )
        db.add_audit(
            doc_id,
            "RE_EVALUATION_COMPLETED",
            vault.seal_blob(
                {"flags": _public_flags(refreshed), "level": level, "score": score},
                ks.metadata_key,
                doc_id,
                "audit",
            ),
        )
        return {"status": "PENDING_REVIEW", "decision": "RE_EVALUATE", "analysis": refreshed}

    blob["review"] = {
        "decision": decision,
        "reviewer": reviewer.strip(),
        "notes": notes,
        "final_case_type": final_case_type,
        "final_level": final_level,
        "at": now_iso,
    }
    status = "APPROVED" if decision == "APPROVE" else "REJECTED"
    db.update_review(
        doc_id,
        status,
        decision,
        final_case_type,
        final_level,
        vault.seal_blob(blob, ks.metadata_key, doc_id),
    )
    db.add_audit(
        doc_id,
        f"REVIEW_{decision}D" if decision == "REJECT" else "REVIEW_APPROVED",
        vault.seal_blob(
            {
                "reviewer": reviewer.strip(),
                "notes": notes,
                "final_level": final_level,
                "final_case_type": final_case_type,
            },
            ks.metadata_key,
            doc_id,
            "audit",
        ),
    )
    return {"status": status, "decision": decision}


def certificate_for(doc_id: str, ks) -> bytes:
    rec = get_record(doc_id, ks)
    if rec["status"] in ("PENDING_REVIEW", "REJECTED"):
        raise PermissionError(
            f"Certificate generation blocked (status={rec['status']}): authorized human approval is required first."
        )
    flags = len(rec["sensitive"].get("validation", {}).get("reasons", [])) + len(
        rec["sensitive"].get("validation", {}).get("conflicts", [])
    )
    cert = build_certificate_data(
        rec,
        redact_breakdown(rec["sensitive"].get("breakdown", {})) if rec["sensitive"].get("breakdown") else {},
        flags,
    )
    return generate_certificate(cert)


# ============================================================================ legacy registry migration
def migrate_legacy_registry(ks) -> int:
    """Move rows from the v1 PLAINTEXT registry into the encrypted v2 registry. Returns row count."""
    n = 0
    for r in db.list_legacy_rows():
        doc_id = r["doc_id"]
        try:
            breakdown = json.loads(r.get("sensitivity_breakdown") or "{}")
        except ValueError:
            breakdown = {}
        meta = {
            k: r.get(k)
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
        reasons = json.loads(r["review_reasons"]) if r.get("review_reasons") else []
        review = bool(r.get("review_required"))
        db.insert_document(
            {
                "doc_id": doc_id,
                "status": "PENDING_REVIEW" if review else "ACTIVE",
                "document_type": r.get("document_type"),
                "case_type": r.get("case_type"),
                "is_legal_document": r.get("is_legal_document"),
                "legal_confidence": r.get("legal_confidence"),
                "sensitivity_score": r.get("sensitivity_score"),
                "sensitivity_level": r.get("sensitivity_level"),
                "protection_level": r.get("protection_level") or "PQC",
                "review_required": int(review),
                "llm_used": 0,
                "sensitive_blob": vault.seal_blob(
                    {
                        "metadata": meta,
                        "breakdown": breakdown,
                        "validation": {"reasons": reasons, "conflicts": [], "notes": []},
                        "migrated_from": "v1",
                    },
                    ks.metadata_key,
                    doc_id,
                ),
                "created_at": r.get("created_at") or datetime.now(timezone.utc).isoformat(),
                "updated_at": datetime.now(timezone.utc).isoformat(),
                "software_version": "1.x-migrated",
            }
        )
        db.add_audit(doc_id, "MIGRATED_FROM_V1", None)
        n += 1
    return n
