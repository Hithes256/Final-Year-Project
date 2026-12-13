"""Centralised offline pipeline — analysis, strict pre-SQL approval staging, protection,
registry and review logic.

    analyze_pdf()      PDF -> page-wise extraction/OCR -> quality -> legal/criminal validation ->
                       offline detection (Regex + Keywords + Context + Ambiguity Guard) ->
                       explainable sensitivity scoring -> validation gate
    store_analysis()   If review_required -> encrypted PQC temporary staging (NO SQL row)
                       If clean criminal LOW -> seal STANDARD + main SQL registry row
    process_pdf()      analyze + store/stage
    review_document()  APPROVE (seal final protection + insert SQL + unlock certificate) |
                       REJECT (quarantine/purge + audit log, NO SQL row) |
                       RE_EVALUATE (decrypt pending, re-run analysis, keep out of SQL)
    decrypt_document() verify-then-decrypt + audit (read-only on encrypted files)
    certificate_for()  privacy-preserving PDF certificate (APPROVED / ACTIVE only)
"""
from __future__ import annotations

import json
import shutil
import time
import uuid
from datetime import datetime, timezone

import config
from database import database as db
from modules import detection_modes as dm
from modules import metadata_vault as vault
from modules import pending_storage as ps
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
from modules.validation import NON_CRIMINAL_OR_NON_LEGAL_NOTICE, validate_analysis


def _extraction_summary(pages) -> str:
    counts: dict[str, int] = {}
    for p in pages:
        counts[p.method] = counts.get(p.method, 0) + 1
    return ", ".join(f"{k}:{v}" for k, v in sorted(counts.items()))


def analyze_pdf(pdf_bytes: bytes, ocr_fn=None, progress=None, mode: str | None = None) -> dict:
    """Analyze a PDF completely offline using deterministic regex/keyword/context rules."""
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
            display={"document_category": "UNREADABLE_DOCUMENT", "is_legal": False, "case_type": "UNCERTAIN", "doc_type": "Unknown"},
            validation={
                "review_required": True,
                "non_criminal_or_non_legal": True,
                "notice_message": NON_CRIMINAL_OR_NON_LEGAL_NOTICE,
                "what_identified": "Unreadable or corrupted PDF file.",
                "what_missing": ["Valid readable PDF pages."],
                "what_needs_verification": ["Verify whether the uploaded file is corrupted, password-protected, or valid."],
                "reasons": [f"PDF could not be read: {e}"],
                "conflicts": [],
                "notes": [],
                "uncertain_items": [f"Unreadable PDF: {e}"],
                "status_recommendation": "PENDING_REVIEW",
            },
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
        err = "; ".join(quality["reasons"]) or "unusable text"
        out.update(
            reason="text_quality_failed",
            error=err,
            display={"document_category": "UNREADABLE_DOCUMENT", "is_legal": False, "case_type": "UNCERTAIN", "doc_type": "Unknown"},
            validation={
                "review_required": True,
                "non_criminal_or_non_legal": True,
                "notice_message": NON_CRIMINAL_OR_NON_LEGAL_NOTICE,
                "what_identified": "Document contains unreadable, blank, or garbled text.",
                "what_missing": ["Usable readable text across pages."],
                "what_needs_verification": ["Inspect scanned pages or re-upload a clearer copy."],
                "reasons": [f"Text quality check failed: {err}"],
                "conflicts": [],
                "notes": [],
                "uncertain_items": [f"Text extraction unusable: {err}"],
                "status_recommendation": "PENDING_REVIEW",
            },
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
        "document_category": legal_check.get(
            "document_category",
            "VALID_LEGAL_JUDGMENT" if legal_check["is_legal_document"] else "NON_LEGAL_DOCUMENT",
        ),
        "non_legal_subtype": legal_check.get("non_legal_subtype"),
        "other_legal_subtype": legal_check.get("other_legal_subtype"),
        "doc_type": doctype_kw["document_type"],
        "document_subtype": doctype_kw.get("document_subtype") or doctype_kw["document_type"],
        "case_type": case_kw["case_type"],
        "case_category": case_kw.get("case_category", case_kw["case_type"]),
        "case_confidence": case_kw.get("case_confidence", 0),
        "case_conflict": bool(case_kw.get("case_conflict", False)),
        "metadata": metadata_kw,
    }

    level = sens["sensitivity_level"]
    computed = "PQC" if level in config.PQC_REQUIRED_LEVELS else "STANDARD"
    held = validation["review_required"]
    non_legal_blocked = bool(validation.get("non_legal_blocked")) and not held
    status_val = "NON_LEGAL" if non_legal_blocked else ("PENDING_REVIEW" if held else "ACTIVE")
    prot_val = config.HOLD_PROTECTION_LEVEL if (held or non_legal_blocked) else computed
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
        protection_level=prot_val,
        status=status_val,
        timings_ms=timer.as_dict(),
    )
    return out


# ============================================================================ storage & staging
def _public_flags(analysis: dict) -> list:
    if analysis["ok"]:
        v = analysis["validation"]
        return v["reasons"] + v["conflicts"]
    return [analysis.get("error") or analysis.get("reason", "analysis failed")]


def _build_sensitive_payload(analysis: dict, filename: str | None, plaintext_bytes: int, chmac: str | None) -> dict:
    ok = analysis["ok"]
    sens = analysis.get("sensitivity")
    d = analysis.get("display") or {}
    return {
        "document_name": filename,
        "plaintext_bytes": plaintext_bytes,
        "content_hmac": chmac,
        "metadata": d.get("metadata") or {},
        "document_category": d.get("document_category"),
        "non_legal_subtype": d.get("non_legal_subtype"),
        "document_type": d.get("doc_type") or "Unknown",
        "case_type": d.get("case_type") or "UNCERTAIN",
        "is_legal_document": bool(d.get("is_legal")) if ok else False,
        "legal_confidence": d.get("legal_conf", 0),
        "sensitivity_score": sens["sensitivity_score"] if sens else 0,
        "sensitivity_level": sens["sensitivity_level"] if sens else "UNKNOWN",
        "recommended_protection": analysis.get("computed_protection") or config.HOLD_PROTECTION_LEVEL,
        "breakdown": sens["breakdown"] if sens else {},
        "policy_floor_level": sens.get("policy_floor_level") if sens else None,
        "policy_reason": sens.get("policy_reason") if sens else None,
        "validation": analysis.get("validation")
        or {"reasons": _public_flags(analysis), "conflicts": [], "notes": [], "uncertain_items": []},
        "quality": {k: v for k, v in (analysis.get("quality") or {}).items() if k != "reasons"},
        "page_count": analysis.get("page_count") or 0,
        "extraction_summary": analysis.get("extraction_summary") or "",
        "analysis_error": None if ok else analysis.get("error"),
        "analysis_mode": analysis.get("analysis_mode"),
    }


def store_analysis(
    analysis: dict,
    pdf_bytes: bytes,
    ks,
    allow_duplicate: bool = False,
    filename: str | None = None,
) -> dict:
    """Route document according to strict human-approval policy:
      * Review required -> encrypted PQC temporary staging (NOT inserted into main SQL `documents`).
      * Clean verified criminal judgment -> seal into secure_storage and insert into main SQL registry.
    """
    timer = StageTimer()
    chmac = vault.content_hmac(pdf_bytes, ks.metadata_key)
    dup = db.find_by_content_hmac(chmac)
    if dup and not allow_duplicate:
        raise db.DuplicateDocumentError(dup["doc_id"])
    pdup = ps.find_pending_by_hmac(chmac, ks)
    if pdup and not allow_duplicate:
        raise db.DuplicateDocumentError(pdup["doc_id"])

    ok = analysis["ok"]
    val = analysis.get("validation") or {}
    needs_review = (not ok) or bool(val.get("review_required", True))
    non_legal_blocked = ok and bool(val.get("non_legal_blocked")) and not needs_review
    sens = analysis.get("sensitivity")
    level = sens["sensitivity_level"] if sens else "UNKNOWN"
    score = sens["sensitivity_score"] if sens else 0
    payload = _build_sensitive_payload(analysis, filename, len(pdf_bytes), None if (dup or pdup) else chmac)

    # ---------------- CLEARLY NON-LEGAL (per configured policy): mark NON-LEGAL, no SQL, no Review Queue
    if non_legal_blocked:
        now_iso = datetime.now(timezone.utc).isoformat()
        nl_id = str(uuid.uuid4())
        policy = config.REJECTED_RETENTION_POLICY if config.REJECTED_RETENTION_POLICY in ("quarantine", "purge") else "quarantine"
        timings = {k: round(v, 2) for k, v in analysis.get("timings_ms", {}).items()}
        if policy == "quarantine":
            payload_nl = {
                **payload,
                "status": "NON_LEGAL",
                "protection_level": config.HOLD_PROTECTION_LEVEL,
                "created_at": now_iso,
                "updated_at": now_iso,
                "timings_ms": timings,
            }
            ps.stage_pending(
                pdf_bytes,
                ks,
                meta_payload=payload_nl,
                sensitivity_level=level,
                sensitivity_score=score,
                pending_id=nl_id,
            )
            action = ps.handle_rejected_pending(
                nl_id,
                ks,
                {
                    "decision": "NON_LEGAL_BLOCKED",
                    "reviewer": "SYSTEM_POLICY",
                    "notes": f"Clearly non-legal ({payload.get('non_legal_subtype')}); excluded from SQL and Review Queue.",
                    "at": now_iso,
                },
            )
        else:
            action = "purge"

        db.add_audit(
            nl_id,
            "NON_LEGAL_BLOCKED",
            vault.seal_blob(
                {
                    "subtype": payload.get("non_legal_subtype"),
                    "retention_action": action,
                    "in_sql_registry": False,
                    "in_review_queue": False,
                },
                ks.metadata_key,
                nl_id,
                "audit",
            ),
        )
        return {
            "doc_id": nl_id,
            "status": "NON_LEGAL",
            "protection_level": config.HOLD_PROTECTION_LEVEL if action == "quarantine" else "NONE",
            "recommended_protection": "NONE",
            "in_sql_registry": False,
            "in_review_queue": False,
            "retention_action": action,
            "seal": None,
            "timings_ms": timings,
            "flags": _public_flags(analysis),
        }

    # ---------------- STRICT GATE: Pending documents stay OUT of main SQL `documents` table
    if needs_review:
        now_iso = datetime.now(timezone.utc).isoformat()
        pending_id = str(uuid.uuid4())
        with timer.stage("metadata_encrypt_ms"):
            payload_pending = {
                **payload,
                "status": "PENDING_REVIEW",
                "protection_level": config.HOLD_PROTECTION_LEVEL,
                "created_at": now_iso,
                "updated_at": now_iso,
                "re_evaluations": [],
            }
        seal = ps.stage_pending(
            pdf_bytes,
            ks,
            meta_payload=payload_pending,
            sensitivity_level=level,
            sensitivity_score=score,
            pending_id=pending_id,
        )
        timings = {
            **{k: v for k, v in analysis.get("timings_ms", {}).items() if k != "total_ms"},
            **seal["timings_ms"],
            **timer.stages_ms,
        }
        timings = {k: round(v, 2) for k, v in timings.items()}
        payload_pending["timings_ms"] = timings
        ps.update_pending_meta(pending_id, ks, payload_pending)
        db.add_audit(
            pending_id,
            "HELD_FOR_REVIEW",
            vault.seal_blob(
                {
                    "flags": _public_flags(analysis),
                    "protection": config.HOLD_PROTECTION_LEVEL,
                    "level": level,
                    "staged_only": True,
                },
                ks.metadata_key,
                pending_id,
                "audit",
            ),
        )
        timings["total_ms"] = round(sum(v for k, v in timings.items() if k != "total_ms"), 2)
        return {
            "doc_id": pending_id,
            "status": "PENDING_REVIEW",
            "protection_level": config.HOLD_PROTECTION_LEVEL,
            "recommended_protection": analysis.get("computed_protection") or config.HOLD_PROTECTION_LEVEL,
            "in_sql_registry": False,
            "in_review_queue": True,
            "seal": seal,
            "timings_ms": timings,
            "flags": _public_flags(analysis),
        }

    # ---------------- Approved / verified clean path -> final protection + SQL registry
    protection = analysis["computed_protection"]
    seal = seal_document(pdf_bytes, ks, protection, level, score)
    doc_id = seal["doc_id"]
    try:
        d = analysis.get("display") or {}
        with timer.stage("metadata_encrypt_ms"):
            blob = vault.seal_blob(payload, ks.metadata_key, doc_id)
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
                "status": "ACTIVE",
                "document_type": d.get("doc_type"),
                "case_type": d.get("case_type"),
                "is_legal_document": int(bool(d.get("is_legal"))),
                "legal_confidence": d.get("legal_conf"),
                "sensitivity_score": score,
                "sensitivity_level": level,
                "protection_level": protection,
                "review_required": 0,
                "page_count": analysis.get("page_count"),
                "extraction_summary": analysis.get("extraction_summary"),
                "llm_used": 0,
                "timings_json": json.dumps(timings),
                "plaintext_bytes": seal["sizes"]["plaintext"],
                "stored_bytes": seal["sizes"]["stored_total"],
                "content_hmac": None if (dup or pdup) else chmac,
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
            "PROCESSED",
            vault.seal_blob(
                {"flags": [], "protection": protection, "level": level},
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
        "status": "ACTIVE",
        "protection_level": protection,
        "recommended_protection": protection,
        "in_sql_registry": True,
        "seal": seal,
        "timings_ms": timings,
        "flags": [],
    }


def process_pdf(pdf_bytes: bytes, ks, allow_duplicate: bool = False, filename: str | None = None, **kw) -> dict:
    analysis = analyze_pdf(pdf_bytes, **kw)
    stored = store_analysis(analysis, pdf_bytes, ks, allow_duplicate=allow_duplicate, filename=filename)
    return {"analysis": analysis, "stored": stored}


# ============================================================================ retrieval & review queue
def list_pending_reviews(ks) -> list[dict]:
    """List pending documents from encrypted temporary staging (and any legacy DB PENDING_REVIEW rows)."""
    staged = []
    for item in ps.list_pending(ks):
        staged.append(
            {
                "doc_id": item["doc_id"],
                "status": "PENDING_REVIEW",
                "source": "pending_staging",
                "document_name": item.get("document_name") or f"{item['doc_id'][:8]}.pdf",
                "plaintext_bytes": item.get("plaintext_bytes") or 0,
                "document_type": item.get("document_type") or "Unknown",
                "case_type": item.get("case_type") or "UNCERTAIN",
                "sensitivity_score": item.get("sensitivity_score") or 0,
                "sensitivity_level": item.get("sensitivity_level") or "UNKNOWN",
                "protection_level": item.get("protection_level") or config.HOLD_PROTECTION_LEVEL,
                "recommended_protection": item.get("recommended_protection") or config.HOLD_PROTECTION_LEVEL,
                "created_at": item.get("created_at") or "",
                "sensitive": item,
            }
        )
    # Include any pre-existing legacy DB rows still in PENDING_REVIEW for backward compatibility
    for r in db.list_documents(status="PENDING_REVIEW"):
        try:
            s = vault.open_blob(r["sensitive_blob"], ks.metadata_key, r["doc_id"])
        except Exception:
            s = {}
        staged.append(
            {
                "doc_id": r["doc_id"],
                "status": r["status"],
                "source": "sql_legacy",
                "document_name": s.get("document_name") or f"{r['doc_id'][:8]}.pdf",
                "plaintext_bytes": r.get("plaintext_bytes") or 0,
                "document_type": r.get("document_type") or "Unknown",
                "case_type": r.get("case_type") or "UNCERTAIN",
                "sensitivity_score": r.get("sensitivity_score") or 0,
                "sensitivity_level": r.get("sensitivity_level") or "UNKNOWN",
                "protection_level": r.get("protection_level") or config.HOLD_PROTECTION_LEVEL,
                "recommended_protection": s.get("recommended_protection") or r.get("protection_level") or "PQC",
                "created_at": r.get("created_at") or "",
                "sensitive": s,
            }
        )
    staged.sort(key=lambda x: x.get("created_at", ""), reverse=True)
    return staged


def get_record(doc_id: str, ks) -> dict:
    """Registry or staged pending record with encrypted metadata decrypted (key required)."""
    row = db.get_document(doc_id)
    if row is not None:
        row["sensitive"] = vault.open_blob(row["sensitive_blob"], ks.metadata_key, doc_id)
        return row
    pend = ps.get_pending(doc_id, ks)
    if pend is not None:
        return {
            "doc_id": doc_id,
            "status": pend.get("status", "PENDING_REVIEW"),
            "document_type": pend.get("document_type"),
            "case_type": pend.get("case_type"),
            "is_legal_document": int(bool(pend.get("is_legal_document"))),
            "legal_confidence": pend.get("legal_confidence"),
            "sensitivity_score": pend.get("sensitivity_score"),
            "sensitivity_level": pend.get("sensitivity_level"),
            "protection_level": pend.get("protection_level", config.HOLD_PROTECTION_LEVEL),
            "review_required": 1,
            "plaintext_bytes": pend.get("plaintext_bytes"),
            "page_count": pend.get("page_count"),
            "extraction_summary": pend.get("extraction_summary"),
            "created_at": pend.get("created_at", ""),
            "updated_at": pend.get("updated_at", ""),
            "sensitive": pend,
            "_in_pending_staging": True,
        }
    raise KeyError(doc_id)


def decrypt_document(doc_id: str, ks, purpose: str = "access") -> tuple:
    """Verify-then-decrypt with auditing. purpose='review' may open pending documents."""
    row = db.get_document(doc_id)
    if row is None:
        pend = ps.get_pending(doc_id, ks)
        if pend is None:
            raise KeyError(doc_id)
        if purpose != "review":
            raise PermissionError("Document is awaiting human approval — resolve it in the Review Queue first.")
        try:
            plaintext, report = ps.open_pending_pdf(doc_id, ks)
        except SecurityError as e:
            db.add_audit(
                doc_id,
                "DECRYPT_FAILED_INTEGRITY",
                vault.seal_blob({"error": str(e), "staged": True}, ks.metadata_key, doc_id, "audit"),
            )
            raise
        db.add_audit(
            doc_id,
            "DECRYPT_OK",
            vault.seal_blob({"purpose": purpose, "staged": True}, ks.metadata_key, doc_id, "audit"),
        )
        return plaintext, report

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


def _review_staged_pending(
    pend: dict,
    ks,
    decision: str,
    reviewer: str,
    notes: str,
    final_case_type: str | None,
    final_level: str | None,
    reeval_mode: str | None,
) -> dict:
    doc_id = pend["doc_id"]
    now_iso = datetime.now(timezone.utc).isoformat()

    if decision == "RE_EVALUATE":
        db.add_audit(
            doc_id,
            "REVIEW_RE_EVALUATION_REQUESTED",
            vault.seal_blob(
                {"reviewer": reviewer, "notes": notes, "mode": reeval_mode or "rules"},
                ks.metadata_key,
                doc_id,
                "audit",
            ),
        )
        plaintext, _ = ps.open_pending_pdf(doc_id, ks)
        refreshed = analyze_pdf(plaintext, mode=reeval_mode)
        history = list(pend.get("re_evaluations") or [])
        history.append({"requested_by": reviewer, "notes": notes, "mode": reeval_mode or "rules", "at": now_iso})
        new_payload = _build_sensitive_payload(
            refreshed,
            pend.get("document_name"),
            len(plaintext),
            pend.get("content_hmac"),
        )
        new_payload.update(
            {
                "status": "PENDING_REVIEW",
                "protection_level": config.HOLD_PROTECTION_LEVEL,
                "created_at": pend.get("created_at") or now_iso,
                "updated_at": now_iso,
                "timings_ms": refreshed.get("timings_ms") or {},
                "re_evaluations": history,
                "review": {"decision": "RE_EVALUATE", "reviewer": reviewer, "notes": notes, "at": now_iso},
            }
        )
        ps.update_pending_meta(doc_id, ks, new_payload)
        db.add_audit(
            doc_id,
            "RE_EVALUATION_COMPLETED",
            vault.seal_blob(
                {
                    "flags": _public_flags(refreshed),
                    "level": new_payload["sensitivity_level"],
                    "score": new_payload["sensitivity_score"],
                },
                ks.metadata_key,
                doc_id,
                "audit",
            ),
        )
        return {
            "doc_id": doc_id,
            "status": "PENDING_REVIEW",
            "decision": "RE_EVALUATE",
            "in_sql_registry": False,
            "analysis": refreshed,
        }

    if decision == "REJECT":
        rejection_rec = {"decision": "REJECT", "reviewer": reviewer, "notes": notes, "at": now_iso}
        retention_action = ps.handle_rejected_pending(doc_id, ks, rejection_rec)
        db.add_audit(
            doc_id,
            "REVIEW_REJECTED",
            vault.seal_blob(
                {
                    "reviewer": reviewer,
                    "notes": notes,
                    "retention_action": retention_action,
                    "in_sql_registry": False,
                },
                ks.metadata_key,
                doc_id,
                "audit",
            ),
        )
        return {
            "doc_id": doc_id,
            "status": "REJECTED",
            "decision": "REJECT",
            "retention_action": retention_action,
            "in_sql_registry": False,
        }

    # APPROVE -> verify pending PDF, seal with sensitivity-based final protection, insert into SQL registry
    plaintext, _ = ps.open_pending_pdf(doc_id, ks)
    computed_level = pend.get("sensitivity_level") or "UNKNOWN"
    effective_level = final_level or computed_level
    effective_case = final_case_type or pend.get("case_type") or "UNCERTAIN"
    if pend.get("analysis_error") and not final_level:
        final_protection = config.HOLD_PROTECTION_LEVEL
    elif effective_level in config.PQC_REQUIRED_LEVELS:
        final_protection = "PQC"
    else:
        final_protection = "STANDARD"

    score = int(pend.get("sensitivity_score") or 0)
    seal = seal_document(plaintext, ks, final_protection, effective_level, score, doc_id=doc_id)
    try:
        blob_data = {k: v for k, v in pend.items() if k not in ("doc_id", "folder")}
        blob_data["status"] = "APPROVED"
        blob_data["protection_level"] = final_protection
        blob_data["review"] = {
            "decision": "APPROVE",
            "reviewer": reviewer,
            "notes": notes,
            "final_case_type": final_case_type,
            "final_level": final_level,
            "at": now_iso,
        }
        blob = vault.seal_blob(blob_data, ks.metadata_key, doc_id)
        timings = {**(pend.get("timings_ms") or {}), **seal["timings_ms"]}
        timings = {k: round(v, 2) for k, v in timings.items()}
        db.insert_document(
            {
                "doc_id": doc_id,
                "status": "APPROVED",
                "document_type": pend.get("document_type"),
                "case_type": effective_case,
                "is_legal_document": int(bool(pend.get("is_legal_document"))),
                "legal_confidence": pend.get("legal_confidence"),
                "sensitivity_score": score,
                "sensitivity_level": computed_level,
                "protection_level": final_protection,
                "review_required": 1,
                "review_decision": "APPROVE",
                "final_case_type": final_case_type,
                "final_sensitivity_level": final_level,
                "reviewed_at": now_iso,
                "page_count": pend.get("page_count"),
                "extraction_summary": pend.get("extraction_summary"),
                "llm_used": 0,
                "timings_json": json.dumps(timings),
                "plaintext_bytes": seal["sizes"]["plaintext"],
                "stored_bytes": seal["sizes"]["stored_total"],
                "content_hmac": pend.get("content_hmac"),
                "kem_key_id": seal["kem_key_id"],
                "sig_key_id": seal["sig_key_id"],
                "manifest_sha256": seal["manifest_sha256"],
                "ciphertext_sha256": seal["ciphertext_sha256"],
                "software_version": config.SOFTWARE_VERSION,
                "sensitive_blob": blob,
                "created_at": pend.get("created_at") or seal["created_at"],
                "updated_at": now_iso,
            }
        )
        db.add_audit(
            doc_id,
            "REVIEW_APPROVED",
            vault.seal_blob(
                {
                    "reviewer": reviewer,
                    "notes": notes,
                    "final_level": final_level,
                    "final_case_type": final_case_type,
                    "protection": final_protection,
                },
                ks.metadata_key,
                doc_id,
                "audit",
            ),
        )
        ps.remove_pending(doc_id)
    except BaseException:
        shutil.rmtree(seal["folder"], ignore_errors=True)
        raise

    return {
        "doc_id": doc_id,
        "status": "APPROVED",
        "decision": "APPROVE",
        "protection_level": final_protection,
        "in_sql_registry": True,
        "seal": seal,
    }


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
    reviewer_clean = reviewer.strip()

    row = db.get_document(doc_id)
    if row is None:
        pend = ps.get_pending(doc_id, ks)
        if pend is None:
            raise KeyError(doc_id)
        return _review_staged_pending(
            pend, ks, decision, reviewer_clean, notes, final_case_type, final_level, reeval_mode
        )

    # Legacy SQL PENDING_REVIEW row path (backward compatibility)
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
                {"reviewer": reviewer_clean, "notes": notes, "mode": reeval_mode or "rules"},
                ks.metadata_key,
                doc_id,
                "audit",
            ),
        )
        plaintext, _ = open_document(doc_id, ks, expected_protection=rec["protection_level"])
        refreshed = analyze_pdf(plaintext, mode=reeval_mode)
        history = list(blob.get("re_evaluations") or [])
        history.append({"requested_by": reviewer_clean, "notes": notes, "mode": reeval_mode or "rules", "at": now_iso})
        new_blob = {
            **_build_sensitive_payload(refreshed, blob.get("document_name"), len(plaintext), rec.get("content_hmac")),
            "re_evaluations": history,
            "review": {"decision": "RE_EVALUATE", "reviewer": reviewer_clean, "notes": notes, "at": now_iso},
        }
        level = new_blob["sensitivity_level"]
        score = new_blob["sensitivity_score"]
        db.update_reevaluation(
            doc_id,
            new_blob["document_type"],
            new_blob["case_type"],
            int(new_blob["is_legal_document"]),
            new_blob["legal_confidence"],
            score if refreshed["ok"] else None,
            level if refreshed["ok"] else None,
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
        return {"doc_id": doc_id, "status": "PENDING_REVIEW", "decision": "RE_EVALUATE", "analysis": refreshed}

    blob["review"] = {
        "decision": decision,
        "reviewer": reviewer_clean,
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
                "reviewer": reviewer_clean,
                "notes": notes,
                "final_level": final_level,
                "final_case_type": final_case_type,
            },
            ks.metadata_key,
            doc_id,
            "audit",
        ),
    )
    return {"doc_id": doc_id, "status": status, "decision": decision}


def certificate_for(doc_id: str, ks) -> bytes:
    rec = get_record(doc_id, ks)
    if rec.get("_in_pending_staging") or rec["status"] in ("PENDING_REVIEW", "REJECTED"):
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
