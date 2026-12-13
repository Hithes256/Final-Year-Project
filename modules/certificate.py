"""One-page PDF processing certificate that exposes NO sensitive information.

Built from an explicit WHITELIST (`build_certificate_data`): document id, type/case-type labels,
score and per-category numbers, protection suite, public key fingerprints, hashes, sizes and
timings. It never receives — and therefore cannot print — case titles, party names, judge, case/CNR
numbers, dates, evidence quotes, review notes or flag texts. (The registry keeps those encrypted.)
"""
from __future__ import annotations

import json

try:
    import pymupdf as fitz
except ImportError:
    import fitz

import config

PAGE_W, PAGE_H, MARGIN = 595, 842, 50

# keys that may appear in a certificate; anything else is dropped
_ALLOWED = ("doc_id", "processed_at", "document_type", "case_type", "status", "sensitivity_score",
            "sensitivity_level", "protection_level", "review_required", "review_flag_count", "page_count",
            "extraction_summary", "llm_used", "categories", "ciphertext_sha256", "manifest_sha256",
            "kem_key_id", "sig_key_id", "sizes", "timings_ms", "software_version", "review_decision",
            "final_sensitivity_level")


def build_certificate_data(row: dict, redacted_breakdown: dict, review_flag_count: int,
                           sizes: dict | None = None) -> dict:
    """`row` is a registry row (plaintext columns only); `redacted_breakdown` comes from
    sensitivity_engine.redact_breakdown (no quotes)."""
    timings = json.loads(row["timings_json"]) if row.get("timings_json") else {}
    data = {
        "doc_id": row["doc_id"], "processed_at": row["created_at"], "document_type": row.get("document_type"),
        "case_type": row.get("case_type"), "status": row.get("status"),
        "sensitivity_score": row.get("sensitivity_score"), "sensitivity_level": row.get("sensitivity_level"),
        "protection_level": row.get("protection_level"), "review_required": bool(row.get("review_required")),
        "review_flag_count": review_flag_count, "page_count": row.get("page_count"),
        "extraction_summary": row.get("extraction_summary"), "llm_used": bool(row.get("llm_used")),
        "categories": redacted_breakdown, "ciphertext_sha256": row.get("ciphertext_sha256"),
        "manifest_sha256": row.get("manifest_sha256"), "kem_key_id": row.get("kem_key_id"),
        "sig_key_id": row.get("sig_key_id"),
        "sizes": sizes or {"plaintext": row.get("plaintext_bytes"), "stored_total": row.get("stored_bytes")},
        "timings_ms": timings, "software_version": row.get("software_version") or config.SOFTWARE_VERSION,
        "review_decision": row.get("review_decision"), "final_sensitivity_level": row.get("final_sensitivity_level"),
    }
    return {k: data[k] for k in _ALLOWED if k in data}


def generate_certificate(cert: dict) -> bytes:
    cert = {k: cert[k] for k in _ALLOWED if k in cert}          # enforce whitelist again
    doc = fitz.open()
    state = {"page": doc.new_page(width=PAGE_W, height=PAGE_H), "y": MARGIN}

    def line(txt, size=9.5, bold=False, gap=14, color=(0, 0, 0)):
        if state["y"] > PAGE_H - MARGIN - 20:
            state["page"], state["y"] = doc.new_page(width=PAGE_W, height=PAGE_H), MARGIN
        state["page"].insert_text((MARGIN, state["y"]), str(txt)[:110], fontsize=size,
                                  fontname="hebo" if bold else "helv", color=color)
        state["y"] += gap

    def rule():
        state["page"].draw_line((MARGIN, state["y"] - 6), (PAGE_W - MARGIN, state["y"] - 6), color=(0.75, 0.75, 0.75))
        state["y"] += 6

    line("DOCUMENT PROCESSING CERTIFICATE", 16, True, 22)
    line("Autonomous Cyber Defense — Criminal Judgment Document Pipeline", 9, False, 14, (0.4, 0.4, 0.4))
    line("Privacy-preserving: contains no case title, party, judge, case number or document text.", 8.5, False, 14,
         (0.4, 0.4, 0.4))
    rule()
    line(f"Document ID : {cert.get('doc_id')}", bold=True)
    line(f"Processed   : {cert.get('processed_at')}")
    line(f"Software    : v{cert.get('software_version')}   Engine: Offline deterministic (no LLM)")
    state["y"] += 4

    line("CLASSIFICATION", 11, True, 16)
    line(f"Document type: {cert.get('document_type')}    Case type: {cert.get('case_type')}")
    line(f"Pages: {cert.get('page_count')}    Text extraction: {cert.get('extraction_summary')}")
    state["y"] += 4

    line("SENSITIVITY ASSESSMENT (rule-based, explainable)", 11, True, 16)
    line(f"Score: {cert.get('sensitivity_score')}/100    Level: {cert.get('sensitivity_level')}", bold=True)
    for cat, b in (cert.get("categories") or {}).items():
        line(f"  {cat:<18} {b['category_score']:>5}/{b['max_possible']:<3} source={b['score_source']:<9} "
             f"rules={b['rules_fired']}  verified-evidence={b['verified_evidence_count']}", 8.5, gap=12)
    state["y"] += 4

    line("PROTECTION & INTEGRITY", 11, True, 16)
    prot = cert.get("protection_level")
    line(f"Protection applied: {prot}")
    if prot == "PQC":
        line("  AES-256-GCM (document) + ML-KEM-768 with HKDF-SHA256 (key wrap)", 8.5, gap=12)
        line("  ML-DSA-65 signature over the complete canonical manifest", 8.5, gap=12)
        line(f"  KEM key id: {cert.get('kem_key_id')}", 8.5, gap=12)
        line(f"  Signature key id: {cert.get('sig_key_id')}", 8.5, gap=12)
    else:
        line("  AES-256-GCM under the persisted storage key (header bound as associated data)", 8.5, gap=12)
    line(f"  Ciphertext SHA-256: {cert.get('ciphertext_sha256')}", 7.5, gap=12)
    line(f"  Manifest SHA-256  : {cert.get('manifest_sha256')}", 7.5, gap=12)
    sz = cert.get("sizes") or {}
    if sz:
        line(f"  Sizes (bytes): " + ", ".join(f"{k}={v}" for k, v in sz.items() if v is not None), 8.5, gap=12)
    state["y"] += 4

    line("REVIEW STATUS", 11, True, 16)
    line(f"Registry status: {cert.get('status')}")
    if cert.get("review_required"):
        line(f"HELD FOR HUMAN REVIEW — {cert.get('review_flag_count')} flag(s); details are in the encrypted registry.",
             bold=True, color=(0.7, 0, 0))
    else:
        line("No review flags raised by automated analysis.", color=(0, 0.5, 0))
    if cert.get("review_decision"):
        line(f"Reviewer decision: {cert['review_decision']}   Final level: {cert.get('final_sensitivity_level')}")
    state["y"] += 4

    t = cert.get("timings_ms") or {}
    if t:
        line("PROCESSING TIME (ms)", 11, True, 16)
        line("  " + "   ".join(f"{k.replace('_ms', '')}={v}" for k, v in t.items()), 8, gap=12)

    foot_y = PAGE_H - 30
    state["page"].insert_text((MARGIN, foot_y),
        "Offline deterministic analysis (Regex + Keywords + Guard). NOT an official legal classification.",
        fontsize=7.5, color=(0.5, 0.5, 0.5))
    out = doc.write()
    doc.close()
    return out
