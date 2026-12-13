"""Shared helpers for the evaluation scripts: label loading and running the real pipeline analysis."""
from __future__ import annotations

import csv
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

CATEGORIES = ["personal", "victim", "medical", "financial", "evidence", "confidential", "sensitive_offence"]
LEVELS = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
CASE_TYPES = ["CRIMINAL", "NON_CRIMINAL", "UNCERTAIN"]
DOC_TYPES = ["Judgment", "Order", "Bail Order", "Criminal Appeal", "Civil Case", "Writ Petition", "Other", "Unknown"]
META_FIELDS = ["court", "case_number", "cnr_number", "date", "judge", "petitioner", "respondent", "disposition"]


def load_labels(path: str) -> list:
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def cell(row: dict, key: str):
    v = (row.get(key) or "").strip()
    return v or None


def truth_bool(row: dict, key: str):
    v = cell(row, key)
    return None if v is None else v in ("1", "true", "True", "yes")


def analysis_to_prediction(a: dict, elapsed_s: float) -> dict:
    """Reduce a pipeline analysis to the fields evaluation needs (no document text)."""
    if not a["ok"]:
        return {
            "ok": False,
            "reason": a.get("reason"),
            "error": a.get("error"),
            "timings_ms": a.get("timings_ms", {}),
            "page_count": len(a.get("pages") or []),
            "elapsed_s": elapsed_s,
        }
    d, S, V = a["display"], a["sensitivity"], a["validation"]
    return {
        "ok": True,
        "is_legal": bool(d["is_legal"]),
        "document_category": d.get("document_category"),
        "case_type": d["doc_type"] and d["case_type"],
        "doc_type": d["doc_type"],
        "metadata": d["metadata"],
        "score": S["sensitivity_score"],
        "level": S["sensitivity_level"],
        "categories": {c: S["breakdown"][c]["category_score"] > 0 for c in CATEGORIES},
        "category_scores": {c: S["breakdown"][c]["category_score"] for c in CATEGORIES},
        "suppressed_total": sum(S["breakdown"][c].get("suppressed_count", 0) for c in CATEGORIES),
        "review_required": bool(V["review_required"]),
        "review_reasons": len(V["reasons"]) + len(V["conflicts"]),
        "computed_protection": a["computed_protection"],
        "effective_protection": a["protection_level"],
        "analysis_mode": a.get("analysis_mode"),
        "llm_used": False,
        "timings_ms": a["timings_ms"],
        "page_count": a["page_count"],
        "elapsed_s": elapsed_s,
    }


def run_predictions(rows: list, pdf_dir: str, mode: str, progress=None) -> list:
    """Run the REAL pipeline analysis (analyze_pdf) over every labelled PDF. mode: 'rules' | 'regex'."""
    from modules import pipeline as pl

    preds = []
    for i, r in enumerate(rows):
        path = os.path.join(pdf_dir, r["file"])
        with open(path, "rb") as f:
            data = f.read()
        t0 = time.perf_counter()
        a = pl.analyze_pdf(data, mode=mode)
        p = analysis_to_prediction(a, time.perf_counter() - t0)
        p["doc_id"] = r["doc_id"]
        preds.append(p)
        if progress:
            progress(i + 1, len(rows), r["doc_id"])
    return preds


def save_jsonl(path: str, items: list):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for it in items:
            f.write(json.dumps(it, default=str) + "\n")


def load_jsonl(path: str) -> list:
    with open(path, encoding="utf-8") as f:
        return [json.loads(l) for l in f if l.strip()]


def environment_info() -> dict:
    import platform

    info = {"python": platform.python_version(), "platform": platform.platform(), "machine": platform.machine()}
    try:
        import cryptography

        info["cryptography"] = cryptography.__version__
    except Exception:
        pass
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.startswith("model name"):
                    info["cpu"] = line.split(":", 1)[1].strip()
                    break
        info["cpu_count"] = os.cpu_count()
    except Exception:
        info["cpu"] = platform.processor() or "unknown"
        info["cpu_count"] = os.cpu_count()
    return info
