"""Evaluate the offline pipeline against a labelled dataset: P/R/F1, FPR/FNR, confusion matrices,
protection-level accuracy, PQC routing accuracy, silent under-protection, review-hold capture rate,
and processing timings.

    python -m evaluation.evaluate_classification --labels evaluation/data/labeled/labels.csv \
        --pdf-dir evaluation/data/labeled/pdfs --out evaluation/results/synthetic --modes rules

Every number comes from executing modules.pipeline.analyze_pdf on the actual PDFs.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import statistics
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from evaluation import metrics as M
from evaluation.common import (
    CASE_TYPES,
    CATEGORIES,
    DOC_TYPES,
    LEVELS,
    cell,
    environment_info,
    load_labels,
    run_predictions,
    save_jsonl,
    truth_bool,
)
from evaluation.visualize import render_confusion_matrix_png


def _pct(x: float) -> str:
    return f"{100 * x:.1f}%"


def evaluate(rows: list, preds: list, n_boot: int = 1000) -> dict:
    by_id = {p["doc_id"]: p for p in preds}
    R: dict = {"n_documents": len(rows)}

    unanalysed = [r["doc_id"] for r in rows if not by_id[r["doc_id"]]["ok"]]
    R["unanalysed_held"] = unanalysed

    # ---- 1. legal verification (analysed docs) ----
    pairs = [
        (truth_bool(r, "label_is_legal"), by_id[r["doc_id"]]["is_legal"])
        for r in rows
        if by_id[r["doc_id"]]["ok"] and truth_bool(r, "label_is_legal") is not None
    ]
    if pairs:
        R["legal_verification"] = M.binary_report([a for a, _ in pairs], [b for _, b in pairs])

    # ---- 2. case type (unanalysed docs count as UNCERTAIN) ----
    ct = [
        (cell(r, "label_case_type"), by_id[r["doc_id"]]["case_type"] if by_id[r["doc_id"]]["ok"] else "UNCERTAIN")
        for r in rows
        if cell(r, "label_case_type")
    ]
    if ct:
        rep = M.classification_report([a for a, _ in ct], [b for _, b in ct], CASE_TYPES)
        lo, hi = M.bootstrap_ci(
            [a for a, _ in ct],
            [b for _, b in ct],
            lambda t, p: M.classification_report(t, p, CASE_TYPES)["macro_avg"]["f1"],
            n_boot,
        )
        rep["macro_f1_ci95"] = [lo, hi]
        R["case_type"] = rep

    # ---- 3. document type ----
    dt = [
        (cell(r, "label_doc_type"), by_id[r["doc_id"]]["doc_type"] if by_id[r["doc_id"]]["ok"] else "Unknown")
        for r in rows
        if cell(r, "label_doc_type")
    ]
    if dt:
        R["doc_type"] = M.classification_report([a for a, _ in dt], [b for _, b in dt], DOC_TYPES)

    # ---- 4. sensitive categories (multi-label) ----
    cat_rows = [r for r in rows if all(truth_bool(r, f"label_{c}") is not None for c in CATEGORIES)]
    if cat_rows:
        t = {c: [truth_bool(r, f"label_{c}") for r in cat_rows] for c in CATEGORIES}
        p = {
            c: [by_id[r["doc_id"]]["categories"][c] if by_id[r["doc_id"]]["ok"] else False for r in cat_rows]
            for c in CATEGORIES
        }
        R["categories"] = M.multilabel_report(t, p)

    # ---- 5. final sensitivity level (analysed docs only) ----
    lv = [
        (cell(r, "label_level"), by_id[r["doc_id"]]["level"])
        for r in rows
        if cell(r, "label_level") and by_id[r["doc_id"]]["ok"]
    ]
    if lv:
        yt, yp = [a for a, _ in lv], [b for _, b in lv]
        rep = M.classification_report(yt, yp, LEVELS)
        rep["ordinal"] = M.ordinal_report(yt, yp, LEVELS)
        rep["accuracy_ci95"] = list(
            M.bootstrap_ci(yt, yp, lambda t, q: sum(a == b for a, b in zip(t, q)) / len(t), n_boot)
        )
        rep["macro_f1_ci95"] = list(
            M.bootstrap_ci(yt, yp, lambda t, q: M.classification_report(t, q, LEVELS)["macro_avg"]["f1"], n_boot)
        )
        R["level"] = rep

    # ---- 6. SAFETY: routing, under-protection and human-review capture ----
    safety: dict = {
        "documents": 0,
        "held": 0,
        "silent_under_protected": [],
        "wrong_but_held": 0,
        "wrong_total": 0,
        "right_but_held": 0,
        "right_total": 0,
    }
    route_t, route_c, route_e = [], [], []
    for r in rows:
        p = by_id[r["doc_id"]]
        lvl_t, case_t = cell(r, "label_level"), cell(r, "label_case_type")
        if not lvl_t:
            continue
        safety["documents"] += 1
        need_pqc = lvl_t in ("HIGH", "CRITICAL")
        if not p["ok"]:
            safety["held"] += 1
            continue
        held = p["review_required"]
        safety["held"] += int(held)
        route_t.append("PQC" if need_pqc else "STANDARD")
        route_c.append(p["computed_protection"])
        route_e.append(p["effective_protection"])
        wrong = (p["level"] != lvl_t) or (case_t is not None and p["case_type"] != case_t)
        safety["wrong_total"] += int(wrong)
        safety["right_total"] += int(not wrong)
        if wrong and held:
            safety["wrong_but_held"] += 1
        if not wrong and held:
            safety["right_but_held"] += 1
        if need_pqc and p["effective_protection"] == "STANDARD":
            safety["silent_under_protected"].append(r["doc_id"])

    n_an = len(route_t)
    safety["hold_rate"] = M.safe_div(safety["held"], safety["documents"])
    safety["error_capture_rate"] = M.safe_div(safety["wrong_but_held"], safety["wrong_total"])
    safety["hold_precision"] = M.safe_div(
        safety["wrong_but_held"], safety["wrong_but_held"] + safety["right_but_held"]
    )
    safety["under_protection_rate"] = M.safe_div(len(safety["silent_under_protected"]), n_an)
    safety["routing_computed"] = M.classification_report(route_t, route_c, ["STANDARD", "PQC"]) if n_an else None
    safety["routing_effective"] = M.classification_report(route_t, route_e, ["STANDARD", "PQC"]) if n_an else None
    safety["pqc_routing_accuracy"] = safety["routing_computed"]["accuracy"] if safety["routing_computed"] else 0.0
    safety["effective_protection_accuracy"] = (
        safety["routing_effective"]["accuracy"] if safety["routing_effective"] else 0.0
    )
    R["safety"] = safety

    # ---- 7. slices by difficulty ----
    sl = {}
    for diff in sorted({r.get("difficulty") or "unspecified" for r in rows}):
        sub = [r for r in rows if (r.get("difficulty") or "unspecified") == diff]
        ok = [r for r in sub if by_id[r["doc_id"]]["ok"] and cell(r, "label_level")]
        sl[diff] = {
            "n": len(sub),
            "case_type_acc": M.safe_div(
                sum(by_id[r["doc_id"]]["ok"] and by_id[r["doc_id"]]["case_type"] == cell(r, "label_case_type") for r in sub),
                len(sub),
            ),
            "level_exact": M.safe_div(sum(by_id[r["doc_id"]]["level"] == cell(r, "label_level") for r in ok), len(ok)),
            "held_rate": M.safe_div(
                sum((not by_id[r["doc_id"]]["ok"]) or by_id[r["doc_id"]]["review_required"] for r in sub), len(sub)
            ),
        }
    R["by_difficulty"] = sl

    # ---- 8. processing time ----
    stage: dict[str, list] = {}
    for p in preds:
        for k, v in (p.get("timings_ms") or {}).items():
            stage.setdefault(k, []).append(v)

    def stats(xs):
        xs = sorted(xs)
        return {
            "mean": statistics.fmean(xs),
            "median": statistics.median(xs),
            "p95": xs[min(len(xs) - 1, int(0.95 * len(xs)))],
            "max": xs[-1],
            "n": len(xs),
        }

    R["timing_ms"] = {k: stats(v) for k, v in stage.items()}
    R["timing_ms"]["wall_clock_per_document_s"] = stats([p["elapsed_s"] for p in preds])
    return R


def per_document_rows(rows: list, preds: list) -> list:
    by_id = {p["doc_id"]: p for p in preds}
    out = []
    for r in rows:
        p = by_id[r["doc_id"]]
        out.append(
            {
                "doc_id": r["doc_id"],
                "difficulty": r.get("difficulty"),
                "analysed": p["ok"],
                "true_case": cell(r, "label_case_type"),
                "pred_case": p.get("case_type"),
                "true_doc_type": cell(r, "label_doc_type"),
                "pred_doc_type": p.get("doc_type"),
                "true_level": cell(r, "label_level"),
                "pred_level": p.get("level"),
                "pred_score": p.get("score"),
                "held_for_review": (not p["ok"]) or p.get("review_required"),
                "computed_protection": p.get("computed_protection", "PQC"),
                "effective_protection": p.get("effective_protection", "PQC"),
                "true_categories": ",".join(c for c in CATEGORIES if truth_bool(r, f"label_{c}")),
                "pred_categories": ",".join(c for c in CATEGORIES if p.get("categories", {}).get(c)),
                "suppressed_total": p.get("suppressed_total", 0),
                "total_ms": (p.get("timings_ms") or {}).get("total_ms"),
            }
        )
    return out


def render_markdown(name: str, R: dict, env: dict) -> str:
    L = [
        f"# Classification evaluation — {name}",
        "",
        f"Documents: **{R['n_documents']}** · analysed automatically: **{R['n_documents'] - len(R['unanalysed_held'])}** "
        f"(unanalysable, held: {R['unanalysed_held'] or 'none'})",
        "",
        f"Environment: {env.get('cpu')} · {env.get('cpu_count')} CPU · Python {env.get('python')}",
        "",
    ]

    def prf_table(per, keys=None, with_rates=False):
        if with_rates:
            rows = ["| class | precision | recall | F1 | FPR | FNR | support |", "|---|---|---|---|---|---|---|"]
        else:
            rows = ["| class | precision | recall | F1 | support |", "|---|---|---|---|---|"]
        for k, v in per.items():
            if v.get("support", 0) or keys == "all":
                if with_rates:
                    rows.append(
                        f"| {k} | {v['precision']:.3f} | {v['recall']:.3f} | {v['f1']:.3f} | "
                        f"{v['fpr']:.3f} | {v['fnr']:.3f} | {v['support']} |"
                    )
                else:
                    rows.append(f"| {k} | {v['precision']:.3f} | {v['recall']:.3f} | {v['f1']:.3f} | {v['support']} |")
        return "\n".join(rows)

    if "legal_verification" in R:
        b = R["legal_verification"]
        L += [
            "## Legal-document verification",
            f"accuracy {b['accuracy']:.3f} · precision {b['precision']:.3f} · recall {b['recall']:.3f} · F1 {b['f1']:.3f} "
            f"(TP {b['tp']}, FP {b['fp']}, FN {b['fn']}, TN {b['tn']})",
            "",
        ]
    if "case_type" in R:
        c = R["case_type"]
        L += [
            "## Criminal / non-criminal / uncertain",
            f"accuracy {c['accuracy']:.3f} · macro-F1 {c['macro_avg']['f1']:.3f} "
            f"(95% bootstrap CI {c['macro_f1_ci95'][0]:.3f}–{c['macro_f1_ci95'][1]:.3f})",
            "",
            prf_table(c["per_class"]),
            "",
            M.confusion_markdown(c["confusion_matrix"], c["labels"]),
            "",
        ]
    if "doc_type" in R:
        d = R["doc_type"]
        L += [
            "## Document type",
            f"accuracy {d['accuracy']:.3f} · macro-F1 {d['macro_avg']['f1']:.3f}",
            "",
            prf_table(d["per_class"]),
            "",
            M.confusion_markdown(d["confusion_matrix"], d["labels"]),
            "",
        ]
    if "categories" in R:
        c = R["categories"]
        L += [
            "## Sensitive-information categories (multi-label: category flagged = score > 0)",
            "",
            prf_table(c["per_label"], "all", with_rates=True),
            "",
            f"micro-avg P/R/F1: {c['micro_avg']['precision']:.3f} / {c['micro_avg']['recall']:.3f} / {c['micro_avg']['f1']:.3f} · "
            f"macro-F1: {c['macro_avg']['f1']:.3f} · subset accuracy: {c['subset_accuracy']:.3f} · "
            f"label accuracy: {c['label_accuracy']:.3f} · pooled FPR/FNR: {c['micro_avg']['fpr']:.3f} / {c['micro_avg']['fnr']:.3f}",
            "",
        ]
    if "level" in R:
        v = R["level"]
        o = v["ordinal"]
        L += [
            "## Sensitivity level (LOW/MEDIUM/HIGH/CRITICAL)",
            f"accuracy {v['accuracy']:.3f} (95% CI {v['accuracy_ci95'][0]:.3f}–{v['accuracy_ci95'][1]:.3f}) · "
            f"macro-F1 {v['macro_avg']['f1']:.3f} (CI {v['macro_f1_ci95'][0]:.3f}–{v['macro_f1_ci95'][1]:.3f}) · "
            f"within-one-level {o['within_one']:.3f} · MAE {o['mae_levels']:.2f} levels · "
            f"**under-estimated {_pct(o['under_estimated'])}**, over-estimated {_pct(o['over_estimated'])}",
            "",
            prf_table(v["per_class"]),
            "",
            M.confusion_markdown(v["confusion_matrix"], v["labels"]),
            "",
        ]
    s = R["safety"]
    L += [
        "## Safety: protection routing, review hold and silent under-protection",
        f"- Computed PQC routing accuracy: **{s['pqc_routing_accuracy']:.3f}**",
        f"- Effective protection accuracy (including fail-closed holds): **{s['effective_protection_accuracy']:.3f}**",
        f"- Held for human review: **{s['held']} / {s['documents']}** ({_pct(s['hold_rate'])})",
        f"- Automated result wrong (case type or level): {s['wrong_total']} of {s['wrong_total'] + s['right_total']} analysed; "
        f"of those, held for review: {s['wrong_but_held']} → **error-capture rate {_pct(s['error_capture_rate'])}**",
        f"- Hold precision (held docs that really had an error): {_pct(s['hold_precision'])}",
        f"- **Silently under-protected** (truth needs PQC, effective protection STANDARD, not held): "
        f"**{len(s['silent_under_protected'])}** = {_pct(s['under_protection_rate'])} → {s['silent_under_protected'] or 'none'}",
        "",
    ]
    if s.get("routing_effective"):
        L += [
            "Routing confusion (effective protection; rows = what the label requires):",
            "",
            M.confusion_markdown(s["routing_effective"]["confusion_matrix"], s["routing_effective"]["labels"]),
            "",
        ]
    L += ["## By difficulty", "| slice | n | case-type acc | level exact | held |", "|---|---|---|---|---|"]
    for k, v in R["by_difficulty"].items():
        L.append(f"| {k} | {v['n']} | {v['case_type_acc']:.2f} | {v['level_exact']:.2f} | {v['held_rate']:.2f} |")
    L += ["", "## Processing time (ms per document)", "| stage | mean | median | p95 | max |", "|---|---|---|---|---|"]
    for k, v in R["timing_ms"].items():
        if k != "wall_clock_per_document_s":
            L.append(f"| {k} | {v['mean']:.1f} | {v['median']:.1f} | {v['p95']:.1f} | {v['max']:.1f} |")
    w = R["timing_ms"]["wall_clock_per_document_s"]
    L.append(f"\nWall-clock per document: mean {w['mean']:.2f}s, median {w['median']:.2f}s, p95 {w['p95']:.2f}s.")
    return "\n".join(L)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--labels", required=True)
    ap.add_argument("--pdf-dir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--modes", default="rules", help="comma list: rules, regex")
    ap.add_argument("--bootstrap", type=int, default=1000)
    a = ap.parse_args(argv)

    rows = list(load_labels(a.labels))
    env = environment_info()
    os.makedirs(a.out, exist_ok=True)
    for mode in [m.strip() for m in a.modes.split(",") if m.strip()]:
        if mode not in ("rules", "regex"):
            sys.exit(f"[abort] unsupported mode {mode!r}; only offline 'rules' and 'regex' modes exist.")
        print(f"[{mode}] analysing {len(rows)} documents …", flush=True)
        preds = run_predictions(
            rows, a.pdf_dir, mode, progress=lambda i, n, d: print(f"  {i}/{n} {d}", end="\r", flush=True)
        )
        print()
        R = evaluate(rows, preds, a.bootstrap)
        R["mode"], R["environment"] = mode, env
        save_jsonl(os.path.join(a.out, f"predictions_{mode}.jsonl"), preds)
        with open(os.path.join(a.out, f"classification_metrics_{mode}.json"), "w", encoding="utf-8") as f:
            json.dump(R, f, indent=2, default=str)
        pdr = per_document_rows(rows, preds)
        with open(os.path.join(a.out, f"per_document_{mode}.csv"), "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(pdr[0].keys()))
            w.writeheader()
            w.writerows(pdr)
        with open(os.path.join(a.out, f"classification_report_{mode}.md"), "w", encoding="utf-8") as f:
            f.write(render_markdown(f"{os.path.basename(os.path.normpath(a.out))} / {mode}", R, env))
        if "level" in R:
            render_confusion_matrix_png(
                R["level"]["confusion_matrix"],
                R["level"]["labels"],
                f"Sensitivity Level Confusion Matrix ({mode})",
                os.path.join(a.out, f"confusion_matrix_level_{mode}.png"),
            )
        if R["safety"].get("routing_effective"):
            render_confusion_matrix_png(
                R["safety"]["routing_effective"]["confusion_matrix"],
                R["safety"]["routing_effective"]["labels"],
                f"Effective PQC Routing Confusion Matrix ({mode})",
                os.path.join(a.out, f"confusion_matrix_routing_{mode}.png"),
            )
        print(f"[{mode}] wrote report to {a.out}/classification_report_{mode}.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
