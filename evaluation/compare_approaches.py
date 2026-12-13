"""Fair, paired comparison of offline detection approaches on the SAME labelled PDFs,
plus historical v2.0 vs newly measured v3.0 comparative reporting.

    regex          format/syntax patterns only                               (offline)
    rules          regex + domain keywords + context rules + ambiguity guard (offline, default)
    rules_noguard  ablation: regex + domain keywords without ambiguity guard (offline)

    python -m evaluation.compare_approaches --labels evaluation/data/labeled/labels.csv \
        --pdf-dir evaluation/data/labeled/pdfs --out evaluation/results/comparison
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import os
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import config
from evaluation import metrics as M
from evaluation.common import CATEGORIES, LEVELS, analysis_to_prediction, cell, environment_info, load_labels, truth_bool
from evaluation.evaluate_classification import evaluate
from evaluation.visualize import render_comparison_bars_png
from modules import pipeline as pl

APPROACHES = {
    "regex": {"mode": "regex", "guard": True, "label": "New Regex only (v3)"},
    "rules": {"mode": "rules", "guard": True, "label": "New Regex + Keywords + Guard (v3)"},
    "rules_noguard": {"mode": "rules", "guard": False, "label": "New Regex + Keywords, no Guard (v3)"},
}

DEFAULT_HIST_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "results",
    "historical_v2_baseline",
    "comparison_v2.json",
)


def mcnemar_exact(b: int, c: int) -> float:
    """Exact two-sided McNemar p-value. b = A right & B wrong, c = A wrong & B right."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2**n)


def signature(p: dict) -> tuple:
    if not p["ok"]:
        return ("unanalysed", p.get("reason"))
    return (
        p["case_type"],
        p["doc_type"],
        p["score"],
        p["level"],
        tuple(sorted(c for c, v in p["categories"].items() if v)),
        p["review_required"],
    )


def run_approach(name: str, rows: list, pdf_dir: str, repeats: int) -> dict:
    spec = APPROACHES[name]
    old_guard = config.AMBIGUITY_GUARD
    config.AMBIGUITY_GUARD = spec["guard"]
    try:
        runs = []
        for _ in range(repeats):
            preds = []
            for r in rows:
                with open(os.path.join(pdf_dir, r["file"]), "rb") as f:
                    data = f.read()
                t0 = time.perf_counter()
                a = pl.analyze_pdf(data, mode=spec["mode"])
                p = analysis_to_prediction(a, time.perf_counter() - t0)
                p["doc_id"] = r["doc_id"]
                p["analysis_mode"] = a.get("analysis_mode")
                preds.append(p)
            runs.append(preds)
    finally:
        config.AMBIGUITY_GUARD = old_guard
    first = runs[0]
    consistent = sum(all(signature(run[i]) == signature(first[i]) for run in runs) for i in range(len(first)))
    return {"preds": first, "all_runs": runs, "consistency": consistent / len(first), "repeats": repeats}


def fpr_fnr(R: dict) -> dict:
    out = {}
    tot = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    for c, b in R["categories"]["per_label"].items():
        for k in tot:
            tot[k] += b[k]
        out[c] = {
            "fpr": M.safe_div(b["fp"], b["fp"] + b["tn"]),
            "fnr": M.safe_div(b["fn"], b["fn"] + b["tp"]),
            "fp": b["fp"],
            "fn": b["fn"],
            "tp": b["tp"],
            "tn": b["tn"],
        }
    out["_pooled"] = {"fpr": M.safe_div(tot["fp"], tot["fp"] + tot["tn"]), "fnr": M.safe_div(tot["fn"], tot["fn"] + tot["tp"]), **tot}
    return out


def correctness_vectors(rows: list, preds: list) -> dict:
    by = {p["doc_id"]: p for p in preds}
    v: dict[str, dict] = {"case_type": {}, "level": {}, "category_decisions": {}, "needs_pqc_protected": {}}
    for r in rows:
        p = by[r["doc_id"]]
        d = r["doc_id"]
        if cell(r, "label_case_type"):
            v["case_type"][d] = (p["case_type"] if p["ok"] else "UNCERTAIN") == cell(r, "label_case_type")
        if p["ok"] and cell(r, "label_level"):
            v["level"][d] = p["level"] == cell(r, "label_level")
        if p["ok"]:
            for c in CATEGORIES:
                t = truth_bool(r, f"label_{c}")
                if t is not None:
                    v["category_decisions"][(d, c)] = bool(p["categories"][c]) == t
        if cell(r, "label_level") in ("HIGH", "CRITICAL"):
            v["needs_pqc_protected"][d] = (p["effective_protection"] if p["ok"] else "PQC") == "PQC"
    return v


def paired(va: dict, vb: dict) -> dict:
    out = {}
    for task in va:
        keys = set(va[task]) & set(vb[task])
        b = sum(va[task][k] and not vb[task][k] for k in keys)
        c = sum(vb[task][k] and not va[task][k] for k in keys)
        out[task] = {"n": len(keys), "only_A_correct": b, "only_B_correct": c, "p_value": mcnemar_exact(b, c)}
    return out


def agreement(rows: list, pa: list, pb: list) -> dict:
    A, B = {p["doc_id"]: p for p in pa}, {p["doc_id"]: p for p in pb}
    ids = [r["doc_id"] for r in rows if A[r["doc_id"]]["ok"] and B[r["doc_id"]]["ok"]]
    out = {}
    for field in ("case_type", "level"):
        x, y = [A[i][field] for i in ids], [B[i][field] for i in ids]
        out[field] = {
            "n": len(ids),
            "agreement": M.safe_div(sum(a == b for a, b in zip(x, y)), len(ids)),
            "kappa": M.cohen_kappa(x, y),
        }
    return out


def time_stats(preds: list) -> dict:
    w = sorted(p["elapsed_s"] * 1000 for p in preds)
    stage: dict[str, list] = {}
    for p in preds:
        for k, val in (p.get("timings_ms") or {}).items():
            stage.setdefault(k, []).append(val)
    return {
        "wall_ms_mean": statistics.fmean(w),
        "wall_ms_median": statistics.median(w),
        "wall_ms_p95": w[min(len(w) - 1, int(0.95 * len(w)))],
        "stage_mean_ms": {k: statistics.fmean(v) for k, v in stage.items()},
    }


def _load_historical(path: str | None) -> dict | None:
    if not path or not os.path.exists(path):
        return None
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return None


def render(report: dict) -> str:
    A = report["approaches"]
    names = list(A)
    L = [
        "# Detection-approach comparison (same PDFs, same labels, same scoring)",
        "",
        f"Documents: {report['n_documents']} · repeats per document: {report['repeats']} · "
        f"{report['environment'].get('cpu')} · Python {report['environment'].get('python')}",
        "",
        "## Headline (newly measured v3.0)",
        "",
        "| metric | " + " | ".join(APPROACHES[n]["label"] for n in names) + " |",
        "|---|" + "---|" * len(names),
    ]

    def row(label, fn):
        L.append(f"| {label} | " + " | ".join(fn(A[n]) for n in names) + " |")

    f3 = lambda x: f"{x:.3f}"
    row("Legal verification accuracy", lambda a: f3(a["metrics"]["legal_verification"]["accuracy"]))
    row("Case type accuracy", lambda a: f3(a["metrics"]["case_type"]["accuracy"]))
    row("Case type macro-F1", lambda a: f3(a["metrics"]["case_type"]["macro_avg"]["f1"]))
    row("Categories: micro precision", lambda a: f3(a["metrics"]["categories"]["micro_avg"]["precision"]))
    row("Categories: micro recall", lambda a: f3(a["metrics"]["categories"]["micro_avg"]["recall"]))
    row("Categories: micro F1", lambda a: f3(a["metrics"]["categories"]["micro_avg"]["f1"]))
    row("Categories: macro F1", lambda a: f3(a["metrics"]["categories"]["macro_avg"]["f1"]))
    row("Categories: subset exact-match accuracy", lambda a: f3(a["metrics"]["categories"]["subset_accuracy"]))
    row("**False-positive rate** (pooled)", lambda a: f3(a["fpr_fnr"]["_pooled"]["fpr"]))
    row("**False-negative rate** (pooled)", lambda a: f3(a["fpr_fnr"]["_pooled"]["fnr"]))
    row("Level accuracy", lambda a: f3(a["metrics"]["level"]["accuracy"]))
    row("Level within one step", lambda a: f3(a["metrics"]["level"]["ordinal"]["within_one"]))
    row("Level under-estimated", lambda a: f3(a["metrics"]["level"]["ordinal"]["under_estimated"]))
    row("Computed PQC routing accuracy", lambda a: f3(a["metrics"]["safety"]["pqc_routing_accuracy"]))
    row("Effective protection accuracy", lambda a: f3(a["metrics"]["safety"]["effective_protection_accuracy"]))
    row("**Silently under-protected** (docs)", lambda a: f"{len(a['metrics']['safety']['silent_under_protected'])}")
    row("Held for human review", lambda a: f"{a['metrics']['safety']['held']}/{a['metrics']['safety']['documents']}")
    row("Error-capture rate of the hold", lambda a: f3(a["metrics"]["safety"]["error_capture_rate"]))
    row("Wall-clock ms / document (mean · p95)", lambda a: f"{a['time']['wall_ms_mean']:.0f} · {a['time']['wall_ms_p95']:.0f}")
    row("Run-to-run consistency", lambda a: f"{100 * a['consistency']:.1f}% ({a['repeats']} runs)")

    hist = report.get("historical_v2")
    if hist:
        ha = hist.get("approaches", {})
        L += [
            "",
            "## Historical v2.0 vs Newly Measured v3.0 Comparison (38-doc shipped benchmark)",
            "",
            "| Method | Category Micro P | Category Micro R | Category Micro F1 | Pooled FPR | Pooled FNR | Level Acc | PQC Routing Acc | Silent Under-Protected | Mean ms/doc |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ]
        for key, label in (
            ("regex", "Historical v2.0: Regex Only"),
            ("rules", "Historical v2.0: Regex + Keywords + Guard"),
            ("rules_noguard", "Historical v2.0: Regex + Keywords (no Guard)"),
        ):
            if key in ha:
                m = ha[key]["metrics"]
                ff = ha[key]["fpr_fnr"]["_pooled"]
                L.append(
                    f"| {label} | {m['categories']['micro_avg']['precision']:.3f} | "
                    f"{m['categories']['micro_avg']['recall']:.3f} | {m['categories']['micro_avg']['f1']:.3f} | "
                    f"{ff['fpr']:.3f} | {ff['fnr']:.3f} | {m['level']['accuracy']:.3f} | "
                    f"{m['safety']['routing_effective']['accuracy']:.3f} | "
                    f"{len(m['safety']['silent_under_protected'])} | {ha[key]['time']['wall_ms_mean']:.1f} |"
                )
        for key in names:
            m = A[key]["metrics"]
            ff = A[key]["fpr_fnr"]["_pooled"]
            L.append(
                f"| **New v3.0: {APPROACHES[key]['label']}** | {m['categories']['micro_avg']['precision']:.3f} | "
                f"{m['categories']['micro_avg']['recall']:.3f} | {m['categories']['micro_avg']['f1']:.3f} | "
                f"{ff['fpr']:.3f} | {ff['fnr']:.3f} | {m['level']['accuracy']:.3f} | "
                f"{m['safety']['effective_protection_accuracy']:.3f} | "
                f"{len(m['safety']['silent_under_protected'])} | {A[key]['time']['wall_ms_mean']:.1f} |"
            )

    L += [
        "",
        "## Per-category comparison (Precision / Recall / F1 / FPR / FNR)",
        "",
        "| category | " + " | ".join(f"{APPROACHES[n]['label']} (P / R / F1 · FPR / FNR)" for n in names) + " |",
        "|---|" + "---|" * len(names),
    ]
    for c in CATEGORIES:
        cells = []
        for n in names:
            pl_c = A[n]["metrics"]["categories"]["per_label"][c]
            ff_c = A[n]["fpr_fnr"][c]
            cells.append(f"{pl_c['precision']:.2f} / {pl_c['recall']:.2f} / {pl_c['f1']:.2f} · {ff_c['fpr']:.2f} / {ff_c['fnr']:.2f}")
        L.append(f"| {c} | " + " | ".join(cells) + " |")

    L += [
        "",
        "## Paired significance (exact McNemar; A vs B on the SAME items)",
        "",
        "| A vs B | task | n | only A right | only B right | p-value |",
        "|---|---|---|---|---|---|",
    ]
    for pair, res in report["paired"].items():
        for task, r in res.items():
            L.append(f"| {pair} | {task} | {r['n']} | {r['only_A_correct']} | {r['only_B_correct']} | {r['p_value']:.4f} |")

    L += ["", "## Agreement between approaches (Cohen's kappa)", "", "| pair | field | n | agreement | kappa |", "|---|---|---|---|---|"]
    for pair, res in report["agreement"].items():
        for fld, r in res.items():
            L.append(f"| {pair} | {fld} | {r['n']} | {r['agreement']:.3f} | {r['kappa']:.3f} |")

    L += ["", "## Silent under-protection (documents whose label needs PQC but were routed STANDARD and not held)", ""]
    for n in names:
        L.append(f"- {APPROACHES[n]['label']}: {A[n]['metrics']['safety']['silent_under_protected'] or 'none'}")
    return "\n".join(L)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--labels", required=True)
    ap.add_argument("--pdf-dir", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--approaches", default="regex,rules,rules_noguard")
    ap.add_argument("--repeats", type=int, default=3, help="runs per document for the consistency check")
    ap.add_argument("--bootstrap", type=int, default=500)
    ap.add_argument("--historical", default=DEFAULT_HIST_PATH)
    a = ap.parse_args(argv)

    rows = load_labels(a.labels)
    hist = _load_historical(a.historical)
    report: dict = {
        "n_documents": len(rows),
        "repeats": a.repeats,
        "environment": environment_info(),
        "approaches": {},
        "paired": {},
        "agreement": {},
        "historical_v2": hist,
    }
    vec, preds = {}, {}
    for name in [x.strip() for x in a.approaches.split(",") if x.strip()]:
        if name not in APPROACHES:
            sys.exit(f"unknown approach {name!r}; choose from {list(APPROACHES)}")
        print(f"[{name}] analysing {len(rows)} documents x {a.repeats} run(s) …", flush=True)
        res = run_approach(name, rows, a.pdf_dir, a.repeats)
        R = evaluate(rows, res["preds"], a.bootstrap)
        report["approaches"][name] = {
            "metrics": R,
            "fpr_fnr": fpr_fnr(R),
            "time": time_stats(res["preds"]),
            "consistency": res["consistency"],
            "repeats": res["repeats"],
        }
        vec[name], preds[name] = correctness_vectors(rows, res["preds"]), res["preds"]

    names = list(report["approaches"])
    for i, x in enumerate(names):
        for y in names[i + 1:]:
            report["paired"][f"{x} vs {y}"] = paired(vec[x], vec[y])
            report["agreement"][f"{x} vs {y}"] = agreement(rows, preds[x], preds[y])

    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "comparison.json"), "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, default=str)
    md = render(report)
    with open(os.path.join(a.out, "comparison_report.md"), "w", encoding="utf-8") as f:
        f.write(md)

    with open(os.path.join(a.out, "per_document_comparison.csv"), "w", newline="", encoding="utf-8") as f:
        cols = ["doc_id", "true_case", "true_level"] + [f"{n}_{k}" for n in names for k in ("case", "level", "held")]
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        for r in rows:
            d = {"doc_id": r["doc_id"], "true_case": cell(r, "label_case_type"), "true_level": cell(r, "label_level")}
            for n in names:
                p = next(q for q in preds[n] if q["doc_id"] == r["doc_id"])
                d.update(
                    {
                        f"{n}_case": p.get("case_type"),
                        f"{n}_level": p.get("level"),
                        f"{n}_held": (not p["ok"]) or p.get("review_required"),
                    }
                )
            w.writerow(d)

    # Render comparison chart PNG (historical vs newly measured)
    series = []
    if hist and "approaches" in hist:
        for key, lbl in (("regex", "v2 Regex Only"), ("rules", "v2 Rules+Guard")):
            if key in hist["approaches"]:
                m = hist["approaches"][key]["metrics"]["categories"]["micro_avg"]
                series.append((lbl, m["precision"], m["recall"], m["f1"]))
    for key in names:
        m = report["approaches"][key]["metrics"]["categories"]["micro_avg"]
        series.append((APPROACHES[key]["label"], m["precision"], m["recall"], m["f1"]))
    render_comparison_bars_png(
        series,
        "Category Detection Performance (Micro P / R / F1)",
        os.path.join(a.out, "comparison_bars.png"),
    )
    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
