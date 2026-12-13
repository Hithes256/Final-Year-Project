"""Evaluate metadata extraction (court, case number, CNR, date, judge, parties, disposition) against
reference values in the labels file (`ref_*` columns).

Reference sources:
  * the shipped synthetic benchmark: reference values known by construction;
  * REAL judgments: prepare_labeling_sheet.py fills the `ref_*` columns from the KanoonGPT dataset's own
    structured fields. Those are expected to be most reliable for court / docket number / decision date
    (structured index data) and less reliable for judge names and disposition text (verify on your sample).

    python -m evaluation.evaluate_metadata --labels <labels.csv> --pdf-dir <pdfs> --out <dir> --mode rules
Per field it reports: documents with a reference, extraction rate, exact-match rate (field-appropriate
normalisation: ISO dates, order-insensitive names, numeric parts of case numbers, alphanumeric CNR) and mean token-F1.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from evaluation import metrics as M
from evaluation.common import META_FIELDS, cell, environment_info, load_jsonl, load_labels, run_predictions, save_jsonl

RELIABILITY = {"court": "high (structured index field)", "case_number": "high (docket number)",
               "date": "high (decision date)", "cnr_number": "high where present", "petitioner": "medium",
               "respondent": "medium", "judge": "lower (free text; verify)", "disposition": "lower (free text; verify)"}


def evaluate(rows: list, preds: list) -> dict:
    by = {p["doc_id"]: p for p in preds}
    refs = [{f: cell(r, f"ref_{f}") for f in META_FIELDS} for r in rows]
    pms = [(by[r["doc_id"]].get("metadata") or {}) if by[r["doc_id"]]["ok"] else {} for r in rows]
    rep = M.metadata_report(refs, pms, META_FIELDS)
    for f in rep:
        rep[f]["reference_reliability"] = RELIABILITY.get(f, "unknown")
    docs = [r for r in refs if any(r.values())]
    overall_exact = M.safe_div(sum(v["exact_match"] * v["n_with_reference"] for v in rep.values()),
                               sum(v["n_with_reference"] for v in rep.values()))
    mism = []
    for r, ref, pm in zip(rows, refs, pms):
        for f in META_FIELDS:
            c = M.compare_field(f, ref.get(f), pm.get(f))
            if c["ref_present"] and not c["exact"]:
                mism.append({"doc_id": r["doc_id"], "field": f, "reference": ref.get(f), "predicted": pm.get(f)})
    return {"n_documents": len(rows), "n_with_any_reference": len(docs), "per_field": rep,
            "micro_exact_match": overall_exact, "mismatches": mism}


def render_markdown(R: dict, mode: str) -> str:
    L = [f"# Metadata extraction evaluation — {mode}", "",
         f"Documents: {R['n_documents']} (with any reference: {R['n_with_any_reference']}) · "
         f"micro exact-match over all reference fields: **{R['micro_exact_match']:.3f}**", "",
         "| field | n (with ref) | extracted | exact match | mean token-F1 | reference reliability |", "|---|---|---|---|---|---|"]
    for f, v in R["per_field"].items():
        L.append(f"| {f} | {v['n_with_reference']} | {v['extracted_rate']:.2f} | {v['exact_match']:.2f} | "
                 f"{v['mean_token_f1']:.2f} | {v['reference_reliability']} |")
    L += ["", f"Mismatches listed in metadata_mismatches.csv ({len(R['mismatches'])} rows) for error analysis."]
    return "\n".join(L)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--labels", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--pdf-dir")
    ap.add_argument("--predictions", help="reuse predictions_<mode>.jsonl from evaluate_classification")
    ap.add_argument("--mode", default="rules")
    a = ap.parse_args(argv)
    rows = load_labels(a.labels)
    if a.predictions:
        preds = load_jsonl(a.predictions)
    else:
        if not a.pdf_dir:
            sys.exit("--pdf-dir is required when --predictions is not given")
        preds = run_predictions(rows, a.pdf_dir, a.mode)
        save_jsonl(os.path.join(a.out, f"predictions_{a.mode}.jsonl"), preds)
    R = evaluate(rows, preds)
    R["mode"], R["environment"] = a.mode, environment_info()
    os.makedirs(a.out, exist_ok=True)
    json.dump({k: v for k, v in R.items() if k != "mismatches"}, open(os.path.join(a.out, f"metadata_metrics_{a.mode}.json"), "w"), indent=2)
    with open(os.path.join(a.out, f"metadata_mismatches_{a.mode}.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=["doc_id", "field", "reference", "predicted"])
        w.writeheader()
        w.writerows(R["mismatches"])
    md = render_markdown(R, a.mode)
    open(os.path.join(a.out, f"metadata_report_{a.mode}.md"), "w").write(md)
    print(md)


if __name__ == "__main__":
    main()
