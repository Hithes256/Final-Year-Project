"""Turn a KanoonGPT sample (parquet/CSV) into a labelling workspace for REAL judgments:
  * picks N rows (seeded; biased toward criminal matters), downloads their PDFs from the dataset's own
    PDF links, and writes labels_template.csv with
      - `ref_*` columns pre-filled from KanoonGPT's structured fields (the metadata ground truth), and
      - EMPTY `label_*` columns for a human to fill in (case type, document type, 7 categories, level).
  * copies LABELING_GUIDE.md next to it.
Column names in the dataset are auto-detected (case-insensitive aliases); override with --map field=column.

    python -m evaluation.prepare_labeling_sheet --sample data/indian_case_laws_sample_v1.parquet --n 100 \
        --out evaluation/data/kanoon_real --seed 42
Label the sheet BEFORE running the system on it, and do not change labels after seeing system output.
Needs internet for the PDF download only (use --no-download to produce the sheet without PDFs).
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import os
import random
import re
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from evaluation.common import CATEGORIES
from evaluation.metrics import normalize_date

ALIASES = {
    "court": ["court_name", "court", "court_title"],
    "case_number": ["docket_number", "case_number", "case_no", "docket_no", "caseno"],
    "cnr_number": ["cnr", "cnr_number", "cnr_no"],
    "date": ["decision_date", "judgment_date", "date_of_judgment", "order_date", "date"],
    "judge": ["presiding_judge", "judge", "judges", "judge_name", "coram", "bench"],
    "petitioner": ["party_petitioner", "petitioner", "appellant", "party_1"],
    "respondent": ["party_respondent", "respondent", "party_2"],
    "disposition": ["disposition_text", "disposition", "outcome", "result"],
    "case_title": ["case_title", "title"],
    "pdf_url": ["source_pdf_s3_url", "pdf_url", "pdf_link", "source_pdf_url", "url"],
}
CRIMINAL_HINT = re.compile(r"\b(?:crl|cr\.?\s?(?:misc|a|rev|\.?m\.?c)|criminal|bail|sessions|ndps|pocso|fir)\b", re.I)
TEMPLATE_COLUMNS = (["doc_id", "file", "n_pages", "scanned", "difficulty", "note", "label_is_legal", "label_case_type",
                     "label_doc_type"] + [f"label_{c}" for c in CATEGORIES] +
                    ["label_level"] + [f"ref_{f}" for f in ("court", "case_number", "cnr_number", "date", "judge",
                                                            "petitioner", "respondent", "disposition")] + ["annotator", "status"])


def resolve_columns(columns, overrides: dict | None = None) -> dict:
    low = {c.lower(): c for c in columns}
    out = {}
    for field, names in ALIASES.items():
        out[field] = next((low[n] for n in names if n in low), None)
    for field, col in (overrides or {}).items():
        if col not in columns:
            raise ValueError(f"--map {field}={col}: no such column")
        out[field] = col
    return out


def _val(row, col):
    if col is None:
        return ""
    v = row.get(col)
    return "" if v is None or str(v).lower() in ("nan", "none", "nat") else str(v).strip()


def default_downloader(url: str) -> bytes:
    import requests
    last = None
    for _ in range(3):
        try:
            r = requests.get(url, timeout=30)
            r.raise_for_status()
            return r.content
        except Exception as e:
            last = e
    raise last


def build_sheet(df, out_dir: str, n: int = 100, seed: int = 42, criminal_fraction: float = 0.7,
                overrides: dict | None = None, download: bool = True, downloader=default_downloader) -> dict:
    cols = resolve_columns(list(df.columns), overrides)
    if not cols["pdf_url"] and download:
        raise ValueError("No PDF-link column found; pass --map pdf_url=<column> or use --no-download")
    rng = random.Random(seed)
    records = df.to_dict("records")
    hinted = [r for r in records if CRIMINAL_HINT.search(f"{_val(r, cols['case_title'])} {_val(r, cols['case_number'])}")]
    others = [r for r in records if r not in hinted] if len(records) < 50000 else [r for r in records[:50000]]
    rng.shuffle(hinted)
    rng.shuffle(others)
    k = min(len(hinted), int(round(n * criminal_fraction)))
    picked = hinted[:k] + others[:max(0, n - k)]
    rng.shuffle(picked)

    os.makedirs(os.path.join(out_dir, "pdfs"), exist_ok=True)
    rows, failures = [], []
    for i, r in enumerate(picked):
        url = _val(r, cols["pdf_url"])
        doc_id = f"K{i + 1:04d}_{hashlib.sha1((url or str(i)).encode()).hexdigest()[:6]}"
        fn, pages, status = f"{doc_id}.pdf", "", "to_label"
        if download:
            try:
                data = downloader(url)
                with open(os.path.join(out_dir, "pdfs", fn), "wb") as f:
                    f.write(data)
                try:
                    import pymupdf as fitz
                except ImportError:
                    import fitz
                with fitz.open(stream=data, filetype="pdf") as d:
                    pages = len(d)
            except Exception as e:
                failures.append({"doc_id": doc_id, "url": url, "error": f"{type(e).__name__}: {e}"})
                continue
        else:
            status = "pdf_missing"
        row = {c: "" for c in TEMPLATE_COLUMNS}
        row.update({"doc_id": doc_id, "file": fn, "n_pages": pages, "status": status})
        for f in ("court", "case_number", "cnr_number", "judge", "petitioner", "respondent", "disposition"):
            row[f"ref_{f}"] = _val(r, cols[f])
        d = _val(r, cols["date"])
        row["ref_date"] = normalize_date(d) or d
        rows.append(row)

    path = os.path.join(out_dir, "labels_template.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=TEMPLATE_COLUMNS)
        w.writeheader()
        w.writerows(rows)
    if failures:
        with open(os.path.join(out_dir, "download_failures.csv"), "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["doc_id", "url", "error"])
            w.writeheader()
            w.writerows(failures)
    guide = os.path.join(os.path.dirname(os.path.abspath(__file__)), "LABELING_GUIDE.md")
    if os.path.exists(guide):
        shutil.copy(guide, os.path.join(out_dir, "LABELING_GUIDE.md"))
    return {"sheet": path, "rows": len(rows), "download_failures": len(failures), "columns_resolved": cols,
            "criminal_hinted_selected": k}


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sample", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--n", type=int, default=100)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--criminal-fraction", type=float, default=0.7)
    ap.add_argument("--map", action="append", default=[], help="field=column, e.g. court=court_name")
    ap.add_argument("--no-download", action="store_true")
    a = ap.parse_args(argv)
    import pandas as pd
    df = pd.read_parquet(a.sample) if a.sample.endswith(".parquet") else pd.read_csv(a.sample)
    overrides = dict(m.split("=", 1) for m in a.map)
    res = build_sheet(df, a.out, a.n, a.seed, a.criminal_fraction, overrides, download=not a.no_download)
    print("Resolved dataset columns:")
    for k, v in res["columns_resolved"].items():
        print(f"  {k:12s} <- {v}")
    print(f"\nWrote {res['rows']} rows to {res['sheet']} ({res['download_failures']} download failures).")
    print("Next: fill the label_* columns by hand (see LABELING_GUIDE.md), then run evaluate_classification / evaluate_metadata.")


if __name__ == "__main__":
    main()
