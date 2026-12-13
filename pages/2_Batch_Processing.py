"""Batch Processing: many PDFs through the offline deterministic pipeline; CSV of non-sensitive results."""
import os
import sys

import pandas as pd
import streamlit as st

sys.path.append(os.path.dirname(os.path.dirname(__file__)))

from database import database as db
from modules import pipeline as pl
from ui_common import df_kwargs, lock_button, require_keystore

st.set_page_config(page_title="Batch Processing", layout="wide")
db.init_db()
ks = require_keystore()
lock_button()
st.title("📦 Batch Processing")
st.caption(
    "Each PDF gets the full offline pipeline: page-wise OCR, quality check, document validation, "
    "Regex + Domain Keywords + Context Rules + Ambiguity Guard, scoring, routed protection. "
    "Uncertain documents are HELD for review."
)

mode = st.selectbox(
    "Detection profile",
    options=["rules", "regex"],
    index=0,
    format_func=lambda m: (
        "Full Offline Engine (Regex + Keywords + Context + Guard)"
        if m == "rules"
        else "Regex-Only Syntax Baseline"
    ),
)
files = st.file_uploader("Upload judgment PDFs", type=["pdf"], accept_multiple_files=True)

if files and st.button(f"Process {len(files)} document(s)", type="primary"):
    results, bar, status = [], st.progress(0.0), st.empty()
    for i, f in enumerate(files):
        status.text(f"Processing {f.name} ({i + 1}/{len(files)})…")
        data = f.read()
        try:
            res = pl.process_pdf(data, ks, mode=mode, filename=f.name)
            a, s = res["analysis"], res["stored"]
            results.append(
                {
                    "file": f.name,
                    "result": s["status"],
                    "in_sql_registry": s.get("in_sql_registry", True),
                    "doc_id": s["doc_id"],
                    "document_type": (a.get("display") or {}).get("doc_type"),
                    "case_type": (a.get("display") or {}).get("case_type"),
                    "score": a["sensitivity"]["sensitivity_score"] if a["ok"] else None,
                    "level": a["sensitivity"]["sensitivity_level"] if a["ok"] else None,
                    "protection": s["protection_level"],
                    "pages": a.get("page_count"),
                    "total_ms": s["timings_ms"].get("total_ms"),
                    "flags": len(s["flags"]),
                }
            )
        except db.DuplicateDocumentError as e:
            results.append({"file": f.name, "result": "DUPLICATE", "doc_id": e.existing_doc_id})
        except Exception as e:
            results.append({"file": f.name, "result": "ERROR", "error": f"{type(e).__name__}: {e}"})
        bar.progress((i + 1) / len(files))
    status.text("Done.")
    st.session_state["batch_results"] = results

if "batch_results" in st.session_state:
    df = pd.DataFrame(st.session_state["batch_results"])
    st.dataframe(df, **df_kwargs())
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Processed", len(df))
    c2.metric("Active", int((df["result"] == "ACTIVE").sum()))
    c3.metric("Held for review", int((df["result"] == "PENDING_REVIEW").sum()))
    c4.metric("Duplicates / errors", int(df["result"].isin(["DUPLICATE", "ERROR"]).sum()))
    st.download_button(
        "⬇️ Download results CSV",
        data=df.to_csv(index=False).encode(),
        file_name="batch_results.csv",
        mime="text/csv",
    )
