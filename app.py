import hashlib
import os
import sys

import pandas as pd
import streamlit as st

sys.path.append(os.path.dirname(__file__))

import config
from database import database as db
from modules import pipeline as pl
from modules.ocr_processor import tesseract_available
from ui_common import (
    df_kwargs,
    highlight_evidence_html,
    lock_button,
    render_review_summary_details,
    require_keystore,
)

st.set_page_config(page_title="Criminal Judgment Cyber Defense", layout="wide")
db.init_db()
ks = require_keystore()
lock_button()

st.title("Autonomous Cyber Defense — Criminal Judgment Document Pipeline")
st.caption(
    "Page-wise OCR · offline deterministic detection (Regex + Domain Keywords + Context Rules + "
    "Ambiguity Guard) · human-in-the-loop approval gate · post-quantum protection (ML-KEM-768 / ML-DSA-65)"
)
st.caption("Other pages (sidebar): **Decrypt & Verify**, **Batch Processing**, **Review Queue**, **Admin**.")


with st.sidebar:
    st.header("Input")
    uploaded = st.file_uploader("Upload a criminal judgment PDF", type=["pdf"])
    st.markdown("---")
    analysis_mode = st.selectbox(
        "Detection profile",
        options=["rules", "regex"],
        index=0 if config.DEFAULT_ANALYSIS_MODE == "rules" else 1,
        format_func=lambda m: (
            "Full Offline Engine (Regex + Keywords + Context + Guard)"
            if m == "rules"
            else "Regex-Only Syntax Baseline"
        ),
    )
    st.success("🔒 100% Offline & Deterministic: Regex + Domain Keywords + Context + Ambiguity Guard (no LLM).")
    if not tesseract_available():
        st.warning("Tesseract OCR not found: scanned pages cannot be read (text-layer pages still work).")

    st.markdown("---")
    st.caption("Optional: browse KanoonGPT sample metadata")
    sample_path = st.text_input("Sample parquet/CSV path", "data/indian_case_laws_sample_v1.parquet")
    if st.button("Load sample metadata"):
        try:
            df = pd.read_parquet(sample_path) if sample_path.endswith(".parquet") else pd.read_csv(sample_path)
            st.session_state.sample_df = df.head(200)
            st.success(f"Loaded {len(st.session_state.sample_df)} rows.")
        except Exception as e:
            st.error(f"Could not load sample file: {e}")
    if "sample_df" in st.session_state:
        title_col = next((c for c in ("case_title", "title") if c in st.session_state.sample_df.columns), None)
        idx = st.selectbox(
            "Pick a row",
            st.session_state.sample_df.index,
            format_func=lambda i: str(st.session_state.sample_df.loc[i, title_col])[:60] if title_col else str(i),
        )
        if st.button("Fetch this judgment PDF"):
            import requests

            try:
                r = requests.get(st.session_state.sample_df.loc[idx, "source_pdf_s3_url"], timeout=30)
                r.raise_for_status()
                st.session_state.pdf_bytes, st.session_state.pdf_name = r.content, f"{idx}.pdf"
                st.success("PDF fetched from dataset source.")
            except Exception as e:
                st.error(f"Download failed: {e}")

if uploaded is not None:
    st.session_state.pdf_bytes = uploaded.read()
    st.session_state.pdf_name = uploaded.name


def get_analysis(pdf_bytes: bytes, mode_flag: str):
    key = hashlib.sha256(pdf_bytes).hexdigest() + ":" + mode_flag
    cache = st.session_state.setdefault("analysis_cache", {})
    if key not in cache:
        cache.clear()
        bar = st.progress(0.0, text="Analysing document offline…")

        def prog(done, total):
            bar.progress(done / total, text=f"Offline pipeline stage {done}/{total}")

        cache[key] = pl.analyze_pdf(pdf_bytes, mode=mode_flag, progress=prog)
        bar.empty()
    return key, cache[key]


def auto_stage_pending(analysis: dict, pdf_bytes: bytes, doc_name: str, cache_key: str) -> dict:
    """Automatically stage review-required documents in encrypted temporary custody (never main SQL)."""
    cache = st.session_state.setdefault("staged_review_cache", {})
    if cache_key not in cache:
        try:
            cache[cache_key] = pl.store_analysis(
                analysis, pdf_bytes, ks, allow_duplicate=False, filename=doc_name
            )
        except db.DuplicateDocumentError as e:
            cache[cache_key] = {
                "doc_id": None,
                "status": "PENDING_REVIEW",
                "protection_level": "PQC",
                "in_sql_registry": False,
                "duplicate_msg": str(e),
            }
    return cache[cache_key]


def store_ui(analysis, pdf_bytes, label, doc_name: str):
    allow_dup = st.checkbox("Store even if this exact PDF is already in the registry", key="allow_dup")
    if st.button(label, type="primary", key="store_btn"):
        try:
            with st.spinner("Encrypting and storing…"):
                res = pl.store_analysis(analysis, pdf_bytes, ks, allow_duplicate=allow_dup, filename=doc_name)
            st.session_state["last_store"] = res
        except db.DuplicateDocumentError as e:
            st.warning(f"{e}. Tick the box above to store a second copy.")
    res = st.session_state.get("last_store")
    if res:
        st.success(
            f"Stored as **{res['status']}** with **{res['protection_level']}** protection. "
            f"Document ID: `{res['doc_id']}`"
        )
        sz = res["seal"]["sizes"]
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Plaintext", f"{sz['plaintext']:,} B")
        c2.metric("Stored (cipher+manifest)", f"{sz['stored_total']:,} B")
        c3.metric("Storage overhead", f"{sz['overhead']:,} B")
        c4.metric("Seal time", f"{sum(res['seal']['timings_ms'].values()):.1f} ms")
        if res["status"] in ("ACTIVE", "APPROVED"):
            st.download_button(
                "📄 Download processing certificate (PDF — contains no sensitive data)",
                data=pl.certificate_for(res["doc_id"], ks),
                file_name=f"certificate_{res['doc_id']}.pdf",
                mime="application/pdf",
            )
        else:
            st.info(
                "🔒 Certificate generation and document release are blocked until an authorized reviewer "
                "approves this document in the **Review Queue**."
            )


if "pdf_bytes" in st.session_state:
    pdf_bytes = st.session_state.pdf_bytes
    doc_name = st.session_state.get("pdf_name", "document.pdf")
    st.subheader(f"Document: {doc_name}")
    key, A = get_analysis(pdf_bytes, analysis_mode)

    # ------------------------------------------------------------------ text extraction
    st.markdown("## 1 · Page-wise extraction & text quality")
    if A.get("pages"):
        q = A["quality"]
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Pages", q["page_count"])
        c2.metric("Quality score", f"{q['quality_score']}/100")
        c3.metric("OCR pages", len(q["ocr_pages"]))
        c4.metric("Poor pages", len(q["poor_pages"]))
        with st.expander("Per-page details"):
            st.dataframe(
                pd.DataFrame(
                    [
                        {
                            "page": p.page,
                            "method": p.method,
                            "quality": p.quality_score,
                            "usable": p.usable,
                            "blank": p.blank,
                            "chars": len(p.text),
                            "issues": "; ".join(p.issues + ([p.ocr_error] if p.ocr_error else [])),
                        }
                        for p in A["pages"]
                    ]
                ),
                **df_kwargs(),
            )
        with st.expander("Extracted text (preview, page 1)"):
            st.text(A["pages"][0].text[:3000])
    if not A["ok"]:
        staged = auto_stage_pending(A, pdf_bytes, doc_name, key)
        st.error(f"⛔ Cannot read this document reliably: {A.get('error')}")
        st.warning(
            "It has been automatically sent to the **Human Review Queue** in encrypted temporary custody (PQC) "
            "and was **not** added to the main SQL registry."
        )
        render_review_summary_details(
            doc_name=doc_name,
            doc_type=(A.get("display") or {}).get("doc_type", "Unreadable"),
            doc_category=(A.get("display") or {}).get("document_category", "UNREADABLE"),
            case_type=(A.get("display") or {}).get("case_type", "UNCERTAIN"),
            sensitivity_level="HIGH",
            sensitivity_score=None,
            recommended_protection="PQC",
            applied_protection="PQC",
            breakdown={},
            validation=A.get("validation") or {},
            analysis_error=A.get("error"),
            plaintext_bytes=len(pdf_bytes),
            is_legal=False,
        )
        if staged.get("duplicate_msg"):
            st.info(f"Already held or registered: {staged['duplicate_msg']}")
        elif staged.get("doc_id"):
            st.info(
                f"🔒 Staged in encrypted temporary storage (`{staged['doc_id']}`). "
                "Open **Review Queue** in the sidebar to Approve, Reject, or Request Re-evaluation."
            )
        st.stop()

    D, V, S = A["display"], A["validation"], A["sensitivity"]

    # ------------------------------------------------------------------ intelligence
    st.markdown("## 2 · Document intelligence & domain validation")
    mode_desc = (
        "regex-only syntax baseline"
        if A.get("analysis_mode") == "regex"
        else "Regex + Domain Keywords + Context Rules + Ambiguity Guard"
    )
    st.info(f"Offline deterministic analysis ({mode_desc}) — no language model involved.")
    c1, c2 = st.columns(2)
    with c1:
        st.metric("Legal judgment?", "YES" if D["is_legal"] else "NO", f"{D['legal_conf']}% confidence")
        st.metric("Document category", D.get("document_category", "VALID_LEGAL_JUDGMENT"))
        st.metric("Document type", D.get("document_subtype") or D["doc_type"])
        st.metric(
            "Case category",
            f"{D.get('case_category', D['case_type'])} ({D.get('case_confidence', 0)}%)",
            delta="Conflict detected" if D.get("case_conflict") else D["case_type"],
        )
    with c2:
        st.json(D["metadata"])

    # ------------------------------------------------------------------ validation
    st.markdown("## 3 · Deterministic validation & Human Approval Gate")
    if V["review_required"]:
        staged = auto_stage_pending(A, pdf_bytes, doc_name, key)
        if V.get("notice_message"):
            st.error(f"⚠️ {V['notice_message']}")
        else:
            st.error(
                "⚠️ SENT TO HUMAN APPROVAL — Doubtful, conflicting, or incomplete document detected. "
                "Held in encrypted temporary custody and NOT added to the main SQL registry."
            )
        render_review_summary_details(
            doc_name=doc_name,
            doc_type=D.get("document_subtype") or D["doc_type"],
            doc_category=D.get("document_category", "UNKNOWN"),
            case_type=D.get("case_category") or D["case_type"],
            sensitivity_level=S["sensitivity_level"],
            sensitivity_score=S["sensitivity_score"],
            recommended_protection=A["computed_protection"],
            applied_protection=A["protection_level"],
            breakdown=S["breakdown"],
            validation=V,
            policy_reason=S.get("policy_reason"),
            plaintext_bytes=len(pdf_bytes),
            metadata=D.get("metadata"),
            is_legal=D.get("is_legal"),
            legal_conf=D.get("legal_conf"),
        )
    elif V.get("non_legal_blocked"):
        nl_res = auto_stage_pending(A, pdf_bytes, doc_name, key)
        subtype = D.get("non_legal_subtype") or "General Non-Legal Document"
        st.warning(
            f"🚫 **NON-LEGAL DOCUMENT (`{subtype}`)** — This file is clearly not a legal judgment and was **not** added "
            "to the SQL judgment registry or the Human Review Queue under the current policy."
        )
        st.caption(V.get("what_identified", ""))
    else:
        st.success(
            f"Verified legal judgment (**{D.get('case_category', D['case_type'])}**, "
            f"legal confidence {D['legal_conf']}%): eligible for automatic storage with **{A['computed_protection']}** protection."
        )

    # ------------------------------------------------------------------ scoring
    st.markdown("## 4 · Explainable sensitivity score")
    st.caption(S["disclaimer"])
    st.caption("Formula: " + S["formula"])
    if S.get("policy_reason"):
        st.caption("Risk floor: " + S["policy_reason"])
    score, level = S["sensitivity_score"], S["sensitivity_level"]
    color = {"LOW": "green", "MEDIUM": "orange", "HIGH": "red", "CRITICAL": "violet"}[level]
    st.markdown(f"### Score: **{score}/100** — Level: :{color}[**{level}**]")
    st.progress(score / 100)
    rows = []
    for cat, b in S["breakdown"].items():
        rows.append(
            {
                "Category": cat,
                "Rules fired (pages)": "; ".join(
                    f"{r} p.{','.join(map(str, p[:4]))}" for r, p in b["rule_pages"].items()
                )
                or "-",
                "Rule strength": f"{b['rule_strength']:.2f}" if b["category_score"] > 0 else "-",
                "Guard suppressed": b.get("suppressed_count", 0),
                "Verified snippets": len(b["verified_evidence"]),
                "Score": b["category_score"],
                "Max": b["max_possible"],
                "Source": b["score_source"],
                "% of raw": b["contribution_pct"],
            }
        )
    st.dataframe(pd.DataFrame(rows), **df_kwargs())
    with st.expander("Per-category explanation, highlighted evidence & Ambiguity Guard audit (local only)"):
        for cat, b in S["breakdown"].items():
            st.markdown(f"**{cat}** — {b['explanation']}")
            for e in b["verified_evidence"]:
                hl = highlight_evidence_html(e.get("snippet", ""), e.get("matched_text"))
                st.markdown(
                    f"- [p.{e.get('page_start', '?')}] `{e.get('rule_id', '')}` (strength={e.get('rule_strength', 0):.2f}): {hl}",
                    unsafe_allow_html=True,
                )
            for sf in b.get("suppressed_findings", []):
                st.caption(f"🛡️ Suppressed `{sf['rule_id']}` (p.{sf['page']}): {sf['guard_reason']}")
    with st.expander("Processing time per stage"):
        st.dataframe(pd.DataFrame([{"stage": k, "ms": v} for k, v in A["timings_ms"].items()]), **df_kwargs())

    # ------------------------------------------------------------------ routing & storage
    st.markdown("## 5 · Protection routing & human-gated storage")
    if V["review_required"]:
        if staged.get("duplicate_msg"):
            st.info(f"Already held or registered: {staged['duplicate_msg']}")
        else:
            st.warning(
                f"Queued automatically for Human Approval | Document ID: `{staged.get('doc_id')}` | "
                f"Recommended final protection: **{A['computed_protection']}** | "
                f"Encrypted temporary custody: **PQC** | Main SQL Registry: **Not inserted until approved**."
            )
        st.info(
            "🔒 Certificate generation, decryption, and SQL registry storage are blocked until an authorized reviewer "
            "approves this document in the **Review Queue**."
        )
    elif V.get("non_legal_blocked"):
        st.info(
            f"🚫 Non-legal handling complete (status: `{nl_res.get('status', 'NON_LEGAL')}`, "
            f"retention: `{nl_res.get('retention_action', config.REJECTED_RETENTION_POLICY)}`, "
            "SQL registry: `not inserted`, Review Queue: `skipped per policy`)."
        )
    else:
        if A["computed_protection"] == "PQC":
            st.info(f"Level **{level}** → PQC protection (ML-KEM-768 + ML-DSA-65 + AES-256-GCM).")
        else:
            st.info(f"Level **{level}** → AES-256-GCM with the persisted storage key (header bound as AAD).")
        store_ui(A, pdf_bytes, "Process & store securely", doc_name)

st.markdown("---")
st.markdown("## Secure Storage Registry")
rows = db.list_documents()
if rows:
    show_titles = st.checkbox("Decrypt registry details (case title, court) for display")
    out = []
    for r in rows:
        item = {
            "doc_id": r["doc_id"],
            "status": r["status"],
            "document_type": r["document_type"],
            "case_type": r["case_type"],
            "score": r["sensitivity_score"],
            "level": r["sensitivity_level"],
            "protection": r["protection_level"],
            "pages": r["page_count"],
            "created_at": r["created_at"],
        }
        if show_titles:
            try:
                from modules import metadata_vault as vault

                m = vault.open_blob(r["sensitive_blob"], ks.metadata_key, r["doc_id"]).get("metadata", {})
                item["case_title"], item["court"] = m.get("case_title"), m.get("court")
            except Exception:
                item["case_title"] = "(cannot decrypt)"
        out.append(item)
    st.dataframe(pd.DataFrame(out), **df_kwargs())
else:
    st.caption("No documents processed yet.")
