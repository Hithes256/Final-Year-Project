"""Review Queue: professional human-in-the-loop approval interface.

Every document with detected sensitive information or uncertain classification is held fail-closed
under PQC protection with status PENDING_REVIEW until an authorized reviewer approves, rejects, or
requests re-evaluation. Certificate generation and normal decryption remain blocked until approved.
"""
import os
import sys

import streamlit as st

sys.path.append(os.path.dirname(os.path.dirname(__file__)))

from database import database as db
from modules import pipeline as pl
from modules.secure_storage import SecurityError
from ui_common import lock_button, render_review_summary_details, require_keystore

st.set_page_config(page_title="Review Queue", layout="wide")
db.init_db()
ks = require_keystore()
lock_button()
st.title("🧑‍⚖️ Human Review & Approval Queue")

pending = pl.list_pending_reviews(ks)
st.metric("Documents awaiting review (encrypted temporary storage)", len(pending))

if st.session_state.get("last_approved_doc_id"):
    approved_id = st.session_state["last_approved_doc_id"]
    row_ok = db.get_document(approved_id)
    if row_ok and row_ok["status"] == "APPROVED":
        st.success(f"Document `{approved_id}` approved under **{row_ok['protection_level']}** protection and stored in the main SQL registry.")
        st.download_button(
            "📄 Download finalized processing certificate (PDF)",
            data=pl.certificate_for(approved_id, ks),
            file_name=f"certificate_{approved_id}.pdf",
            mime="application/pdf",
        )

if st.session_state.get("last_review_message"):
    st.info(st.session_state.pop("last_review_message"))

if not pending:
    st.success("Nothing is waiting for review.")
    st.stop()

labels = {}
for r in pending:
    try:
        rec_preview = pl.get_record(r["doc_id"], ks)
        dname = rec_preview["sensitive"].get("document_name") or f"{r['doc_id'][:8]}…"
    except Exception:
        dname = f"{r['doc_id'][:8]}…"
    labels[f"{dname} · {r['document_type']} · {r['sensitivity_level']} · {r['created_at'][:19]}"] = r["doc_id"]

doc_id = labels[st.selectbox("Select a document awaiting approval", list(labels))]
rec = pl.get_record(doc_id, ks)
sens, val = rec["sensitive"], rec["sensitive"].get("validation", {})

render_review_summary_details(
    doc_name=sens.get("document_name") or f"{doc_id[:8]}.pdf",
    doc_type=rec.get("document_type") or "Unknown",
    doc_category=sens.get("document_category") or "UNKNOWN",
    case_type=rec.get("case_type") or "UNCERTAIN",
    sensitivity_level=rec.get("sensitivity_level") or "UNKNOWN",
    sensitivity_score=rec.get("sensitivity_score"),
    recommended_protection=sens.get("recommended_protection") or rec.get("protection_level") or "PQC",
    applied_protection=rec.get("protection_level") or "PQC",
    breakdown=sens.get("breakdown") or {},
    validation=val,
    policy_reason=sens.get("policy_reason"),
    analysis_error=sens.get("analysis_error"),
    plaintext_bytes=rec.get("plaintext_bytes"),
    metadata=sens.get("metadata"),
    is_legal=sens.get("is_legal_document"),
    legal_conf=sens.get("legal_confidence"),
)

if sens.get("re_evaluations"):
    with st.expander(f"Re-evaluation history ({len(sens['re_evaluations'])})"):
        for item in sens["re_evaluations"]:
            st.caption(f"🔄 {item.get('at', '')[:19]} · {item.get('requested_by')} ({item.get('mode')}): {item.get('notes')}")

with st.expander("Inspect source PDF (verified decryption; logged in audit trail)"):
    if st.button("Verify & decrypt for review"):
        try:
            pt, rep = pl.decrypt_document(doc_id, ks, purpose="review")
            st.success("ML-DSA-65 / ML-KEM-768 / AES-256-GCM integrity verified.")
            st.download_button("⬇️ Download PDF", data=pt, file_name=f"{doc_id}.pdf", mime="application/pdf")
        except SecurityError as e:
            st.error(f"🚨 Integrity failure: {e}")

st.markdown("### Authorized Reviewer Decision")
with st.form("review"):
    reviewer = st.text_input("Reviewer name (required)")
    notes = st.text_area("Reviewer comments / justification")
    c1, c2, c3 = st.columns(3)
    final_case = c1.selectbox("Final case type", ["(keep automated)", "CRIMINAL", "NON_CRIMINAL", "UNCERTAIN"])
    final_level = c2.selectbox("Final sensitivity level", ["(keep automated)", "LOW", "MEDIUM", "HIGH", "CRITICAL"])
    reeval_mode = c3.selectbox("Re-evaluation profile (if requested)", ["rules", "regex"])

    col1, col2, col3 = st.columns(3)
    approve = col1.form_submit_button("✅ Approve", type="primary")
    reject = col2.form_submit_button("⛔ Reject")
    reeval = col3.form_submit_button("🔄 Request Re-evaluation")

    if approve or reject or reeval:
        decision = "APPROVE" if approve else ("REJECT" if reject else "RE_EVALUATE")
        try:
            out = pl.review_document(
                doc_id,
                ks,
                decision,
                reviewer,
                notes,
                None if final_case.startswith("(") else final_case,
                None if final_level.startswith("(") else final_level,
                reeval_mode=reeval_mode,
            )
            if decision == "APPROVE":
                st.session_state["last_approved_doc_id"] = doc_id
            elif decision == "REJECT":
                st.session_state.pop("last_approved_doc_id", None)
                st.session_state["last_review_message"] = (
                    f"⛔ Document `{doc_id}` was rejected (action: `{out.get('retention_action') or config.REJECTED_RETENTION_POLICY}`) "
                    "and was NOT inserted into the main SQL registry."
                )
            else:
                st.session_state.pop("last_approved_doc_id", None)
                st.session_state["last_review_message"] = (
                    f"🔄 Document `{doc_id}` was re-evaluated (`{reeval_mode}`) and remains in the Review Queue."
                )
            st.success(f"Decision '{decision}' recorded in the audit trail.")
            st.rerun()
        except ValueError as e:
            st.error(str(e))
