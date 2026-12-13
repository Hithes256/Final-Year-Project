"""Shared Streamlit helpers: keystore gate and professional Human Review display helpers."""
from __future__ import annotations

import html
import os
import re
import sys

import streamlit as st

sys.path.append(os.path.dirname(__file__))

import config
from database import database as db
from modules import key_manager as km
from modules.evidence import pages_label


def df_kwargs() -> dict:
    return {"use_container_width": True}


def highlight_evidence_html(snippet: str, matched_text: str | None = None) -> str:
    """Safely HTML-escape `snippet` and highlight `matched_text` inside it."""
    if not snippet:
        return ""
    if not matched_text or not matched_text.strip():
        return f"<span>{html.escape(snippet)}</span>"
    pat = re.compile(re.escape(matched_text.strip()), re.IGNORECASE)
    parts: list[str] = []
    pos = 0
    for m in pat.finditer(snippet):
        if m.start() > pos:
            parts.append(html.escape(snippet[pos:m.start()]))
        parts.append(
            '<mark style="background-color:#fde047;color:#111827;padding:0 3px;'
            f'border-radius:3px;font-weight:600;">{html.escape(m.group(0))}</mark>'
        )
        pos = m.end()
    if pos < len(snippet):
        parts.append(html.escape(snippet[pos:]))
    return "".join(parts) if parts else html.escape(snippet)


_CATEGORY_PLAIN_LABELS = {
    "PII": "Personal Contact & ID Details",
    "VICTIM_WITNESS": "Victim & Witness Identity Details",
    "MEDICAL": "Medical & Health Details",
    "FINANCIAL": "Bank & Financial Details",
    "EVIDENCE": "Investigation & Forensic Evidence",
    "CONFIDENTIAL_LEGAL": "Confidential or Restricted Court Records",
    "SENSITIVE_OFFENCE": "Sensitive Offence Context (e.g., Sexual Offences / POCSO)",
}

_PROTECTION_PLAIN_LABELS = {
    "STANDARD": "Standard Encryption (AES-256-GCM)",
    "PQC": "Post-Quantum Encryption (ML-KEM-768 + ML-DSA-65 + AES-256-GCM)",
}


def _format_size(num_bytes: int | None) -> str:
    if num_bytes is None:
        return "Unknown size"
    if num_bytes < 1024:
        return f"{num_bytes} bytes"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.1f} KB ({num_bytes:,} bytes)"
    return f"{num_bytes / (1024 * 1024):.2f} MB ({num_bytes:,} bytes)"


def render_review_summary_details(
    *,
    doc_name: str,
    doc_type: str,
    doc_category: str,
    case_type: str,
    sensitivity_level: str,
    sensitivity_score: int | None,
    recommended_protection: str,
    applied_protection: str,
    breakdown: dict,
    validation: dict,
    policy_reason: str | None = None,
    analysis_error: str | None = None,
    plaintext_bytes: int | None = None,
    metadata: dict | None = None,
    is_legal: bool | None = None,
    legal_conf: int | None = None,
):
    """Render an explainable, plain-English human-review summary with expandable technical details."""
    validation = validation or {}
    breakdown = breakdown or {}
    metadata = metadata or {}
    detected_cats = [c for c, b in breakdown.items() if b.get("category_score", 0) > 0]

    notice = validation.get("notice_message")
    if notice:
        st.warning(f"⚠️ **{notice}**")

    # 1. Document name and size + 9 & 10. Sensitivity & Recommended Encryption
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Document", doc_name or "(uploaded.pdf)", delta=_format_size(plaintext_bytes))
    legal_label = "Legal document" if is_legal else ("Unclear / Not legal" if is_legal is False else (doc_type or "Unknown"))
    crim_label = "Criminal case" if case_type == "CRIMINAL" else f"Not criminal ({case_type or 'UNKNOWN'})"
    c2.metric("Document Check", legal_label, delta=crim_label)
    c3.metric("Recommended Sensitivity", sensitivity_level or "HIGH")
    rec_plain = "Post-Quantum (PQC)" if recommended_protection == "PQC" else "Standard (AES-256-GCM)"
    c4.metric("Recommended Encryption", rec_plain, delta=f"Temp custody: {applied_protection}")

    # 3. Legal and criminal document verification
    st.markdown("#### Is this a criminal legal document?")
    is_verified_criminal_legal = bool(is_legal is True and case_type == "CRIMINAL")
    if is_legal is None:
        is_verified_criminal_legal = (doc_category in ("LEGAL_DOCUMENT", "VALID_LEGAL_JUDGMENT") and case_type == "CRIMINAL")
    if is_verified_criminal_legal:
        st.success(f"Yes — verified as a **Criminal Legal Document** (`{doc_type or 'Legal judgment'}`).")
    else:
        conf_txt = f" (legal signal score: {legal_conf}%)" if legal_conf is not None else ""
        st.info(
            f"No — identified as **{doc_type or doc_category or 'Unknown'}**, case type **{case_type or 'UNKNOWN'}**{conf_txt}. "
            "Because it could not be verified as an Indian criminal legal document, it must be checked by a human reviewer."
        )

    # 2. Why it was sent for human approval
    st.markdown("#### Why it was sent for human approval")
    for c in validation.get("conflicts", []):
        st.caption(f"• {c}")
    for r in validation.get("reasons", []):
        st.caption(f"• {r}")
    if analysis_error:
        st.error(f"• Could not reliably read document text: {analysis_error}")
    if policy_reason:
        st.caption(f"• Security rule: {policy_reason}")

    raw_id = validation.get("what_identified")
    what_id = [raw_id] if isinstance(raw_id, str) and raw_id else (list(raw_id) if raw_id else [])
    what_miss = validation.get("what_missing") or []
    what_verify = validation.get("what_needs_verification") or []
    if what_id or what_miss or what_verify:
        col_a, col_b, col_c = st.columns(3)
        with col_a:
            st.markdown("**What the system identified**")
            for item in (what_id or ["Basic file bytes received"]):
                st.caption(f"✓ {item}")
        with col_b:
            st.markdown("**What is missing**")
            for item in (what_miss or ["No major structural gaps noted"]):
                st.caption(f"− {item}")
        with col_c:
            st.markdown("**What needs verification**")
            for item in (what_verify or ["Confirm classification and protection level"]):
                st.caption(f"? {item}")

    # 4. Extracted case information
    st.markdown("#### Extracted case information")
    case_rows = [
        ("Case number", metadata.get("case_number")),
        ("CNR number", metadata.get("cnr_number")),
        ("Court", metadata.get("court")),
        ("Date", metadata.get("date")),
        ("Petitioner / State", metadata.get("petitioner")),
        ("Respondent / Accused", metadata.get("respondent")),
        ("Judge / Bench", metadata.get("judge") or metadata.get("bench")),
        ("Disposition", metadata.get("disposition")),
    ]
    present_rows = [(k, v) for k, v in case_rows if v]
    if present_rows:
        cols = st.columns(min(3, len(present_rows)))
        for idx, (label, val) in enumerate(present_rows):
            cols[idx % len(cols)].markdown(f"**{label}:** {html.escape(str(val))}")
    else:
        st.caption("No formal court case fields (case number, court name, parties, or sections) could be extracted.")

    # 5, 6, 7. Detected sensitive categories, exact evidence, and why detected
    st.markdown("#### Detected sensitive information & evidence")
    if not detected_cats:
        st.caption("No confirmed sensitive personal, victim, medical, financial, or restricted items were detected.")
    else:
        cat_labels = ", ".join(_CATEGORY_PLAIN_LABELS.get(c, c) for c in detected_cats)
        st.write(f"**Categories found:** {cat_labels}")
    for cat in detected_cats:
        b = breakdown[cat]
        plain_cat = _CATEGORY_PLAIN_LABELS.get(cat, cat)
        st.markdown(f"**{plain_cat}**")
        if b.get("explanation"):
            st.caption(f"Why flagged: {b['explanation']}")
        findings = b.get("findings") or []
        shown = 0
        for f in findings:
            ctx = f.get("context") or ""
            mt = f.get("matched_text") or ""
            hl = highlight_evidence_html(ctx, mt)
            st.markdown(
                f"- **Page {f.get('page', '?')}:** {hl}<br/>"
                f"<span style='color:#6b7280;font-size:0.85em;'>Why it was detected: {html.escape(f.get('explanation', 'Matched sensitive pattern with supporting context.'))}</span>",
                unsafe_allow_html=True,
            )
            shown += 1
            if shown >= config.EVIDENCE_MAX_PER_CATEGORY:
                break
        if not findings:
            for e in b.get("verified_evidence", []):
                hl = highlight_evidence_html(e.get("snippet", ""), e.get("matched_text"))
                st.markdown(f"- **[{pages_label(e)}]** {hl}", unsafe_allow_html=True)

    # 8. Uncertain or potentially missed information
    uncertain_items = list(validation.get("uncertain_items") or [])
    suppressed_all = [
        sf
        for cat_b in breakdown.values()
        for sf in cat_b.get("suppressed_findings", [])
    ]
    st.markdown("#### Uncertain or potentially missed information")
    if not uncertain_items and not suppressed_all and not what_miss and not validation.get("notes"):
        st.caption("No unresolved uncertainties or ambiguous terms flagged.")
    for item in uncertain_items:
        st.caption(f"⚠️ {item}")
    for n in validation.get("notes", []):
        if n not in uncertain_items:
            st.caption(f"ℹ️ {n}")
    if suppressed_all:
        st.caption(
            f"🛡️ {len(suppressed_all)} ambiguous term(s) (such as ordinary legal words without personal details) "
            "were filtered out to avoid false alarms — see Technical details below to inspect them."
        )

    # 11. What happens after approval or rejection
    rec_method_plain = _PROTECTION_PLAIN_LABELS.get(recommended_protection, recommended_protection)
    st.markdown("#### What happens after your decision")
    st.info(
        f"**If Approved:** The document is sealed using **{rec_method_plain}**, moved into secure encrypted storage, "
        "recorded in the main SQL registry, and unlocked for certificate download and authorized decryption.\n\n"
        f"**If Rejected:** The document is **never** added to the main SQL registry and is handled under the configured "
        f"rejection policy (`{config.REJECTED_RETENTION_POLICY}`), with your reason logged in the audit trail."
    )

    # Expandable Technical Details
    with st.expander("Technical details (rule IDs, scores, suppressed matches & raw metadata)"):
        st.write(
            f"**Document ID / Category:** `{doc_category}` | **Case type:** `{case_type}` | "
            f"**Score:** `{sensitivity_score if sensitivity_score is not None else 'N/A'}/100` | "
            f"**Custody encryption:** `{applied_protection}`"
        )
        for cat in detected_cats:
            b = breakdown[cat]
            st.write(
                f"- `{cat}`: score `{b['category_score']}/{b['max_possible']}`, "
                f"source `{b.get('score_source', 'rules')}`, max rule strength `{b.get('rule_strength', 0):.2f}`"
            )
            for f in (b.get("findings") or [])[: config.EVIDENCE_MAX_PER_CATEGORY]:
                st.caption(
                    f"  • p.{f.get('page', '?')} | rule `{f.get('rule_id', '')}` | "
                    f"strength `{f.get('rule_strength', 0):.2f}` | match `{f.get('matched_text', '')}`"
                )
        if suppressed_all:
            st.markdown("**Suppressed borderline matches (Ambiguity Guard)**")
            for sf in suppressed_all[:10]:
                st.caption(
                    f"• `{sf.get('rule_id')}` on p.{sf.get('page')}: {sf.get('guard_reason')}"
                )
        if metadata:
            st.markdown("**Extracted metadata JSON**")
            st.json(metadata)


def require_keystore():
    """Return the unlocked Keystore, or render the unlock/create form and stop the page."""
    if st.session_state.get("keystore") is not None:
        return st.session_state["keystore"]

    st.title("🔐 Unlock the keystore")
    st.caption(
        "The keystore holds the ML-KEM / ML-DSA / AES keys, encrypted under your passphrase. "
        "The passphrase is never stored on disk. There is no default passphrase."
    )
    env_pass = km.passphrase_from_env()

    def finish(ks):
        st.session_state["keystore"] = ks
        db.init_db()
        st.rerun()

    if km.keystore_exists():
        if env_pass:
            try:
                finish(km.unlock_keystore(env_pass))
            except km.WrongPassphraseError:
                st.error(f"The passphrase in {config.KEYSTORE_PASSPHRASE_ENV} does not unlock this keystore.")
        with st.form("unlock"):
            pw = st.text_input("Keystore passphrase", type="password")
            if st.form_submit_button("Unlock", type="primary"):
                try:
                    finish(km.unlock_keystore(pw))
                except km.WrongPassphraseError as e:
                    st.error(str(e))
                except km.KeystoreError as e:
                    st.error(str(e))
        st.info(
            "Forgot the passphrase? Keys are NOT regenerated automatically (that would make every stored "
            "document unreadable). Restore a backup of keystore.json on a fresh install instead."
        )
    elif km.legacy_keys_exist():
        st.warning(
            "Keys from the previous version were found. Upgrade them into the new keystore "
            "(your existing documents stay readable)."
        )
        with st.form("migrate"):
            old = st.text_input(
                "Passphrase used by the previous version",
                type="password",
                help="The old version's built-in default passphrase is in the project README.",
            )
            new = st.text_input(f"NEW keystore passphrase (min {config.MIN_PASSPHRASE_LENGTH} chars)", type="password")
            if st.form_submit_button("Migrate keys", type="primary"):
                try:
                    finish(km.migrate_legacy_keys(old, new))
                except km.KeystoreError as e:
                    st.error(str(e))
    else:
        if env_pass and len(env_pass) >= config.MIN_PASSPHRASE_LENGTH:
            finish(km.create_keystore(env_pass))
        st.info("No keystore yet. Choose a passphrase to generate your keys (done exactly once).")
        with st.form("create"):
            p1 = st.text_input(f"New passphrase (min {config.MIN_PASSPHRASE_LENGTH} characters)", type="password")
            p2 = st.text_input("Repeat passphrase", type="password")
            if st.form_submit_button("Create keystore", type="primary"):
                if p1 != p2:
                    st.error("Passphrases do not match.")
                else:
                    try:
                        finish(km.create_keystore(p1))
                    except km.KeystoreError as e:
                        st.error(str(e))
        with st.expander("Restore from a keystore backup"):
            up = st.file_uploader("keystore.json backup", type=["json"], key="restore_up")
            rp = st.text_input("Backup passphrase", type="password", key="restore_pw")
            if st.button("Restore") and up is not None:
                try:
                    os.makedirs(config.KEYS_DIR, exist_ok=True)
                    tmp = os.path.join(config.KEYS_DIR, ".restore_tmp.json")
                    with open(tmp, "wb") as f:
                        f.write(up.read())
                    try:
                        finish(km.restore_keystore(tmp, rp))
                    finally:
                        os.path.exists(tmp) and os.unlink(tmp)
                except km.KeystoreError as e:
                    st.error(str(e))
    st.stop()


def lock_button():
    if st.sidebar.button("🔒 Lock keystore"):
        st.session_state.pop("keystore", None)
        st.rerun()
