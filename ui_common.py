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
):
    """Render all 7 required human-review inspection sections in a consistent, auditable layout."""
    detected_cats = [c for c, b in (breakdown or {}).items() if b.get("category_score", 0) > 0]

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Document name", doc_name or "(uploaded.pdf)")
    c2.metric("Document type", f"{doc_type or 'Unknown'} ({doc_category or 'UNKNOWN'})")
    c3.metric("Assigned sensitivity", f"{sensitivity_level} ({sensitivity_score or 0}/100)")
    c4.metric("Recommended protection", f"{recommended_protection} (Custody: {applied_protection})")

    st.write(f"**Case type:** `{case_type or 'UNCERTAIN'}`  ·  **Detected sensitive categories:** "
             + (", ".join(f"`{c}`" for c in detected_cats) if detected_cats else "_none_"))
    if policy_reason:
        st.caption(f"⚖️ {policy_reason}")
    if analysis_error:
        st.error(f"⛔ Extraction/quality error: {analysis_error}")

    st.markdown("#### Why the document was flagged")
    for c in validation.get("conflicts", []):
        st.caption(f"⚔️ {c}")
    for r in validation.get("reasons", []):
        st.caption(f"🚩 {r}")

    st.markdown("#### Exact detected information & highlighted evidence")
    if not detected_cats:
        st.caption("No confirmed sensitive-category matches above threshold.")
    for cat in detected_cats:
        b = breakdown[cat]
        st.markdown(
            f"**{cat}** — score `{b['category_score']}/{b['max_possible']}` "
            f"(source: `{b.get('score_source', 'rules')}`, max rule strength: `{b.get('rule_strength', 0):.2f}`)"
        )
        st.caption(b.get("explanation", ""))
        findings = b.get("findings") or []
        shown = 0
        for f in findings:
            ctx = f.get("context") or ""
            mt = f.get("matched_text") or ""
            hl = highlight_evidence_html(ctx, mt)
            st.markdown(
                f"- **p.{f.get('page', '?')}** · `{f.get('rule_id', '')}` "
                f"(strength `{f.get('rule_strength', 0):.2f}`): {hl}<br/>"
                f"<span style='color:#6b7280;font-size:0.85em;'>Flag reason: {html.escape(f.get('explanation', ''))}</span>",
                unsafe_allow_html=True,
            )
            shown += 1
            if shown >= config.EVIDENCE_MAX_PER_CATEGORY:
                break
        if not findings:
            for e in b.get("verified_evidence", []):
                hl = highlight_evidence_html(e.get("snippet", ""), e.get("matched_text"))
                st.markdown(
                    f"- **[{pages_label(e)}]** {hl}",
                    unsafe_allow_html=True,
                )

    uncertain_items = list(validation.get("uncertain_items") or [])
    suppressed_all = [
        sf
        for cat_b in (breakdown or {}).values()
        for sf in cat_b.get("suppressed_findings", [])
    ]
    st.markdown("#### Uncertain or potentially missed information")
    if not uncertain_items and not suppressed_all and not validation.get("notes"):
        st.caption("No unresolved uncertainties or suppressed borderline candidates.")
    for item in uncertain_items:
        st.caption(f"⚠️ {item}")
    for n in validation.get("notes", []):
        if n not in uncertain_items:
            st.caption(f"ℹ️ {n}")
    for sf in suppressed_all[:10]:
        st.caption(
            f"🛡️ Ambiguity Guard suppressed `{sf.get('rule_id')}` on p.{sf.get('page')}: "
            f"{sf.get('guard_reason')}"
        )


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
