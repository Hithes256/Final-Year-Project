"""Admin: keystore backup/rotation, legacy migration, audit-trail verification."""
import os
import sys

import pandas as pd
import streamlit as st

sys.path.append(os.path.dirname(os.path.dirname(__file__)))

import config
from database import database as db
from modules import key_manager as km
from modules import metadata_vault as vault
from modules import pipeline as pl
from ui_common import df_kwargs, lock_button, require_keystore

st.set_page_config(page_title="Admin", layout="wide")
db.init_db()
ks = require_keystore()
lock_button()
st.title("🛠️ Admin")

st.markdown("## Keystore")
st.write(f"ML-KEM-768 key id: `{ks.kem_key_id}`  \nML-DSA-65 key id: `{ks.sig_key_id}`")
with open(km.keystore_path(), "rb") as f:
    st.download_button("⬇️ Download encrypted keystore backup (keystore.json)", data=f.read(),
                       file_name="keystore.json", mime="application/json")
st.caption("The backup is encrypted under your passphrase. Without BOTH the file and the passphrase, "
           "stored documents cannot be recovered. Keep the backup somewhere other than this machine.")
with st.expander("Change passphrase"):
    with st.form("chg"):
        old = st.text_input("Current passphrase", type="password")
        new = st.text_input(f"New passphrase (min {config.MIN_PASSPHRASE_LENGTH})", type="password")
        if st.form_submit_button("Change"):
            try:
                st.session_state["keystore"] = km.change_passphrase(old, new)
                st.success("Passphrase changed. Keys are unchanged, so stored documents remain readable.")
            except km.KeystoreError as e:
                st.error(str(e))

st.markdown("## Registry")
if db.legacy_table_exists():
    legacy = db.list_legacy_rows()
    st.warning(f"A legacy PLAINTEXT registry with {len(legacy)} row(s) exists. Migrate it into the encrypted "
               f"registry, then delete the plaintext table.")
    if st.button("Migrate legacy rows into the encrypted registry"):
        st.success(f"Migrated {pl.migrate_legacy_registry(ks)} row(s).")
    if st.checkbox("I have verified the migration — permanently delete the plaintext table") and \
            st.button("Delete legacy plaintext table"):
        db.drop_legacy_table()
        st.success("Legacy table dropped and the database vacuumed.")
else:
    st.success("No legacy plaintext registry present.")

st.markdown("## Audit trail")
chain = db.verify_audit_chain()
if chain["ok"]:
    st.success(f"Hash chain valid ({chain['rows']} rows).")
else:
    st.error(f"Hash chain BROKEN at row {chain['broken_at']} ({chain['rows']} rows).")
events = db.list_audit(limit=100)
view = []
for e in events:
    d = {}
    if e["detail_blob"] and e["doc_id"]:
        try:
            d = vault.open_blob(e["detail_blob"], ks.metadata_key, e["doc_id"], "audit")
        except Exception:
            d = {"error": "cannot decrypt"}
    view.append({"id": e["id"], "time": e["ts"][:19], "event": e["event"],
                 "doc": (e["doc_id"] or "")[:8], "detail": str(d)[:120]})
st.dataframe(pd.DataFrame(view), **df_kwargs())
