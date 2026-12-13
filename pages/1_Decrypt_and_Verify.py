"""Decrypt & Verify: verify the ML-DSA signature over the whole manifest BEFORE decrypting,
recover the key (ML-KEM + HKDF), and decrypt with AES-256-GCM. Tampering is reported, not decrypted."""
import os
import sys

import streamlit as st

sys.path.append(os.path.dirname(os.path.dirname(__file__)))

from database import database as db
from modules import pipeline as pl
from modules.secure_storage import SecurityError
from ui_common import df_kwargs, lock_button, require_keystore

st.set_page_config(page_title="Decrypt & Verify", layout="wide")
db.init_db()
ks = require_keystore()
lock_button()
st.title("🔓 Decrypt & Verify")
st.caption("Order of operations: (1) ML-DSA-65 signature over the complete canonical manifest → "
           "(2) ciphertext hash/length → (3) ML-KEM-768 + HKDF key recovery → (4) AES-256-GCM decryption.")

rows = db.list_documents()
if not rows:
    st.info("No documents in the registry yet. Process one on the main page first.")
    st.stop()

labels = {f"{r['doc_id'][:8]}… · {r['status']} · {r['protection_level']} · {r['sensitivity_level']}": r["doc_id"]
          for r in rows}
doc_id = labels[st.selectbox("Select a stored document", list(labels))]
row = db.get_document(doc_id)
if row["status"] in ("PENDING_REVIEW", "REJECTED"):
    st.warning(f"Status is **{row['status']}** — normal access is blocked. Use the Review Queue.")

if st.button("Verify & decrypt", type="primary"):
    try:
        plaintext, report = pl.decrypt_document(doc_id, ks, purpose="access")
        for s in report["steps"]:
            (st.success if s["ok"] else st.error)(f"**{s['step']}** — {s['detail']}")
        st.caption(f"Package format: {report['format']} · verify+decrypt took {report['elapsed_ms']} ms")
        st.download_button("⬇️ Download decrypted PDF", data=plaintext, file_name=f"{doc_id}.pdf",
                           mime="application/pdf")
    except PermissionError as e:
        st.warning(str(e))
    except SecurityError as e:
        st.error(f"🚨 TAMPERING / INTEGRITY FAILURE — nothing was decrypted. {e}")
    except FileNotFoundError:
        st.error("The stored package files are missing from secure_storage/.")
    except Exception as e:
        st.error(f"Failed: {type(e).__name__}: {e}")
