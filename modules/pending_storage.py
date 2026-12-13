"""Encrypted temporary storage for documents awaiting human approval (never in main SQL registry).

Layout under config.PENDING_DIR/<pending_id>/:
  document.enc     AES-256-GCM ciphertext (sealed under fail-closed PQC protection)
  manifest.json    ML-DSA-65 signed canonical manifest + ML-KEM-768 key wrap
  pending_meta.enc AES-256-GCM encrypted metadata, analysis breakdown, and review context

Rejected documents are never added to the main SQL `documents` table; depending on
`config.REJECTED_RETENTION_POLICY`, they are either moved to encrypted quarantine
(`config.REJECTED_DIR/<pending_id>`) or securely purged from disk.
"""
from __future__ import annotations

import os
import shutil
import uuid

import config
from modules import metadata_vault as vault
from modules.secure_storage import open_document, seal_document


def _safe_dir(root: str, pending_id: str) -> str:
    uuid.UUID(pending_id)
    return os.path.join(root, pending_id)


def _meta_path(folder: str) -> str:
    return os.path.join(folder, "pending_meta.enc")


def _atomic_write_text(path: str, text: str) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def stage_pending(
    pdf_bytes: bytes,
    ks,
    *,
    meta_payload: dict,
    sensitivity_level: str,
    sensitivity_score: int,
    pending_id: str | None = None,
) -> dict:
    """Encrypt PDF bytes under fail-closed PQC protection into temporary pending storage."""
    seal = seal_document(
        pdf_bytes,
        ks,
        config.HOLD_PROTECTION_LEVEL,
        sensitivity_level,
        sensitivity_score,
        doc_id=pending_id,
        storage_dir=config.PENDING_DIR,
    )
    pid = seal["doc_id"]
    try:
        enc_meta = vault.seal_blob(meta_payload, ks.metadata_key, pid, purpose="pending")
        _atomic_write_text(_meta_path(seal["folder"]), enc_meta)
    except BaseException:
        shutil.rmtree(seal["folder"], ignore_errors=True)
        raise
    return seal


def get_pending(pending_id: str, ks) -> dict | None:
    """Return decrypted pending metadata record, or None if not present."""
    folder = _safe_dir(config.PENDING_DIR, pending_id)
    mp = _meta_path(folder)
    if not os.path.exists(mp):
        return None
    with open(mp, encoding="utf-8") as f:
        blob = f.read().strip()
    data = vault.open_blob(blob, ks.metadata_key, pending_id, purpose="pending")
    return {"doc_id": pending_id, "folder": folder, **data}


def update_pending_meta(pending_id: str, ks, meta_payload: dict) -> None:
    folder = _safe_dir(config.PENDING_DIR, pending_id)
    if not os.path.isdir(folder):
        raise KeyError(pending_id)
    enc_meta = vault.seal_blob(meta_payload, ks.metadata_key, pending_id, purpose="pending")
    _atomic_write_text(_meta_path(folder), enc_meta)


def list_pending(ks) -> list[dict]:
    """List all pending documents sorted newest first (decrypts pending_meta.enc with keystore)."""
    if not os.path.exists(config.PENDING_DIR):
        return []
    items: list[dict] = []
    for name in os.listdir(config.PENDING_DIR):
        folder = os.path.join(config.PENDING_DIR, name)
        if not os.path.isdir(folder):
            continue
        try:
            uuid.UUID(name)
        except ValueError:
            continue
        mp = _meta_path(folder)
        if not os.path.exists(mp):
            continue
        try:
            with open(mp, encoding="utf-8") as f:
                data = vault.open_blob(f.read().strip(), ks.metadata_key, name, purpose="pending")
            items.append({"doc_id": name, "folder": folder, **data})
        except Exception:
            # Skip entries belonging to a different keystore without crashing the queue
            continue
    items.sort(key=lambda x: x.get("created_at", ""), reverse=True)
    return items


def find_pending_by_hmac(chmac: str, ks) -> dict | None:
    for item in list_pending(ks):
        if item.get("content_hmac") == chmac:
            return item
    return None


def open_pending_pdf(pending_id: str, ks) -> tuple[bytes, dict]:
    """Verify ML-DSA signature, hash, ML-KEM wrap and AES-GCM before releasing pending PDF bytes."""
    return open_document(
        pending_id,
        ks,
        expected_protection=config.HOLD_PROTECTION_LEVEL,
        storage_dir=config.PENDING_DIR,
    )


def remove_pending(pending_id: str) -> None:
    folder = _safe_dir(config.PENDING_DIR, pending_id)
    shutil.rmtree(folder, ignore_errors=True)


def handle_rejected_pending(pending_id: str, ks, rejection_record: dict) -> str:
    """Handle a rejected pending document according to `config.REJECTED_RETENTION_POLICY`.

    Returns the retention action taken ('quarantine' or 'purge'). Never inserts into main SQL registry.
    """
    folder = _safe_dir(config.PENDING_DIR, pending_id)
    if not os.path.isdir(folder):
        raise KeyError(pending_id)
    policy = config.REJECTED_RETENTION_POLICY if config.REJECTED_RETENTION_POLICY in ("quarantine", "purge") else "quarantine"
    if policy == "purge":
        shutil.rmtree(folder, ignore_errors=True)
        return "purge"

    # Update encrypted metadata inside the package before moving to encrypted quarantine
    rec = get_pending(pending_id, ks)
    if rec is not None:
        updated = {k: v for k, v in rec.items() if k not in ("doc_id", "folder")}
        updated["status"] = "REJECTED"
        updated["review"] = rejection_record
        update_pending_meta(pending_id, ks, updated)
    dest = _safe_dir(config.REJECTED_DIR, pending_id)
    os.makedirs(config.REJECTED_DIR, exist_ok=True)
    if os.path.exists(dest):
        shutil.rmtree(dest, ignore_errors=True)
    shutil.move(folder, dest)
    return "quarantine"
