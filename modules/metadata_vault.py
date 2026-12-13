"""Encryption of sensitive registry metadata (case title, parties, case/CNR numbers, judge, evidence
quotes, review notes) so the SQLite file never holds them in plaintext.

AES-256-GCM under the keystore's metadata key; the row's doc_id is bound as associated data so an
encrypted blob cannot be copied onto another row. Also provides a keyed content fingerprint
(HMAC-SHA256) for duplicate detection — keyed, so the registry cannot be used to test whether a
known document is present without the key."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

_AAD_PREFIX = b"judgment-registry/v2|"


def _aad(doc_id: str, purpose: str) -> bytes:
    return _AAD_PREFIX + purpose.encode() + b"|" + doc_id.encode()


def seal_blob(obj: dict, metadata_key: bytes, doc_id: str, purpose: str = "row") -> str:
    nonce = os.urandom(12)
    ct = AESGCM(metadata_key).encrypt(nonce, json.dumps(obj, sort_keys=True).encode(), _aad(doc_id, purpose))
    return base64.b64encode(nonce + ct).decode()


def open_blob(blob: str, metadata_key: bytes, doc_id: str, purpose: str = "row") -> dict:
    raw = base64.b64decode(blob.encode())
    return json.loads(AESGCM(metadata_key).decrypt(raw[:12], raw[12:], _aad(doc_id, purpose)))


def content_hmac(pdf_bytes: bytes, metadata_key: bytes) -> str:
    sub = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"judgment-content-hmac/v2").derive(metadata_key)
    return hmac.new(sub, pdf_bytes, hashlib.sha256).hexdigest()
