"""AES-256-GCM: the symmetric encryption applied to document bytes (and registry metadata).
`aad` (associated data) is authenticated but not encrypted: binding the ciphertext to its
identity/header means a ciphertext cannot be moved to another document or have its header edited
without the GCM tag check failing."""
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def generate_aes_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def encrypt_bytes(data: bytes, key: bytes, aad: bytes | None = None) -> dict:
    nonce = os.urandom(12)                       # 96-bit random nonce; a fresh key is used per PQC document
    return {"nonce": nonce, "ciphertext": AESGCM(key).encrypt(nonce, data, aad)}


def decrypt_bytes(nonce: bytes, ciphertext: bytes, key: bytes, aad: bytes | None = None) -> bytes:
    return AESGCM(key).decrypt(nonce, ciphertext, aad)
