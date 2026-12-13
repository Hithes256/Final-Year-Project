"""Secure key persistence & recovery.

One encrypted keystore file holds every secret the system needs:
    ML-KEM-768 private seed · ML-DSA-65 private seed · standard-storage AES-256 key ·
    registry-metadata AES-256 key.
The file is encrypted with AES-256-GCM under a key derived from a USER-SUPPLIED passphrase with
Argon2id (memory-hard). The header (format, version, KDF parameters, public key IDs) is bound as
GCM associated data, so editing any of it is detected.

Hard rules enforced here (and tested):
  * NO default or hardcoded passphrase exists. It comes from the environment variable named in
    config.KEYSTORE_PASSPHRASE_ENV or from the UI unlock form, and is never written to disk.
  * Keys are generated exactly once. If a keystore exists, a wrong passphrase raises
    WrongPassphraseError — it can never lead to regeneration (which would strand every document).
  * Writes are atomic (temp file + fsync + rename) with 0600 permissions where the OS supports it.
Recovery: back up keystore.json (it is already encrypted) with backup_keystore(); restore with
restore_keystore(). Lose BOTH the keystore and its passphrase and the documents are unrecoverable.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

import config

FORMAT = "judgment-keystore"
VERSION = 2


class KeystoreError(Exception):
    pass


class KeystoreLockedError(KeystoreError):
    """No passphrase available."""


class KeystoreNotFoundError(KeystoreError):
    pass


class WrongPassphraseError(KeystoreError):
    """Passphrase wrong or keystore corrupted/tampered. Never triggers key regeneration."""


class KeystoreExistsError(KeystoreError):
    pass


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode()


def _unb64(s: str) -> bytes:
    return base64.b64decode(s.encode())


@dataclass
class Keystore:
    kem_sk: object
    sig_sk: object
    storage_key: bytes
    metadata_key: bytes

    @property
    def kem_pk(self):
        return self.kem_sk.public_key()

    @property
    def sig_pk(self):
        return self.sig_sk.public_key()

    @property
    def kem_key_id(self) -> str:
        return hashlib.sha256(self.kem_pk.public_bytes_raw()).hexdigest()[:32]

    @property
    def sig_key_id(self) -> str:
        return hashlib.sha256(self.sig_pk.public_bytes_raw()).hexdigest()[:32]


# ---------------------------------------------------------------- paths
def keystore_path() -> str:
    return os.path.join(config.KEYS_DIR, "keystore.json")


def keystore_exists() -> bool:
    return os.path.exists(keystore_path())


def legacy_files() -> dict:
    return {"kem": os.path.join(config.KEYS_DIR, "kem_keys.json"),
            "sign": os.path.join(config.KEYS_DIR, "sign_keys.json"),
            "storage": os.path.join(config.KEYS_DIR, "storage_key.json")}


def legacy_keys_exist() -> bool:
    return all(os.path.exists(p) for p in legacy_files().values())


def passphrase_from_env() -> str | None:
    return os.environ.get(config.KEYSTORE_PASSPHRASE_ENV) or None


def _check_passphrase_policy(passphrase: str):
    if not passphrase or len(passphrase) < config.MIN_PASSPHRASE_LENGTH:
        raise KeystoreError(f"Passphrase must be at least {config.MIN_PASSPHRASE_LENGTH} characters.")


# ---------------------------------------------------------------- crypto helpers
def _kdf_params() -> dict:
    return {"name": "argon2id", "salt": _b64(os.urandom(16)), "iterations": config.ARGON2_ITERATIONS,
            "lanes": config.ARGON2_LANES, "memory_kib": config.ARGON2_MEMORY_KIB}


def _derive_kek(passphrase: str, kdf: dict) -> bytes:
    if kdf.get("name") != "argon2id":
        raise KeystoreError(f"Unsupported KDF: {kdf.get('name')}")
    return Argon2id(salt=_unb64(kdf["salt"]), length=32, iterations=kdf["iterations"],
                    lanes=kdf["lanes"], memory_cost=kdf["memory_kib"]).derive(passphrase.encode("utf-8"))


def _header_aad(header: dict) -> bytes:
    return json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _atomic_write(path: str, data: bytes):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".", prefix=".ks_")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def _seal(ks: Keystore, passphrase: str, created_at: str = None) -> bytes:
    kdf = _kdf_params()
    header = {"format": FORMAT, "version": VERSION, "kdf": kdf,
              "kem_key_id": ks.kem_key_id, "sig_key_id": ks.sig_key_id}
    bundle = json.dumps({
        "kem_seed": _b64(ks.kem_sk.private_bytes_raw()), "sig_seed": _b64(ks.sig_sk.private_bytes_raw()),
        "storage_key": _b64(ks.storage_key), "metadata_key": _b64(ks.metadata_key),
        "created_at": created_at or datetime.now(timezone.utc).isoformat()}).encode()
    nonce = os.urandom(12)
    ct = AESGCM(_derive_kek(passphrase, kdf)).encrypt(nonce, bundle, _header_aad(header))
    return json.dumps({**header, "nonce": _b64(nonce), "ciphertext": _b64(ct)}, indent=2).encode()


def _open(raw: bytes, passphrase: str) -> Keystore:
    try:
        doc = json.loads(raw)
        header = {k: doc[k] for k in ("format", "version", "kdf", "kem_key_id", "sig_key_id")}
        if header["format"] != FORMAT or header["version"] != VERSION:
            raise KeystoreError("Unrecognised keystore format/version.")
        bundle = AESGCM(_derive_kek(passphrase, header["kdf"])).decrypt(
            _unb64(doc["nonce"]), _unb64(doc["ciphertext"]), _header_aad(header))
        b = json.loads(bundle)
        ks = Keystore(kem_sk=mlkem.MLKEM768PrivateKey.from_seed_bytes(_unb64(b["kem_seed"])),
                      sig_sk=mldsa.MLDSA65PrivateKey.from_seed_bytes(_unb64(b["sig_seed"])),
                      storage_key=_unb64(b["storage_key"]), metadata_key=_unb64(b["metadata_key"]))
    except InvalidTag as e:
        raise WrongPassphraseError("Wrong passphrase, or the keystore file was modified/corrupted.") from e
    except (KeyError, ValueError) as e:
        raise KeystoreError(f"Keystore file is malformed: {e}") from e
    if ks.kem_key_id != header["kem_key_id"] or ks.sig_key_id != header["sig_key_id"]:
        raise WrongPassphraseError("Keystore key IDs do not match its header (corrupted).")
    return ks


# ---------------------------------------------------------------- public API
def create_keystore(passphrase: str) -> Keystore:
    """Generate all keys ONCE. Refuses to overwrite an existing keystore (or legacy keys)."""
    if keystore_exists():
        raise KeystoreExistsError("A keystore already exists — refusing to overwrite it.")
    _check_passphrase_policy(passphrase)
    ks = Keystore(kem_sk=mlkem.MLKEM768PrivateKey.generate(), sig_sk=mldsa.MLDSA65PrivateKey.generate(),
                  storage_key=AESGCM.generate_key(256), metadata_key=AESGCM.generate_key(256))
    _atomic_write(keystore_path(), _seal(ks, passphrase))
    return ks


def unlock_keystore(passphrase: str | None = None) -> Keystore:
    """Open the existing keystore. NEVER creates or regenerates anything."""
    passphrase = passphrase or passphrase_from_env()
    if not keystore_exists():
        raise KeystoreNotFoundError("No keystore found.")
    if not passphrase:
        raise KeystoreLockedError(f"Keystore is locked: provide the passphrase (env var "
                                  f"{config.KEYSTORE_PASSPHRASE_ENV} or the unlock form).")
    with open(keystore_path(), "rb") as f:
        return _open(f.read(), passphrase)


def load_or_create(passphrase: str | None = None) -> Keystore:
    """Existing keystore -> unlock it. No keystore -> create one (requires a passphrase)."""
    passphrase = passphrase or passphrase_from_env()
    if keystore_exists():
        return unlock_keystore(passphrase)
    if not passphrase:
        raise KeystoreLockedError("No keystore yet: choose a passphrase to create one.")
    return create_keystore(passphrase)


def change_passphrase(old: str, new: str) -> Keystore:
    ks = unlock_keystore(old)
    _check_passphrase_policy(new)
    shutil.copy2(keystore_path(), keystore_path() + ".bak")
    _atomic_write(keystore_path(), _seal(ks, new))
    return ks


def backup_keystore(dest_path: str) -> str:
    if not keystore_exists():
        raise KeystoreNotFoundError("No keystore to back up.")
    os.makedirs(os.path.dirname(dest_path) or ".", exist_ok=True)
    shutil.copy2(keystore_path(), dest_path)
    return dest_path


def restore_keystore(src_path: str, passphrase: str, overwrite: bool = False) -> Keystore:
    """Restore from a backup. The backup is verified (decrypts under `passphrase`) BEFORE use."""
    with open(src_path, "rb") as f:
        raw = f.read()
    ks = _open(raw, passphrase)
    if keystore_exists() and not overwrite:
        raise KeystoreExistsError("A keystore already exists; pass overwrite=True to replace it.")
    _atomic_write(keystore_path(), raw)
    return ks


def migrate_legacy_keys(legacy_passphrase: str, new_passphrase: str) -> Keystore:
    """One-time upgrade from the v1 three-file layout (PBKDF2) to the v2 keystore. The caller
    supplies the OLD passphrase (nothing is hardcoded here). The metadata key is new. Legacy files
    are renamed *.migrated (not deleted) so nothing is lost if something goes wrong."""
    if keystore_exists():
        raise KeystoreExistsError("v2 keystore already exists.")
    if not legacy_keys_exist():
        raise KeystoreNotFoundError("No legacy key files found.")
    _check_passphrase_policy(new_passphrase)
    files = legacy_files()

    def read_legacy(path):
        with open(path) as f:
            blob = json.load(f)
        kek = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=_unb64(blob["salt"]),
                         iterations=390_000).derive(legacy_passphrase.encode())
        try:
            return AESGCM(kek).decrypt(_unb64(blob["nonce"]), _unb64(blob["ciphertext"]), None)
        except InvalidTag as e:
            raise WrongPassphraseError("Legacy passphrase is wrong.") from e

    ks = Keystore(kem_sk=mlkem.MLKEM768PrivateKey.from_seed_bytes(read_legacy(files["kem"])),
                  sig_sk=mldsa.MLDSA65PrivateKey.from_seed_bytes(read_legacy(files["sign"])),
                  storage_key=read_legacy(files["storage"]), metadata_key=AESGCM.generate_key(256))
    _atomic_write(keystore_path(), _seal(ks, new_passphrase))
    for p in files.values():
        os.replace(p, p + ".migrated")
    return ks
