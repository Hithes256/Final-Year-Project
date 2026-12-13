import base64
import json
import os
import stat
import sys

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

import config
from modules import key_manager as km
from modules import secure_storage as ss

PASS = "correct horse battery staple"
b64 = lambda b: base64.b64encode(b).decode()


def test_no_default_or_hardcoded_passphrase_exists():
    assert not hasattr(config, "KEY_PASSPHRASE")
    src = open(km.__file__).read() + open(config.__file__).read()
    assert "demo-only-change-me" not in src


def test_locked_without_passphrase(sandbox):
    km.create_keystore(PASS)
    with pytest.raises(km.KeystoreLockedError):
        km.unlock_keystore(None)


def test_create_then_unlock_returns_identical_keys(sandbox):
    a = km.create_keystore(PASS)
    b = km.unlock_keystore(PASS)
    assert (a.kem_key_id, a.sig_key_id, a.storage_key, a.metadata_key) == (b.kem_key_id, b.sig_key_id, b.storage_key, b.metadata_key)
    assert a.kem_sk.private_bytes_raw() == b.kem_sk.private_bytes_raw()


def test_keys_survive_restart_and_still_decrypt_documents(sandbox):
    """The original bug: documents became unreadable after a restart."""
    ks1 = km.create_keystore(PASS)
    r = ss.seal_document(b"judgment bytes" * 100, ks1, "PQC", "HIGH", 70)
    del ks1                                                        # "restart": everything in memory is gone
    ks2 = km.unlock_keystore(PASS)
    assert ss.open_document(r["doc_id"], ks2)[0] == b"judgment bytes" * 100


def test_wrong_passphrase_raises_and_never_regenerates(sandbox):
    ks = km.create_keystore(PASS)
    before = open(km.keystore_path(), "rb").read()
    with pytest.raises(km.WrongPassphraseError):
        km.unlock_keystore("another passphrase entirely")
    with pytest.raises(km.WrongPassphraseError):
        km.load_or_create("another passphrase entirely")           # convenience API must not regenerate either
    assert open(km.keystore_path(), "rb").read() == before
    assert km.unlock_keystore(PASS).kem_key_id == ks.kem_key_id


def test_create_refuses_to_overwrite(sandbox):
    km.create_keystore(PASS)
    with pytest.raises(km.KeystoreExistsError):
        km.create_keystore("a completely different passphrase")


def test_load_or_create_is_idempotent(sandbox):
    a = km.load_or_create(PASS)
    assert km.load_or_create(PASS).kem_key_id == a.kem_key_id


def test_passphrase_policy(sandbox):
    with pytest.raises(km.KeystoreError, match="at least"):
        km.create_keystore("short")
    assert not km.keystore_exists()


def test_env_var_passphrase_unlocks(sandbox, monkeypatch):
    km.create_keystore(PASS)
    monkeypatch.setenv(config.KEYSTORE_PASSPHRASE_ENV, PASS)
    assert km.unlock_keystore().kem_key_id


def test_keystore_file_holds_no_plaintext_secrets(sandbox):
    ks = km.create_keystore(PASS)
    raw = open(km.keystore_path(), "rb").read()
    for secret in (ks.storage_key, ks.metadata_key, ks.kem_sk.private_bytes_raw(), ks.sig_sk.private_bytes_raw()):
        assert secret not in raw and b64(secret).encode() not in raw
    assert PASS.encode() not in raw


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_keystore_file_is_owner_only(sandbox):
    km.create_keystore(PASS)
    assert stat.S_IMODE(os.stat(km.keystore_path()).st_mode) == 0o600


def test_uses_argon2id_with_random_salt(sandbox):
    km.create_keystore(PASS)
    kdf = json.load(open(km.keystore_path()))["kdf"]
    assert kdf["name"] == "argon2id" and kdf["memory_kib"] >= 65536 and len(base64.b64decode(kdf["salt"])) == 16


@pytest.mark.parametrize("mutate", [
    lambda d: d["kdf"].__setitem__("iterations", 1),                 # weaken the KDF
    lambda d: d.__setitem__("kem_key_id", "0" * 32),                 # swap public id
    lambda d: d.__setitem__("version", 3),
    lambda d: d.__setitem__("ciphertext", b64(os.urandom(300))),
])
def test_keystore_tampering_is_detected(sandbox, mutate):
    km.create_keystore(PASS)
    doc = json.load(open(km.keystore_path()))
    mutate(doc)
    json.dump(doc, open(km.keystore_path(), "w"))
    with pytest.raises(km.KeystoreError):
        km.unlock_keystore(PASS)


def test_malformed_keystore_reports_cleanly(sandbox):
    os.makedirs(config.KEYS_DIR)
    open(km.keystore_path(), "w").write("{not json")
    with pytest.raises(km.KeystoreError):
        km.unlock_keystore(PASS)


def test_change_passphrase_keeps_keys(sandbox):
    a = km.create_keystore(PASS)
    km.change_passphrase(PASS, "a brand new long passphrase")
    with pytest.raises(km.WrongPassphraseError):
        km.unlock_keystore(PASS)
    b = km.unlock_keystore("a brand new long passphrase")
    assert b.kem_key_id == a.kem_key_id and b.storage_key == a.storage_key
    assert os.path.exists(km.keystore_path() + ".bak")


def test_change_passphrase_requires_correct_old_and_valid_new(sandbox):
    km.create_keystore(PASS)
    with pytest.raises(km.WrongPassphraseError):
        km.change_passphrase("wrong old passphrase", "new passphrase long enough")
    with pytest.raises(km.KeystoreError, match="at least"):
        km.change_passphrase(PASS, "short")
    assert km.unlock_keystore(PASS)


def test_backup_and_restore_recovers_after_total_loss(sandbox, tmp_path):
    a = km.create_keystore(PASS)
    r = ss.seal_document(b"x" * 1000, a, "PQC", "HIGH", 70)
    backup = km.backup_keystore(str(tmp_path / "backup" / "keystore.json"))
    os.unlink(km.keystore_path())                                  # disaster: keystore lost
    with pytest.raises(km.KeystoreNotFoundError):
        km.unlock_keystore(PASS)
    b = km.restore_keystore(backup, PASS)
    assert ss.open_document(r["doc_id"], b)[0] == b"x" * 1000


def test_restore_verifies_backup_and_never_clobbers(sandbox, tmp_path):
    km.create_keystore(PASS)
    backup = km.backup_keystore(str(tmp_path / "b.json"))
    with pytest.raises(km.KeystoreExistsError):
        km.restore_keystore(backup, PASS)
    with pytest.raises(km.WrongPassphraseError):
        km.restore_keystore(backup, "wrong passphrase here", overwrite=True)
    assert km.unlock_keystore(PASS)


def test_backup_without_keystore_fails(sandbox, tmp_path):
    with pytest.raises(km.KeystoreNotFoundError):
        km.backup_keystore(str(tmp_path / "x.json"))


# ------------------------------------------------------------- legacy v1 key files (PBKDF2, 3 files)
LEGACY_PASS = "legacy-passphrase-used-by-old-version"


def _write_legacy(seeds):
    os.makedirs(config.KEYS_DIR, exist_ok=True)
    for name, secret in zip(("kem_keys.json", "sign_keys.json", "storage_key.json"), seeds):
        salt, nonce = os.urandom(16), os.urandom(12)
        kek = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=390_000).derive(LEGACY_PASS.encode())
        json.dump({"salt": b64(salt), "nonce": b64(nonce), "ciphertext": b64(AESGCM(kek).encrypt(nonce, secret, None))},
                  open(os.path.join(config.KEYS_DIR, name), "w"))


def test_legacy_keys_migrate_and_old_documents_remain_readable(sandbox):
    kem, sig, storage = mlkem.MLKEM768PrivateKey.generate(), mldsa.MLDSA65PrivateKey.generate(), AESGCM.generate_key(256)
    _write_legacy([kem.private_bytes_raw(), sig.private_bytes_raw(), storage])
    assert km.legacy_keys_exist() and not km.keystore_exists()
    ks = km.migrate_legacy_keys(LEGACY_PASS, PASS)
    assert ks.storage_key == storage and ks.kem_sk.private_bytes_raw() == kem.private_bytes_raw()
    assert not km.legacy_keys_exist()
    assert all(os.path.exists(os.path.join(config.KEYS_DIR, n + ".migrated"))
               for n in ("kem_keys.json", "sign_keys.json", "storage_key.json"))
    assert km.unlock_keystore(PASS).kem_key_id == ks.kem_key_id


def test_legacy_migration_wrong_legacy_passphrase_changes_nothing(sandbox):
    _write_legacy([mlkem.MLKEM768PrivateKey.generate().private_bytes_raw(),
                   mldsa.MLDSA65PrivateKey.generate().private_bytes_raw(), AESGCM.generate_key(256)])
    with pytest.raises(km.WrongPassphraseError):
        km.migrate_legacy_keys("not the legacy passphrase", PASS)
    assert km.legacy_keys_exist() and not km.keystore_exists()
