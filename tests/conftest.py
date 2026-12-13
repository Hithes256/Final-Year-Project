import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import config  # noqa: E402


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    """Redirect keys / storage / database to a temp dir so tests never touch real data."""
    monkeypatch.setattr(config, "KEYS_DIR", str(tmp_path / "keys"))
    monkeypatch.setattr(config, "STORAGE_DIR", str(tmp_path / "storage"))
    monkeypatch.setattr(config, "PENDING_DIR", str(tmp_path / "pending"))
    monkeypatch.setattr(config, "REJECTED_DIR", str(tmp_path / "rejected"))
    monkeypatch.setattr(config, "DB_DIR", str(tmp_path / "db"))
    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "db" / "judgments.db"))
    monkeypatch.delenv(config.KEYSTORE_PASSPHRASE_ENV, raising=False)
    from database import database as db

    db.init_db()
    return tmp_path


def _make_keystore():
    from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from modules.key_manager import Keystore

    return Keystore(
        kem_sk=mlkem.MLKEM768PrivateKey.generate(),
        sig_sk=mldsa.MLDSA65PrivateKey.generate(),
        storage_key=AESGCM.generate_key(256),
        metadata_key=AESGCM.generate_key(256),
    )


@pytest.fixture(scope="session")
def ks_shared():
    return _make_keystore()


@pytest.fixture
def ks(ks_shared):
    return ks_shared


@pytest.fixture
def other_ks():
    return _make_keystore()
