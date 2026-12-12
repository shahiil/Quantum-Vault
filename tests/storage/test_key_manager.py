import pytest

from quantumvault.crypto.pqc_engine import EncapsulationResult
from quantumvault.storage import KeyFileError, KeyManager


class FakeKem:
    algorithm = "ML-KEM-768"

    def generate_keys(self) -> tuple[bytes, bytes]:
        return b"public-key", b"private-key"

    def encapsulate(self, public_key: bytes) -> EncapsulationResult:
        return EncapsulationResult(b"kem-ciphertext", b"shared-secret" * 3)

    def decapsulate(self, private_key: bytes, kem_ciphertext: bytes) -> bytes:
        return b"shared-secret" * 3


def test_key_file_round_trip_and_wrong_passphrase(tmp_path):
    path = tmp_path / "keys" / "recipient.qvk"
    manager = KeyManager(FakeKem())
    created = manager.create_and_save(path, "correct horse battery staple", "recipient-1")

    assert path.exists()
    loaded = manager.load(path, "correct horse battery staple")
    assert loaded == created
    with pytest.raises(KeyFileError):
        manager.load(path, "wrong passphrase")


def test_key_backup_and_restore_are_validated(tmp_path):
    manager = KeyManager(FakeKem())
    source = tmp_path / "recipient.qvk"
    backup = tmp_path / "backup.qvk"
    restored = tmp_path / "restored.qvk"
    created = manager.create_and_save(source, "passphrase", "recipient-1")

    backed_up = manager.backup(source, backup, "passphrase")
    restored_material = manager.restore(backup, restored, "passphrase")

    assert backed_up == created
    assert restored_material == created
    with pytest.raises(KeyFileError):
        manager.restore(backup, tmp_path / "bad.qvk", "wrong")


def test_key_file_does_not_contain_plain_private_key(tmp_path):
    path = tmp_path / "recipient.qvk"
    KeyManager(FakeKem()).create_and_save(path, "passphrase", "recipient-1")
    assert b"private-key" not in path.read_bytes()
