import pytest

from quantumvault.crypto.errors import AuthenticationError
from quantumvault.crypto.pqc_engine import EncapsulationResult
from quantumvault.storage import DuplicateItemError, FileTooLargeError, StorageError, UnsafePathError, Vault
from quantumvault.storage import vault as vault_module


class FakeKem:
    algorithm = "ML-KEM-768"

    def generate_keys(self) -> tuple[bytes, bytes]:
        return b"public-key", b"private-key"

    def encapsulate(self, public_key: bytes) -> EncapsulationResult:
        return EncapsulationResult(b"kem-ciphertext", b"shared-secret" * 3)

    def decapsulate(self, private_key: bytes, kem_ciphertext: bytes) -> bytes:
        if private_key != b"private-key":
            raise ValueError("wrong key")
        return b"shared-secret" * 3


def test_vault_stores_lists_retrieves_and_deletes_without_plaintext(tmp_path):
    source = tmp_path / "report.txt"
    source.write_bytes(b"confidential report")
    vault = Vault(tmp_path / "vault")
    kem = FakeKem()

    item = vault.store_file(source, b"public-key", kem, key_id="recipient-1")
    assert len(vault.list_items()) == 1
    assert not any(path.is_file() and path.name == "report.txt" for path in (tmp_path / "vault").rglob("*"))

    output = tmp_path / "output"
    recovered = vault.retrieve_file(item.package_id, output, b"private-key", kem)
    assert recovered.read_bytes() == b"confidential report"

    vault.delete_item(item.package_id)
    assert vault.list_items() == []
    with pytest.raises(StorageError):
        vault.retrieve_file(item.package_id, output, b"private-key", kem)


def test_vault_rejects_files_above_whole_file_limit(tmp_path, monkeypatch):
    source = tmp_path / "large.bin"
    source.write_bytes(b"too large")
    monkeypatch.setattr(vault_module, "MAX_WHOLE_FILE_BYTES", 1)
    with pytest.raises(FileTooLargeError):
        Vault(tmp_path / "vault").store_file(source, b"public-key", FakeKem(), key_id="recipient-1")


def test_vault_rejects_duplicate_names_and_unsafe_sources(tmp_path):
    source = tmp_path / "same.txt"
    source.write_bytes(b"one")
    vault = Vault(tmp_path / "vault")
    kem = FakeKem()
    vault.store_file(source, b"public-key", kem, key_id="recipient-1")
    with pytest.raises(DuplicateItemError):
        vault.store_file(source, b"public-key", kem, key_id="recipient-1")

    with pytest.raises(UnsafePathError):
        vault.store_file(tmp_path / "missing.txt", b"public-key", kem, key_id="recipient-1")


def test_vault_streaming_format_integrates_with_storage(tmp_path):
    source = tmp_path / "large.bin"
    source.write_bytes(bytes(range(256)) * 100)
    vault = Vault(tmp_path / "vault")
    item = vault.store_streaming_file(source, b"public-key", FakeKem(), key_id="recipient-1", chunk_size=97)

    assert item.storage_format == "chunked"
    assert vault.list_items()[0].storage_format == "chunked"
    recovered = vault.retrieve_file(item.package_id, tmp_path / "output", b"private-key", FakeKem())
    assert recovered.read_bytes() == source.read_bytes()
    assert vault.verify_integrity().valid
    vault.delete_item(item.package_id)
    assert vault.list_items() == []


def test_vault_multi_recipient_storage_and_retrieval(tmp_path):
    source = tmp_path / "shared.txt"
    source.write_bytes(b"shared vault content")
    vault = Vault(tmp_path / "vault")
    item = vault.store_file_multi(
        source,
        {"alice": b"public-alice", "bob": b"public-bob"},
        FakeKem(),
    )

    assert item.storage_format == "multi"
    recovered = vault.retrieve_file(
        item.package_id,
        tmp_path / "output",
        b"private-key",
        FakeKem(),
        recipient_key_id="alice",
    )
    assert recovered.read_bytes() == source.read_bytes()
    assert vault.verify_integrity().valid


def test_vault_integrity_detects_missing_corrupt_and_orphan_packages(tmp_path):
    source = tmp_path / "report.txt"
    source.write_bytes(b"confidential report")
    vault = Vault(tmp_path / "vault")
    item = vault.store_file(source, b"public-key", FakeKem(), key_id="recipient-1")
    assert vault.verify_integrity().valid

    package_path = vault.packages / f"{item.package_id}.qv"
    package_path.write_bytes(b"corrupted")
    report = vault.verify_integrity()
    assert not report.valid
    assert item.package_id in report.corrupt_packages

    package_path.unlink()
    report = vault.verify_integrity()
    assert item.package_id in report.missing_packages

    orphan = vault.packages / "orphan.qv"
    orphan.write_bytes(b"not a package")
    report = vault.verify_integrity()
    assert "orphan" in report.orphan_packages


def test_vault_rotates_all_items_to_a_new_key(tmp_path):
    source = tmp_path / "report.txt"
    source.write_bytes(b"confidential report")
    vault = Vault(tmp_path / "vault")
    old_kem = FakeKem()
    new_kem = FakeKem()
    item = vault.store_file(source, b"public-key", old_kem, key_id="old-key")

    rotated = vault.rotate_key(
        b"private-key",
        old_kem,
        b"new-public-key",
        new_kem,
        new_key_id="new-key",
    )

    assert rotated[0].key_id == "new-key"
    assert rotated[0].package_id != item.package_id
    assert vault.list_items()[0].key_id == "new-key"
    recovered = vault.retrieve_file(rotated[0].package_id, tmp_path / "output", b"private-key", new_kem)
    assert recovered.read_bytes() == b"confidential report"


def test_vault_rejects_wrong_key_and_existing_output(tmp_path):
    source = tmp_path / "report.txt"
    source.write_bytes(b"confidential report")
    vault = Vault(tmp_path / "vault")
    kem = FakeKem()
    item = vault.store_file(source, b"public-key", kem, key_id="recipient-1")
    output = tmp_path / "output"
    output.mkdir()
    with pytest.raises(AuthenticationError):
        vault.retrieve_file(item.package_id, output, b"wrong-key", kem)
    recovered = output / "report.txt"
    recovered.write_bytes(b"existing")
    with pytest.raises(DuplicateItemError):
        vault.retrieve_file(item.package_id, output, b"private-key", kem)
