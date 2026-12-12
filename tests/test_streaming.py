from pathlib import Path

import pytest

from quantumvault.crypto.errors import AuthenticationError, InvalidPackageError
from quantumvault.crypto.pqc_engine import EncapsulationResult
from quantumvault.crypto.streaming import decrypt_file, encrypt_file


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


def test_chunked_round_trip_and_wrong_key(tmp_path: Path) -> None:
    source = tmp_path / "source.bin"
    source.write_bytes(bytes(range(256)) * 100)
    encrypted = tmp_path / "source.qvc"
    recovered = tmp_path / "recovered.bin"

    encrypt_file(source, encrypted, b"public-key", FakeKem(), key_id="key-1", chunk_size=97)
    decrypt_file(encrypted, recovered, b"private-key", FakeKem())

    assert recovered.read_bytes() == source.read_bytes()
    with pytest.raises(AuthenticationError):
        decrypt_file(encrypted, tmp_path / "wrong.bin", b"wrong", FakeKem())


def test_chunked_truncation_fails_without_output(tmp_path: Path) -> None:
    source = tmp_path / "source.bin"
    source.write_bytes(b"chunked secret" * 100)
    encrypted = tmp_path / "source.qvc"
    encrypt_file(source, encrypted, b"public-key", FakeKem(), key_id="key-1", chunk_size=32)
    encrypted.write_bytes(encrypted.read_bytes()[:-5])

    output = tmp_path / "recovered.bin"
    with pytest.raises((InvalidPackageError, AuthenticationError)):
        decrypt_file(encrypted, output, b"private-key", FakeKem())
    assert not output.exists()
