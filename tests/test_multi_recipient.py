import pytest

from quantumvault.crypto.errors import AuthenticationError, InvalidKeyError
from quantumvault.crypto.multi_recipient import decrypt_bytes_multi, encrypt_bytes_multi, deserialize, serialize
from quantumvault.crypto.pqc_engine import EncapsulationResult


class FakeKem:
    algorithm = "ML-KEM-768"

    def generate_keys(self) -> tuple[bytes, bytes]:
        return b"public-a", b"private-a"

    def encapsulate(self, public_key: bytes) -> EncapsulationResult:
        return EncapsulationResult(b"ct-" + public_key, b"shared-" + public_key)

    def decapsulate(self, private_key: bytes, kem_ciphertext: bytes) -> bytes:
        suffix = private_key.removeprefix(b"private-")
        expected = b"ct-public-" + suffix
        if kem_ciphertext != expected:
            raise ValueError("wrong recipient key")
        return b"shared-public-" + suffix


def test_one_file_can_be_decrypted_by_each_recipient(tmp_path):
    kem = FakeKem()
    package = encrypt_bytes_multi(
        b"shared confidential document",
        {"alice": b"public-alice", "bob": b"public-bob"},
        kem,
        metadata={"purpose": "team-share"},
    )
    restored = deserialize(serialize(package))

    assert [recipient.key_id for recipient in restored.recipients] == ["alice", "bob"]
    assert decrypt_bytes_multi(restored, "alice", b"private-alice", kem) == b"shared confidential document"
    assert decrypt_bytes_multi(restored, "bob", b"private-bob", kem) == b"shared confidential document"
    with pytest.raises(InvalidKeyError):
        decrypt_bytes_multi(restored, "mallory", b"private-mallory", kem)


def test_multi_recipient_tampering_fails():
    kem = FakeKem()
    package = encrypt_bytes_multi(b"secret", {"alice": b"public-alice", "bob": b"public-bob"}, kem)
    tampered = type(package)(**{**package.__dict__, "ciphertext": package.ciphertext[:-1] + bytes([package.ciphertext[-1] ^ 1])})
    with pytest.raises(AuthenticationError):
        decrypt_bytes_multi(tampered, "alice", b"private-alice", kem)
