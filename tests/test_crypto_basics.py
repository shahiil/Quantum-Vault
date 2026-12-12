import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from quantumvault.crypto.encryption import decrypt_bytes, encrypt_bytes
from quantumvault.crypto.errors import AuthenticationError
from quantumvault.crypto.key_derivation import derive_wrapping_key
from quantumvault.crypto.models import EncryptedPackage
from quantumvault.crypto.package_format import deserialize, serialize
from quantumvault.crypto.pqc_engine import EncapsulationResult


class FakeKem:
    algorithm = "ML-KEM-768"

    def encapsulate(self, public_key: bytes) -> EncapsulationResult:
        return EncapsulationResult(b"kem-ciphertext", b"shared-secret" * 3)

    def decapsulate(self, private_key: bytes, kem_ciphertext: bytes) -> bytes:
        if private_key != b"correct-private-key":
            raise ValueError("wrong key")
        return b"shared-secret" * 3


def test_aes_gcm_round_trip_and_tamper_detection():
    key = AESGCM.generate_key(bit_length=256)
    nonce = b"0123456789ab"
    aad = b"QuantumVault/v1"
    ciphertext = AESGCM(key).encrypt(nonce, b"secret bytes", aad)

    assert AESGCM(key).decrypt(nonce, ciphertext, aad) == b"secret bytes"
    with pytest.raises(InvalidTag):
        AESGCM(key).decrypt(nonce, ciphertext[:-1] + bytes([ciphertext[-1] ^ 1]), aad)
    with pytest.raises(InvalidTag):
        AESGCM(key).decrypt(nonce, ciphertext, b"modified")


def test_hkdf_context_separates_derived_keys():
    shared_secret = b"shared secret from a KEM" * 2
    salt = b"0123456789abcdef"
    assert derive_wrapping_key(shared_secret, salt) != derive_wrapping_key(shared_secret, b"fedcba9876543210")


def test_hybrid_encryption_round_trip_and_wrong_key_failure():
    package = encrypt_bytes(
        b"binary\\x00file contents",
        b"recipient-public-key",
        FakeKem(),
        key_id="test-key",
    )
    assert decrypt_bytes(package, b"correct-private-key", FakeKem()) == b"binary\\x00file contents"
    with pytest.raises(AuthenticationError):
        decrypt_bytes(package, b"wrong-private-key", FakeKem())


def test_package_serialization_round_trip():
    package = EncryptedPackage(
        version=1,
        kem_algorithm="ML-KEM-768",
        kdf_algorithm="HKDF-SHA256",
        wrap_algorithm="AES-256-GCM-DEK-WRAP",
        aead_algorithm="AES-256-GCM",
        key_id="test-key",
        package_id="test-package",
        kdf_salt=b"0123456789abcdef",
        wrap_nonce=b"0123456789ab",
        file_nonce=b"abcdefghijkl",
        kem_ciphertext=b"kem-ciphertext",
        wrapped_dek=b"wrapped-dek-12345",
        ciphertext=b"ciphertext-123456",
        metadata={"purpose": "test"},
    )
    decoded = deserialize(serialize(package))
    assert decoded == package
