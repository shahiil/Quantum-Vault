"""Key derivation rules for the initial QuantumVault protocol profile."""

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import InvalidKeyError

HKDF_SALT_BYTES = 16
DERIVED_KEY_BYTES = 32
KDF_INFO = b"QuantumVault/v1/DEK-wrap/ML-KEM-768/AES-256-GCM"


def derive_wrapping_key(shared_secret: bytes, salt: bytes) -> bytes:
    """Derive the AES-256 key used to protect one file DEK."""
    if not shared_secret or len(salt) != HKDF_SALT_BYTES:
        raise InvalidKeyError("Invalid key-derivation input")
    return HKDF(
        algorithm=hashes.SHA256(),
        length=DERIVED_KEY_BYTES,
        salt=salt,
        info=KDF_INFO,
    ).derive(shared_secret)
