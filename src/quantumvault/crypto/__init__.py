"""Cryptographic engine public API."""

from .encryption import decrypt_bytes, encrypt_bytes
from .errors import (
    AuthenticationError,
    CryptoDependencyError,
    CryptoOperationError,
    InvalidKeyError,
    InvalidPackageError,
    UnsupportedAlgorithmError,
)
from .models import EncryptedPackage
from .multi_recipient import MultiRecipientPackage, RecipientEnvelope, decrypt_bytes_multi, encrypt_bytes_multi
from .pqc_engine import KemProvider, OqsMlKemProvider
from .streaming import decrypt_file, encrypt_file

__all__ = [
    "AuthenticationError",
    "CryptoDependencyError",
    "CryptoOperationError",
    "EncryptedPackage",
    "InvalidKeyError",
    "InvalidPackageError",
    "KemProvider",
    "MultiRecipientPackage",
    "RecipientEnvelope",
    "OqsMlKemProvider",
    "UnsupportedAlgorithmError",
    "decrypt_bytes",
    "decrypt_bytes_multi",
    "decrypt_file",
    "encrypt_bytes",
    "encrypt_bytes_multi",
    "encrypt_file",
]
