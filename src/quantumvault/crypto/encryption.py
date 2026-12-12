"""Hybrid encryption orchestration for Workstream 1."""

from __future__ import annotations

import secrets
import uuid
from collections.abc import Mapping

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .errors import AuthenticationError, CryptoOperationError
from .key_derivation import derive_wrapping_key
from .models import EncryptedPackage
from .package_format import (
    ALLOWED_AEAD,
    ALLOWED_KDF,
    ALLOWED_KEM,
    ALLOWED_WRAP,
    FORMAT_VERSION,
    authenticated_header,
    validate_package,
)
from .pqc_engine import KemProvider

KEY_BYTES = 32
NONCE_BYTES = 12
SALT_BYTES = 16


def encrypt_bytes(
    plaintext: bytes,
    recipient_public_key: bytes,
    kem: KemProvider,
    *,
    key_id: str,
    metadata: Mapping[str, str] | None = None,
) -> EncryptedPackage:
    """Encrypt bytes using ML-KEM key establishment and AES-256-GCM."""
    if not isinstance(plaintext, bytes) or not recipient_public_key:
        raise CryptoOperationError("Invalid encryption input")
    kem_result = kem.encapsulate(recipient_public_key)
    kdf_salt = secrets.token_bytes(SALT_BYTES)
    wrapping_key = derive_wrapping_key(kem_result.shared_secret, kdf_salt)
    dek = secrets.token_bytes(KEY_BYTES)
    package_id = uuid.uuid4().hex
    base = EncryptedPackage(
        version=FORMAT_VERSION,
        kem_algorithm=ALLOWED_KEM,
        kdf_algorithm=ALLOWED_KDF,
        wrap_algorithm=ALLOWED_WRAP,
        aead_algorithm=ALLOWED_AEAD,
        key_id=key_id,
        package_id=package_id,
        kdf_salt=kdf_salt,
        wrap_nonce=secrets.token_bytes(NONCE_BYTES),
        file_nonce=secrets.token_bytes(NONCE_BYTES),
        kem_ciphertext=kem_result.kem_ciphertext,
        wrapped_dek=b"",
        ciphertext=b"",
        metadata=dict(metadata or {}),
    )
    aad = authenticated_header(base)
    wrapped_dek = AESGCM(wrapping_key).encrypt(base.wrap_nonce, dek, aad)
    ciphertext = AESGCM(dek).encrypt(base.file_nonce, plaintext, aad)
    return EncryptedPackage(**{**base.__dict__, "wrapped_dek": wrapped_dek, "ciphertext": ciphertext})


def decrypt_bytes(package: EncryptedPackage, recipient_private_key: bytes, kem: KemProvider) -> bytes:
    """Authenticate and decrypt a package without releasing partial plaintext."""
    try:
        validate_package(package)
        if not recipient_private_key:
            raise CryptoOperationError("Invalid private key")
        shared_secret = kem.decapsulate(recipient_private_key, package.kem_ciphertext)
        wrapping_key = derive_wrapping_key(shared_secret, package.kdf_salt)
        aad = authenticated_header(package)
        dek = AESGCM(wrapping_key).decrypt(package.wrap_nonce, package.wrapped_dek, aad)
        return AESGCM(dek).decrypt(package.file_nonce, package.ciphertext, aad)
    except InvalidTag as exc:
        raise AuthenticationError("Encrypted package authentication failed") from exc
    except CryptoOperationError:
        raise
    except Exception as exc:
        raise AuthenticationError("Encrypted package decryption failed") from exc
