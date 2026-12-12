"""Multi-recipient envelope encryption for QuantumVault."""

from __future__ import annotations

import base64
import json
import secrets
import uuid
from dataclasses import dataclass
from collections.abc import Mapping
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .encryption import KEY_BYTES, NONCE_BYTES, SALT_BYTES
from .errors import AuthenticationError, CryptoOperationError, InvalidKeyError, InvalidPackageError, UnsupportedAlgorithmError
from .key_derivation import derive_wrapping_key
from .pqc_engine import KemProvider

FORMAT_VERSION = 1
MAX_RECIPIENTS = 32
MAX_IDENTIFIER_LENGTH = 128


@dataclass(frozen=True)
class RecipientEnvelope:
    key_id: str
    kdf_salt: bytes
    wrap_nonce: bytes
    kem_ciphertext: bytes
    wrapped_dek: bytes


@dataclass(frozen=True)
class MultiRecipientPackage:
    version: int
    kem_algorithm: str
    kdf_algorithm: str
    wrap_algorithm: str
    aead_algorithm: str
    package_id: str
    file_nonce: bytes
    recipients: tuple[RecipientEnvelope, ...]
    ciphertext: bytes
    metadata: Mapping[str, str]


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _unb64(value: Any, field: str) -> bytes:
    if not isinstance(value, str):
        raise InvalidPackageError(f"Invalid multi-recipient field: {field}")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise InvalidPackageError(f"Invalid multi-recipient field: {field}") from exc


def _common_header(package: MultiRecipientPackage) -> dict[str, Any]:
    return {
        "version": package.version,
        "kem_algorithm": package.kem_algorithm,
        "kdf_algorithm": package.kdf_algorithm,
        "wrap_algorithm": package.wrap_algorithm,
        "aead_algorithm": package.aead_algorithm,
        "package_id": package.package_id,
        "file_nonce": _b64(package.file_nonce),
        "recipient_ids": [recipient.key_id for recipient in package.recipients],
        "metadata": dict(sorted(package.metadata.items())),
    }


def _common_aad(package: MultiRecipientPackage) -> bytes:
    return json.dumps(_common_header(package), sort_keys=True, separators=(",", ":")).encode("utf-8")


def _recipient_aad(package: MultiRecipientPackage, key_id: str) -> bytes:
    return _common_aad(package) + b"/recipient/" + key_id.encode("utf-8")


def validate_package(package: MultiRecipientPackage) -> None:
    if package.version != FORMAT_VERSION:
        raise InvalidPackageError("Unsupported multi-recipient package version")
    if (package.kem_algorithm, package.kdf_algorithm, package.wrap_algorithm, package.aead_algorithm) != (
        "ML-KEM-768", "HKDF-SHA256", "AES-256-GCM-DEK-WRAP", "AES-256-GCM"
    ):
        raise UnsupportedAlgorithmError("Unsupported multi-recipient algorithm profile")
    if not package.package_id or len(package.package_id) > MAX_IDENTIFIER_LENGTH:
        raise InvalidPackageError("Invalid multi-recipient package ID")
    if len(package.file_nonce) != NONCE_BYTES or not 1 <= len(package.recipients) <= MAX_RECIPIENTS:
        raise InvalidPackageError("Invalid multi-recipient package structure")
    ids = [recipient.key_id for recipient in package.recipients]
    if len(set(ids)) != len(ids) or any(not key_id or len(key_id) > MAX_IDENTIFIER_LENGTH for key_id in ids):
        raise InvalidPackageError("Invalid or duplicate recipient ID")
    if ids != sorted(ids):
        raise InvalidPackageError("Recipients must be canonically ordered")
    if not isinstance(package.metadata, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in package.metadata.items()):
        raise InvalidPackageError("Invalid multi-recipient metadata")
    for recipient in package.recipients:
        if len(recipient.kdf_salt) != SALT_BYTES or len(recipient.wrap_nonce) != NONCE_BYTES or len(recipient.wrapped_dek) < 16 or not recipient.kem_ciphertext:
            raise InvalidPackageError("Invalid recipient envelope")
    if len(package.ciphertext) < 16:
        raise InvalidPackageError("Invalid multi-recipient ciphertext")


def serialize(package: MultiRecipientPackage) -> bytes:
    validate_package(package)
    data = {
        "header": _common_header(package),
        "recipients": [
            {
                "key_id": recipient.key_id,
                "kdf_salt": _b64(recipient.kdf_salt),
                "wrap_nonce": _b64(recipient.wrap_nonce),
                "kem_ciphertext": _b64(recipient.kem_ciphertext),
                "wrapped_dek": _b64(recipient.wrapped_dek),
            }
            for recipient in package.recipients
        ],
        "ciphertext": _b64(package.ciphertext),
    }
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


def deserialize(raw: bytes) -> MultiRecipientPackage:
    try:
        data = json.loads(raw.decode("utf-8"))
        header = data["header"]
        if set(data) != {"header", "recipients", "ciphertext"} or not isinstance(header, dict):
            raise InvalidPackageError("Malformed multi-recipient package")
        recipients_data = data["recipients"]
        if not isinstance(recipients_data, list):
            raise InvalidPackageError("Invalid recipient list")
        recipients = tuple(
            RecipientEnvelope(
                key_id=item["key_id"],
                kdf_salt=_unb64(item["kdf_salt"], "kdf_salt"),
                wrap_nonce=_unb64(item["wrap_nonce"], "wrap_nonce"),
                kem_ciphertext=_unb64(item["kem_ciphertext"], "kem_ciphertext"),
                wrapped_dek=_unb64(item["wrapped_dek"], "wrapped_dek"),
            )
            for item in recipients_data
        )
        package = MultiRecipientPackage(
            version=header["version"],
            kem_algorithm=header["kem_algorithm"],
            kdf_algorithm=header["kdf_algorithm"],
            wrap_algorithm=header["wrap_algorithm"],
            aead_algorithm=header["aead_algorithm"],
            package_id=header["package_id"],
            file_nonce=_unb64(header["file_nonce"], "file_nonce"),
            recipients=recipients,
            ciphertext=_unb64(data["ciphertext"], "ciphertext"),
            metadata=header["metadata"],
        )
        validate_package(package)
        if header.get("recipient_ids") != [recipient.key_id for recipient in recipients]:
            raise InvalidPackageError("Recipient index does not match envelopes")
        return package
    except InvalidPackageError:
        raise
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        raise InvalidPackageError("Malformed multi-recipient package") from exc


def encrypt_bytes_multi(
    plaintext: bytes,
    recipients: Mapping[str, bytes],
    kem: KemProvider,
    *,
    metadata: Mapping[str, str] | None = None,
) -> MultiRecipientPackage:
    """Encrypt file data once and wrap its DEK for every recipient."""
    if not isinstance(plaintext, bytes) or not recipients or len(recipients) > MAX_RECIPIENTS:
        raise CryptoOperationError("Invalid multi-recipient input")
    if len(set(recipients)) != len(recipients) or any(not key_id for key_id in recipients):
        raise InvalidKeyError("Recipient IDs must be unique and non-empty")
    package = MultiRecipientPackage(
        version=FORMAT_VERSION,
        kem_algorithm="ML-KEM-768",
        kdf_algorithm="HKDF-SHA256",
        wrap_algorithm="AES-256-GCM-DEK-WRAP",
        aead_algorithm="AES-256-GCM",
        package_id=uuid.uuid4().hex,
        file_nonce=secrets.token_bytes(NONCE_BYTES),
        recipients=tuple(
            RecipientEnvelope(key_id=key_id, kdf_salt=b"", wrap_nonce=b"", kem_ciphertext=b"", wrapped_dek=b"")
            for key_id in sorted(recipients)
        ),
        ciphertext=b"",
        metadata=dict(metadata or {}),
    )
    dek = secrets.token_bytes(KEY_BYTES)
    results: dict[str, tuple[bytes, bytes, bytes, bytes]] = {}
    base_envelopes: list[RecipientEnvelope] = []
    for key_id in sorted(recipients):
        result = kem.encapsulate(recipients[key_id])
        salt = secrets.token_bytes(SALT_BYTES)
        nonce = secrets.token_bytes(NONCE_BYTES)
        base_envelopes.append(RecipientEnvelope(key_id, salt, nonce, result.kem_ciphertext, b""))
        results[key_id] = (result.shared_secret, salt, nonce, result.kem_ciphertext)
    base_package = MultiRecipientPackage(
        version=package.version,
        kem_algorithm=package.kem_algorithm,
        kdf_algorithm=package.kdf_algorithm,
        wrap_algorithm=package.wrap_algorithm,
        aead_algorithm=package.aead_algorithm,
        package_id=package.package_id,
        file_nonce=package.file_nonce,
        recipients=tuple(base_envelopes),
        ciphertext=package.ciphertext,
        metadata=package.metadata,
    )
    envelopes: list[RecipientEnvelope] = []
    for key_id in sorted(recipients):
        shared_secret, salt, nonce, kem_ciphertext = results[key_id]
        wrapping_key = derive_wrapping_key(shared_secret, salt)
        wrapped = AESGCM(wrapping_key).encrypt(nonce, dek, _recipient_aad(base_package, key_id))
        envelopes.append(RecipientEnvelope(key_id, salt, nonce, kem_ciphertext, wrapped))
    package = MultiRecipientPackage(
        version=package.version,
        kem_algorithm=package.kem_algorithm,
        kdf_algorithm=package.kdf_algorithm,
        wrap_algorithm=package.wrap_algorithm,
        aead_algorithm=package.aead_algorithm,
        package_id=package.package_id,
        file_nonce=package.file_nonce,
        recipients=tuple(envelopes),
        ciphertext=package.ciphertext,
        metadata=package.metadata,
    )
    ciphertext = AESGCM(dek).encrypt(package.file_nonce, plaintext, _common_aad(package))
    package = MultiRecipientPackage(
        version=package.version,
        kem_algorithm=package.kem_algorithm,
        kdf_algorithm=package.kdf_algorithm,
        wrap_algorithm=package.wrap_algorithm,
        aead_algorithm=package.aead_algorithm,
        package_id=package.package_id,
        file_nonce=package.file_nonce,
        recipients=package.recipients,
        ciphertext=ciphertext,
        metadata=package.metadata,
    )
    validate_package(package)
    return package


def decrypt_bytes_multi(package: MultiRecipientPackage, key_id: str, private_key: bytes, kem: KemProvider) -> bytes:
    """Decrypt a multi-recipient package using one authorized recipient key."""
    validate_package(package)
    recipient = next((item for item in package.recipients if item.key_id == key_id), None)
    if recipient is None:
        raise InvalidKeyError("Key is not authorized for this package")
    try:
        shared_secret = kem.decapsulate(private_key, recipient.kem_ciphertext)
        wrapping_key = derive_wrapping_key(shared_secret, recipient.kdf_salt)
        dek = AESGCM(wrapping_key).decrypt(recipient.wrap_nonce, recipient.wrapped_dek, _recipient_aad(package, key_id))
        return AESGCM(dek).decrypt(package.file_nonce, package.ciphertext, _common_aad(package))
    except InvalidTag as exc:
        raise AuthenticationError("Multi-recipient package authentication failed") from exc
    except (AuthenticationError, InvalidKeyError):
        raise
    except Exception as exc:
        raise AuthenticationError("Multi-recipient package decryption failed") from exc
