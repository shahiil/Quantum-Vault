"""Canonical package metadata and validation helpers."""

from __future__ import annotations

import json
from typing import Any

from .errors import InvalidPackageError, UnsupportedAlgorithmError
from .models import EncryptedPackage

FORMAT_VERSION = 1
MAX_FIELD_BYTES = 100 * 1024 * 1024
MAX_IDENTIFIER_LENGTH = 128
MAX_METADATA_ITEMS = 32
MAX_METADATA_VALUE_LENGTH = 1024
ALLOWED_KEM = "ML-KEM-768"
ALLOWED_KDF = "HKDF-SHA256"
ALLOWED_WRAP = "AES-256-GCM-DEK-WRAP"
ALLOWED_AEAD = "AES-256-GCM"


def _b64(value: bytes) -> str:
    import base64

    return base64.b64encode(value).decode("ascii")


def _unb64(value: Any, field: str) -> bytes:
    import base64

    if not isinstance(value, str):
        raise InvalidPackageError(f"Invalid package field: {field}")
    try:
        decoded = base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise InvalidPackageError(f"Invalid package field: {field}") from exc
    if len(decoded) > MAX_FIELD_BYTES:
        raise InvalidPackageError(f"Package field is too large: {field}")
    return decoded


def validate_package(package: EncryptedPackage) -> None:
    """Validate package structure before any cryptographic operation."""
    if package.version != FORMAT_VERSION:
        raise InvalidPackageError("Unsupported package version")
    if package.kem_algorithm != ALLOWED_KEM or package.kdf_algorithm != ALLOWED_KDF:
        raise UnsupportedAlgorithmError("Package key-establishment algorithm is not allowed")
    if package.wrap_algorithm != ALLOWED_WRAP or package.aead_algorithm != ALLOWED_AEAD:
        raise UnsupportedAlgorithmError("Package encryption algorithm is not allowed")
    if not isinstance(package.key_id, str) or not package.key_id or len(package.key_id) > MAX_IDENTIFIER_LENGTH:
        raise InvalidPackageError("Invalid key identifier")
    if not isinstance(package.package_id, str) or not package.package_id or len(package.package_id) > MAX_IDENTIFIER_LENGTH:
        raise InvalidPackageError("Invalid package identifier")
    if not isinstance(package.metadata, dict) or len(package.metadata) > MAX_METADATA_ITEMS:
        raise InvalidPackageError("Invalid package metadata")
    if any(
        not isinstance(key, str)
        or not isinstance(value, str)
        or not key
        or len(key) > MAX_IDENTIFIER_LENGTH
        or len(value) > MAX_METADATA_VALUE_LENGTH
        for key, value in package.metadata.items()
    ):
        raise InvalidPackageError("Invalid package metadata")
    if len(package.kdf_salt) != 16 or len(package.wrap_nonce) != 12 or len(package.file_nonce) != 12:
        raise InvalidPackageError("Invalid nonce or salt length")
    if len(package.kem_ciphertext) > MAX_FIELD_BYTES or len(package.wrapped_dek) > MAX_FIELD_BYTES or len(package.ciphertext) > MAX_FIELD_BYTES:
        raise InvalidPackageError("Package field is too large")
    if len(package.wrapped_dek) < 16 or len(package.ciphertext) < 16:
        raise InvalidPackageError("Package ciphertext is too short")


def authenticated_header(package: EncryptedPackage) -> bytes:
    """Return canonical bytes for the metadata authenticated by both AEAD records."""
    header = {
        "version": package.version,
        "kem_algorithm": package.kem_algorithm,
        "kdf_algorithm": package.kdf_algorithm,
        "wrap_algorithm": package.wrap_algorithm,
        "aead_algorithm": package.aead_algorithm,
        "key_id": package.key_id,
        "package_id": package.package_id,
        "metadata": dict(sorted(package.metadata.items())),
    }
    return json.dumps(header, sort_keys=True, separators=(",", ":")).encode("utf-8")


def serialize(package: EncryptedPackage) -> bytes:
    """Serialize a package as canonical JSON with base64-encoded byte fields."""
    validate_package(package)
    data = {
        "header": json.loads(authenticated_header(package).decode("utf-8")),
        "kdf_salt": _b64(package.kdf_salt),
        "wrap_nonce": _b64(package.wrap_nonce),
        "file_nonce": _b64(package.file_nonce),
        "kem_ciphertext": _b64(package.kem_ciphertext),
        "wrapped_dek": _b64(package.wrapped_dek),
        "ciphertext": _b64(package.ciphertext),
    }
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


def deserialize(raw: bytes) -> EncryptedPackage:
    try:
        data = json.loads(raw.decode("utf-8"))
        header = data["header"]
        required = {"version", "kem_algorithm", "kdf_algorithm", "wrap_algorithm", "aead_algorithm", "key_id", "package_id", "metadata"}
        if set(header) != required or set(data) != {"header", "kdf_salt", "wrap_nonce", "file_nonce", "kem_ciphertext", "wrapped_dek", "ciphertext"}:
            raise InvalidPackageError("Invalid package fields")
        if header["version"] != FORMAT_VERSION:
            raise InvalidPackageError("Unsupported package version")
        if header["kem_algorithm"] != ALLOWED_KEM or header["kdf_algorithm"] != ALLOWED_KDF or header["wrap_algorithm"] != ALLOWED_WRAP or header["aead_algorithm"] != ALLOWED_AEAD:
            raise UnsupportedAlgorithmError("Package algorithm is not allowed")
        if not isinstance(header["metadata"], dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in header["metadata"].items()):
            raise InvalidPackageError("Invalid package metadata")
        package = EncryptedPackage(
            version=header["version"],
            kem_algorithm=header["kem_algorithm"],
            kdf_algorithm=header["kdf_algorithm"],
            wrap_algorithm=header["wrap_algorithm"],
            aead_algorithm=header["aead_algorithm"],
            key_id=header["key_id"],
            package_id=header["package_id"],
            kdf_salt=_unb64(data["kdf_salt"], "kdf_salt"),
            wrap_nonce=_unb64(data["wrap_nonce"], "wrap_nonce"),
            file_nonce=_unb64(data["file_nonce"], "file_nonce"),
            kem_ciphertext=_unb64(data["kem_ciphertext"], "kem_ciphertext"),
            wrapped_dek=_unb64(data["wrapped_dek"], "wrapped_dek"),
            ciphertext=_unb64(data["ciphertext"], "ciphertext"),
            metadata=header["metadata"],
        )
    except InvalidPackageError:
        raise
    except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
        raise InvalidPackageError("Malformed encrypted package") from exc
    validate_package(package)
    return package
