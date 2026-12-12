"""Typed encrypted-package model."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping


@dataclass(frozen=True)
class EncryptedPackage:
    """In-memory representation of a version-one encrypted package."""

    version: int
    kem_algorithm: str
    kdf_algorithm: str
    wrap_algorithm: str
    aead_algorithm: str
    key_id: str
    package_id: str
    kdf_salt: bytes
    wrap_nonce: bytes
    file_nonce: bytes
    kem_ciphertext: bytes
    wrapped_dek: bytes
    ciphertext: bytes
    metadata: Mapping[str, str]
