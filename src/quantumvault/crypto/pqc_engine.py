"""PQC provider boundary.

The rest of the engine depends on this small interface, not on a library-specific
ML-KEM API. The concrete liboqs adapter is intentionally isolated here.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from .errors import CryptoDependencyError, InvalidKeyError


@dataclass(frozen=True)
class EncapsulationResult:
    kem_ciphertext: bytes
    shared_secret: bytes


class KemProvider(Protocol):
    algorithm: str

    def generate_keys(self) -> tuple[bytes, bytes]: ...

    def encapsulate(self, public_key: bytes) -> EncapsulationResult: ...

    def decapsulate(self, private_key: bytes, kem_ciphertext: bytes) -> bytes: ...


class OqsMlKemProvider:
    """ML-KEM-768 adapter for the optional liboqs-python package.

    The import is delayed so AES-GCM and package-format tests can run before
    the native PQC dependency is installed.
    """

    algorithm = "ML-KEM-768"

    def __init__(self) -> None:
        try:
            import oqs
        except (ImportError, OSError, RuntimeError) as exc:
            raise CryptoDependencyError(
                "liboqs-python is installed but its native liboqs backend is unavailable. "
                "Install CMake and a supported C compiler, then build liboqs."
            ) from exc
        self._oqs = oqs

    def generate_keys(self) -> tuple[bytes, bytes]:
        try:
            kem = self._oqs.KeyEncapsulation("ML-KEM-768")
            public_key = kem.generate_keypair()
            private_key = kem.export_secret_key()
            return public_key, private_key
        except Exception as exc:  # backend-specific errors must not leak to callers
            raise InvalidKeyError("ML-KEM key generation failed") from exc

    def encapsulate(self, public_key: bytes) -> EncapsulationResult:
        try:
            kem = self._oqs.KeyEncapsulation("ML-KEM-768")
            kem_ciphertext, shared_secret = kem.encap_secret(public_key)
            return EncapsulationResult(kem_ciphertext, shared_secret)
        except Exception as exc:
            raise InvalidKeyError("ML-KEM encapsulation failed") from exc

    def decapsulate(self, private_key: bytes, kem_ciphertext: bytes) -> bytes:
        try:
            kem = self._oqs.KeyEncapsulation("ML-KEM-768", private_key)
            return kem.decap_secret(kem_ciphertext)
        except Exception as exc:
            raise InvalidKeyError("ML-KEM decapsulation failed") from exc
