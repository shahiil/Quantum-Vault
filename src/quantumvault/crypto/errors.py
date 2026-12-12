"""Stable errors exposed by the cryptographic engine."""


class CryptoOperationError(Exception):
    """Base class for expected cryptographic-engine failures."""


class CryptoDependencyError(CryptoOperationError):
    """A required cryptographic backend is not installed or available."""


class InvalidKeyError(CryptoOperationError):
    """A key is missing, malformed, or incompatible with the selected algorithm."""


class InvalidPackageError(CryptoOperationError):
    """An encrypted package is malformed or violates format limits."""


class AuthenticationError(CryptoOperationError):
    """Authenticated decryption failed."""


class UnsupportedAlgorithmError(CryptoOperationError):
    """The package requests an algorithm that this engine does not allow."""
