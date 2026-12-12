"""Secure filesystem and key-management APIs."""

from .errors import DuplicateItemError, FileTooLargeError, KeyFileError, StorageError, UnsafePathError
from .key_manager import KeyManager, KeyMaterial
from .vault import IntegrityReport, Vault, VaultItem

__all__ = [
    "DuplicateItemError",
    "FileTooLargeError",
    "KeyFileError",
    "KeyManager",
    "KeyMaterial",
    "IntegrityReport",
    "StorageError",
    "UnsafePathError",
    "Vault",
    "VaultItem",
]
