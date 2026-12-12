"""Expected storage and key-management failures."""


class StorageError(Exception):
    """Base class for secure filesystem failures."""


class DuplicateItemError(StorageError):
    """An item with the same vault name already exists."""


class UnsafePathError(StorageError):
    """A path is outside the allowed boundary or is unsafe to use."""


class KeyFileError(StorageError):
    """A key file is missing, malformed, or cannot be unlocked."""


class FileTooLargeError(StorageError):
    """A file exceeds the configured whole-file processing limit."""
