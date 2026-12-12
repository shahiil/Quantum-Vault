"""Secure local vault storage for encrypted QuantumVault packages."""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Generator, Mapping
from contextlib import contextmanager
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from quantumvault.crypto.encryption import decrypt_bytes, encrypt_bytes
from quantumvault.crypto.package_format import deserialize, serialize
from quantumvault.crypto.pqc_engine import KemProvider
from quantumvault.crypto.multi_recipient import decrypt_bytes_multi, deserialize as deserialize_multi, encrypt_bytes_multi, serialize as serialize_multi
from quantumvault.crypto.streaming import decrypt_file as decrypt_streaming_file
from quantumvault.crypto.streaming import encrypt_file as encrypt_streaming_file
from quantumvault.crypto.streaming import read_package_metadata
from quantumvault.security.audit_logger import AuditLogger

from .errors import DuplicateItemError, FileTooLargeError, StorageError, UnsafePathError

PACKAGE_SUFFIX = ".qv"
CHUNKED_PACKAGE_SUFFIX = ".qvc"
MULTI_RECIPIENT_PACKAGE_SUFFIX = ".qvm"
MAX_WHOLE_FILE_BYTES = 100 * 1024 * 1024


@dataclass(frozen=True)
class VaultItem:
    package_id: str
    original_name: str
    size_bytes: int
    key_id: str
    created_at: str
    storage_format: str = "standard"


@dataclass(frozen=True)
class IntegrityReport:
    valid: bool
    checked_packages: int
    missing_packages: tuple[str, ...]
    corrupt_packages: tuple[str, ...]
    orphan_packages: tuple[str, ...]


class Vault:
    """Manage encrypted packages and non-secret SQLite metadata."""

    def __init__(self, root: Path, audit_logger: AuditLogger | None = None):
        self.root = Path(root).resolve()
        self.packages = self.root / "packages"
        self.database_path = self.root / "metadata.sqlite3"
        self.audit = audit_logger or AuditLogger(self.root / "audit.jsonl")
        self._initialize()

    def _initialize(self) -> None:
        self.packages.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.root, 0o700)
            os.chmod(self.packages, 0o700)
        except OSError:
            pass
        with self._connect() as connection:
            connection.execute(
                """CREATE TABLE IF NOT EXISTS items (
                    package_id TEXT PRIMARY KEY,
                    original_name TEXT NOT NULL UNIQUE,
                    size_bytes INTEGER NOT NULL,
                    key_id TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    storage_format TEXT NOT NULL DEFAULT 'standard'
                )"""
            )
            columns = {row["name"] for row in connection.execute("PRAGMA table_info(items)").fetchall()}
            if "storage_format" not in columns:
                connection.execute("ALTER TABLE items ADD COLUMN storage_format TEXT NOT NULL DEFAULT 'standard'")
        try:
            os.chmod(self.database_path, 0o600)
        except OSError:
            pass

    @contextmanager
    def _connect(self) -> Generator[sqlite3.Connection, None, None]:
        connection = sqlite3.connect(self.database_path)
        connection.row_factory = sqlite3.Row
        try:
            yield connection
        except BaseException:
            connection.rollback()
            raise
        else:
            connection.commit()
        finally:
            connection.close()

    @staticmethod
    def _safe_name(path: Path) -> str:
        name = path.name
        if not name or name in {".", ".."} or name != Path(name).name or "\x00" in name:
            raise UnsafePathError("Unsafe file name")
        return name

    def _package_path(self, package_id: str, suffix: str = PACKAGE_SUFFIX) -> Path:
        if not package_id or Path(package_id).name != package_id or "/" in package_id or "\\" in package_id:
            raise UnsafePathError("Unsafe package identifier")
        return self.packages / f"{package_id}{suffix}"

    @staticmethod
    def _atomic_write(path: Path, data: bytes) -> None:
        descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
        try:
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary_name, path)
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
        except Exception:
            try:
                os.close(descriptor)
            except OSError:
                pass
            try:
                os.unlink(temporary_name)
            except OSError:
                pass
            raise

    def store_file(self, source: Path, public_key: bytes, kem: KemProvider, *, key_id: str) -> VaultItem:
        source = Path(source)
        if source.is_symlink() or not source.is_file():
            raise UnsafePathError("Source must be a regular, non-symlink file")
        original_name = self._safe_name(source)
        if source.stat().st_size > MAX_WHOLE_FILE_BYTES:
            raise FileTooLargeError(
                "This vault format processes files up to 100 MiB; use chunked streaming for larger files."
            )
        data = source.read_bytes()
        with self._connect() as connection:
            if connection.execute("SELECT 1 FROM items WHERE original_name = ?", (original_name,)).fetchone():
                raise DuplicateItemError(f"Vault item already exists: {original_name}")
        package = encrypt_bytes(data, public_key, kem, key_id=key_id, metadata={"purpose": "vault-file"})
        package_path = self._package_path(package.package_id)
        self._atomic_write(package_path, serialize(package))
        created_at = datetime.now(timezone.utc).isoformat()
        try:
            with self._connect() as connection:
                connection.execute(
                    "INSERT INTO items(package_id, original_name, size_bytes, key_id, created_at) VALUES (?, ?, ?, ?, ?)",
                    (package.package_id, original_name, len(data), key_id, created_at),
                )
        except sqlite3.IntegrityError as exc:
            package_path.unlink(missing_ok=True)
            raise DuplicateItemError(f"Vault item already exists: {original_name}") from exc
        self.audit.record("encrypt", "success", package_id=package.package_id, key_id=key_id, size_bytes=len(data))
        return VaultItem(package.package_id, original_name, len(data), key_id, created_at, "standard")

    def store_streaming_file(self, source: Path, public_key: bytes, kem: KemProvider, *, key_id: str, chunk_size: int = 1024 * 1024) -> VaultItem:
        """Store a large file using the bounded-memory chunked format."""
        source = Path(source)
        if source.is_symlink() or not source.is_file():
            raise UnsafePathError("Source must be a regular, non-symlink file")
        original_name = self._safe_name(source)
        with self._connect() as connection:
            if connection.execute("SELECT 1 FROM items WHERE original_name = ?", (original_name,)).fetchone():
                raise DuplicateItemError(f"Vault item already exists: {original_name}")
        temporary = self.packages / f".streaming-{os.getpid()}-{source.name}.tmp"
        try:
            size = encrypt_streaming_file(source, temporary, public_key, kem, key_id=key_id, chunk_size=chunk_size)
            metadata = read_package_metadata(temporary)
            package_id = str(metadata["package_id"])
            package_path = self._package_path(package_id, CHUNKED_PACKAGE_SUFFIX)
            os.replace(temporary, package_path)
        except Exception:
            temporary.unlink(missing_ok=True)
            raise
        created_at = datetime.now(timezone.utc).isoformat()
        try:
            with self._connect() as connection:
                connection.execute(
                    "INSERT INTO items(package_id, original_name, size_bytes, key_id, created_at, storage_format) VALUES (?, ?, ?, ?, ?, ?)",
                    (package_id, original_name, size, key_id, created_at, "chunked"),
                )
        except sqlite3.IntegrityError as exc:
            package_path.unlink(missing_ok=True)
            raise DuplicateItemError(f"Vault item already exists: {original_name}") from exc
        self.audit.record("encrypt", "success", package_id=package_id, key_id=key_id, size_bytes=size)
        return VaultItem(package_id, original_name, size, key_id, created_at, "chunked")

    def store_file_multi(self, source: Path, recipients: Mapping[str, bytes], kem: KemProvider, *, metadata: Mapping[str, str] | None = None) -> VaultItem:
        """Encrypt file data once and authorize multiple recipient keys."""
        source = Path(source)
        if source.is_symlink() or not source.is_file():
            raise UnsafePathError("Source must be a regular, non-symlink file")
        if source.stat().st_size > MAX_WHOLE_FILE_BYTES:
            raise FileTooLargeError("Multi-recipient whole-file mode is limited to 100 MiB")
        original_name = self._safe_name(source)
        with self._connect() as connection:
            if connection.execute("SELECT 1 FROM items WHERE original_name = ?", (original_name,)).fetchone():
                raise DuplicateItemError(f"Vault item already exists: {original_name}")
        package = encrypt_bytes_multi(source.read_bytes(), recipients, kem, metadata=metadata)
        package_path = self._package_path(package.package_id, MULTI_RECIPIENT_PACKAGE_SUFFIX)
        self._atomic_write(package_path, serialize_multi(package))
        created_at = datetime.now(timezone.utc).isoformat()
        key_id = ",".join(recipient.key_id for recipient in package.recipients)
        try:
            with self._connect() as connection:
                connection.execute(
                    "INSERT INTO items(package_id, original_name, size_bytes, key_id, created_at, storage_format) VALUES (?, ?, ?, ?, ?, ?)",
                    (package.package_id, original_name, len(source.read_bytes()), key_id, created_at, "multi"),
                )
        except sqlite3.IntegrityError as exc:
            package_path.unlink(missing_ok=True)
            raise DuplicateItemError(f"Vault item already exists: {original_name}") from exc
        self.audit.record("encrypt", "success", package_id=package.package_id, key_id=key_id, size_bytes=source.stat().st_size)
        return VaultItem(package.package_id, original_name, source.stat().st_size, key_id, created_at, "multi")

    def list_items(self) -> list[VaultItem]:
        with self._connect() as connection:
            rows = connection.execute("SELECT package_id, original_name, size_bytes, key_id, created_at, storage_format FROM items ORDER BY created_at").fetchall()
        self.audit.record("list", "success", size_bytes=len(rows))
        return [VaultItem(row["package_id"], row["original_name"], row["size_bytes"], row["key_id"], row["created_at"], row["storage_format"]) for row in rows]

    def retrieve_file(self, package_id: str, output_directory: Path, private_key: bytes, kem: KemProvider, *, recipient_key_id: str | None = None) -> Path:
        with self._connect() as connection:
            row = connection.execute("SELECT * FROM items WHERE package_id = ?", (package_id,)).fetchone()
        if row is None:
            raise StorageError("Vault item was not found")
        storage_format = row["storage_format"]
        suffix = (
            CHUNKED_PACKAGE_SUFFIX if storage_format == "chunked" else
            MULTI_RECIPIENT_PACKAGE_SUFFIX if storage_format == "multi" else PACKAGE_SUFFIX
        )
        package_path = self._package_path(package_id, suffix)
        if not package_path.is_file():
            raise StorageError("Vault item was not found")
        output_directory = Path(output_directory).resolve()
        output_directory.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(output_directory, 0o700)
        except OSError:
            pass
        original_name = self._safe_name(Path(row["original_name"]))
        destination = output_directory / original_name
        if destination.exists():
            raise DuplicateItemError(f"Output file already exists: {destination.name}")
        try:
            if storage_format == "chunked":
                size = decrypt_streaming_file(package_path, destination, private_key, kem)
            elif storage_format == "multi":
                if not recipient_key_id:
                    raise StorageError("A recipient key ID is required for a multi-recipient package")
                plaintext = decrypt_bytes_multi(deserialize_multi(package_path.read_bytes()), recipient_key_id, private_key, kem)
                self._atomic_write(destination, plaintext)
                size = len(plaintext)
            else:
                plaintext = decrypt_bytes(deserialize(package_path.read_bytes()), private_key, kem)
                self._atomic_write(destination, plaintext)
                size = len(plaintext)
        except Exception as exc:
            self.audit.record("decrypt", "failure", package_id=package_id, key_id=row["key_id"], error_category=type(exc).__name__)
            raise
        self.audit.record("decrypt", "success", package_id=package_id, key_id=row["key_id"], size_bytes=size)
        return destination

    def delete_item(self, package_id: str) -> None:
        with self._connect() as connection:
            row = connection.execute("SELECT storage_format FROM items WHERE package_id = ?", (package_id,)).fetchone()
            if row is None:
                raise StorageError("Vault item was not found")
            suffix = (
                CHUNKED_PACKAGE_SUFFIX if row["storage_format"] == "chunked" else
                MULTI_RECIPIENT_PACKAGE_SUFFIX if row["storage_format"] == "multi" else PACKAGE_SUFFIX
            )
            self._package_path(package_id, suffix).unlink(missing_ok=True)
            connection.execute("DELETE FROM items WHERE package_id = ?", (package_id,))
        self.audit.record("delete", "success", package_id=package_id)

    def rotate_key(
        self,
        old_private_key: bytes,
        old_kem: KemProvider,
        new_public_key: bytes,
        new_kem: KemProvider,
        *,
        new_key_id: str,
    ) -> list[VaultItem]:
        """Re-encrypt every package to a new recipient key as one planned batch."""
        with self._connect() as connection:
            rows = connection.execute("SELECT * FROM items ORDER BY created_at").fetchall()
        if any(row["storage_format"] != "standard" for row in rows):
            raise StorageError("Key rotation for chunked or multi-recipient items requires a format-specific rotation workflow")
        prepared: list[tuple[sqlite3.Row, VaultItem, Path, Path]] = []
        try:
            for row in rows:
                old_package_path = self._package_path(row["package_id"])
                package = deserialize(old_package_path.read_bytes())
                plaintext = decrypt_bytes(package, old_private_key, old_kem)
                replacement = encrypt_bytes(
                    plaintext,
                    new_public_key,
                    new_kem,
                    key_id=new_key_id,
                    metadata=dict(package.metadata),
                )
                new_path = self._package_path(replacement.package_id)
                self._atomic_write(new_path, serialize(replacement))
                prepared.append(
                    (
                        row,
                        VaultItem(replacement.package_id, row["original_name"], len(plaintext), new_key_id, row["created_at"]),
                        old_package_path,
                        new_path,
                    )
                )
            with self._connect() as connection:
                for row, replacement, _, _ in prepared:
                    connection.execute(
                        "UPDATE items SET package_id = ?, size_bytes = ?, key_id = ? WHERE package_id = ?",
                        (replacement.package_id, replacement.size_bytes, replacement.key_id, row["package_id"]),
                    )
        except Exception:
            for _, _, _, new_path in prepared:
                new_path.unlink(missing_ok=True)
            raise
        for _, replacement, old_path, _ in prepared:
            old_path.unlink(missing_ok=True)
        self.audit.record("rotate", "success", key_id=new_key_id, size_bytes=len(prepared))
        return [replacement for _, replacement, _, _ in prepared]

    def verify_integrity(self) -> IntegrityReport:
        """Check database/package consistency without decrypting file contents."""
        with self._connect() as connection:
            rows = connection.execute("SELECT package_id, storage_format FROM items").fetchall()
        expected_ids = {str(row["package_id"]) for row in rows}
        formats = {str(row["package_id"]): row["storage_format"] for row in rows}
        missing: list[str] = []
        corrupt: list[str] = []
        for package_id in sorted(expected_ids):
            suffix = (
                CHUNKED_PACKAGE_SUFFIX if formats[package_id] == "chunked" else
                MULTI_RECIPIENT_PACKAGE_SUFFIX if formats[package_id] == "multi" else PACKAGE_SUFFIX
            )
            package_path = self._package_path(package_id, suffix)
            if not package_path.is_file():
                missing.append(package_id)
                continue
            try:
                if formats[package_id] == "chunked":
                    metadata = read_package_metadata(package_path)
                    if metadata["package_id"] != package_id:
                        corrupt.append(package_id)
                elif formats[package_id] == "multi":
                    package = deserialize_multi(package_path.read_bytes())
                    if package.package_id != package_id:
                        corrupt.append(package_id)
                else:
                    package = deserialize(package_path.read_bytes())
                    if package.package_id != package_id:
                        corrupt.append(package_id)
            except Exception:
                corrupt.append(package_id)
        actual_ids = {
            path.stem
            for suffix in (PACKAGE_SUFFIX, CHUNKED_PACKAGE_SUFFIX, MULTI_RECIPIENT_PACKAGE_SUFFIX)
            for path in self.packages.glob(f"*{suffix}")
            if path.is_file()
        }
        orphan = sorted(actual_ids - expected_ids)
        report = IntegrityReport(
            valid=not missing and not corrupt and not orphan,
            checked_packages=len(expected_ids),
            missing_packages=tuple(missing),
            corrupt_packages=tuple(corrupt),
            orphan_packages=tuple(orphan),
        )
        self.audit.record("verify", "success" if report.valid else "failure", size_bytes=report.checked_packages)
        return report
