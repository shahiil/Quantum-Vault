"""Passphrase-protected local ML-KEM key storage."""

from __future__ import annotations

import base64
import json
import os
import secrets
import tempfile
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from quantumvault.crypto.errors import CryptoDependencyError
from quantumvault.crypto.pqc_engine import KemProvider

from .errors import KeyFileError

KEY_FILE_VERSION = 1
KEY_ALGORITHM = "ML-KEM-768"
SALT_BYTES = 16
NONCE_BYTES = 12
KEY_BYTES = 32
SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1


@dataclass(frozen=True)
class KeyMaterial:
    key_id: str
    public_key: bytes
    private_key: bytes


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _unb64(value: object, field: str) -> bytes:
    if not isinstance(value, str):
        raise KeyFileError(f"Invalid key-file field: {field}")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise KeyFileError(f"Invalid key-file field: {field}") from exc


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    if not isinstance(passphrase, str) or not passphrase:
        raise KeyFileError("A non-empty passphrase is required")
    return Scrypt(salt=salt, length=KEY_BYTES, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P).derive(passphrase.encode("utf-8"))


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    try:
        os.chmod(temporary_name, 0o600)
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


class KeyManager:
    """Generate and protect one ML-KEM key pair in a local key file."""

    def __init__(self, provider: KemProvider):
        if provider.algorithm != KEY_ALGORITHM:
            raise KeyFileError("Key manager requires ML-KEM-768")
        self.provider = provider

    def create_and_save(self, path: Path, passphrase: str, key_id: str) -> KeyMaterial:
        try:
            public_key, private_key = self.provider.generate_keys()
        except CryptoDependencyError:
            raise
        material = KeyMaterial(key_id=key_id, public_key=public_key, private_key=private_key)
        self.save(path, material, passphrase)
        return material

    def save(self, path: Path, material: KeyMaterial, passphrase: str) -> None:
        if not material.key_id or len(material.key_id) > 128:
            raise KeyFileError("Invalid key identifier")
        if not material.public_key or not material.private_key:
            raise KeyFileError("Key material cannot be empty")
        salt = secrets.token_bytes(SALT_BYTES)
        nonce = secrets.token_bytes(NONCE_BYTES)
        key = _derive_key(passphrase, salt)
        aad = f"QuantumVault/key/v{KEY_FILE_VERSION}/{KEY_ALGORITHM}/{material.key_id}".encode("utf-8")
        encrypted_private_key = AESGCM(key).encrypt(nonce, material.private_key, aad)
        payload = {
            "version": KEY_FILE_VERSION,
            "algorithm": KEY_ALGORITHM,
            "key_id": material.key_id,
            "public_key": _b64(material.public_key),
            "kdf": "scrypt",
            "scrypt_n": SCRYPT_N,
            "scrypt_r": SCRYPT_R,
            "scrypt_p": SCRYPT_P,
            "salt": _b64(salt),
            "nonce": _b64(nonce),
            "private_key": _b64(encrypted_private_key),
        }
        encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        _atomic_write(Path(path), encoded)

    def backup(self, source: Path, destination: Path, passphrase: str) -> KeyMaterial:
        """Validate and copy an encrypted key file without exposing its plaintext."""
        source = Path(source)
        destination = Path(destination)
        if source.resolve() == destination.resolve():
            raise KeyFileError("Backup destination must differ from source")
        material = self.load(source, passphrase)
        _atomic_write(destination, source.read_bytes())
        return material

    def restore(self, backup: Path, destination: Path, passphrase: str) -> KeyMaterial:
        """Validate an encrypted backup before restoring it to a key-file path."""
        return self.backup(backup, destination, passphrase)

    def load(self, path: Path, passphrase: str) -> KeyMaterial:
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
            required = {"version", "algorithm", "key_id", "public_key", "kdf", "scrypt_n", "scrypt_r", "scrypt_p", "salt", "nonce", "private_key"}
            if set(data) != required or data["version"] != KEY_FILE_VERSION or data["algorithm"] != KEY_ALGORITHM or data["kdf"] != "scrypt":
                raise KeyFileError("Unsupported or malformed key file")
            if (data["scrypt_n"], data["scrypt_r"], data["scrypt_p"]) != (SCRYPT_N, SCRYPT_R, SCRYPT_P):
                raise KeyFileError("Unsupported key-file KDF parameters")
            key_id = data["key_id"]
            if not isinstance(key_id, str) or not key_id or len(key_id) > 128:
                raise KeyFileError("Invalid key identifier")
            public_key = _unb64(data["public_key"], "public_key")
            salt = _unb64(data["salt"], "salt")
            nonce = _unb64(data["nonce"], "nonce")
            encrypted_private_key = _unb64(data["private_key"], "private_key")
            if len(salt) != SALT_BYTES or len(nonce) != NONCE_BYTES:
                raise KeyFileError("Invalid key-file salt or nonce")
            key = _derive_key(passphrase, salt)
            aad = f"QuantumVault/key/v{KEY_FILE_VERSION}/{KEY_ALGORITHM}/{key_id}".encode("utf-8")
            private_key = AESGCM(key).decrypt(nonce, encrypted_private_key, aad)
            return KeyMaterial(key_id=key_id, public_key=public_key, private_key=private_key)
        except KeyFileError:
            raise
        except FileNotFoundError as exc:
            raise KeyFileError("Key file was not found") from exc
        except (json.JSONDecodeError, UnicodeDecodeError, InvalidTag, OSError, TypeError, ValueError) as exc:
            raise KeyFileError("Unable to unlock key file") from exc
