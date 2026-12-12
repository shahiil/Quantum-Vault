"""Bounded-memory chunked file encryption for larger files."""

from __future__ import annotations

import base64
import json
import os
import secrets
import struct
import tempfile
import uuid
from pathlib import Path
from typing import BinaryIO, cast

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .encryption import KEY_BYTES, NONCE_BYTES, SALT_BYTES
from .errors import AuthenticationError, CryptoOperationError, InvalidPackageError, UnsupportedAlgorithmError
from .key_derivation import derive_wrapping_key
from .pqc_engine import KemProvider

MAGIC = b"QVCHUNK1"
VERSION = 1
DEFAULT_CHUNK_SIZE = 1024 * 1024
MAX_CHUNK_SIZE = 16 * 1024 * 1024
MAX_HEADER_BYTES = 1024 * 1024
CHUNK_RECORD = b"C"
FOOTER_RECORD = b"F"


def _b64(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def _unb64(value: object, name: str) -> bytes:
    if not isinstance(value, str):
        raise InvalidPackageError(f"Invalid streaming field: {name}")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise InvalidPackageError(f"Invalid streaming field: {name}") from exc


def _canonical(value: dict[str, object]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _nonce(prefix: bytes, index: int) -> bytes:
    if len(prefix) != 4 or index < 0 or index >= 2**64:
        raise InvalidPackageError("Invalid chunk nonce")
    return prefix + index.to_bytes(8, "big")


def _read_exact(handle: BinaryIO, length: int) -> bytes:
    value = handle.read(length)
    if len(value) != length:
        raise InvalidPackageError("Truncated streaming package")
    return value


def _header_aad(header: dict[str, object]) -> bytes:
    return _canonical({key: value for key, value in header.items() if key != "wrapped_dek"})


def _full_header_aad(header: dict[str, object]) -> bytes:
    return _canonical(header)


def _write_header(handle: BinaryIO, header: dict[str, object]) -> None:
    encoded = _canonical(header)
    if len(encoded) > MAX_HEADER_BYTES:
        raise InvalidPackageError("Streaming header is too large")
    handle.write(MAGIC)
    handle.write(struct.pack(">I", len(encoded)))
    handle.write(encoded)


def _read_header(handle: BinaryIO) -> dict[str, object]:
    if _read_exact(handle, len(MAGIC)) != MAGIC:
        raise InvalidPackageError("Invalid streaming package magic")
    length = struct.unpack(">I", _read_exact(handle, 4))[0]
    if length == 0 or length > MAX_HEADER_BYTES:
        raise InvalidPackageError("Invalid streaming header length")
    try:
        header = json.loads(_read_exact(handle, length).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise InvalidPackageError("Malformed streaming header") from exc
    if not isinstance(header, dict):
        raise InvalidPackageError("Malformed streaming header")
    return header


def _validate_header(header: dict[str, object]) -> None:
    required = {"version", "kem", "kdf", "wrap", "aead", "key_id", "package_id", "plaintext_size", "chunk_size", "salt", "wrap_nonce", "footer_nonce", "nonce_prefix", "kem_ciphertext", "wrapped_dek"}
    if set(header) != required:
        raise InvalidPackageError("Invalid streaming header fields")
    if header["version"] != VERSION or header["kem"] != "ML-KEM-768" or header["kdf"] != "HKDF-SHA256" or header["wrap"] != "AES-256-GCM-DEK-WRAP" or header["aead"] != "AES-256-GCM":
        raise UnsupportedAlgorithmError("Unsupported streaming algorithm profile")
    if not isinstance(header["key_id"], str) or not header["key_id"] or not isinstance(header["package_id"], str) or not header["package_id"]:
        raise InvalidPackageError("Invalid streaming identifiers")
    if not isinstance(header["plaintext_size"], int) or header["plaintext_size"] < 0:
        raise InvalidPackageError("Invalid plaintext size")
    if not isinstance(header["chunk_size"], int) or not 1 <= header["chunk_size"] <= MAX_CHUNK_SIZE:
        raise InvalidPackageError("Invalid chunk size")
    if len(_unb64(header["salt"], "salt")) != SALT_BYTES or len(_unb64(header["wrap_nonce"], "wrap_nonce")) != NONCE_BYTES or len(_unb64(header["footer_nonce"], "footer_nonce")) != NONCE_BYTES or len(_unb64(header["nonce_prefix"], "nonce_prefix")) != 4:
        raise InvalidPackageError("Invalid streaming nonce or salt")
    _unb64(header["kem_ciphertext"], "kem_ciphertext")
    wrapped = _unb64(header["wrapped_dek"], "wrapped_dek")
    if len(wrapped) < 16:
        raise InvalidPackageError("Invalid wrapped DEK")


def read_package_metadata(path: Path) -> dict[str, object]:
    """Read and validate non-secret metadata from a chunked package."""
    with Path(path).open("rb") as handle:
        header = _read_header(handle)
    _validate_header(header)
    return header


def encrypt_file(source: Path, destination: Path, public_key: bytes, kem: KemProvider, *, key_id: str, chunk_size: int = DEFAULT_CHUNK_SIZE) -> int:
    """Encrypt a file in bounded-memory chunks and return plaintext byte count."""
    source = Path(source)
    destination = Path(destination)
    if source.is_symlink() or not source.is_file() or destination.exists():
        raise CryptoOperationError("Invalid streaming file path")
    if not 1 <= chunk_size <= MAX_CHUNK_SIZE:
        raise CryptoOperationError("Invalid chunk size")
    plaintext_size = source.stat().st_size
    kem_result = kem.encapsulate(public_key)
    salt = secrets.token_bytes(SALT_BYTES)
    wrapping_key = derive_wrapping_key(kem_result.shared_secret, salt)
    dek = secrets.token_bytes(KEY_BYTES)
    header: dict[str, object] = {
        "version": VERSION,
        "kem": "ML-KEM-768",
        "kdf": "HKDF-SHA256",
        "wrap": "AES-256-GCM-DEK-WRAP",
        "aead": "AES-256-GCM",
        "key_id": key_id,
        "package_id": uuid.uuid4().hex,
        "plaintext_size": plaintext_size,
        "chunk_size": chunk_size,
        "salt": _b64(salt),
        "wrap_nonce": _b64(secrets.token_bytes(NONCE_BYTES)),
        "footer_nonce": _b64(secrets.token_bytes(NONCE_BYTES)),
        "nonce_prefix": _b64(secrets.token_bytes(4)),
        "kem_ciphertext": _b64(kem_result.kem_ciphertext),
        "wrapped_dek": "",
    }
    header["wrapped_dek"] = _b64(AESGCM(wrapping_key).encrypt(_unb64(header["wrap_nonce"], "wrap_nonce"), dek, _header_aad(header)))
    full_aad = _full_header_aad(header)
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{destination.name}.", dir=destination.parent)
    try:
        with os.fdopen(descriptor, "wb") as output, source.open("rb") as input_file:
            _write_header(output, header)
            index = 0
            total = 0
            while chunk := input_file.read(chunk_size):
                aad = full_aad + b"/chunk/" + index.to_bytes(8, "big")
                encrypted = AESGCM(dek).encrypt(_nonce(_unb64(header["nonce_prefix"], "nonce_prefix"), index), chunk, aad)
                output.write(CHUNK_RECORD + struct.pack(">QI", index, len(encrypted)) + encrypted)
                total += len(chunk)
                index += 1
            footer = struct.pack(">QQ", index, total)
            encrypted_footer = AESGCM(dek).encrypt(_unb64(header["footer_nonce"], "footer_nonce"), footer, full_aad + b"/footer")
            output.write(FOOTER_RECORD + struct.pack(">I", len(encrypted_footer)) + encrypted_footer)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary_name, destination)
        return total
    except Exception:
        try:
            os.close(descriptor)
        except OSError:
            pass
        Path(temporary_name).unlink(missing_ok=True)
        raise


def decrypt_file(source: Path, destination: Path, private_key: bytes, kem: KemProvider) -> int:
    """Decrypt and authenticate a chunked package before committing output."""
    source = Path(source)
    destination = Path(destination)
    if not source.is_file() or destination.exists():
        raise CryptoOperationError("Invalid streaming file path")
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{destination.name}.", dir=destination.parent)
    try:
        with os.fdopen(descriptor,"wb") as output, source.open("rb") as input_file:
            total=_decrypt_stream(input_file,output,private_key,kem)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary_name, destination)
        return total
    except Exception:
        try:
            os.close(descriptor)
        except OSError:
            pass
        Path(temporary_name).unlink(missing_ok=True)
        raise


def _decrypt_stream(input_file: BinaryIO, output: BinaryIO, private_key: bytes, kem: KemProvider, *, limit: int | None = None, expected_id: str | None = None) -> int:
    """Write only to private staging storage. Discard it on any authentication error."""
    header = _read_header(input_file)
    _validate_header(header)
    if expected_id is not None and header["package_id"] != expected_id:
        raise InvalidPackageError("Package identifier mismatch")
    if limit is not None and cast(int,header["plaintext_size"])>limit:
        raise InvalidPackageError("Preview exceeds size limit")
    try:
        shared_secret = kem.decapsulate(private_key, _unb64(header["kem_ciphertext"], "kem_ciphertext"))
    except Exception as exc:
        raise AuthenticationError("Streaming package key authentication failed") from exc
    wrapping_key = derive_wrapping_key(shared_secret, _unb64(header["salt"], "salt"))
    try:
        dek = AESGCM(wrapping_key).decrypt(_unb64(header["wrap_nonce"], "wrap_nonce"), _unb64(header["wrapped_dek"], "wrapped_dek"), _header_aad(header))
    except InvalidTag as exc:
        raise AuthenticationError("Streaming package authentication failed") from exc
    full_aad = _full_header_aad(header)
    prefix = _unb64(header["nonce_prefix"], "nonce_prefix")
    chunk_size = cast(int, header["chunk_size"])
    count = 0
    total = 0
    while True:
        record_type = input_file.read(1)
        if not record_type:
            raise InvalidPackageError("Streaming footer is missing")
        if record_type == CHUNK_RECORD:
            index, length = struct.unpack(">QI", _read_exact(input_file, 12))
            if index != count or length < 16 or length > chunk_size + 16:
                raise InvalidPackageError("Invalid streaming chunk")
            encrypted = _read_exact(input_file, length)
            try:
                chunk = AESGCM(dek).decrypt(_nonce(prefix, index), encrypted, full_aad + b"/chunk/" + index.to_bytes(8, "big"))
            except InvalidTag as exc:
                raise AuthenticationError("Streaming chunk authentication failed") from exc
            if limit is not None and total + len(chunk)>limit:
                raise InvalidPackageError("Preview exceeds size limit")
            output.write(chunk)
            count += 1
            total += len(chunk)
        elif record_type == FOOTER_RECORD:
            length = struct.unpack(">I", _read_exact(input_file, 4))[0]
            if length != 32:
                raise InvalidPackageError("Invalid streaming footer")
            encrypted_footer = _read_exact(input_file, length)
            try:
                footer = AESGCM(dek).decrypt(_unb64(header["footer_nonce"], "footer_nonce"), encrypted_footer, full_aad + b"/footer")
            except InvalidTag as exc:
                raise AuthenticationError("Streaming footer authentication failed") from exc
            footer_count, footer_total = struct.unpack(">QQ", footer)
            if footer_count != count or footer_total != total or total != header["plaintext_size"]:
                raise InvalidPackageError("Streaming size or count mismatch")
            if input_file.read(1):
                raise InvalidPackageError("Trailing data after streaming footer")
            break
        else:
            raise InvalidPackageError("Unknown streaming record")
    return total
