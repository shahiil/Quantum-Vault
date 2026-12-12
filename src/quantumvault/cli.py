"""Command-line backend for QuantumVault; the UI can use the same APIs."""

from __future__ import annotations

import argparse
import getpass
import secrets
import sys
import tempfile
from pathlib import Path

from quantumvault.crypto.pqc_engine import OqsMlKemProvider
from quantumvault.security import AuditLogger
from quantumvault.storage import KeyManager, Vault


def _passphrase(confirm: bool = False) -> str:
    value = getpass.getpass("Passphrase: ")
    if confirm:
        if value != getpass.getpass("Repeat passphrase: "):
            raise ValueError("Passphrases do not match")
    return value


def _run_demo() -> int:
    """Run a real, self-cleaning keygen/encrypt/retrieve demonstration."""
    provider = OqsMlKemProvider()
    sample_name = "quantumvault-demo.txt"
    sample_content = (
        b"QuantumVault live backend demo.\n"
        b"This file is encrypted, stored, retrieved, and compared.\n"
    )

    with tempfile.TemporaryDirectory(prefix="quantumvault-demo-") as temporary_directory:
        root = Path(temporary_directory)
        key_path = root / "keys" / "demo.qvk"
        source_path = root / "source" / sample_name
        source_path.parent.mkdir(parents=True)
        source_path.write_bytes(sample_content)

        passphrase = secrets.token_urlsafe(32)
        key_manager = KeyManager(provider)
        keys = key_manager.create_and_save(key_path, passphrase, "cli-demo")
        vault = Vault(root / "vault")
        item = vault.store_file(source_path, keys.public_key, provider, key_id=keys.key_id)
        unlocked = key_manager.load(key_path, passphrase)
        recovered_path = vault.retrieve_file(
            item.package_id,
            root / "recovered",
            unlocked.private_key,
            provider,
        )
        integrity = vault.verify_integrity()
        audit_valid = vault.audit.verify_chain()
        content_matches = recovered_path.read_bytes() == source_path.read_bytes()

        print(f"Provider: {provider.algorithm}")
        print("Temporary protected key creation: PASS")
        print(f"Encrypted and stored: {item.original_name} ({item.size_bytes} bytes)")
        print(f"Package ID: {item.package_id}")
        print(f"Retrieved and authenticated: {'PASS' if content_matches else 'FAIL'}")
        print(f"Vault integrity: {'PASS' if integrity.valid else 'FAIL'} ({integrity.checked_packages} package(s))")
        print(f"Audit chain: {'PASS' if audit_valid else 'FAIL'}")
        print("Temporary demo files are removed when the command exits.")
        return 0 if content_matches and integrity.valid and audit_valid else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="quantumvault", description="QuantumVault local encrypted filesystem")
    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("demo", help="Run a real temporary encrypt/retrieve/verify demonstration")

    keygen = commands.add_parser("keygen", help="Generate a passphrase-protected ML-KEM key file")
    keygen.add_argument("--key-file", type=Path, required=True)
    keygen.add_argument("--key-id", required=True)

    backup = commands.add_parser("backup-key", help="Create a validated encrypted key-file backup")
    backup.add_argument("--key-file", type=Path, required=True)
    backup.add_argument("--backup-file", type=Path, required=True)

    restore = commands.add_parser("restore-key", help="Restore a validated encrypted key-file backup")
    restore.add_argument("--backup-file", type=Path, required=True)
    restore.add_argument("--key-file", type=Path, required=True)

    rotate = commands.add_parser("rotate-key", help="Re-encrypt vault items to a new key")
    rotate.add_argument("--vault", type=Path, required=True)
    rotate.add_argument("--old-key-file", type=Path, required=True)
    rotate.add_argument("--new-key-file", type=Path, required=True)

    import_command = commands.add_parser("import", help="Encrypt and add a file to the vault")
    import_command.add_argument("--vault", type=Path, required=True)
    import_command.add_argument("--key-file", type=Path, required=True)
    import_command.add_argument("--source", type=Path, required=True)

    import_multi = commands.add_parser("import-multi", help="Encrypt once for multiple recipients")
    import_multi.add_argument("--vault", type=Path, required=True)
    import_multi.add_argument("--source", type=Path, required=True)
    import_multi.add_argument("--recipient", action="append", required=True, metavar="KEY_ID=KEY_FILE")

    list_command = commands.add_parser("list", help="List vault items")
    list_command.add_argument("--vault", type=Path, required=True)

    retrieve = commands.add_parser("retrieve", help="Decrypt a vault item")
    retrieve.add_argument("--vault", type=Path, required=True)
    retrieve.add_argument("--key-file", type=Path, required=True)
    retrieve.add_argument("--package-id", required=True)
    retrieve.add_argument("--output-dir", type=Path, required=True)
    retrieve.add_argument("--recipient-key-id")

    delete = commands.add_parser("delete", help="Delete a vault item")
    delete.add_argument("--vault", type=Path, required=True)
    delete.add_argument("--package-id", required=True)

    events = commands.add_parser("events", help="Display safe audit events")
    events.add_argument("--vault", type=Path, required=True)

    verify = commands.add_parser("verify", help="Verify vault package and metadata integrity")
    verify.add_argument("--vault", type=Path, required=True)

    security_check = commands.add_parser("security-check", help="Run vault and audit security checks")
    security_check.add_argument("--vault", type=Path, required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.command == "demo":
            return _run_demo()

        if args.command == "keygen":
            provider = OqsMlKemProvider()
            material = KeyManager(provider).create_and_save(args.key_file, _passphrase(confirm=True), args.key_id)
            print(f"Created key file: {args.key_file}")
            print(f"Key ID: {material.key_id}")
            return 0

        if args.command == "backup-key":
            provider = OqsMlKemProvider()
            KeyManager(provider).backup(args.key_file, args.backup_file, _passphrase())
            print(f"Encrypted key backup created: {args.backup_file}")
            return 0
        if args.command == "restore-key":
            provider = OqsMlKemProvider()
            KeyManager(provider).restore(args.backup_file, args.key_file, _passphrase())
            print(f"Key restored: {args.key_file}")
            return 0

        vault = Vault(args.vault)
        if args.command == "rotate-key":
            provider = OqsMlKemProvider()
            old_keys = KeyManager(provider).load(args.old_key_file, _passphrase())
            new_keys = KeyManager(provider).load(args.new_key_file, _passphrase())
            rotated = vault.rotate_key(
                old_keys.private_key,
                provider,
                new_keys.public_key,
                provider,
                new_key_id=new_keys.key_id,
            )
            print(f"Rotated {len(rotated)} vault item(s) to key {new_keys.key_id}")
            return 0
        if args.command == "import":
            provider = OqsMlKemProvider()
            keys = KeyManager(provider).load(args.key_file, _passphrase())
            item = vault.store_file(args.source, keys.public_key, provider, key_id=keys.key_id)
            print(f"Imported {item.original_name}")
            print(f"Package ID: {item.package_id}")
            return 0
        if args.command == "import-multi":
            provider = OqsMlKemProvider()
            recipients = {}
            for specification in args.recipient:
                key_id, separator, key_file = specification.partition("=")
                if not separator or not key_id or not key_file:
                    raise ValueError("Recipient must use KEY_ID=KEY_FILE")
                recipients[key_id] = KeyManager(provider).load(Path(key_file), _passphrase()).public_key
            item = vault.store_file_multi(args.source, recipients, provider)
            print(f"Imported {item.original_name} for: {item.key_id}")
            print(f"Package ID: {item.package_id}")
            return 0
        if args.command == "list":
            for item in vault.list_items():
                print(f"{item.package_id}\t{item.original_name}\t{item.size_bytes} bytes\t{item.created_at}")
            return 0
        if args.command == "retrieve":
            provider = OqsMlKemProvider()
            keys = KeyManager(provider).load(args.key_file, _passphrase())
            destination = vault.retrieve_file(args.package_id, args.output_dir, keys.private_key, provider, recipient_key_id=args.recipient_key_id)
            print(f"Recovered: {destination}")
            return 0
        if args.command == "delete":
            vault.delete_item(args.package_id)
            print(f"Deleted package: {args.package_id}")
            return 0
        if args.command == "events":
            logger = AuditLogger(args.vault / "audit.jsonl")
            print(f"Audit chain valid: {logger.verify_chain()}")
            for event in logger.read():
                print(f"{event.timestamp}\t{event.operation}\t{event.result}\t{event.package_id or '-'}")
            return 0
        if args.command == "verify":
            report = vault.verify_integrity()
            print(f"Vault valid: {report.valid}")
            print(f"Checked packages: {report.checked_packages}")
            print(f"Missing: {len(report.missing_packages)}")
            print(f"Corrupt: {len(report.corrupt_packages)}")
            print(f"Orphan: {len(report.orphan_packages)}")
            return 0 if report.valid else 1
        if args.command == "security-check":
            report = vault.verify_integrity()
            audit_valid = vault.audit.verify_chain()
            print(f"Vault integrity: {'PASS' if report.valid else 'FAIL'}")
            print(f"Audit chain: {'PASS' if audit_valid else 'FAIL'}")
            return 0 if report.valid and audit_valid else 1
    except Exception as exc:
        print(f"Operation failed: {type(exc).__name__}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
