"""Local login gate. Vault keys still require independent passphrases."""

import re
import hashlib
import secrets
import sqlite3
import time
from pathlib import Path
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from quantumvault.storage.errors import StorageError


def verifier(password, salt):
    return Scrypt(salt=salt, length=32, n=2**16, r=8, p=1).derive(password.encode())


def credentials(password):
    if not 12 <= len(password) <= 256 or not password.strip():
        raise StorageError("Use a password of 12 to 256 characters.")
    salt = secrets.token_bytes(16)
    return salt, verifier(password, salt)


class Accounts:
    def __init__(self, base, session_factory):
        self.base = Path(base).resolve()
        self.base.mkdir(parents=True, exist_ok=True)
        self.factory = session_factory
        self.db = sqlite3.connect(self.base / "accounts.sqlite3")
        self.db.row_factory = sqlite3.Row
        self.db.executescript("""
        CREATE TABLE IF NOT EXISTS accounts(
          id INTEGER PRIMARY KEY, name TEXT UNIQUE COLLATE NOCASE,
          salt BLOB NOT NULL, digest BLOB NOT NULL,
          misses INTEGER DEFAULT 0, retry REAL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS recipients(
          owner INTEGER, root TEXT COLLATE NOCASE, name TEXT COLLATE NOCASE,
          fingerprint BLOB NOT NULL, PRIMARY KEY(owner,root,name));
        CREATE TABLE IF NOT EXISTS roots(
          path TEXT PRIMARY KEY COLLATE NOCASE, owner INTEGER NOT NULL);
        """)
        self.session = None
        self.user = None

    def locked(self):
        first = not self.db.execute("SELECT 1 FROM accounts LIMIT 1").fetchone()
        return dict(
            locked=True,
            first=first,
            legacy=first
            and (
                (self.base / "desktop.json").exists()
                or (self.base / "Vault/metadata.sqlite3").exists()
            ),
        )

    def check(self, name, password):
        row = self.db.execute("SELECT * FROM accounts WHERE name=?", (name,)).fetchone()
        if row and row["retry"] > time.time():
            raise StorageError("Too many attempts. Try again in a minute.")
        digest = verifier(password, row["salt"] if row else bytes(16))
        if not row or not secrets.compare_digest(digest, row["digest"]):
            if row:
                with self.db:
                    self.db.execute(
                        "UPDATE accounts SET misses=misses+1,retry=? WHERE id=?",
                        (time.time() + 60 if row["misses"] >= 4 else 0, row["id"]),
                    )
            raise StorageError("Incorrect username or password.")
        with self.db:
            self.db.execute(
                "UPDATE accounts SET misses=0,retry=0 WHERE id=?", (row["id"],)
            )
        return row

    def guard(self, path, claim=False):
        location = Path(path)
        if (
            not location.is_absolute()
            or location.drive.startswith(chr(92))
            or ":" in str(location)[len(location.drive) :]
        ):
            raise StorageError("Select a local path.")
        target = location.resolve()
        if target.drive.startswith(chr(92)):
            raise StorageError("Select a local path.")
        own_default = self.home / "Vault"
        if target.is_relative_to(self.base) and not target.is_relative_to(own_default):
            raise StorageError("Choose a folder outside the account data directory.")
        for row in self.db.execute(
            "SELECT * FROM roots WHERE owner<>?", (self.user["id"],)
        ):
            other = Path(row["path"])
            if target.is_relative_to(other) or other.is_relative_to(target):
                raise StorageError("That location belongs to another local account.")
        if claim:
            with self.db:
                self.db.execute(
                    "INSERT OR IGNORE INTO roots VALUES(?,?)",
                    (str(target), self.user["id"]),
                )

    def remember_recipient(self, root, name, public):
        """Trust a public key on first observation and refuse subsequent substitution."""
        query = (self.user["id"], str(root), name)
        fingerprint = hashlib.sha256(public).digest()
        saved = self.db.execute(
            "SELECT fingerprint FROM recipients WHERE owner=? AND root=? AND name=?",
            query,
        ).fetchone()
        if saved:
            if not secrets.compare_digest(saved[0], fingerprint):
                raise StorageError(
                    "Recipient public key changed. Check your encrypted key backup."
                )
        else:
            with self.db:
                self.db.execute(
                    "INSERT INTO recipients VALUES(?,?,?,?)", (*query, fingerprint)
                )

    def dispatch(self, op, d):
        password = d.get("password", "")
        if op == "logout":
            self.session = self.user = None
            return self.locked()
        if self.session is None:
            if op not in ("signup", "login"):
                return self.locked()
            name = d.get("username", "").strip()
            if op == "signup":
                if not re.fullmatch(r"[A-Za-z0-9_-]{3,24}", name):
                    raise StorageError(
                        "Use 3–24 letters, numbers, underscores or dashes."
                    )
                salt, digest = credentials(password)
                try:
                    with self.db:
                        self.db.execute(
                            "INSERT INTO accounts(name,salt,digest) VALUES(?,?,?)",
                            (name, salt, digest),
                        )
                except sqlite3.IntegrityError:
                    raise StorageError(
                        "Username taken. Log in or choose another name."
                    ) from None
            self.user = self.check(name, password)
            uid = self.user["id"]
            self.home = self.base if uid == 1 else self.base / "profiles" / str(uid)
            self.guard(self.home / "Vault", True)
            self.session = self.factory(self.home, self.guard, self.remember_recipient)
            if op == "signup" and d.get("light"):
                self.session.run("settings", {"light": True})
            op = "state"
        if op == "delete":
            self.check(self.user["name"], password)
        if op == "password":
            self.check(self.user["name"], d.get("old", ""))
            salt, digest = credentials(password)
            with self.db:
                self.db.execute(
                    "UPDATE accounts SET salt=?,digest=? WHERE id=?",
                    (salt, digest, self.user["id"]),
                )
            message = "Login password changed. Key passphrases are unchanged."
        else:
            if d.get("path"):
                self.guard(d["path"])
            message = self.session.run(op, d)
        state = self.session.state()
        state.update(username=self.user["name"], defaultRoot=str(self.home / "Vault"))
        if op == "preview":
            return dict(state=state, preview=message)
        return dict(state=state, message=message)
