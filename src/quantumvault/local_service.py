"""One local vault per desktop session. Requests are serialized on stdin."""

import sys, os, json, sqlite3, base64, re, ctypes, secrets
from pathlib import Path
from dataclasses import asdict
from quantumvault.accounts import Accounts
from quantumvault.storage.vault import Vault, MAX_WHOLE_FILE_BYTES
from quantumvault.storage.key_manager import KeyManager, _atomic_write
from quantumvault.storage.errors import StorageError, KeyFileError
from quantumvault.crypto.pqc_engine import OqsMlKemProvider
from quantumvault.crypto.errors import CryptoOperationError


def engine():
    root = Path(
        getattr(
            sys,
            "_MEIPASS",
            os.environ.get("OQS_INSTALL_PATH", Path.home() / "_oqs-install"),
        )
    )
    os.environ["OQS_INSTALL_PATH"] = str(root)
    os.environ["PATH"] = str(root / "bin") + os.pathsep + os.environ["PATH"]
    ctypes.CDLL(str(root / "bin" / "liboqs.dll"))
    from contextlib import redirect_stdout

    with redirect_stdout(sys.stderr):
        return OqsMlKemProvider()


def require(ok, msg):
    if not ok:
        raise StorageError(msg)


def valid_id(k):
    require(
        isinstance(k, str)
        and re.fullmatch(r"[a-zA-Z0-9_-]{1,32}", k)
        and not Path(k).is_reserved(),
        "Use 1–32 letters, digits, dashes or underscores for the key name.",
    )


def local(p):
    require(
        p and Path(p).is_absolute() and not str(p).startswith(("\\\\", "//")),
        "Select a local path.",
    )
    return Path(p)


class Session:
    def __init__(self, home, guard=None, remember=None):
        self.remember = remember
        self.guard = guard
        self.demo = None
        self.details = None
        self.home = home
        self.config = home / "desktop.json"
        self.prefs = {
            "root": str(home / "Vault"),
            "motion": True,
            "light": False,
            "timeout": True,
            "chunk": False,
        }
        if self.config.exists():
            self.prefs.update(json.loads(self.config.read_text()))
        self.kem = engine()
        self.km = KeyManager(self.kem)
        self.warning = None
        try:
            if self.config.exists() and not Path(self.prefs["root"]).is_dir():
                raise OSError
            self.open(self.prefs["root"])
        except (OSError, StorageError, sqlite3.Error):
            self.open(str(home / "Vault"))
            self.warning = "Selected storage unavailable. Default vault opened. Reconnect storage in Settings."

    def open(self, path):
        root = local(path).resolve()
        require(
            not root.exists()
            or (root / "metadata.sqlite3").is_file()
            or not any(root.iterdir()),
            "Choose an existing vault or an empty folder.",
        )
        if self.guard:
            self.guard(root, True)
        for component in ("packages", "keys", "metadata.sqlite3", "audit.jsonl"):
            entry = root / component
            require(entry.resolve() == entry, "Linked vault paths are not supported.")
        vault = Vault(root)
        folder = root / "keys"
        folder.mkdir(exist_ok=True)
        vault.audit.read()
        self.v = vault
        self.folder = folder
        self.prefs["root"] = str(root)
        self.report = self.details = None

    def keypath(self, k):
        valid_id(k)
        path = self.folder / (k + ".qvk")
        require(path.resolve() == path, "Linked key files are not supported.")
        return path

    def keys(self):
        result = {}
        for f in sorted(
            self.folder.glob("*.qvk"), key=lambda p: p.stat().st_mtime, reverse=True
        ):
            try:
                valid_id(f.stem)
                require(
                    f.resolve() == f and f.stat().st_size <= 65536, "Invalid key file"
                )
                data = json.loads(f.read_bytes())
                pub = base64.b64decode(data["public_key"], validate=True)
                require(
                    len(pub) == 1184
                    and data["key_id"] == f.stem
                    and data["algorithm"] == "ML-KEM-768",
                    "Invalid key",
                )
                if self.remember:
                    self.remember(self.v.root, f.stem, pub)
            except (StorageError, ValueError, TypeError, KeyError, OSError):
                result[f.stem] = {"status": "invalid"}
                continue
            result[f.stem] = {
                "pub": pub,
                "status": "retired" if f.with_suffix(".retired").exists() else "active",
                "created": int(f.stat().st_mtime * 1000),
                "backed": f.with_suffix(".backed").exists(),
            }
        return result

    def unlock(self, path, password):
        require(
            path.is_file() and not path.is_symlink() and path.stat().st_size <= 65536,
            "Choose a valid local key file.",
        )
        key = self.km.load(path, password)
        valid_id(key.key_id)
        require(
            len(key.public_key) == 1184 and len(key.private_key) == 2400,
            "Invalid key lengths.",
        )
        probe = self.kem.encapsulate(key.public_key)
        require(
            secrets.compare_digest(
                self.kem.decapsulate(key.private_key, probe.kem_ciphertext),
                probe.shared_secret,
            ),
            "Public and private keys do not match.",
        )
        return key

    def items(self):
        with self.v._connect() as db:
            rows = [
                dict(r)
                for r in db.execute("SELECT * FROM items ORDER BY created_at DESC")
            ]
        for r in rows:
            suffix = {"standard": ".qv", "chunked": ".qvc", "multi": ".qvm"}[
                r["storage_format"]
            ]
            p = self.v._package_path(r["package_id"], suffix)
            r["encrypted"] = p.stat().st_size if p.is_file() else None
        return rows

    def state(self):
        keys = self.keys()
        for info in keys.values():
            info.pop("pub", None)
        return dict(
            prefs=self.prefs,
            keys=keys,
            files=self.items(),
            events=[asdict(e) for e in reversed(self.v.audit.read())],
            chain=self.v.audit.verify_chain(),
            checks=self.report,
            details=self.details,
            demo=self.demo,
        )

    def run(self, op, d):
        v = self.v
        k = d.get("key", "")
        password = d.get("password", "")
        pid = d.get("id")
        if op == "state":
            warning, self.warning = self.warning, None
            return warning
        if op == "preview":
            from quantumvault.preview import preview

            return preview(self, pid, k, password)
        if op == "settings":
            if d.get("root"):
                self.open(d["root"])
            for name in ["timeout", "motion", "chunk", "light"]:
                if name in d:
                    self.prefs[name] = bool(d[name])
            _atomic_write(self.config, json.dumps(self.prefs).encode())
            return "Settings saved"
        if op == "demo":
            from quantumvault.cli import _run_demo
            from contextlib import redirect_stdout
            from io import StringIO

            stream = StringIO()
            with redirect_stdout(stream):
                ok = _run_demo() == 0
            self.demo = dict(ok=ok, lines=stream.getvalue().splitlines())
            return "Test completed" if ok else "Test failed"
        if op == "verify":
            r = v.verify_integrity()
            self.details = asdict(r)
            pub, priv = self.kem.generate_keys()
            probe = self.kem.encapsulate(pub)
            keys = self.keys()
            with v._connect() as db:
                dbok = db.execute("PRAGMA quick_check").fetchone()[0] == "ok"
            self.report = {
                "Package structure": not r.corrupt_packages,
                "Audit chain": v.audit.verify_chain(),
                "No missing packages": not r.missing_packages,
                "No orphan packages": not r.orphan_packages,
                "ML-KEM round trip": self.kem.decapsulate(priv, probe.kem_ciphertext)
                == probe.shared_secret,
                "Metadata database": dbok,
                "Recipient keys present": all(
                    any(
                        i in keys and keys[i]["status"] != "invalid"
                        for i in f["key_id"].split(",")
                    )
                    for f in self.items()
                ),
            }
            return (
                "Checks completed"
                if all(self.report.values())
                else "Review failed checks"
            )
        self.report = self.details = None
        if op == "restore":
            source = local(d["path"])
            key = self.unlock(source, password)
            dest = self.keypath(key.key_id)
            require(not dest.exists(), "This key already exists in the vault.")
            if self.remember:
                self.remember(v.root, key.key_id, key.public_key)
            self.km.save(dest, key, password)
            v.audit.record("restore", "success", key_id=key.key_id)
            return "Key restored"
        if op in ("keygen", "rotate"):
            new = d["name"].strip()
            dest = self.keypath(new)
            require(not dest.exists(), "Choose a different key name.")
            require(
                len(password) >= 12, "Choose a passphrase of at least 12 characters."
            )
            if op == "rotate":
                old = self.unlock(self.keypath(k), d["old"])
                require(
                    old.key_id == k and self.keys()[k]["status"] == "active",
                    "Select an active key.",
                )
                if d.get("migrate"):
                    require(
                        all(
                            f["key_id"] == k and f["storage_format"] == "standard"
                            for f in self.items()
                        ),
                        "Migration requires only standard files under the selected key.",
                    )
            if self.remember:
                from quantumvault.storage.key_manager import KeyMaterial

                material = KeyMaterial(new, *self.kem.generate_keys())
                self.remember(v.root, new, material.public_key)
                self.km.save(dest, material, password)
            else:
                material = self.km.create_and_save(dest, password, new)
            if op == "rotate":
                if d.get("migrate"):
                    v.rotate_key(
                        old.private_key,
                        self.kem,
                        material.public_key,
                        self.kem,
                        new_key_id=new,
                    )
                else:
                    v.audit.record("rotate", "success", key_id=new)
                self.keypath(k).with_suffix(".retired").touch()
            else:
                v.audit.record("keygen", "success", key_id=new)
            return "Key ready. Back up the encrypted key and remember its passphrase."
        if op == "backup":
            source = self.keypath(k)
            dest = local(d["path"])
            require(
                not dest.exists() and dest.suffix.lower() == ".qvk",
                "Choose an unused .qvk filename.",
            )
            require(
                not dest.resolve().is_relative_to(v.root),
                "Choose a backup location outside this vault.",
            )
            self.unlock(source, password)
            self.km.backup(source, dest, password)
            source.with_suffix(".backed").touch()
            v.audit.record("backup", "success", key_id=k)
            return "Encrypted key backed up"
        if op == "encrypt":
            source = local(d["path"])
            require(
                not source.resolve().is_relative_to(v.root),
                "Choose a file outside the vault.",
            )
            keys = self.keys()
            ids = d["ids"]
            require(len(ids) <= 32, "Choose up to 32 recipients.")
            require(
                ids and all(i in keys and keys[i]["status"] == "active" for i in ids),
                "Select an active key.",
            )
            if len(ids) > 1:
                require(
                    source.stat().st_size <= MAX_WHOLE_FILE_BYTES - 16,
                    "Use one recipient for files at or above 100 MiB.",
                )
                v.store_file_multi(source, {i: keys[i]["pub"] for i in ids}, self.kem)
            else:
                chunk = (
                    d.get("chunk") or source.stat().st_size > MAX_WHOLE_FILE_BYTES - 16
                )
                (v.store_streaming_file if chunk else v.store_file)(
                    source, keys[ids[0]]["pub"], self.kem, key_id=ids[0]
                )
            return "Encrypted copy stored. The original file is unchanged."
        if op == "decrypt":
            out = local(d["path"]).resolve()
            require(
                not out.is_relative_to(v.root),
                "Choose an output folder outside this vault.",
            )
            try:
                key = self.unlock(self.keypath(k), password)
            except Exception:
                v.audit.record(
                    "decrypt",
                    "failure",
                    package_id=pid,
                    key_id=k,
                    error_category="unlock",
                )
                raise
            dest = v.retrieve_file(
                pid, out, key.private_key, self.kem, recipient_key_id=k
            )
            return "Retrieved to " + str(dest)
        if op == "delete":
            known = {row["package_id"] for row in self.items()}
            require(d["ids"] and set(d["ids"]) <= known, "Select existing vault files.")
            for item in set(d["ids"]):
                v.delete_item(item)
            return "Removed from vault"
        raise StorageError("Unknown operation")


def serve():
    session = None
    for line in sys.stdin.buffer:
        try:
            if session is None:
                session = Accounts(Path(sys.argv[1]), Session)
            req = json.loads(line)
            response = session.dispatch(req["op"], req.get("data", {}))
        except KeyFileError:
            response = dict(
                error="Unable to unlock key. Check the passphrase and key file."
            )
        except StorageError as e:
            response = dict(error=str(e))
        except CryptoOperationError:
            response = dict(
                error="Cryptographic operation failed. Check the key and package integrity."
            )
        except (OSError, sqlite3.Error):
            response = dict(
                error="Storage unavailable. Check the path, permissions and free space."
            )
        except Exception:
            response = dict(
                error="Cannot complete this operation. Check the vault and installation."
            )
        print(json.dumps(response), flush=True)
        line = req = response = None


if __name__ == "__main__":
    serve()
