import os
import pytest
from quantumvault.accounts import Accounts
from quantumvault.local_service import Session
from quantumvault.storage.errors import StorageError


@pytest.mark.live_pqc
@pytest.mark.skipif(
    os.environ.get("RUN_LIVE_PQC") != "1", reason="Native ML-KEM required"
)
def test_legacy_and_isolation(tmp_path):
    base = tmp_path / "local"
    pwd = "example password"
    user = dict(username="Jenny", password=pwd)
    legacy = Session(base)
    legacy.run("keygen", dict(name="legacy", password=pwd))
    a = Accounts(base, Session)
    assert a.dispatch("state", {})["legacy"]
    assert "legacy" in a.dispatch("signup", user)["state"]["keys"]
    import json, base64

    path = legacy.keypath("legacy")
    original = path.read_bytes()
    content = json.loads(original)
    content["public_key"] = base64.b64encode(bytes(1184)).decode()
    path.write_text(json.dumps(content))
    assert a.dispatch("state", {})["state"]["keys"]["legacy"]["status"] == "invalid"
    path.write_bytes(original)
    with pytest.raises(StorageError, match="Incorrect"):
        a.dispatch("delete", dict(ids=["fake"], password="bad"))
    custom = tmp_path / "second"
    a.dispatch("settings", dict(root=str(custom), light=True))
    a.dispatch("logout", {})
    assert a.dispatch("delete", {})["locked"]
    with pytest.raises(StorageError):
        a.dispatch("login", dict(username="Jenny", password="wrong"))
    with pytest.raises(StorageError):
        a.dispatch("signup", dict(username="jenny", password=pwd))
    result = a.dispatch("signup", dict(username="newuser", password=pwd))
    assert not result["state"]["keys"]
    for path in [custom, base / "Vault", custom / "keys"]:
        with pytest.raises(StorageError):
            a.dispatch("settings", dict(root=str(path)))
    a.dispatch("logout", {})
    assert a.dispatch("login", user)["state"]["prefs"]["light"]
    a.dispatch("password", dict(old=pwd, password="updated password"))
    b = Accounts(base, Session)
    with pytest.raises(StorageError):
        b.dispatch("login", user)
    assert (
        b.dispatch("login", dict(username="Jenny", password="updated password"))[
            "state"
        ]["username"]
        == "Jenny"
    )
    assert b.dispatch("demo", {})["state"]["demo"]["ok"]
    assert pwd.encode() not in (base / "accounts.sqlite3").read_bytes()


def test_locked_requests_and_rate_limit(tmp_path):
    class Stub:
        def __init__(self, *args):
            pass

        def run(self, *args):
            pass

        def state(self):
            return {}

    a = Accounts(tmp_path, Stub)
    creds = dict(username="local", password="a long test password")
    a.dispatch("signup", creds)
    a.dispatch("logout", {})
    assert a.dispatch("state", {})["locked"]
    for _ in range(5):
        with pytest.raises(StorageError, match="Incorrect"):
            a.dispatch("login", dict(username="local", password="wrong"))
    with pytest.raises(StorageError, match="Too many"):
        Accounts(tmp_path, Stub).dispatch("login", creds)
