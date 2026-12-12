import os
from quantumvault.local_service import Session
import pytest
from quantumvault.storage.errors import StorageError


@pytest.mark.live_pqc
@pytest.mark.skipif(
    os.environ.get("RUN_LIVE_PQC") != "1", reason="Native ML-KEM required"
)
def test_desktop(tmp_path):
    home = tmp_path / "profile"
    desktop = Session(home)
    run = desktop.run
    password = "test-passphrase"

    def generate(name):
        run("keygen", dict(name=name, password=password))

    generate("alice")
    with pytest.raises(StorageError):
        generate("alice")
    backup = tmp_path / "backup.qvk"
    run("backup", dict(key="alice", password=password, path=str(backup)))
    data = b"File contents" * 100000

    def store(name, ids, chunk=False):
        source = tmp_path / name
        source.write_bytes(data)
        run("encrypt", dict(ids=ids, path=str(source), chunk=chunk))

    store("standard", ["alice"])
    run(
        "rotate",
        dict(key="alice", old=password, name="bob", password=password, migrate=True),
    )
    assert desktop.items()[0]["key_id"] == "bob"
    generate("carol")
    store("chunk", ["bob"], True)
    store("shared", ["bob", "carol"])
    run("rotate", dict(key="bob", old=password, name="next", password=password))
    assert desktop.keys()["bob"]["status"] == "retired"
    run("verify", {})
    assert all(desktop.report.values())
    assert desktop.v.audit.verify_chain()
    for f in desktop.items():
        for key in f["key_id"].split(","):
            out = tmp_path / key
            args = dict(id=f["package_id"], path=str(out), password=password, key=key)
            run("decrypt", args)
            assert (out / f["original_name"]).read_bytes() == data
            with pytest.raises(StorageError):
                run("decrypt", args)
    run("settings", dict(root=str(tmp_path / "new-vault"), motion=False))
    run("restore", dict(path=str(backup), password=password))
    fresh = Session(home)
    assert fresh.prefs["motion"] is False
    assert "alice" in fresh.keys()
    assert fresh.v.audit.verify_chain()
    assert len(fresh.items()) == 0
    assert password not in str(fresh.state())
