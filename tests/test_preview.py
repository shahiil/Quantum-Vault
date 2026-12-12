import io, base64, os, zipfile
import pytest
from quantumvault.preview import _archive
from quantumvault.storage.errors import StorageError, KeyFileError
from quantumvault.crypto.errors import CryptoOperationError
from quantumvault.accounts import Accounts
from quantumvault.local_service import Session


def test_document_text():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as doc:
        doc.writestr("word/document.xml", "<document><p><t>Welcome</t></p></document>")
        doc.writestr(
            "xl/worksheets/sheet1.xml",
            '<sheet><row><c r="B3"><v>49</v></c></row></sheet>',
        )
        doc.writestr("ppt/slides/slide2.xml", "<slide><p><t>Title</t></p></slide>")
    data = buf.getvalue()
    for ext, expected in [
        (".docx", "Welcome"),
        (".zip", "word/document.xml"),
        (".xlsx", "B3    49"),
        (".pptx", "Title"),
    ]:
        assert expected in _archive(data, ext)


@pytest.mark.live_pqc
@pytest.mark.skipif(
    os.environ.get("RUN_LIVE_PQC") != "1", reason="Native ML-KEM required"
)
def test_authenticated_preview(tmp_path):
    acc = Accounts(tmp_path / "local", Session)
    pwd = "test password only"
    run = acc.dispatch
    run("signup", dict(username="test", password=pwd))
    for name in ["alice", "bob"]:
        run("keygen", dict(name=name, password=pwd))
    for mode, ids in [
        ("standard", ["alice"]),
        ("multi", ["alice", "bob"]),
        ("chunked", ["alice"]),
    ]:
        f = tmp_path / (mode + ".txt")
        f.write_bytes(b"Preview only")
        state = run("encrypt", dict(path=str(f), ids=ids, chunk=mode == "chunked"))[
            "state"
        ]
        pid = state["files"][0]["package_id"]
        d = dict(id=pid, password=pwd, key=ids[-1])
        with pytest.raises(KeyFileError):
            run("preview", {**d, "password": "wrong"})
        result = run("preview", d)
        assert base64.b64decode(result["preview"]["encoded"]) == f.read_bytes()
        assert "Preview only" not in str(result["state"])
        assert result["state"]["events"][0]["operation"] == "preview"
        if mode == "chunked":
            path = acc.session.v.packages / (pid + ".qvc")
            path.write_bytes(path.read_bytes()[:-2])
            with pytest.raises(CryptoOperationError):
                run("preview", d)
    run("logout", {})
    assert run("preview", d)["locked"]
