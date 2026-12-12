"""Offline package integration test with a private profile and fresh keys."""

import base64, zipfile
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

exe = Path(sys.argv[1]).resolve()
env = dict(os.environ)
env.pop("OQS_INSTALL_PATH", None)
env["PATH"] = os.path.join(env["SYSTEMROOT"], "System32")
with tempfile.TemporaryDirectory() as tmp:
    folder = Path(tmp)

    def batch(*req):
        proc = subprocess.run(
            [str(exe), str(folder / "local")],
            cwd=tmp,
            env=env,
            input=b"".join(
                json.dumps(dict(op=op, data=data)).encode() + b"\n" for op, data in req
            ),
            capture_output=True,
            check=True,
            timeout=150,
        )
        rows = [
            json.loads(line)
            for line in proc.stdout.splitlines()
            if line.startswith(b"{")
        ]
        assert len(rows) == len(req)
        for r in rows:
            assert "state" in r, r.get("error")
        if req[-1][0] == "preview":
            return rows[-1]["preview"]
        return rows[-1]["state"]

    pwd = "temporary test password"
    src = folder / "stream.bin"
    with src.open("wb") as h:
        for _ in range(101):
            h.write(os.urandom(1024 * 1024))
    small = folder / "shared.txt"
    small.write_text("Test data")
    state = batch(
        ("signup", dict(username="Tester", password=pwd)),
        ("keygen", dict(name="one", password=pwd)),
        ("keygen", dict(name="two", password=pwd)),
        ("encrypt", dict(path=str(src), ids=["one"])),
        ("encrypt", dict(path=str(small), ids=["one", "two"])),
    )
    files = {f["storage_format"]: f for f in state["files"]}
    assert sorted(files) == ["chunked", "multi"]

    login = ("login", dict(username="Tester", password=pwd))
    preview = batch(
        login,
        ("preview", dict(id=files["multi"]["package_id"], key="two", password=pwd)),
    )
    assert base64.b64decode(preview["encoded"]) == small.read_bytes()
    document = folder / "preview.docx"
    with zipfile.ZipFile(document, "w") as z:
        z.writestr(
            "word/document.xml", "<document><p><t>Preview document</t></p></document>"
        )
    state = batch(login, ("encrypt", dict(path=str(document), ids=["one"], chunk=True)))
    preview = batch(
        login,
        ("preview", dict(id=state["files"][0]["package_id"], key="one", password=pwd)),
    )
    assert preview["text"].strip() == "Preview document"
    print("PASS: authenticated multi-recipient preview and streaming Word text preview")

    def retrieve(fmt, key):
        return "decrypt", dict(
            id=files[fmt]["package_id"], key=key, password=pwd, path=str(folder / key)
        )

    state = batch(
        ("login", dict(username="Tester", password=pwd)),
        retrieve("chunked", "one"),
        retrieve("multi", "one"),
        retrieve("multi", "two"),
        ("verify", {}),
    )
    assert all(state["checks"].values())

    def digest(p):
        with p.open("rb") as f:
            return hashlib.file_digest(f, "sha256").digest()

    assert digest(folder / "one" / src.name) == digest(src)
    for key in ["one", "two"]:
        assert digest(folder / key / small.name) == digest(small)
    print(
        "PASS: packaged worker, clean PATH, 101 MiB streaming, two recipients, restart, byte comparisons and diagnostics"
    )
