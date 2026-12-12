"""Read-only, bounded previews. Never extract archive members or run document code."""

import base64
import io
import re
import zipfile
from pathlib import Path

from .crypto import encryption, multi_recipient, package_format, streaming
from .storage.errors import StorageError

LIMIT = 32 * 1024 * 1024
TEXT_LIMIT = 1_000_000
TOO_BIG = "Preview is limited to 32 MiB. Use Retrieve file for larger files."


def decrypt(vault, item, key, kem):
    kind = item["storage_format"]
    pid = item["package_id"]
    if key.key_id not in item["key_id"].split(","):
        raise StorageError("Select a key assigned to this file.")
    suffix = {"standard": ".qv", "multi": ".qvm", "chunked": ".qvc"}[kind]
    source = vault._package_path(pid, suffix)
    if not source.is_file() or source.is_symlink() or source.resolve() != source:
        raise StorageError("Package unavailable. Run an integrity check.")
    if item["size_bytes"] > LIMIT or source.stat().st_size > LIMIT * 2:
        raise StorageError(TOO_BIG)
    if kind == "chunked":
        with source.open("rb") as f, io.BytesIO() as buf:
            streaming._decrypt_stream(
                f, buf, key.private_key, kem, limit=LIMIT, expected_id=pid
            )
            data = buf.getvalue()
    else:
        with source.open("rb") as f:
            raw = f.read(2 * LIMIT + 1)
        if len(raw) > 2 * LIMIT:
            raise StorageError(TOO_BIG)
        package = (multi_recipient if kind == "multi" else package_format).deserialize(
            raw
        )
        if package.package_id != pid:
            raise StorageError("Package identifier mismatch.")
        if kind == "multi":
            data = multi_recipient.decrypt_bytes_multi(
                package, key.key_id, key.private_key, kem
            )
        else:
            data = encryption.decrypt_bytes(package, key.private_key, kem)
    if len(data) != item["size_bytes"] or len(data) > LIMIT:
        raise StorageError("File size mismatch. Check package integrity.")
    return data


def _archive(data, ext):
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        if len(z.infolist()) > 5000:
            raise StorageError("Too many archive entries to preview.")
        names = z.namelist()
        if ext == ".zip":
            return "\n".join(
                f"{i.file_size:>12,} B    {i.filename[:400]}" for i in z.infolist()
            )
        from defusedxml.ElementTree import fromstring

        remaining = 8 * 1024 * 1024

        def xml(name):
            nonlocal remaining
            if z.getinfo(name).file_size > remaining:
                raise StorageError(
                    "Document is too complex for preview. Use Retrieve file."
                )
            with z.open(name) as f:
                raw = f.read(remaining + 1)
            remaining -= len(raw)
            if remaining < 0:
                raise StorageError("Document exceeds the preview limit.")
            return fromstring(raw, forbid_dtd=True)

        def runs(node):
            return "".join(t.text or "" for t in node.findall(".//{*}t"))

        def sections(pattern):
            return sorted(
                (int(m[1]), name)
                for name in names
                if (m := re.fullmatch(pattern, name))
            )

        def lines():
            if ext == ".docx":
                for p in xml("word/document.xml").findall(".//{*}p"):
                    yield runs(p)
            elif ext == ".pptx":
                for number, name in sections(r"ppt/slides/slide(\d+)\.xml"):
                    yield f"\nSLIDE {number}\n"
                    for p in xml(name).findall(".//{*}p"):
                        yield runs(p)
            elif ext == ".xlsx":
                strings = []
                if "xl/sharedStrings.xml" in names:
                    strings = [
                        runs(si) for si in xml("xl/sharedStrings.xml").findall("{*}si")
                    ]
                for number, name in sections(r"xl/worksheets/sheet(\d+)\.xml"):
                    yield f"\nSHEET {number}\n"
                    for row in xml(name).findall(".//{*}row"):
                        for cell in row.findall("{*}c"):
                            value = cell.findtext("{*}v") or runs(cell)
                            if cell.get("t") == "s":
                                value = strings[int(value)]
                            yield f"{cell.get('r','')}    {value}"

        buf = io.StringIO()
        for line in lines():
            buf.write(line + "\n")
            if buf.tell() > TEXT_LIMIT:
                break
        return buf.getvalue()


def preview(session, pid, key_id, password):
    item = next((x for x in session.items() if x["package_id"] == pid), None)
    if not item:
        raise StorageError("File no longer available.")
    if item["size_bytes"] > LIMIT:
        raise StorageError(TOO_BIG)
    ext = Path(item["original_name"]).suffix.lower()
    result = "failure"
    try:
        key = session.unlock(session.keypath(key_id), password)
        data = decrypt(session.v, item, key, session.kem)
        if ext in {".zip", ".docx", ".xlsx", ".pptx"}:
            try:
                text = _archive(data, ext)
            except StorageError:
                raise
            except Exception as exc:
                raise StorageError(
                    "Cannot read this document. Try Retrieve file."
                ) from exc
            payload = dict(
                text=text[:TEXT_LIMIT],
                truncated=len(text) > TEXT_LIMIT,
                kind="Archive contents" if ext == ".zip" else "Document text",
            )
        else:
            payload = dict(encoded=base64.b64encode(data).decode("ascii"))
        result = "success"
        return payload
    finally:
        session.v.audit.record(
            "preview",
            result,
            package_id=pid,
            key_id=key_id,
            size_bytes=item["size_bytes"],
        )
