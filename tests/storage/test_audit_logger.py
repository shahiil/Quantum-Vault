from quantumvault.security import AuditLogger


def test_audit_logger_records_only_safe_event_fields(tmp_path):
    path = tmp_path / "audit.jsonl"
    logger = AuditLogger(path)
    logger.record("encrypt", "success", package_id="pkg-1", key_id="key-1", size_bytes=42)
    logger.record("decrypt", "failure", package_id="pkg-1", error_category="AuthenticationError")

    events = logger.read()
    assert len(events) == 2
    assert events[0].operation == "encrypt"
    assert events[1].error_category == "AuthenticationError"
    raw = path.read_text(encoding="utf-8")
    assert "plaintext" not in raw
    assert "private_key" not in raw
    assert "passphrase" not in raw
    assert logger.verify_chain()

    path.write_text(raw.replace('"result":"success"', '"result":"failure"', 1), encoding="utf-8")
    assert not logger.verify_chain()
