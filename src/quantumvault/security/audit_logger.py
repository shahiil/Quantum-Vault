"""Secret-safe append-only audit logging."""

from __future__ import annotations

import hashlib
import json
import os
import uuid
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

ALLOWED_OPERATIONS = {"keygen", "encrypt", "decrypt", "list", "delete", "audit_read", "verify", "rotate", "backup", "restore", "preview"}
ALLOWED_RESULTS = {"success", "failure"}


@dataclass(frozen=True)
class AuditEvent:
    event_id: str
    timestamp: str
    operation: str
    result: str
    package_id: str | None = None
    key_id: str | None = None
    size_bytes: int | None = None
    error_category: str | None = None
    previous_hash: str | None = None
    event_hash: str | None = None


class AuditLogger:
    """Write structured security events without accepting arbitrary secret fields."""

    def __init__(self, path: Path):
        self.path: Path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.path.parent, 0o700)
        except OSError:
            pass

    def record(
        self,
        operation: str,
        result: str,
        *,
        package_id: str | None = None,
        key_id: str | None = None,
        size_bytes: int | None = None,
        error_category: str | None = None,
    ) -> AuditEvent:
        if operation not in ALLOWED_OPERATIONS or result not in ALLOWED_RESULTS:
            raise ValueError("Unsupported audit event category")
        if size_bytes is not None and size_bytes < 0:
            raise ValueError("Invalid audit size")
        previous_events = self.read()
        previous_hash = previous_events[-1].event_hash if previous_events else None
        event = AuditEvent(
            event_id=uuid.uuid4().hex,
            timestamp=datetime.now(UTC).isoformat(),
            operation=operation,
            result=result,
            package_id=package_id,
            key_id=key_id,
            size_bytes=size_bytes,
            error_category=error_category,
            previous_hash=previous_hash,
        )
        event = replace(event, event_hash=self._hash_event(event))
        encoded = (json.dumps(asdict(event), sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        descriptor = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(descriptor, encoded)
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        return event

    @staticmethod
    def _hash_event(event: AuditEvent) -> str:
        payload = asdict(event)
        payload["event_hash"] = None
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()

    def read(self) -> list[AuditEvent]:
        if not self.path.exists():
            return []
        events: list[AuditEvent] = []
        for line in self.path.read_text(encoding="utf-8").splitlines():
            try:
                data: dict[str, Any] = json.loads(line)
                events.append(AuditEvent(**data))
            except (TypeError, ValueError, json.JSONDecodeError):
                continue
        return events

    def verify_chain(self) -> bool:
        """Verify that the audit file has not been altered or reordered."""
        if not self.path.exists():
            return True
        previous_hash: str | None = None
        try:
            lines = self.path.read_text(encoding="utf-8").splitlines()
            for line in lines:
                data = json.loads(line)
                event = AuditEvent(**data)
                if event.previous_hash != previous_hash or event.event_hash != self._hash_event(event):
                    return False
                previous_hash = event.event_hash
        except (OSError, TypeError, ValueError, json.JSONDecodeError):
            return False
        return True
