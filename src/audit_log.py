"""audit_log — Locard's hash-chained, append-only audit log.

Every investigation, verdict, evidence verification, and approval decision in
Locard Ember is appended here. Each entry carries the SHA-256 hash of the
previous entry plus its own content, forming a chain: edit, delete, or reorder
any historical entry and :meth:`AuditLog.verify` fails at that link.

This is the glass-box guarantee made checkable — the demo re-verifies the
entire chain over a 5,000-alert run, live.

Stdlib only. Storage is JSON Lines, one entry per line.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from datetime import datetime, timezone

GENESIS_HASH = "0" * 64


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _entry_hash(prev_hash: str, body: dict) -> str:
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((prev_hash + canonical).encode("utf-8")).hexdigest()


class AuditLog:
    """Append-only hash-chained log backed by a JSONL file."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self._seq = 0
        self._last_hash = GENESIS_HASH
        if self.path.exists():
            for line in self.path.read_text(encoding="utf-8").splitlines():
                if line.strip():
                    entry = json.loads(line)
                    self._seq = entry["seq"]
                    self._last_hash = entry["hash"]

    def append(self, event_type: str, payload: dict) -> dict:
        """Append one event and return the stored entry (with seq + hashes).

        event_type examples: "investigation_started", "verdict_issued",
        "evidence_verified", "evidence_rejected", "action_proposed",
        "approval_granted", "approval_denied", "action_executed".
        """
        body = {
            "seq": self._seq + 1,
            "ts": _utcnow(),
            "event_type": event_type,
            "payload": payload,
            "prev_hash": self._last_hash,
        }
        entry = {**body, "hash": _entry_hash(self._last_hash, body)}
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")
        self._seq = entry["seq"]
        self._last_hash = entry["hash"]
        return entry

    @staticmethod
    def verify(path: str | Path) -> tuple[bool, int | None]:
        """Re-verify a chain file. Returns (ok, first_bad_seq_or_None)."""
        prev = GENESIS_HASH
        expected_seq = 1
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            entry = json.loads(line)
            body = {k: entry[k] for k in ("seq", "ts", "event_type", "payload", "prev_hash")}
            if entry["seq"] != expected_seq or entry["prev_hash"] != prev:
                return False, entry["seq"]
            if _entry_hash(prev, body) != entry["hash"]:
                return False, entry["seq"]
            prev = entry["hash"]
            expected_seq += 1
        return True, None
