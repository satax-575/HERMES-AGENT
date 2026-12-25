"""Mock executor and read-only Reconciler interface (Part 1.8 / 1.9)."""

from __future__ import annotations

import sqlite3
import uuid
from abc import ABC, abstractmethod
from typing import Any

from schema import utc_now_iso


class Reconciler(ABC):
    @abstractmethod
    def reconcile(self, conn: sqlite3.Connection, action: dict[str, Any], execution: dict[str, Any]) -> str:
        """Return 'confirmed_sent', 'confirmed_absent', or 'still_uncertain' using read-only checks."""


class MockExecutor:
    """In-DB mock external sender for Part 1 testing (zero real network sends)."""

    def execute(self, conn: sqlite3.Connection, action: dict[str, Any], *, mock_mode: str = "normal") -> dict[str, Any]:
        ext_ref = f"mock-{uuid.uuid4().hex[:16]}"
        if mock_mode == "normal":
            conn.execute(
                "INSERT INTO mock_external_outbox (external_ref, action_id, action_hash, target_destination, sent_at) VALUES (?, ?, ?, ?, ?)",
                (ext_ref, action["action_id"], action["action_hash"], action["target_destination"], utc_now_iso()),
            )
            return {"state": "succeeded", "external_ref": ext_ref, "error": None}
        if mock_mode == "timeout_after_send":
            conn.execute(
                "INSERT INTO mock_external_outbox (external_ref, action_id, action_hash, target_destination, sent_at) VALUES (?, ?, ?, ?, ?)",
                (ext_ref, action["action_id"], action["action_hash"], action["target_destination"], utc_now_iso()),
            )
            return {"state": "uncertain", "external_ref": ext_ref, "error": "timeout_after_send"}
        if mock_mode == "timeout_before_send":
            return {"state": "uncertain", "external_ref": None, "error": "timeout_before_send"}
        if mock_mode == "crash_executing":
            return {"state": "executing", "external_ref": None, "error": "simulated_crash_left_executing"}
        raise ValueError(f"Unknown mock_mode: {mock_mode}")


class MockReconciler(Reconciler):
    """Read-only lookup against mock_external_outbox (never retries a send)."""

    def reconcile(self, conn: sqlite3.Connection, action: dict[str, Any], execution: dict[str, Any]) -> str:
        row = conn.execute(
            "SELECT external_ref FROM mock_external_outbox WHERE action_id = ? AND action_hash = ? LIMIT 1",
            (action["action_id"], action["action_hash"]),
        ).fetchone()
        if row:
            return "confirmed_sent"
        return "confirmed_absent"
