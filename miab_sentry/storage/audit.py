"""Audit log.

Records what was run, by whom, against which host, and with what parameters --
including **denied access attempts**, which the previous implementation did not
record at all despite being the single most important thing to log here.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

logger = logging.getLogger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp     TEXT    NOT NULL,
    event         TEXT    NOT NULL,
    user_id       INTEGER,
    username      TEXT,
    chat_id       INTEGER,
    command       TEXT,
    host          TEXT,
    params        TEXT,
    result        TEXT,
    success       INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_audit_host ON audit_log(host);
CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_log(user_id);
CREATE INDEX IF NOT EXISTS idx_audit_event ON audit_log(event);
CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_log(timestamp);
"""

# Event kinds. Kept explicit so a reviewer can grep for what is recorded.
EVENT_CHECK = "check"
EVENT_ACTION = "action"
EVENT_DENIED = "access_denied"
EVENT_CONFIRM = "action_confirmed"
EVENT_CANCEL = "action_cancelled"
EVENT_NLP = "nlp_query"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class AuditLog:
    def __init__(self, db_path: str):
        self._path = Path(db_path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as conn, conn:
            conn.executescript(_SCHEMA)
        # The log records who asked what about which servers; keep it readable
        # only by the account running the bot.
        try:
            self._path.chmod(0o600)
        except OSError:  # pragma: no cover - platform dependent
            logger.warning("could not restrict permissions on %s", self._path)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self._path), timeout=5)
        conn.row_factory = sqlite3.Row
        return conn

    def write(
        self,
        event: str,
        *,
        user_id: Optional[int] = None,
        username: Optional[str] = None,
        chat_id: Optional[int] = None,
        command: Optional[str] = None,
        host: Optional[str] = None,
        params: Optional[dict[str, Any]] = None,
        result: Optional[dict[str, Any]] = None,
        success: bool = True,
    ) -> None:
        """Append one row. Never raises: a logging failure must not abort the operation.

        Failures are logged loudly so a broken audit trail is visible in the
        service log rather than silently absent.
        """
        try:
            with closing(self._connect()) as conn, conn:
                conn.execute(
                    "INSERT INTO audit_log "
                    "(timestamp, event, user_id, username, chat_id, command, host, "
                    " params, result, success) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        _now_iso(),
                        event,
                        user_id,
                        username,
                        chat_id,
                        command,
                        host,
                        json.dumps(params, ensure_ascii=False) if params else None,
                        json.dumps(result, ensure_ascii=False, default=str) if result else None,
                        1 if success else 0,
                    ),
                )
        except Exception:  # noqa: BLE001 - audit must never break the caller
            logger.exception("AUDIT WRITE FAILED event=%s user=%s host=%s", event, user_id, host)

    def denied(
        self, user_id: int, username: str | None, chat_id: int | None, command: str
    ) -> None:
        """Record an unauthorised attempt."""
        self.write(
            EVENT_DENIED,
            user_id=user_id,
            username=username,
            chat_id=chat_id,
            command=command,
            success=False,
        )

    def recent(self, limit: int = 20, event: str | None = None) -> list[dict]:
        try:
            with closing(self._connect()) as conn:
                if event:
                    rows: Iterable[sqlite3.Row] = conn.execute(
                        "SELECT * FROM audit_log WHERE event = ? "
                        "ORDER BY id DESC LIMIT ?",
                        (event, limit),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,)
                    ).fetchall()
                return [dict(r) for r in rows]
        except Exception:  # noqa: BLE001
            logger.exception("audit read failed")
            return []
