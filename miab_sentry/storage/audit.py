from __future__ import annotations

import json
import logging
import sqlite3
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp   TEXT    NOT NULL,
    user_id     INTEGER,
    username    TEXT,
    command     TEXT,
    host        TEXT,
    result      TEXT,
    success     INTEGER
);

CREATE INDEX IF NOT EXISTS idx_audit_host ON audit_log(host);
CREATE INDEX IF NOT EXISTS idx_audit_user ON audit_log(user_id);
"""


class AuditLog:
    def __init__(self, db_path: str):
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._path = db_path
        self._init()

    def _init(self):
        with self._connect() as conn:
            conn.executescript(_SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        return sqlite3.connect(self._path, timeout=10)

    def write(
        self,
        user_id: int,
        username: str,
        command: str,
        host: str,
        result: dict,
        success: bool,
    ) -> None:
        try:
            with self._connect() as conn:
                conn.execute(
                    "INSERT INTO audit_log "
                    "(timestamp, user_id, username, command, host, result, success) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (
                        datetime.utcnow().isoformat(),
                        user_id,
                        username,
                        command,
                        host,
                        json.dumps(result, ensure_ascii=False, default=str),
                        1 if success else 0,
                    ),
                )
        except Exception as e:
            logger.error("Audit log write failed: %s", e)

    def recent(self, limit: int = 20) -> list[dict]:
        try:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT timestamp, user_id, username, command, host, success "
                    "FROM audit_log ORDER BY id DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            return [
                {
                    "timestamp": r[0],
                    "user_id": r[1],
                    "username": r[2],
                    "command": r[3],
                    "host": r[4],
                    "success": bool(r[5]),
                }
                for r in rows
            ]
        except Exception as e:
            logger.error("Audit log read failed: %s", e)
            return []
