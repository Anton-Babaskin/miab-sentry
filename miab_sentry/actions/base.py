"""Pending mutating actions and their confirmation lifecycle.

Every state-changing operation is created here as a :class:`PendingAction`,
shown to the operator for confirmation, and only then executed. The store
enforces two properties the previous implementation got wrong:

* **Ownership is checked before consumption.** Previously the entry was popped
  and *then* the requester compared, so any other allowlisted user tapping
  Confirm silently destroyed someone else's pending action.
* **Expired entries are swept.** Previously they were removed only if someone
  happened to look them up, so the dict grew without bound.
"""

from __future__ import annotations

import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import TYPE_CHECKING, Any, Optional

if TYPE_CHECKING:
    from miab_sentry.checks.base import CheckResult
    from miab_sentry.profiles.base import BaseProfile
    from miab_sentry.ssh.executor import SSHExecutor

ACTION_TTL_SECONDS = 120


def _now() -> datetime:
    return datetime.now(timezone.utc)


class ConfirmOutcome(Enum):
    """Why a confirmation attempt did or did not proceed."""

    OK = "ok"
    NOT_FOUND = "not_found"
    EXPIRED = "expired"
    WRONG_USER = "wrong_user"


@dataclass
class PendingAction:
    action_type: str
    params: dict[str, Any]
    requester_id: int
    host: str
    chat_id: Optional[int] = None
    action_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    created_at: datetime = field(default_factory=_now)
    expires_at: datetime = field(
        default_factory=lambda: _now() + timedelta(seconds=ACTION_TTL_SECONDS)
    )

    def is_expired(self, now: datetime | None = None) -> bool:
        return (now or _now()) >= self.expires_at

    def describe(self) -> str:
        """Human-readable summary, used in the confirmation prompt and audit."""
        if self.action_type == "restart_service":
            return f"перезапуск сервиса {self.params.get('service')} на {self.host}"
        if self.action_type == "install_updates":
            return f"установка обновлений на {self.host}"
        if self.action_type == "reboot_host":
            return f"перезагрузка хоста {self.host}"
        if self.action_type in ("pve_vm_start", "pve_vm_stop"):
            return f"{'запуск' if 'start' in self.action_type else 'остановка'} VM {self.params.get('vmid')} на {self.host}"
        if self.action_type in ("pve_ct_start", "pve_ct_stop"):
            return f"{'запуск' if 'start' in self.action_type else 'остановка'} CT {self.params.get('ctid')} на {self.host}"
        return f"{self.action_type} на {self.host}"


class PendingActionStore:
    """In-memory store of actions awaiting confirmation.

    Deliberately not persisted: a pending action is a live conversation with an
    operator. If the bot restarts, the right behaviour is to forget it and make
    them ask again, rather than execute a reboot they requested an hour ago.
    """

    def __init__(self, ttl_seconds: int = ACTION_TTL_SECONDS):
        self._ttl = ttl_seconds
        self._pending: dict[str, PendingAction] = {}

    def create(
        self,
        action_type: str,
        params: dict,
        requester_id: int,
        host: str,
        chat_id: int | None = None,
    ) -> PendingAction:
        self.sweep()
        action = PendingAction(
            action_type=action_type,
            params=dict(params),
            requester_id=requester_id,
            host=host,
            chat_id=chat_id,
            expires_at=_now() + timedelta(seconds=self._ttl),
        )
        self._pending[action.action_id] = action
        return action

    def peek(self, action_id: str) -> Optional[PendingAction]:
        action = self._pending.get(action_id)
        if action and action.is_expired():
            self._pending.pop(action_id, None)
            return None
        return action

    def consume(
        self, action_id: str, requester_id: int
    ) -> tuple[Optional[PendingAction], ConfirmOutcome]:
        """Claim an action for execution.

        The entry is removed only when the caller is entitled to it, so a
        different user pressing the button cannot void someone else's action.
        """
        action = self._pending.get(action_id)
        if action is None:
            return None, ConfirmOutcome.NOT_FOUND
        if action.is_expired():
            self._pending.pop(action_id, None)
            return None, ConfirmOutcome.EXPIRED
        if action.requester_id != requester_id:
            return None, ConfirmOutcome.WRONG_USER
        self._pending.pop(action_id, None)
        return action, ConfirmOutcome.OK

    def cancel(
        self, action_id: str, requester_id: int
    ) -> tuple[Optional[PendingAction], ConfirmOutcome]:
        return self.consume(action_id, requester_id)

    def sweep(self) -> int:
        """Drop expired entries; returns how many were removed."""
        now = _now()
        stale = [k for k, v in self._pending.items() if v.is_expired(now)]
        for k in stale:
            self._pending.pop(k, None)
        return len(stale)

    def __len__(self) -> int:
        return len(self._pending)


class BaseAction(ABC):
    """A state-changing operation.

    Actions re-validate their own preconditions at execution time rather than
    trusting the pending record, which may have been created before a config
    reload.
    """

    NAME: str = ""
    TITLE: str = ""

    @abstractmethod
    async def execute(
        self, executor: "SSHExecutor", profile: "BaseProfile", **params
    ) -> "CheckResult":  # pragma: no cover - interface
        ...

    def _result(
        self, host: str, status: str, summary: str, details: dict | None = None,
        raw: str | None = None,
    ) -> "CheckResult":
        from miab_sentry.checks.base import MAX_RAW_CHARS, CheckResult

        return CheckResult(
            host=host,
            check_name=self.NAME,
            status=status,
            summary=summary,
            details=details or {},
            raw=(raw[:MAX_RAW_CHARS] if raw else None),
        )
