"""Check result model and base class.

A check turns raw command output into a :class:`CheckResult`. Two invariants
matter:

* ``details`` holds *structured, derived* data and is the only thing ever sent
  to an LLM. ``raw`` holds command output and never leaves the process except
  via an explicit "show raw" request from the operator.
* Absent or unparseable data yields ``unknown``, never ``ok``. The previous
  implementation returned a healthy zero when postfix was dead, which is worse
  than no answer at all.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Literal, NamedTuple, Optional

from pydantic import BaseModel, Field

if TYPE_CHECKING:
    from miab_sentry.profiles.base import BaseProfile
    from miab_sentry.ssh.executor import SSHExecutor

Status = Literal["ok", "warning", "error", "unknown"]

# Severity ordering, used to roll several checks up into one headline status.
SEVERITY: dict[str, int] = {"ok": 0, "unknown": 1, "warning": 2, "error": 3}

MAX_RAW_CHARS = 4000


def _now() -> datetime:
    return datetime.now(timezone.utc)


class CheckResult(BaseModel):
    host: str
    check_name: str
    status: Status
    summary: str
    details: dict[str, Any] = Field(default_factory=dict)
    # Raw command output for the operator's "show raw" button. Never sent to
    # an LLM; see miab_sentry.llm.base.build_check_payload.
    raw: Optional[str] = None
    timestamp: datetime = Field(default_factory=_now)


class CheckMeta(NamedTuple):
    """What the LLM and the registry know about a check.

    Deliberately free of implementation detail: the model picks checks by name
    and description, never by command or parser internals.
    """

    name: str
    title: str
    description: str


def worst_status(results: list[CheckResult]) -> Status:
    if not results:
        return "unknown"
    return max((r.status for r in results), key=lambda s: SEVERITY[s])


class BaseCheck(ABC):
    NAME: str = ""
    TITLE: str = ""
    DESCRIPTION: str = ""

    @classmethod
    def meta(cls) -> CheckMeta:
        return CheckMeta(cls.NAME, cls.TITLE, cls.DESCRIPTION)

    @abstractmethod
    async def run(
        self, executor: "SSHExecutor", profile: "BaseProfile"
    ) -> CheckResult:  # pragma: no cover - interface
        ...

    # ── result helpers ──────────────────────────────────────────────────────

    def _result(
        self,
        host: str,
        status: Status,
        summary: str,
        details: dict | None = None,
        raw: str | None = None,
    ) -> CheckResult:
        return CheckResult(
            host=host,
            check_name=self.NAME,
            status=status,
            summary=summary,
            details=details or {},
            raw=(raw[:MAX_RAW_CHARS] if raw else None),
        )

    def _error(self, host: str, message: str) -> CheckResult:
        return self._result(host, "error", message)

    def _unknown(self, host: str, message: str, details: dict | None = None) -> CheckResult:
        """Data was missing or unparseable.

        Distinct from 'ok': it means we could not determine health, so the
        operator is told to look rather than being reassured.
        """
        return self._result(host, "unknown", message, details)
