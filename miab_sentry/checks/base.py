from __future__ import annotations

from abc import ABC, abstractmethod
from datetime import datetime
from typing import Literal, Optional, TYPE_CHECKING

from pydantic import BaseModel, Field

if TYPE_CHECKING:
    from miab_sentry.ssh.executor import SSHExecutor
    from miab_sentry.profiles.base import BaseProfile


class CheckResult(BaseModel):
    host: str
    check_name: str
    status: Literal["ok", "warning", "error", "unknown"]
    summary: str
    details: dict = Field(default_factory=dict)
    raw: Optional[str] = None
    timestamp: datetime = Field(default_factory=datetime.utcnow)


class CheckMeta(BaseModel):
    name: str
    description: str


class BaseCheck(ABC):
    NAME: str = ""
    DESCRIPTION: str = ""

    @abstractmethod
    def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        ...

    @classmethod
    def meta(cls) -> CheckMeta:
        return CheckMeta(name=cls.NAME, description=cls.DESCRIPTION)

    def _error_result(self, host: str, message: str) -> CheckResult:
        return CheckResult(
            host=host,
            check_name=self.NAME,
            status="error",
            summary=message,
            details={"error": message},
        )
