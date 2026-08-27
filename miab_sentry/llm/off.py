"""No-op provider: the default, and the state the bot must work perfectly in."""

from __future__ import annotations

from typing import TYPE_CHECKING

from miab_sentry.llm.base import LLMProvider

if TYPE_CHECKING:
    from miab_sentry.checks.base import CheckMeta, CheckResult


class OffProvider(LLMProvider):
    name = "off"

    @property
    def is_available(self) -> bool:
        return False

    async def select_checks(
        self, question: str, host: str, profile_name: str, applicable: list["CheckMeta"]
    ) -> list[str]:
        # No selection is possible without a model; the caller falls back to
        # telling the operator to use an explicit command.
        return []

    async def explain(self, question: str, results: list["CheckResult"], host: str) -> str:
        return ""

    async def summarize(self, results: list["CheckResult"], host: str) -> str:
        return ""
