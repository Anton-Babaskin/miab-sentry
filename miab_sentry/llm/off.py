from __future__ import annotations

from typing import TYPE_CHECKING

from .base import LLMProvider

if TYPE_CHECKING:
    from miab_sentry.checks.base import CheckResult


class OffProvider(LLMProvider):
    """No-op LLM provider. System works fully without LLM when this is active."""

    @property
    def is_available(self) -> bool:
        return False

    def explain(self, question: str, results: list["CheckResult"], host: str) -> str:
        return ""

    def summarize(self, results: list["CheckResult"]) -> str:
        return ""
