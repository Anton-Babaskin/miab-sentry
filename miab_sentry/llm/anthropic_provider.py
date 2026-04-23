from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from .base import LLMProvider, _EXPLAIN_SYSTEM, _SUMMARIZE_SYSTEM
from .base import build_explain_input, build_summarize_input

if TYPE_CHECKING:
    from miab_sentry.checks.base import CheckResult

logger = logging.getLogger(__name__)

# Haiku is the cheapest Claude model — ideal for operational summaries.
# Approximate cost: $0.00025 / 1K input tokens, $0.00125 / 1K output tokens.
DEFAULT_MODEL = "claude-haiku-4-5-20251001"
MAX_TOKENS_EXPLAIN = 512
MAX_TOKENS_SUMMARIZE = 200


class AnthropicProvider(LLMProvider):
    def __init__(self, api_key: str, model: str = DEFAULT_MODEL):
        import anthropic  # deferred import — only required when provider is active
        self._client = anthropic.Anthropic(api_key=api_key)
        self._model = model or DEFAULT_MODEL

    def explain(self, question: str, results: list["CheckResult"], host: str) -> str:
        user_text = build_explain_input(question, results, host)
        try:
            resp = self._client.messages.create(
                model=self._model,
                max_tokens=MAX_TOKENS_EXPLAIN,
                system=_EXPLAIN_SYSTEM,
                messages=[{"role": "user", "content": user_text}],
            )
            return resp.content[0].text.strip()
        except Exception as e:
            logger.error("Anthropic explain failed: %s", e)
            return ""

    def summarize(self, results: list["CheckResult"]) -> str:
        user_text = build_summarize_input(results)
        if user_text == "Все проверки прошли успешно.":
            return ""
        try:
            resp = self._client.messages.create(
                model=self._model,
                max_tokens=MAX_TOKENS_SUMMARIZE,
                system=_SUMMARIZE_SYSTEM,
                messages=[{"role": "user", "content": user_text}],
            )
            return resp.content[0].text.strip()
        except Exception as e:
            logger.error("Anthropic summarize failed: %s", e)
            return ""
