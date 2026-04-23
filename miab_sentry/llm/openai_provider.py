from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from .base import LLMProvider, _EXPLAIN_SYSTEM, _SUMMARIZE_SYSTEM
from .base import build_explain_input, build_summarize_input

if TYPE_CHECKING:
    from miab_sentry.checks.base import CheckResult

logger = logging.getLogger(__name__)

# gpt-4o-mini: ~$0.00015 / 1K input, $0.0006 / 1K output — very cheap.
# For OpenRouter, set base_url = "https://openrouter.ai/api/v1"
# and model = desired OpenRouter model slug.
DEFAULT_MODEL = "gpt-4o-mini"
MAX_TOKENS_EXPLAIN = 512
MAX_TOKENS_SUMMARIZE = 200


class OpenAIProvider(LLMProvider):
    def __init__(self, api_key: str, model: str = DEFAULT_MODEL, base_url: str | None = None):
        from openai import OpenAI  # deferred import
        self._client = OpenAI(api_key=api_key, base_url=base_url or None)
        self._model = model or DEFAULT_MODEL

    def _chat(self, system: str, user: str, max_tokens: int) -> str:
        resp = self._client.chat.completions.create(
            model=self._model,
            max_tokens=max_tokens,
            messages=[
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        )
        return resp.choices[0].message.content.strip()

    def explain(self, question: str, results: list["CheckResult"], host: str) -> str:
        user_text = build_explain_input(question, results, host)
        try:
            return self._chat(_EXPLAIN_SYSTEM, user_text, MAX_TOKENS_EXPLAIN)
        except Exception as e:
            logger.error("OpenAI explain failed: %s", e)
            return ""

    def summarize(self, results: list["CheckResult"]) -> str:
        user_text = build_summarize_input(results)
        if user_text == "Все проверки прошли успешно.":
            return ""
        try:
            return self._chat(_SUMMARIZE_SYSTEM, user_text, MAX_TOKENS_SUMMARIZE)
        except Exception as e:
            logger.error("OpenAI summarize failed: %s", e)
            return ""
