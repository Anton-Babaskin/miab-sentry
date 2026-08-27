"""Anthropic provider.

Uses the async client so an API call never blocks the bot's event loop, and
puts a cache breakpoint on the stable system+tools prefix.

A note on caching: the minimum cacheable prefix is model-dependent (512-4096
tokens) and Haiku sits at the top of that range. Our system prompt and tool
schema are smaller than that today, so the breakpoint is currently a no-op --
it costs nothing and starts paying off as soon as the check catalogue grows.
``usage.cache_read_input_tokens`` is logged so the effect is observable rather
than assumed.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from miab_sentry.llm.base import (
    DISPATCH_SYSTEM,
    EXPLAIN_SYSTEM,
    SELECT_TOOL_NAME,
    SUMMARIZE_SYSTEM,
    LLMError,
    LLMProvider,
    build_dispatch_user_message,
    build_explain_user_message,
    build_summarize_user_message,
    select_tool_schema,
)

if TYPE_CHECKING:
    from miab_sentry.checks.base import CheckMeta, CheckResult

logger = logging.getLogger(__name__)

# Haiku 4.5 is the cheapest current model and ample for routing and short
# explanations. Model IDs are complete as-is; never append a date suffix.
DEFAULT_MODEL = "claude-haiku-4-5"
MAX_TOKENS_EXPLAIN = 700
MAX_TOKENS_SUMMARY = 250
MAX_TOKENS_DISPATCH = 300


def _text_of(message) -> str:
    """Concatenate text blocks, tolerating refusals and empty responses.

    Indexing ``content[0].text`` raises on an empty content list and on a
    non-text first block; both happen in practice.
    """
    if getattr(message, "stop_reason", None) == "refusal":
        raise LLMError("модель отклонила запрос")
    parts = [b.text for b in (message.content or []) if getattr(b, "type", None) == "text"]
    return "\n".join(p for p in parts if p).strip()


def _log_usage(where: str, message) -> None:
    usage = getattr(message, "usage", None)
    if not usage:
        return
    logger.info(
        "llm[anthropic.%s] in=%s out=%s cache_read=%s cache_write=%s",
        where,
        getattr(usage, "input_tokens", None),
        getattr(usage, "output_tokens", None),
        getattr(usage, "cache_read_input_tokens", None),
        getattr(usage, "cache_creation_input_tokens", None),
    )


class AnthropicProvider(LLMProvider):
    name = "anthropic"

    def __init__(
        self,
        api_key: str,
        model: str = "",
        dispatch_model: str = "",
        all_check_names: list[str] | None = None,
        timeout: int = 30,
        max_retries: int = 2,
    ):
        import anthropic

        self._sdk = anthropic
        self._client = anthropic.AsyncAnthropic(
            api_key=api_key,
            # Without an explicit timeout the SDK default is 10 minutes; a hung
            # request would hold up the operator with no feedback.
            timeout=timeout,
            max_retries=max_retries,
        )
        self._model = model or DEFAULT_MODEL
        self._dispatch_model = dispatch_model or self._model
        self._tool = select_tool_schema(all_check_names or [])

    def _system(self, text: str) -> list[dict[str, Any]]:
        return [{"type": "text", "text": text, "cache_control": {"type": "ephemeral"}}]

    async def _call(self, **kwargs):
        try:
            return await self._client.messages.create(**kwargs)
        except self._sdk.AuthenticationError as exc:
            raise LLMError("неверный API-ключ Anthropic") from exc
        except self._sdk.RateLimitError as exc:
            raise LLMError("превышен лимит запросов к Anthropic") from exc
        except self._sdk.APIStatusError as exc:
            raise LLMError(f"Anthropic вернул ошибку {exc.status_code}") from exc
        except self._sdk.APIConnectionError as exc:
            raise LLMError("нет связи с Anthropic") from exc

    async def select_checks(
        self, question: str, host: str, profile_name: str, applicable: list["CheckMeta"]
    ) -> list[str]:
        message = await self._call(
            model=self._dispatch_model,
            max_tokens=MAX_TOKENS_DISPATCH,
            system=self._system(DISPATCH_SYSTEM),
            tools=[self._tool],
            tool_choice={"type": "tool", "name": SELECT_TOOL_NAME},
            messages=[
                {
                    "role": "user",
                    "content": build_dispatch_user_message(
                        question, host, profile_name, applicable
                    ),
                }
            ],
        )
        _log_usage("dispatch", message)
        for block in message.content or []:
            if getattr(block, "type", None) == "tool_use" and block.name == SELECT_TOOL_NAME:
                checks = (block.input or {}).get("checks") or []
                return [c for c in checks if isinstance(c, str)]
        return []

    async def explain(self, question: str, results: list["CheckResult"], host: str) -> str:
        message = await self._call(
            model=self._model,
            max_tokens=MAX_TOKENS_EXPLAIN,
            system=self._system(EXPLAIN_SYSTEM),
            messages=[
                {"role": "user", "content": build_explain_user_message(question, results, host)}
            ],
        )
        _log_usage("explain", message)
        return _text_of(message)

    async def summarize(self, results: list["CheckResult"], host: str) -> str:
        message = await self._call(
            model=self._model,
            max_tokens=MAX_TOKENS_SUMMARY,
            system=self._system(SUMMARIZE_SYSTEM),
            messages=[
                {"role": "user", "content": build_summarize_user_message(results, host)}
            ],
        )
        _log_usage("summarize", message)
        return _text_of(message)

    async def aclose(self) -> None:
        await self._client.close()
