"""OpenAI-compatible provider.

Serves both OpenAI itself and any OpenAI-compatible endpoint (OpenRouter,
local gateways) via ``base_url``.
"""

from __future__ import annotations

import json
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

DEFAULT_MODEL = "gpt-4o-mini"
MAX_TOKENS_EXPLAIN = 700
MAX_TOKENS_SUMMARY = 250
MAX_TOKENS_DISPATCH = 300


class OpenAIProvider(LLMProvider):
    name = "openai"

    def __init__(
        self,
        api_key: str,
        model: str = "",
        dispatch_model: str = "",
        base_url: str = "",
        all_check_names: list[str] | None = None,
        timeout: int = 30,
        max_retries: int = 2,
    ):
        import openai

        self._sdk = openai
        self._client = openai.AsyncOpenAI(
            api_key=api_key,
            base_url=base_url or None,
            timeout=timeout,
            max_retries=max_retries,
        )
        self._model = model or DEFAULT_MODEL
        self._dispatch_model = dispatch_model or self._model
        schema = select_tool_schema(all_check_names or [])
        self._tool = {
            "type": "function",
            "function": {
                "name": schema["name"],
                "description": schema["description"],
                "parameters": schema["input_schema"],
            },
        }
        # Newer OpenAI models reject `max_tokens` in favour of
        # `max_completion_tokens`, while most OpenAI-compatible gateways only
        # know `max_tokens`. Probe once and remember which one this endpoint took.
        self._token_param = "max_tokens"

    async def _chat(self, **kwargs) -> Any:
        try:
            return await self._client.chat.completions.create(**kwargs)
        except self._sdk.AuthenticationError as exc:
            raise LLMError("неверный API-ключ") from exc
        except self._sdk.RateLimitError as exc:
            raise LLMError("превышен лимит запросов") from exc
        except self._sdk.BadRequestError as exc:
            message = str(exc)
            if "max_tokens" in message and self._token_param == "max_tokens":
                self._token_param = "max_completion_tokens"
                kwargs["max_completion_tokens"] = kwargs.pop("max_tokens", None)
                return await self._client.chat.completions.create(**kwargs)
            raise LLMError(f"некорректный запрос: {message[:120]}") from exc
        except self._sdk.APIStatusError as exc:
            raise LLMError(f"API вернул ошибку {exc.status_code}") from exc
        except self._sdk.APIConnectionError as exc:
            raise LLMError("нет связи с API") from exc

    def _tokens(self, n: int) -> dict[str, int]:
        return {self._token_param: n}

    @staticmethod
    def _text_of(response) -> str:
        """Read the assistant text, tolerating a None content on refusal."""
        choices = getattr(response, "choices", None) or []
        if not choices:
            return ""
        content = getattr(choices[0].message, "content", None)
        return (content or "").strip()

    @staticmethod
    def _log_usage(where: str, response) -> None:
        usage = getattr(response, "usage", None)
        if usage:
            logger.info(
                "llm[openai.%s] in=%s out=%s",
                where,
                getattr(usage, "prompt_tokens", None),
                getattr(usage, "completion_tokens", None),
            )

    async def select_checks(
        self, question: str, host: str, profile_name: str, applicable: list["CheckMeta"]
    ) -> list[str]:
        response = await self._chat(
            model=self._dispatch_model,
            messages=[
                {"role": "system", "content": DISPATCH_SYSTEM},
                {
                    "role": "user",
                    "content": build_dispatch_user_message(
                        question, host, profile_name, applicable
                    ),
                },
            ],
            tools=[self._tool],
            tool_choice={"type": "function", "function": {"name": SELECT_TOOL_NAME}},
            **self._tokens(MAX_TOKENS_DISPATCH),
        )
        self._log_usage("dispatch", response)
        choices = getattr(response, "choices", None) or []
        if not choices:
            return []
        calls = getattr(choices[0].message, "tool_calls", None) or []
        for call in calls:
            if call.function.name != SELECT_TOOL_NAME:
                continue
            try:
                # Always parse as JSON: providers differ in how they escape
                # strings inside tool arguments.
                args = json.loads(call.function.arguments or "{}")
            except ValueError:
                logger.warning("could not parse tool arguments: %r", call.function.arguments)
                return []
            return [c for c in (args.get("checks") or []) if isinstance(c, str)]
        return []

    async def explain(self, question: str, results: list["CheckResult"], host: str) -> str:
        response = await self._chat(
            model=self._model,
            messages=[
                {"role": "system", "content": EXPLAIN_SYSTEM},
                {"role": "user", "content": build_explain_user_message(question, results, host)},
            ],
            **self._tokens(MAX_TOKENS_EXPLAIN),
        )
        self._log_usage("explain", response)
        return self._text_of(response)

    async def summarize(self, results: list["CheckResult"], host: str) -> str:
        response = await self._chat(
            model=self._model,
            messages=[
                {"role": "system", "content": SUMMARIZE_SYSTEM},
                {"role": "user", "content": build_summarize_user_message(results, host)},
            ],
            **self._tokens(MAX_TOKENS_SUMMARY),
        )
        self._log_usage("summarize", response)
        return self._text_of(response)

    async def aclose(self) -> None:
        await self._client.close()
