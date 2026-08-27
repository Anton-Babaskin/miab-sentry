"""LLM provider contract and payload construction.

Two rules govern everything an LLM sees:

1. **Raw command output never leaves the process.** Only ``CheckResult.details``
   -- structured, already-derived data -- is serialised. ``CheckResult.raw`` is
   for the operator's "show raw" button and nothing else. The test suite asserts
   this on the payload builder rather than trusting a comment.
2. **The check catalogue is stable.** The tool schema lists every check that
   exists, not just the ones a given profile supports, so the ``tools`` block is
   byte-identical across requests. Anthropic renders tools before system and
   messages, so a varying tool list would invalidate the prompt cache on every
   call. Applicability is expressed in the user message and re-checked locally.
"""

from __future__ import annotations

import json
import logging
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from miab_sentry.checks.base import CheckMeta, CheckResult

logger = logging.getLogger(__name__)

# Per-check cap. Applied per check rather than to the whole blob so the payload
# stays valid JSON -- the previous implementation sliced the concatenated string
# at 1200 characters, routinely cutting it mid-token.
MAX_DETAILS_CHARS = 1500
MAX_CHECKS_IN_PAYLOAD = 12

SELECT_TOOL_NAME = "select_checks"

DISPATCH_SYSTEM = (
    "Ты — маршрутизатор диагностики почтовых серверов. "
    "По вопросу оператора выбери, какие проверки нужно выполнить на сервере. "
    "Выбирай только те проверки, которые действительно нужны для ответа: "
    "лишние проверки замедляют ответ и нагружают сервер. "
    "Если вопрос общий («как дела», «всё ли в порядке»), выбери базовый набор: "
    "system, services, mail_queue. "
    "Всегда вызывай инструмент select_checks — не отвечай текстом."
)

EXPLAIN_SYSTEM = (
    "Ты — инженер поддержки почтовых серверов. Отвечай на русском языке, "
    "кратко и по делу, как технический специалист коллеге.\n"
    "Правила:\n"
    "— Опирайся ТОЛЬКО на предоставленные данные проверок. "
    "Не придумывай причины, которых не видно в данных.\n"
    "— Если данных недостаточно для вывода, прямо скажи, что именно надо проверить дальше.\n"
    "— Указывай конкретные числа, домены, сервисы и коды из данных.\n"
    "— Не используй вводные фразы и не пересказывай вопрос.\n"
    "— Максимум 6 предложений."
)

SUMMARIZE_SYSTEM = (
    "Ты — инженер поддержки почтовых серверов. По результатам проверок напиши "
    "на русском одно-два предложения: что происходит с сервером и на что "
    "обратить внимание. Только факты из данных, без вводных фраз."
)


def _truncate_details(details: dict[str, Any]) -> Any:
    """Serialise details, capping size while keeping the result valid JSON."""
    try:
        text = json.dumps(details, ensure_ascii=False, default=str, sort_keys=True)
    except (TypeError, ValueError):
        return {"_error": "details are not serialisable"}
    if len(text) <= MAX_DETAILS_CHARS:
        return details
    # Keep whole top-level entries until the budget runs out, so the model
    # receives complete values rather than a string cut in half.
    kept: dict[str, Any] = {}
    used = 2
    for key in sorted(details, key=lambda k: len(json.dumps(details[k], default=str))):
        chunk = json.dumps({key: details[key]}, ensure_ascii=False, default=str)
        if used + len(chunk) > MAX_DETAILS_CHARS:
            break
        kept[key] = details[key]
        used += len(chunk)
    kept["_truncated"] = True
    return kept


def build_check_payload(results: list["CheckResult"]) -> list[dict[str, Any]]:
    """The only shape in which check data is ever sent to a provider.

    Includes name/status/summary/details. Deliberately excludes ``raw``.
    """
    payload = []
    for r in results[:MAX_CHECKS_IN_PAYLOAD]:
        payload.append(
            {
                "check": r.check_name,
                "status": r.status,
                "summary": r.summary,
                "details": _truncate_details(r.details),
            }
        )
    return payload


def build_explain_user_message(
    question: str, results: list["CheckResult"], host: str
) -> str:
    payload = build_check_payload(results)
    return (
        f"Сервер: {host}\n"
        f"Вопрос оператора: {question}\n\n"
        f"Результаты проверок (JSON):\n"
        f"{json.dumps(payload, ensure_ascii=False, indent=None)}"
    )


def build_summarize_user_message(results: list["CheckResult"], host: str) -> str:
    payload = build_check_payload(results)
    return (
        f"Сервер: {host}\n"
        f"Результаты проверок (JSON):\n"
        f"{json.dumps(payload, ensure_ascii=False, indent=None)}"
    )


def build_dispatch_user_message(
    question: str, host: str, profile_name: str, applicable: list["CheckMeta"]
) -> str:
    lines = "\n".join(f"- {m.name}: {m.description}" for m in applicable)
    return (
        f"Сервер: {host} (профиль: {profile_name})\n"
        f"Доступные на этом сервере проверки:\n{lines}\n\n"
        f"Вопрос оператора: {question}"
    )


def select_tool_schema(all_check_names: list[str]) -> dict[str, Any]:
    """Tool definition for check selection.

    ``all_check_names`` is the complete registry, sorted, so the schema is
    identical on every request and does not defeat prompt caching.
    """
    return {
        "name": SELECT_TOOL_NAME,
        "description": (
            "Выбрать проверки, которые нужно выполнить на сервере, "
            "чтобы ответить на вопрос оператора."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "checks": {
                    "type": "array",
                    "items": {"type": "string", "enum": sorted(all_check_names)},
                    "description": "Имена проверок, от 1 до 5 штук.",
                }
            },
            "required": ["checks"],
            "additionalProperties": False,
        },
    }


class LLMError(Exception):
    """A provider call failed in a way the caller should surface."""


class LLMProvider(ABC):
    """Provider-agnostic interface.

    All methods are async: the bot runs on one event loop, and a blocking HTTP
    call inside a handler freezes every user for the duration of the request.
    """

    name: str = "base"

    @property
    def is_available(self) -> bool:
        return True

    @abstractmethod
    async def select_checks(
        self, question: str, host: str, profile_name: str, applicable: list["CheckMeta"]
    ) -> list[str]:
        """Pick which checks answer the question. Returns check names."""

    @abstractmethod
    async def explain(
        self, question: str, results: list["CheckResult"], host: str
    ) -> str:
        """Answer the operator's question from check results."""

    @abstractmethod
    async def summarize(self, results: list["CheckResult"], host: str) -> str:
        """One-or-two sentence gloss for a deterministic command's output."""

    async def aclose(self) -> None:
        """Release provider resources. Safe to call when never used."""
        return None
