from __future__ import annotations

import json
from abc import ABC, abstractmethod
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from miab_sentry.checks.base import CheckResult

# Maximum characters of structured details sent per check result to LLM.
# Prevents runaway token usage. Raw logs (.raw) are NEVER sent.
MAX_DETAILS_CHARS = 1200

_EXPLAIN_SYSTEM = """\
Ты опытный MailOps инженер. Отвечай кратко и технически точно на русском языке.
Правила:
- Только факты из предоставленных данных. Не придумывай причины.
- Если причина неизвестна — скажи что именно проверить дальше.
- Ответ: 3-5 предложений максимум.
- Не повторяй числа из данных дословно — интерпретируй их.\
"""

_SUMMARIZE_SYSTEM = """\
Ты MailOps ассистент. Кратко суммируй статус почтового сервера на русском языке.
Правила:
- Одно-два предложения.
- Только важные проблемы. Если всё ОК — скажи коротко.
- Не перечисляй очевидное.\
"""


def _safe_details(result: "CheckResult") -> str:
    """Serialize only .details (no .raw) and trim to budget."""
    try:
        text = json.dumps(result.details, ensure_ascii=False, default=str)
    except Exception:
        text = str(result.details)
    return text[:MAX_DETAILS_CHARS]


def build_explain_input(question: str, results: list["CheckResult"], host: str) -> str:
    parts = [f"Хост: {host}", f"Вопрос оператора: {question}", "", "Данные проверок:"]
    for r in results:
        parts.append(f"[{r.check_name}] статус={r.status}")
        parts.append(f"  {r.summary}")
        parts.append(f"  {_safe_details(r)}")
    return "\n".join(parts)


def build_summarize_input(results: list["CheckResult"]) -> str:
    problems = [r for r in results if r.status in ("warning", "error")]
    if not problems:
        return "Все проверки прошли успешно."
    parts = []
    for r in problems:
        parts.append(f"[{r.check_name}] {r.summary} | {_safe_details(r)}")
    return "\n".join(parts)


class LLMProvider(ABC):
    @property
    def is_available(self) -> bool:
        return True

    @abstractmethod
    def explain(self, question: str, results: list["CheckResult"], host: str) -> str:
        """Natural language explanation of check results. Returns Russian text."""
        ...

    @abstractmethod
    def summarize(self, results: list["CheckResult"]) -> str:
        """Short Russian summary of check results for slash-command responses."""
        ...
