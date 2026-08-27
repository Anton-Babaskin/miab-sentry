"""Orchestration: resolve a host, run checks or an action, audit the outcome.

Every path through this module writes an audit row, including the ones that
fail early. The previous implementation skipped the audit when the host was
unknown and had no exception handling at all around the mutating path, so a
failed reboot left no trace and the operator saw a spinner forever.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass, field
from typing import Optional

from miab_sentry.actions import get_action
from miab_sentry.checks import CheckResult, get_check, catalogue, worst_status
from miab_sentry.config import AppConfig, Inventory
from miab_sentry.llm.base import LLMError, LLMProvider
from miab_sentry.profiles import UnknownProfileError, get_profile
from miab_sentry.ssh.executor import (
    CommandNotAllowed,
    SSHConnectionError,
    SSHExecutor,
    SSHTimeout,
)
from miab_sentry.ssh.params import ParamValidationError
from miab_sentry.storage.audit import (
    EVENT_ACTION,
    EVENT_CHECK,
    EVENT_NLP,
    AuditLog,
)

logger = logging.getLogger(__name__)

MAX_LLM_CHECKS = 5


@dataclass(frozen=True)
class Actor:
    """Who asked. Carried through to the audit log."""

    user_id: int
    username: str = ""
    chat_id: Optional[int] = None


@dataclass
class CheckRun:
    """Outcome of running one or more checks against a host."""

    host: str
    results: list[CheckResult] = field(default_factory=list)
    error: Optional[str] = None
    llm_summary: str = ""

    @property
    def ok(self) -> bool:
        return self.error is None

    @property
    def status(self) -> str:
        return worst_status(self.results) if self.results else "unknown"


class Dispatcher:
    def __init__(
        self,
        config: AppConfig,
        inventory: Inventory,
        llm: LLMProvider,
        audit: AuditLog,
    ):
        self._config = config
        self._inventory = inventory
        self._llm = llm
        self._audit = audit

    @property
    def inventory(self) -> Inventory:
        return self._inventory

    @property
    def llm(self) -> LLMProvider:
        return self._llm

    # ── checks ──────────────────────────────────────────────────────────────

    async def run_checks(
        self, check_names: list[str], host_alias: str, actor: Actor, command: str
    ) -> CheckRun:
        host = self._inventory.get(host_alias)
        if host is None:
            self._audit.write(
                EVENT_CHECK, user_id=actor.user_id, username=actor.username,
                chat_id=actor.chat_id, command=command, host=host_alias,
                result={"error": "unknown host"}, success=False,
            )
            return CheckRun(host=host_alias, error=f"хост {host_alias} не найден в inventory")

        try:
            profile = get_profile(host.profile)
        except UnknownProfileError as exc:
            self._audit.write(
                EVENT_CHECK, user_id=actor.user_id, username=actor.username,
                chat_id=actor.chat_id, command=command, host=host_alias,
                result={"error": str(exc)}, success=False,
            )
            return CheckRun(host=host_alias, error=str(exc))

        wanted = [c for c in check_names if c in profile.SUPPORTED_CHECKS]
        unsupported = [c for c in check_names if c not in profile.SUPPORTED_CHECKS]
        if not wanted:
            msg = (
                f"проверки {', '.join(check_names)} недоступны для профиля "
                f"{host.profile}"
            )
            self._audit.write(
                EVENT_CHECK, user_id=actor.user_id, username=actor.username,
                chat_id=actor.chat_id, command=command, host=host_alias,
                params={"requested": check_names}, result={"error": msg}, success=False,
            )
            return CheckRun(host=host_alias, error=msg)

        results: list[CheckResult] = []
        async with SSHExecutor(host, self._config.ssh) as executor:
            for name in wanted:
                check = get_check(name)
                if check is None:
                    continue
                try:
                    results.append(await check.run(executor, profile))
                except (SSHTimeout, SSHConnectionError) as exc:
                    results.append(
                        CheckResult(
                            host=host_alias, check_name=name, status="error",
                            summary=f"SSH: {exc}",
                        )
                    )
                except (ParamValidationError, CommandNotAllowed) as exc:
                    # A rejected parameter is a security event worth surfacing,
                    # not a transient failure.
                    logger.warning("check %s refused on %s: %s", name, host_alias, exc)
                    results.append(
                        CheckResult(
                            host=host_alias, check_name=name, status="error",
                            summary=f"проверка отклонена: {exc}",
                        )
                    )
                except Exception as exc:  # noqa: BLE001 - one bad check must not sink the batch
                    logger.exception("check %s crashed on %s", name, host_alias)
                    results.append(
                        CheckResult(
                            host=host_alias, check_name=name, status="error",
                            summary=f"внутренняя ошибка проверки: {exc}",
                        )
                    )

        run = CheckRun(host=host_alias, results=results)
        self._audit.write(
            EVENT_CHECK, user_id=actor.user_id, username=actor.username,
            chat_id=actor.chat_id, command=command, host=host_alias,
            params={"checks": wanted, "unsupported": unsupported} if unsupported
            else {"checks": wanted},
            result={"statuses": {r.check_name: r.status for r in results}},
            # An empty result set is not a success: all([]) is True, which is how
            # the previous version recorded "everything fine" for zero checks.
            success=bool(results) and all(r.status != "error" for r in results),
        )
        return run

    # ── actions ─────────────────────────────────────────────────────────────

    async def run_action(
        self, action_type: str, params: dict, host_alias: str, actor: Actor
    ) -> CheckResult:
        def audit(result: dict, success: bool) -> None:
            self._audit.write(
                EVENT_ACTION, user_id=actor.user_id, username=actor.username,
                chat_id=actor.chat_id, command=action_type, host=host_alias,
                params=params, result=result, success=success,
            )

        host = self._inventory.get(host_alias)
        if host is None:
            audit({"error": "unknown host"}, False)
            return CheckResult(
                host=host_alias, check_name=action_type, status="error",
                summary=f"хост {host_alias} не найден в inventory",
            )

        action = get_action(action_type)
        if action is None:
            audit({"error": "unknown action"}, False)
            return CheckResult(
                host=host_alias, check_name=action_type, status="error",
                summary=f"неизвестное действие {action_type}",
            )

        try:
            profile = get_profile(host.profile)
            async with SSHExecutor(host, self._config.ssh) as executor:
                result = await action.execute(executor, profile, **params)
        except (SSHTimeout, SSHConnectionError, UnknownProfileError) as exc:
            audit({"error": str(exc)}, False)
            return CheckResult(
                host=host_alias, check_name=action_type, status="error",
                summary=f"действие не выполнено: {exc}",
            )
        except (ParamValidationError, CommandNotAllowed) as exc:
            logger.warning("action %s refused on %s: %s", action_type, host_alias, exc)
            audit({"error": f"refused: {exc}"}, False)
            return CheckResult(
                host=host_alias, check_name=action_type, status="error",
                summary=f"действие отклонено: {exc}",
            )
        except Exception as exc:  # noqa: BLE001
            logger.exception("action %s crashed on %s", action_type, host_alias)
            audit({"error": repr(exc)}, False)
            return CheckResult(
                host=host_alias, check_name=action_type, status="error",
                summary=f"внутренняя ошибка: {exc}",
            )

        audit({"status": result.status, "summary": result.summary}, result.status != "error")
        return result

    # ── natural language ────────────────────────────────────────────────────

    async def answer_question(
        self, question: str, host_alias: str, actor: Actor
    ) -> CheckRun:
        """Let the model choose checks, run them, then have it explain the result.

        This is what makes the bot an agent rather than a command menu: the
        check set is derived from the question instead of being fixed.
        """
        if not self._llm.is_available:
            return CheckRun(
                host=host_alias,
                error="LLM отключён — используйте команды из меню или /help",
            )

        host = self._inventory.get(host_alias)
        if host is None:
            return CheckRun(host=host_alias, error=f"хост {host_alias} не найден")
        try:
            profile = get_profile(host.profile)
        except UnknownProfileError as exc:
            return CheckRun(host=host_alias, error=str(exc))

        applicable = catalogue(profile.SUPPORTED_CHECKS)
        try:
            chosen = await self._llm.select_checks(
                question, host_alias, host.profile, applicable
            )
        except LLMError as exc:
            return CheckRun(host=host_alias, error=f"LLM недоступен: {exc}")

        # Trust nothing the model returns: keep only real, supported checks.
        allowed = {m.name for m in applicable}
        chosen = [c for c in dict.fromkeys(chosen) if c in allowed][:MAX_LLM_CHECKS]
        if not chosen:
            return CheckRun(
                host=host_alias,
                error="не удалось определить, какие проверки запустить — "
                      "уточните вопрос или используйте команду из меню",
            )

        self._audit.write(
            EVENT_NLP, user_id=actor.user_id, username=actor.username,
            chat_id=actor.chat_id, command="nlp", host=host_alias,
            params={"question": question[:300], "selected_checks": chosen},
        )

        run = await self.run_checks(chosen, host_alias, actor, command="nlp")
        if not run.results:
            return run

        try:
            run.llm_summary = await self._llm.explain(question, run.results, host_alias)
        except LLMError as exc:
            logger.warning("explain failed: %s", exc)
        return run

    async def summarize(self, run: CheckRun) -> str:
        """Optional LLM gloss for a deterministic command. Off unless configured."""
        if not self._config.llm.summarize_commands or not self._llm.is_available:
            return ""
        if not run.results:
            return ""
        try:
            return await self._llm.summarize(run.results, run.host)
        except LLMError as exc:
            logger.warning("summarize failed: %s", exc)
            return ""

    async def aclose(self) -> None:
        await self._llm.aclose()
