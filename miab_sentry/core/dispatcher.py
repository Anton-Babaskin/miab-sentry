from __future__ import annotations

import asyncio
import logging
from typing import TYPE_CHECKING

from miab_sentry.checks import get_check
from miab_sentry.checks.base import CheckResult
from miab_sentry.profiles import get_profile
from miab_sentry.ssh.executor import SSHExecutor

if TYPE_CHECKING:
    from miab_sentry.config import AppConfig, Inventory
    from miab_sentry.llm.base import LLMProvider
    from miab_sentry.storage.audit import AuditLog

logger = logging.getLogger(__name__)


class Dispatcher:
    def __init__(
        self,
        config: "AppConfig",
        inventory: "Inventory",
        llm: "LLMProvider",
        audit: "AuditLog",
    ):
        self._config = config
        self._inventory = inventory
        self._llm = llm
        self._audit = audit

    async def run_checks(
        self,
        check_names: list[str],
        host_alias: str,
        user_id: int,
        username: str,
        command: str,
    ) -> list[CheckResult]:
        """Run checks in a thread pool so we don't block the async event loop."""
        return await asyncio.get_event_loop().run_in_executor(
            None,
            self._run_checks_sync,
            check_names,
            host_alias,
            user_id,
            username,
            command,
        )

    def _run_checks_sync(
        self,
        check_names: list[str],
        host_alias: str,
        user_id: int,
        username: str,
        command: str,
    ) -> list[CheckResult]:
        host = self._inventory.get(host_alias)
        if not host:
            result = CheckResult(
                host=host_alias,
                check_name="inventory",
                status="error",
                summary=f"хост '{host_alias}' не найден в инвентаре",
                details={"available": self._inventory.aliases()},
            )
            self._write_audit(user_id, username, command, host_alias, [result])
            return [result]

        profile = get_profile(host.profile)
        results: list[CheckResult] = []

        with SSHExecutor(host, self._config.ssh) as executor:
            for name in check_names:
                check = get_check(name)
                if check is None:
                    logger.warning("Unknown check requested: %s", name)
                    continue
                try:
                    r = check.run(executor, profile)
                except Exception as e:
                    logger.exception("Check %s crashed on %s", name, host_alias)
                    r = CheckResult(
                        host=host_alias,
                        check_name=name,
                        status="error",
                        summary=f"ошибка выполнения проверки: {e}",
                        details={"error": str(e)},
                    )
                results.append(r)

        self._write_audit(user_id, username, command, host_alias, results)
        return results

    async def run_action(
        self,
        action_type: str,
        params: dict,
        host_alias: str,
        user_id: int,
        username: str,
    ) -> CheckResult:
        return await asyncio.get_event_loop().run_in_executor(
            None,
            self._run_action_sync,
            action_type,
            params,
            host_alias,
            user_id,
            username,
        )

    def _run_action_sync(
        self,
        action_type: str,
        params: dict,
        host_alias: str,
        user_id: int,
        username: str,
    ) -> CheckResult:
        from miab_sentry.actions.services import RestartServiceAction
        from miab_sentry.actions.updates import UpgradeAction
        from miab_sentry.actions.reboot import RebootAction

        host = self._inventory.get(host_alias)
        if not host:
            return CheckResult(
                host=host_alias,
                check_name=action_type,
                status="error",
                summary=f"хост '{host_alias}' не найден",
                details={},
            )

        profile = get_profile(host.profile)
        result: CheckResult

        with SSHExecutor(host, self._config.ssh) as executor:
            if action_type == "restart_service":
                result = RestartServiceAction().execute(executor, profile, params["service"])
            elif action_type == "install_updates":
                result = UpgradeAction().execute(executor, profile)
            elif action_type == "reboot":
                result = RebootAction().execute(executor, profile)
            else:
                result = CheckResult(
                    host=host_alias,
                    check_name=action_type,
                    status="error",
                    summary=f"неизвестное действие: {action_type}",
                    details={},
                )

        self._write_audit(
            user_id, username, action_type, host_alias, [result], mutating=True
        )
        return result

    def llm_summarize(self, results: list[CheckResult]) -> str:
        if not self._config.llm.summarize_commands:
            return ""
        if not self._llm.is_available:
            return ""
        try:
            return self._llm.summarize(results)
        except Exception as e:
            logger.error("LLM summarize error: %s", e)
            return ""

    def _write_audit(
        self,
        user_id: int,
        username: str,
        command: str,
        host: str,
        results: list[CheckResult],
        mutating: bool = False,
    ):
        success = all(r.status != "error" for r in results)
        self._audit.write(
            user_id=user_id,
            username=username,
            command=command,
            host=host,
            result={
                "checks": [r.check_name for r in results],
                "statuses": {r.check_name: r.status for r in results},
                "mutating": mutating,
            },
            success=success,
        )
