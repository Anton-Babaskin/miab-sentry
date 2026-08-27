"""Install pending APT updates."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from miab_sentry.actions.base import BaseAction
from miab_sentry.ssh.executor import SSHConnectionError, SSHTimeout

if TYPE_CHECKING:
    from miab_sentry.checks.base import CheckResult
    from miab_sentry.profiles.base import BaseProfile
    from miab_sentry.ssh.executor import SSHExecutor

_UPGRADED_RE = re.compile(r"(\d+)\s+upgraded")


class InstallUpdatesAction(BaseAction):
    NAME = "install_updates"
    TITLE = "Установка обновлений"

    async def execute(
        self, executor: "SSHExecutor", profile: "BaseProfile", **params
    ) -> "CheckResult":
        host = executor.host_alias
        try:
            # run_action applies the spec's own 1800s timeout. The previous
            # implementation used the 30s check timeout, so a normal upgrade
            # always "failed" while still running on the host.
            r = await executor.run_action("install_updates", profile)
        except SSHTimeout as exc:
            return self._result(
                host, "warning",
                f"обновление превысило таймаут и продолжает выполняться на хосте: {exc}",
            )
        except SSHConnectionError as exc:
            return self._result(host, "error", f"не удалось установить обновления: {exc}")

        m = _UPGRADED_RE.search(r.stdout)
        upgraded = int(m.group(1)) if m else None

        reboot_r = await executor.run_check("reboot_required", profile)
        reboot_required = "REBOOT_REQUIRED" in reboot_r.stdout

        details = {"upgraded": upgraded, "reboot_required": reboot_required,
                   "exit_code": r.exit_code}

        if not r.ok:
            return self._result(
                host, "error", f"apt-get завершился с кодом {r.exit_code}",
                details, r.stdout + r.stderr,
            )
        summary = (
            f"обновлено пакетов: {upgraded}" if upgraded is not None
            else "обновления установлены"
        )
        if reboot_required:
            summary += "; требуется перезагрузка"
        return self._result(
            host, "warning" if reboot_required else "ok", summary, details, r.stdout
        )
