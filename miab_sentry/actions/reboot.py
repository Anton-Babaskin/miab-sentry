"""Reboot the host."""

from __future__ import annotations

from typing import TYPE_CHECKING

from miab_sentry.actions.base import BaseAction
from miab_sentry.ssh.executor import SSHConnectionError

if TYPE_CHECKING:
    from miab_sentry.checks.base import CheckResult
    from miab_sentry.profiles.base import BaseProfile
    from miab_sentry.ssh.executor import SSHExecutor


class RebootAction(BaseAction):
    NAME = "reboot_host"
    TITLE = "Перезагрузка хоста"

    async def execute(
        self, executor: "SSHExecutor", profile: "BaseProfile", **params
    ) -> "CheckResult":
        host = executor.host_alias
        try:
            # Scheduled a few seconds out via systemd-run so the SSH channel
            # closes cleanly instead of the connection dropping mid-command.
            r = await executor.run_action("reboot_host", profile)
        except SSHConnectionError as exc:
            # A dropped connection during reboot is expected, not a failure.
            return self._result(
                host, "ok",
                "команда перезагрузки отправлена, соединение закрыто",
                {"detail": str(exc)},
            )
        return self._result(
            host, "ok" if r.ok else "warning",
            "перезагрузка запланирована через 5 секунд" if r.ok
            else f"команда вернула код {r.exit_code}",
            {"exit_code": r.exit_code}, r.stdout + r.stderr,
        )
