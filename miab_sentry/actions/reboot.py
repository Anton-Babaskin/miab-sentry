from __future__ import annotations

from typing import TYPE_CHECKING

from miab_sentry.checks.base import CheckResult

if TYPE_CHECKING:
    from miab_sentry.ssh.executor import SSHExecutor
    from miab_sentry.profiles.base import BaseProfile


class RebootAction:
    NAME = "reboot"

    def execute(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        try:
            r = executor.run_check("reboot_host", profile)
        except Exception as e:
            return CheckResult(
                host=host,
                check_name=self.NAME,
                status="error",
                summary=f"ошибка команды перезагрузки: {e}",
                details={"error": str(e)},
            )

        success = r.exit_code == 0
        return CheckResult(
            host=host,
            check_name=self.NAME,
            status="ok" if success else "error",
            summary=(
                "перезагрузка запланирована через 1 мин"
                if success
                else f"ошибка перезагрузки: {r.stderr[:200]}"
            ),
            details={"exit_code": r.exit_code, "output": r.stdout[:300]},
        )
