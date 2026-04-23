from __future__ import annotations

from typing import TYPE_CHECKING

from miab_sentry.checks.base import CheckResult

if TYPE_CHECKING:
    from miab_sentry.ssh.executor import SSHExecutor
    from miab_sentry.profiles.base import BaseProfile


class RestartServiceAction:
    NAME = "restart_service"

    def execute(
        self,
        executor: "SSHExecutor",
        profile: "BaseProfile",
        service: str,
    ) -> CheckResult:
        host = executor.host_alias

        if not profile.can_restart(service):
            return CheckResult(
                host=host,
                check_name=self.NAME,
                status="error",
                summary=f"сервис '{service}' не разрешён в профиле {profile.__class__.__name__}",
                details={"service": service, "allowed": sorted(profile.ALLOWED_RESTART_SERVICES)},
            )

        try:
            r = executor.run_check("restart_service", profile, service=service)
        except Exception as e:
            return CheckResult(
                host=host,
                check_name=self.NAME,
                status="error",
                summary=f"ошибка SSH при перезапуске {service}: {e}",
                details={"service": service, "error": str(e)},
            )

        success = r.exit_code == 0
        return CheckResult(
            host=host,
            check_name=self.NAME,
            status="ok" if success else "error",
            summary=(
                f"сервис {service} перезапущен"
                if success
                else f"ошибка перезапуска {service}: {r.stderr[:200]}"
            ),
            details={"service": service, "exit_code": r.exit_code, "stderr": r.stderr[:300]},
        )
