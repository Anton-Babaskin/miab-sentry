from __future__ import annotations

from typing import TYPE_CHECKING

from .base import BaseCheck, CheckResult

if TYPE_CHECKING:
    from miab_sentry.ssh.executor import SSHExecutor
    from miab_sentry.profiles.base import BaseProfile


class ServicesCheck(BaseCheck):
    NAME = "services"
    DESCRIPTION = "Status of mail-related services (postfix, dovecot, nginx, etc.)"

    def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        services = profile.MAIL_SERVICES
        statuses: dict[str, str] = {}

        for svc in services:
            try:
                r = executor.run_check("service_status", profile, service=svc)
                statuses[svc] = r.stdout.strip() or ("active" if r.ok else "inactive")
            except Exception as e:
                statuses[svc] = f"error: {e}"

        down = [s for s, st in statuses.items() if st not in ("active", "running")]
        status = "error" if down else "ok"
        summary = (
            f"сервисы не активны: {', '.join(down)}"
            if down
            else f"все {len(services)} сервисов активны"
        )

        return CheckResult(
            host=host,
            check_name=self.NAME,
            status=status,
            summary=summary,
            details={
                "statuses": statuses,
                "down": down,
                "total": len(services),
            },
        )
