from __future__ import annotations

from typing import TYPE_CHECKING

from .base import BaseCheck, CheckResult

if TYPE_CHECKING:
    from miab_sentry.ssh.executor import SSHExecutor
    from miab_sentry.profiles.base import BaseProfile


class UpdatesCheck(BaseCheck):
    NAME = "updates"
    DESCRIPTION = "Available package updates, including security updates count"

    def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        try:
            count_r = executor.run_check("updates_count", profile)
            sec_r = executor.run_check("security_updates_count", profile)
            list_r = executor.run_check("updates_list", profile)
        except Exception as e:
            return self._error_result(host, f"SSH error: {e}")

        total = self._parse_int(count_r.stdout)
        security = self._parse_int(sec_r.stdout)

        if total == 0:
            status = "ok"
            summary = "обновлений нет"
        elif security > 0:
            status = "warning"
            summary = f"доступно {total} обновлений, из них {security} security"
        else:
            status = "ok"
            summary = f"доступно {total} обновлений (без security)"

        packages = [
            line.split("/")[0]
            for line in list_r.stdout.strip().splitlines()
            if line and not line.startswith("Listing")
        ][:20]

        return CheckResult(
            host=host,
            check_name=self.NAME,
            status=status,
            summary=summary,
            details={
                "total": total,
                "security": security,
                "packages": packages,
            },
            raw=list_r.stdout[:2000],
        )

    def _parse_int(self, text: str) -> int:
        try:
            return int(text.strip().splitlines()[-1])
        except (ValueError, IndexError):
            return 0
