from __future__ import annotations

from typing import TYPE_CHECKING

from miab_sentry.checks.base import CheckResult

if TYPE_CHECKING:
    from miab_sentry.ssh.executor import SSHExecutor
    from miab_sentry.profiles.base import BaseProfile


class UpgradeAction:
    NAME = "install_updates"

    def execute(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        try:
            r = executor.run_check("install_updates", profile)
        except Exception as e:
            return CheckResult(
                host=host,
                check_name=self.NAME,
                status="error",
                summary=f"ошибка установки обновлений: {e}",
                details={"error": str(e)},
            )

        success = r.exit_code == 0
        upgraded = self._count_upgraded(r.stdout)

        return CheckResult(
            host=host,
            check_name=self.NAME,
            status="ok" if success else "error",
            summary=(
                f"обновлено пакетов: {upgraded}"
                if success
                else f"ошибка обновления: {r.stderr[:200]}"
            ),
            details={
                "exit_code": r.exit_code,
                "upgraded_count": upgraded,
                "output_tail": r.stdout[-500:],
            },
            raw=r.stdout[:2000],
        )

    def _count_upgraded(self, text: str) -> int:
        import re
        m = re.search(r"(\d+) upgraded", text)
        return int(m.group(1)) if m else 0
