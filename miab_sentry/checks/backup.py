from __future__ import annotations

import time
from typing import TYPE_CHECKING

from .base import BaseCheck, CheckResult

if TYPE_CHECKING:
    from miab_sentry.ssh.executor import SSHExecutor
    from miab_sentry.profiles.base import BaseProfile

STALE_WARN_HOURS = 24
STALE_ERROR_HOURS = 48


class BackupCheck(BaseCheck):
    NAME = "backup"
    DESCRIPTION = "Backup freshness: last backup mtime vs current time"

    def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        host_info = executor.host_info

        from miab_sentry.profiles.miab import MIABProfile
        if isinstance(profile, MIABProfile):
            default_path = MIABProfile.DEFAULT_BACKUP_PATH
        else:
            default_path = "/var/backups"

        backup_path = host_info.extra.get("backup_path", default_path)

        try:
            stat_r = executor.run_check("backup_stat", profile, backup_path=backup_path)
            ls_r = executor.run_check("backup_ls", profile, backup_path=backup_path)
        except Exception as e:
            return self._error_result(host, f"SSH error: {e}")

        if "missing" in stat_r.stdout or not stat_r.stdout.strip():
            return CheckResult(
                host=host,
                check_name=self.NAME,
                status="error",
                summary=f"бэкап не найден в {backup_path}",
                details={"backup_path": backup_path, "found": False},
            )

        mtime_epoch, age_hours, status, summary = self._evaluate(stat_r.stdout)

        return CheckResult(
            host=host,
            check_name=self.NAME,
            status=status,
            summary=summary,
            details={
                "backup_path": backup_path,
                "found": True,
                "age_hours": age_hours,
                "recent_files": ls_r.stdout[:800],
            },
            raw=ls_r.stdout[:800],
        )

    def _evaluate(self, stat_out: str) -> tuple:
        parts = stat_out.strip().split(None, 1)
        try:
            mtime = int(parts[0])
        except (ValueError, IndexError):
            return None, None, "unknown", "не удалось разобрать дату бэкапа"

        now = int(time.time())
        age_hours = (now - mtime) / 3600

        if age_hours > STALE_ERROR_HOURS:
            status = "error"
            summary = f"бэкап устарел: последний {int(age_hours)} ч назад"
        elif age_hours > STALE_WARN_HOURS:
            status = "warning"
            summary = f"бэкап не обновлялся {int(age_hours)} ч"
        else:
            status = "ok"
            summary = f"бэкап свежий: {int(age_hours)} ч назад"

        return mtime, round(age_hours, 1), status, summary
