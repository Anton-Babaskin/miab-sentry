"""Backup freshness."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING

from miab_sentry.checks.base import BaseCheck, CheckResult
from miab_sentry.checks.parsing import human_bytes, last_int, to_float

if TYPE_CHECKING:
    from miab_sentry.profiles.base import BaseProfile
    from miab_sentry.ssh.executor import SSHExecutor

WARN_HOURS = 36
CRIT_HOURS = 96


def _default_backup_path(profile: "BaseProfile") -> str:
    return getattr(profile, "DEFAULT_BACKUP_PATH", "/var/backups")


class BackupCheck(BaseCheck):
    NAME = "backup"
    TITLE = "Бэкапы"
    DESCRIPTION = (
        "Свежесть резервных копий: когда был создан последний файл бэкапа, "
        "сколько их и какой общий объём."
    )

    async def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        path = executor.host_info.extra.backup_path or _default_backup_path(profile)

        present = await executor.run_check("backup_present", profile, backup_path=path)
        if "YES" not in present.stdout:
            return self._error(host, f"каталог бэкапов не найден: {path}")

        # The newest *file inside* the directory. Using the directory's own
        # mtime (as the previous version did) reports "fresh" even when every
        # backup inside has been failing for weeks.
        newest_r = await executor.run_check("backup_newest", profile, backup_path=path)
        newest = self._parse_newest(newest_r.stdout)
        if newest is None:
            return self._error(host, f"в {path} нет ни одного файла бэкапа", {"path": path})

        mtime, filename = newest
        age_hours = (datetime.now(timezone.utc) - mtime).total_seconds() / 3600

        count_r = await executor.run_check("backup_count", profile, backup_path=path)
        size_r = await executor.run_check("backup_size", profile, backup_path=path)

        details = {
            "path": path,
            "newest_file": filename,
            "newest_at": mtime.isoformat(),
            "age_hours": round(age_hours, 1),
            "file_count": last_int(count_r.stdout),
            "total_size": human_bytes(last_int(size_r.stdout)),
        }

        if age_hours >= CRIT_HOURS:
            status = "error"
            summary = f"последний бэкап {round(age_hours / 24)} дн. назад"
        elif age_hours >= WARN_HOURS:
            status = "warning"
            summary = f"последний бэкап {round(age_hours)} ч. назад"
        else:
            status = "ok"
            summary = f"свежий бэкап, {round(age_hours)} ч. назад, всего {details['total_size']}"

        return self._result(host, status, summary, details)

    @staticmethod
    def _parse_newest(text: str):
        """`find -printf '%T@ %p\\n' | sort -rn | head -1` -> '1699999999.12 /path/f'."""
        line = (text or "").strip().splitlines()
        if not line:
            return None
        parts = line[0].split(None, 1)
        if len(parts) != 2:
            return None
        ts = to_float(parts[0])
        if ts is None:
            return None
        return datetime.fromtimestamp(ts, tz=timezone.utc), parts[1].strip()
