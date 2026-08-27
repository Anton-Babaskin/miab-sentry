"""Pending APT updates, with security updates called out separately."""

from __future__ import annotations

from typing import TYPE_CHECKING

from miab_sentry.checks.base import BaseCheck, CheckResult

if TYPE_CHECKING:
    from miab_sentry.profiles.base import BaseProfile
    from miab_sentry.ssh.executor import SSHExecutor

# Enough pending updates to be worth an operator's attention even when none
# are security fixes.
MANY_UPDATES = 40


class UpdatesCheck(BaseCheck):
    NAME = "updates"
    TITLE = "Обновления"
    DESCRIPTION = (
        "Количество доступных обновлений пакетов и сколько из них "
        "относятся к безопасности; требуется ли перезагрузка."
    )

    async def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias

        all_r = await executor.run_check("updates_list", profile)
        # `grep` exits 1 when nothing matched, which here legitimately means
        # "no updates" - so an empty result with exit 1 is success, not failure.
        if all_r.exit_code not in (0, 1):
            return self._unknown(
                host,
                "не удалось получить список обновлений (apt недоступен?)",
                {"exit_code": all_r.exit_code},
            )

        packages = self._parse_packages(all_r.stdout)
        sec_r = await executor.run_check("security_updates", profile)
        security = self._parse_packages(sec_r.stdout)

        reboot_r = await executor.run_check("reboot_required", profile)
        reboot_required = "REBOOT_REQUIRED" in reboot_r.stdout

        details = {
            "total": len(packages),
            "security": len(security),
            "security_packages": security[:15],
            "packages": packages[:25],
            "reboot_required": reboot_required,
        }

        if security:
            status = "warning"
            summary = f"{len(security)} обновлений безопасности из {len(packages)}"
        elif len(packages) >= MANY_UPDATES:
            status = "warning"
            summary = f"{len(packages)} обновлений накопилось"
        elif packages:
            status = "ok"
            summary = f"{len(packages)} обновлений, среди них нет security"
        else:
            status = "ok"
            summary = "система обновлена"

        if reboot_required:
            summary += "; требуется перезагрузка"
            if status == "ok":
                status = "warning"

        return self._result(host, status, summary, details, all_r.stdout)

    @staticmethod
    def _parse_packages(text: str) -> list[str]:
        """Lines look like: 'Inst libfoo [1.0] (1.1 Origin:Suite [amd64])'."""
        names = []
        for line in (text or "").splitlines():
            line = line.strip()
            if not line.startswith("Inst "):
                continue
            parts = line.split()
            if len(parts) >= 2:
                names.append(parts[1])
        return names
