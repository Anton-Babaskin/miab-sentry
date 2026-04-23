from __future__ import annotations

import re
from typing import TYPE_CHECKING

from .base import BaseCheck, CheckResult

if TYPE_CHECKING:
    from miab_sentry.ssh.executor import SSHExecutor
    from miab_sentry.profiles.base import BaseProfile


class Fail2banCheck(BaseCheck):
    NAME = "fail2ban"
    DESCRIPTION = "Fail2ban status: active jails, banned IPs count per jail"

    def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        try:
            status_r = executor.run_check("fail2ban_status", profile)
        except Exception as e:
            return self._error_result(host, f"SSH error: {e}")

        if status_r.exit_code != 0 or "Connection refused" in status_r.stdout:
            return CheckResult(
                host=host,
                check_name=self.NAME,
                status="error",
                summary="fail2ban не запущен или недоступен",
                details={"running": False},
            )

        jails = self._parse_jails(status_r.stdout)
        jail_details: dict[str, dict] = {}

        for jail in jails[:8]:
            try:
                jail_r = executor.run_check("fail2ban_jail", profile, jail=jail)
                jail_details[jail] = self._parse_jail_detail(jail_r.stdout)
            except Exception:
                jail_details[jail] = {"banned": "?"}

        total_banned = sum(
            d.get("currently_banned", 0)
            for d in jail_details.values()
            if isinstance(d.get("currently_banned"), int)
        )

        return CheckResult(
            host=host,
            check_name=self.NAME,
            status="ok",
            summary=f"fail2ban активен, {len(jails)} jail(s), забанено {total_banned} IP",
            details={
                "running": True,
                "jails": jails,
                "jail_details": jail_details,
                "total_banned": total_banned,
            },
        )

    def _parse_jails(self, text: str) -> list[str]:
        m = re.search(r"Jail list:\s+(.+)", text)
        if not m:
            return []
        return [j.strip() for j in m.group(1).split(",") if j.strip()]

    def _parse_jail_detail(self, text: str) -> dict:
        result = {}
        for line in text.splitlines():
            if "Currently banned:" in line:
                try:
                    result["currently_banned"] = int(line.split(":")[-1].strip())
                except ValueError:
                    pass
            elif "Total banned:" in line:
                try:
                    result["total_banned"] = int(line.split(":")[-1].strip())
                except ValueError:
                    pass
        return result
