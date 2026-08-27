"""fail2ban jail status and ban counts."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from miab_sentry.checks.base import BaseCheck, CheckResult
from miab_sentry.checks.parsing import first_int
from miab_sentry.ssh.params import IDENT, ParamValidationError

if TYPE_CHECKING:
    from miab_sentry.profiles.base import BaseProfile
    from miab_sentry.ssh.executor import SSHExecutor

MAX_JAILS = 12
BAN_SPIKE = 50


class Fail2banCheck(BaseCheck):
    NAME = "fail2ban"
    TITLE = "fail2ban"
    DESCRIPTION = (
        "Работает ли fail2ban, какие jail активны и сколько адресов "
        "забанено — признак брутфорса."
    )

    async def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        status_r = await executor.run_check("fail2ban_status", profile)
        if status_r.exit_code != 0 or "Jail list" not in status_r.stdout:
            return self._error(
                host, "fail2ban не запущен или недоступен"
            )

        jails = self._parse_jails(status_r.stdout)
        details_by_jail: dict[str, dict] = {}
        skipped: list[str] = []

        for jail in jails[:MAX_JAILS]:
            # Jail names come from remote output. Validate before they are used
            # to build another command; a name that is not a plain identifier is
            # reported, not executed.
            try:
                IDENT.validate(jail)
            except ParamValidationError:
                skipped.append(jail[:40])
                continue
            r = await executor.run_check("fail2ban_jail", profile, jail=jail)
            details_by_jail[jail] = self._parse_jail(r.stdout)

        banned_now = {
            j: d["currently_banned"]
            for j, d in details_by_jail.items()
            if d.get("currently_banned") is not None
        }
        total_banned = sum(banned_now.values())
        unknown_jails = [j for j, d in details_by_jail.items() if d.get("currently_banned") is None]

        details = {
            "jails": jails,
            "jail_count": len(jails),
            "banned_by_jail": banned_now,
            "total_banned": total_banned,
            "unparsed_jails": unknown_jails,
            "rejected_jail_names": skipped,
        }

        if skipped:
            status = "warning"
            summary = f"{len(skipped)} jail с недопустимыми именами пропущены"
        elif not jails:
            # fail2ban running with no jails protects nothing; that is not "ok".
            status = "warning"
            summary = "fail2ban работает, но ни один jail не активен"
        elif total_banned >= BAN_SPIKE:
            status = "warning"
            top = max(banned_now.items(), key=lambda kv: kv[1])
            summary = f"забанено {total_banned} адресов, больше всего в {top[0]} ({top[1]})"
        else:
            status = "ok"
            summary = f"{len(jails)} jail активно, забанено {total_banned} адресов"

        return self._result(host, status, summary, details, status_r.stdout)

    @staticmethod
    def _parse_jails(text: str) -> list[str]:
        m = re.search(r"Jail list:\s*(.*)", text or "")
        if not m:
            return []
        return [j.strip() for j in m.group(1).split(",") if j.strip()]

    @staticmethod
    def _parse_jail(text: str) -> dict:
        out: dict = {}
        for line in (text or "").splitlines():
            low = line.lower()
            if "currently banned" in low:
                out["currently_banned"] = first_int(line.split(":")[-1])
            elif "total banned" in low:
                out["total_banned"] = first_int(line.split(":")[-1])
            elif "currently failed" in low:
                out["currently_failed"] = first_int(line.split(":")[-1])
        return out
