"""systemd unit health for the services a profile cares about."""

from __future__ import annotations

from typing import TYPE_CHECKING

from miab_sentry.checks.base import BaseCheck, CheckResult
from miab_sentry.ssh.executor import SSHConnectionError

if TYPE_CHECKING:
    from miab_sentry.profiles.base import BaseProfile
    from miab_sentry.ssh.executor import SSHExecutor


def _units_for(profile: "BaseProfile") -> list[str]:
    """The unit list a profile wants watched.

    Profiles that are not mail servers expose their own list, so a VPN gateway
    is never reported as '0 of 0 mail services healthy'.
    """
    for attr in ("MAIL_SERVICES", "VPN_SERVICES", "PVE_SERVICES"):
        units = getattr(profile, attr, None)
        if units:
            return list(units)
    return []


class ServicesCheck(BaseCheck):
    NAME = "services"
    TITLE = "Сервисы"
    DESCRIPTION = (
        "Состояние ключевых systemd-юнитов профиля: активны ли они, "
        "сколько раз перезапускались."
    )

    async def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        units = _units_for(profile)
        if not units:
            return self._unknown(host, "для этого профиля не задан список сервисов")

        states: dict[str, str] = {}
        restarts: dict[str, int] = {}
        for unit in units:
            try:
                r = await executor.run_check("service_status", profile, service=unit)
            except SSHConnectionError as exc:
                states[unit] = f"ошибка опроса: {exc}"
                continue
            # `systemctl is-active` prints exactly one word: active, inactive,
            # failed, activating, unknown. It never prints 'running' - the old
            # comparison against ('active','running') was checking for a value
            # systemd does not emit.
            states[unit] = (r.stdout.strip().splitlines() or ["unknown"])[0]

        inactive = [u for u, s in states.items() if s != "active"]

        # Pull restart counts only for units that are up, to spot flapping.
        for unit in [u for u, s in states.items() if s == "active"]:
            try:
                info = await executor.run_check("service_info", profile, service=unit)
            except SSHConnectionError:
                continue
            for line in info.stdout.splitlines():
                if line.startswith("NRestarts="):
                    try:
                        n = int(line.split("=", 1)[1])
                    except ValueError:
                        continue
                    if n:
                        restarts[unit] = n

        details = {
            "states": states,
            "inactive": inactive,
            "restarts": restarts,
            "total": len(units),
            "active": len(units) - len(inactive),
        }

        if inactive:
            status = "error"
            summary = f"не активны: {', '.join(inactive)}"
        elif restarts:
            status = "warning"
            worst = max(restarts.items(), key=lambda kv: kv[1])
            summary = f"все {len(units)} активны, но {worst[0]} перезапускался {worst[1]} раз"
        else:
            status = "ok"
            summary = f"все {len(units)} сервисов активны"

        return self._result(host, status, summary, details)
