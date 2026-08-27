"""Restart a whitelisted systemd service."""

from __future__ import annotations

from typing import TYPE_CHECKING

from miab_sentry.actions.base import BaseAction
from miab_sentry.ssh.executor import SSHConnectionError

if TYPE_CHECKING:
    from miab_sentry.checks.base import CheckResult
    from miab_sentry.profiles.base import BaseProfile
    from miab_sentry.ssh.executor import SSHExecutor


class RestartServiceAction(BaseAction):
    NAME = "restart_service"
    TITLE = "Перезапуск сервиса"

    async def execute(
        self, executor: "SSHExecutor", profile: "BaseProfile", **params
    ) -> "CheckResult":
        host = executor.host_alias
        service = params.get("service")

        # Re-check the allowlist here rather than trusting the pending record:
        # defence in depth if a caller ever reaches this without the UI gate.
        if not service or not profile.can_restart(service):
            return self._result(
                host,
                "error",
                f"сервис {service!r} не разрешён к перезапуску",
                {"service": service, "allowed": sorted(profile.ALLOWED_RESTART_SERVICES)},
            )

        try:
            r = await executor.run_action("restart_service", profile, service=service)
        except SSHConnectionError as exc:
            return self._result(host, "error", f"не удалось перезапустить {service}: {exc}")

        if r.ok:
            status_r = await executor.run_check("service_status", profile, service=service)
            state = (status_r.stdout.strip().splitlines() or ["unknown"])[0]
            if state == "active":
                return self._result(
                    host, "ok", f"сервис {service} перезапущен и активен",
                    {"service": service, "state": state},
                )
            return self._result(
                host, "warning",
                f"команда прошла, но {service} в состоянии {state}",
                {"service": service, "state": state}, r.stdout,
            )
        return self._result(
            host, "error", f"перезапуск {service} завершился с кодом {r.exit_code}",
            {"service": service, "exit_code": r.exit_code}, r.stdout + r.stderr,
        )
