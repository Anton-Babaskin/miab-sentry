from __future__ import annotations

from typing import TYPE_CHECKING

from .base import BaseCheck, CheckResult

if TYPE_CHECKING:
    from miab_sentry.ssh.executor import SSHExecutor
    from miab_sentry.profiles.base import BaseProfile


class VPNStatusCheck(BaseCheck):
    NAME = "vpn_status"
    DESCRIPTION = "VPN service status and active peers/clients"

    def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        try:
            svc_r = executor.run_check("vpn_service_status", profile)
            peers_r = executor.run_check("vpn_peers", profile)
        except Exception as e:
            return self._error_result(host, f"SSH error: {e}")

        running = svc_r.exit_code == 0 and "active" in svc_r.stdout.lower()
        peer_count = self._count_peers(peers_r.stdout)

        status = "ok" if running else "error"
        summary = (
            f"VPN активен, пиров: {peer_count}"
            if running
            else "VPN сервис не запущен"
        )

        return CheckResult(
            host=host,
            check_name=self.NAME,
            status=status,
            summary=summary,
            details={
                "running": running,
                "peer_count": peer_count,
                "service_output": svc_r.stdout[:300],
            },
            raw=peers_r.stdout[:1000],
        )

    def _count_peers(self, text: str) -> int:
        return sum(1 for line in text.splitlines() if "peer" in line.lower() or "endpoint" in line.lower())


class VPNTrafficCheck(BaseCheck):
    NAME = "vpn_traffic"
    DESCRIPTION = "VPN interface traffic stats and handshake recency"

    def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        try:
            r = executor.run_check("vpn_traffic", profile)
        except Exception as e:
            return self._error_result(host, f"SSH error: {e}")

        return CheckResult(
            host=host,
            check_name=self.NAME,
            status="ok",
            summary="статистика VPN трафика",
            details={"raw_stats": r.stdout[:500]},
            raw=r.stdout[:1000],
        )
