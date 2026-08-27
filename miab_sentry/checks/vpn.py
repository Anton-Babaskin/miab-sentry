"""WireGuard / OpenVPN gateway checks."""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from miab_sentry.checks.base import BaseCheck, CheckResult
from miab_sentry.checks.parsing import human_bytes, last_int, to_int

if TYPE_CHECKING:
    from miab_sentry.profiles.base import BaseProfile
    from miab_sentry.ssh.executor import SSHExecutor

# A peer that has not handshaken in this long is effectively disconnected.
STALE_HANDSHAKE_SECONDS = 300
_HANDSHAKE_RE = re.compile(r"latest handshake:\s*(.+)")


class VPNStatusCheck(BaseCheck):
    NAME = "vpn_status"
    TITLE = "VPN"
    DESCRIPTION = (
        "Состояние WireGuard-интерфейса: поднят ли он и сколько пиров подключено."
    )

    async def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        iface = executor.host_info.extra.vpn_interface

        state_r = await executor.run_check("iface_state", profile, iface=iface)
        if state_r.exit_code != 0 or not state_r.stdout.strip():
            return self._error(host, f"интерфейс {iface} не найден")
        up = "state UP" in state_r.stdout or "UP," in state_r.stdout

        # `wg show <iface> peers` prints exactly one public key per line, so
        # counting lines is exact. The previous version grepped `wg show` for
        # 'peer|endpoint', which matched two lines per peer and doubled the count.
        peers_r = await executor.run_check("wg_peer_count", profile, iface=iface)
        peers = last_int(peers_r.stdout)

        show_r = await executor.run_check("wg_show", profile, iface=iface)
        stale = self._count_stale_handshakes(show_r.stdout)

        details = {
            "interface": iface,
            "link_up": up,
            "peers": peers,
            "stale_peers": stale,
        }

        if not up:
            status, summary = "error", f"интерфейс {iface} не поднят"
        elif peers is None:
            status, summary = "unknown", f"{iface} поднят, но список пиров не прочитан"
        elif peers == 0:
            status, summary = "warning", f"{iface} поднят, но пиров нет"
        elif stale and stale == peers:
            status, summary = "warning", f"{peers} пиров, но ни один не активен"
        else:
            active = peers - (stale or 0)
            status, summary = "ok", f"{iface} поднят, активных пиров {active} из {peers}"

        return self._result(host, status, summary, details, show_r.stdout)

    @staticmethod
    def _count_stale_handshakes(text: str) -> int:
        """Peers whose last handshake is older than the staleness window."""
        stale = 0
        for m in _HANDSHAKE_RE.finditer(text or ""):
            phrase = m.group(1).strip().lower()
            seconds = 0
            for value, unit in re.findall(r"(\d+)\s*(day|hour|minute|second)", phrase):
                mult = {"day": 86400, "hour": 3600, "minute": 60, "second": 1}[unit]
                seconds += int(value) * mult
            if seconds > STALE_HANDSHAKE_SECONDS:
                stale += 1
        return stale


class VPNTrafficCheck(BaseCheck):
    NAME = "vpn_traffic"
    TITLE = "Трафик VPN"
    DESCRIPTION = "Объём переданного и принятого трафика по каждому пиру WireGuard."

    async def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        iface = executor.host_info.extra.vpn_interface

        r = await executor.run_check("wg_transfer", profile, iface=iface)
        if r.exit_code != 0:
            return self._error(host, f"не удалось получить статистику {iface}")

        peers = self._parse_transfer(r.stdout)
        if not peers:
            # Previously this check hardcoded status='ok' and echoed raw text,
            # so it could never report a problem.
            return self._unknown(host, f"на {iface} нет данных о трафике", {"interface": iface})

        total_rx = sum(p["rx"] for p in peers)
        total_tx = sum(p["tx"] for p in peers)
        silent = [p for p in peers if p["rx"] == 0 and p["tx"] == 0]

        details = {
            "interface": iface,
            "peer_count": len(peers),
            "total_rx": human_bytes(total_rx),
            "total_tx": human_bytes(total_tx),
            "silent_peers": len(silent),
            "top_peers": [
                {"peer": p["peer"][:16] + "…", "rx": human_bytes(p["rx"]), "tx": human_bytes(p["tx"])}
                for p in sorted(peers, key=lambda x: x["rx"] + x["tx"], reverse=True)[:5]
            ],
        }

        if silent and len(silent) == len(peers):
            status = "warning"
            summary = f"{len(peers)} пиров, трафика нет ни у одного"
        else:
            status = "ok"
            summary = (
                f"{len(peers)} пиров, принято {human_bytes(total_rx)}, "
                f"отправлено {human_bytes(total_tx)}"
            )
        return self._result(host, status, summary, details, r.stdout)

    @staticmethod
    def _parse_transfer(text: str) -> list[dict]:
        """`wg show <if> transfer`: '<pubkey>\\t<rx bytes>\\t<tx bytes>'."""
        peers = []
        for line in (text or "").splitlines():
            cols = line.split()
            if len(cols) < 3:
                continue
            rx, tx = to_int(cols[1]), to_int(cols[2])
            if rx is None or tx is None:
                continue
            peers.append({"peer": cols[0], "rx": rx, "tx": tx})
        return peers
