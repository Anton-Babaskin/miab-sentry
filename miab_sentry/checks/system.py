"""CPU load, memory, disk, uptime, pending-reboot."""

from __future__ import annotations

from typing import TYPE_CHECKING

from miab_sentry.checks.base import BaseCheck, CheckResult
from miab_sentry.checks.parsing import human_bytes, to_float, to_int

if TYPE_CHECKING:
    from miab_sentry.profiles.base import BaseProfile
    from miab_sentry.ssh.executor import SSHExecutor

DISK_WARN_PCT = 85
DISK_CRIT_PCT = 93
# Load is judged per core; below this multiple of core count we say nothing.
LOAD_WARN_PER_CORE = 1.5
MEM_WARN_PCT = 90


class SystemCheck(BaseCheck):
    NAME = "system"
    TITLE = "Система"
    DESCRIPTION = (
        "Загрузка CPU, использование памяти и swap, заполнение дисков, "
        "аптайм и необходимость перезагрузки после обновления ядра."
    )

    async def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        details: dict = {}
        problems: list[str] = []
        status = "ok"
        raw_parts: list[str] = []

        load_r = await executor.run_check("load", profile)
        raw_parts.append(load_r.stdout)
        load = self._parse_load(load_r.stdout)
        if load is None:
            # /proc/loadavg is always present on Linux; failing to read it means
            # the connection or the host is in a state we should not call healthy.
            return self._unknown(host, "не удалось прочитать /proc/loadavg")
        cpu_r = await executor.run_check("cpu_count", profile)
        cores = to_int(cpu_r.stdout.strip()) or None
        if cores:
            load["cores"] = cores
            load["per_core"] = round(load["1min"] / cores, 2)
        details["load"] = load
        if cores and load["1min"] > cores * LOAD_WARN_PER_CORE:
            problems.append(f"нагрузка {load['1min']:.2f} на {cores} ядер")
            status = "warning"

        mem_r = await executor.run_check("memory", profile)
        raw_parts.append(mem_r.stdout)
        mem = self._parse_memory(mem_r.stdout)
        if mem:
            details["memory"] = mem
            if mem["used_pct"] >= MEM_WARN_PCT:
                problems.append(f"память занята на {mem['used_pct']}%")
                status = "warning"
        else:
            details["memory_error"] = "не разобран вывод free"

        disk_r = await executor.run_check("disk", profile)
        raw_parts.append(disk_r.stdout)
        disks = self._parse_disk(disk_r.stdout)
        if disks:
            details["disks"] = disks
            for d in disks:
                if d["used_pct"] >= DISK_CRIT_PCT:
                    problems.append(f"диск {d['mount']} заполнен на {d['used_pct']}%")
                    status = "error"
                elif d["used_pct"] >= DISK_WARN_PCT and status != "error":
                    problems.append(f"диск {d['mount']} заполнен на {d['used_pct']}%")
                    status = "warning"
        else:
            details["disk_error"] = "не разобран вывод df"

        up_r = await executor.run_check("uptime", profile)
        details["uptime"] = up_r.stdout.strip().splitlines()[0] if up_r.stdout.strip() else "?"

        reboot_r = await executor.run_check("reboot_required", profile)
        reboot_required = "REBOOT_REQUIRED" in reboot_r.stdout
        details["reboot_required"] = reboot_required
        if reboot_required:
            problems.append("требуется перезагрузка")
            if status == "ok":
                status = "warning"

        if problems:
            summary = "; ".join(problems)
        else:
            mem_txt = f", память {mem['used_pct']}%" if mem else ""
            summary = f"нагрузка {load['1min']:.2f}{mem_txt}, диски в норме"

        return self._result(host, status, summary, details, "\n".join(raw_parts))

    # ── parsers ─────────────────────────────────────────────────────────────

    @staticmethod
    def _parse_load(text: str) -> dict | None:
        """/proc/loadavg: '0.10 0.20 0.30 1/234 5678'."""
        parts = (text or "").split()
        if len(parts) < 3:
            return None
        try:
            one, five, fifteen = (float(parts[i]) for i in range(3))
        except ValueError:
            return None
        result = {"1min": one, "5min": five, "15min": fifteen}
        # The 4th field is running/total tasks - not core count. Cores are
        # inferred from nothing here, so leave it absent unless we know.
        return result

    @staticmethod
    def _parse_memory(text: str) -> dict | None:
        """`free -b` output; the Mem: row."""
        for line in (text or "").splitlines():
            if not line.lower().startswith("mem:"):
                continue
            cols = line.split()
            if len(cols) < 3:
                return None
            total = to_int(cols[1])
            used = to_int(cols[2])
            available = to_int(cols[6]) if len(cols) > 6 else None
            if not total or used is None:
                return None
            # 'available' reflects reclaimable cache and is the number an
            # operator actually cares about; fall back to used when absent.
            really_used = total - available if available is not None else used
            return {
                "total": total,
                "used": really_used,
                "total_h": human_bytes(total),
                "used_h": human_bytes(really_used),
                "used_pct": round(really_used / total * 100),
            }
        return None

    @staticmethod
    def _parse_disk(text: str) -> list[dict]:
        """`df -PB1` output, POSIX format: one filesystem per line."""
        disks: list[dict] = []
        for line in (text or "").splitlines()[1:]:
            cols = line.split()
            if len(cols) < 6:
                continue
            size, used, mount = to_int(cols[1]), to_int(cols[2]), cols[5]
            if not size:
                continue
            pct = to_float(cols[4].rstrip("%"))
            disks.append(
                {
                    "mount": mount,
                    "size_h": human_bytes(size),
                    "used_h": human_bytes(used),
                    "used_pct": round(pct) if pct is not None else round(used / size * 100),
                }
            )
        return disks
