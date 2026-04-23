from __future__ import annotations

import re
from typing import TYPE_CHECKING

from .base import BaseCheck, CheckResult

if TYPE_CHECKING:
    from miab_sentry.ssh.executor import SSHExecutor
    from miab_sentry.profiles.base import BaseProfile


class SystemCheck(BaseCheck):
    NAME = "system"
    DESCRIPTION = "CPU load, memory, disk usage, uptime, reboot-required flag"

    def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        try:
            uptime_r = executor.run_check("uptime", profile)
            reboot_r = executor.run_check("reboot_required", profile)
            disk_r = executor.run_check("disk_usage", profile)
            mem_r = executor.run_check("memory_usage", profile)
            load_r = executor.run_check("cpu_load", profile)
        except Exception as e:
            return self._error_result(host, f"SSH error: {e}")

        load1 = self._parse_load(load_r.stdout)
        reboot_required = reboot_r.stdout.strip().lower() == "yes"
        disk_issues = self._parse_disk(disk_r.stdout)
        mem = self._parse_memory(mem_r.stdout)
        uptime_str = self._parse_uptime(uptime_r.stdout)

        status = "ok"
        problems = []

        if reboot_required:
            problems.append("требуется перезагрузка")
            status = "warning"

        for mount, pct in disk_issues:
            if pct >= 95:
                problems.append(f"диск {mount} заполнен на {pct}%")
                status = "error"
            elif pct >= 80:
                problems.append(f"диск {mount}: {pct}%")
                if status == "ok":
                    status = "warning"

        if load1 > 8.0:
            problems.append(f"критическая нагрузка CPU: {load1}")
            status = "error"
        elif load1 > 4.0:
            problems.append(f"высокая нагрузка CPU: {load1}")
            if status == "ok":
                status = "warning"

        summary = "; ".join(problems) if problems else "система в норме"

        return CheckResult(
            host=host,
            check_name=self.NAME,
            status=status,
            summary=summary,
            details={
                "uptime": uptime_str,
                "load_1m": load1,
                "reboot_required": reboot_required,
                "disk_issues": [{"mount": m, "pct": p} for m, p in disk_issues],
                "mem_total_mb": mem.get("total"),
                "mem_used_mb": mem.get("used"),
                "mem_free_mb": mem.get("free"),
            },
            raw=disk_r.stdout[:1500],
        )

    def _parse_load(self, text: str) -> float:
        parts = text.strip().split()
        try:
            return float(parts[0])
        except (IndexError, ValueError):
            return 0.0

    def _parse_uptime(self, text: str) -> str:
        m = re.search(r"up (.+?),\s+\d+ user", text)
        return m.group(1).strip() if m else text.strip()[:40]

    def _parse_disk(self, text: str) -> list[tuple[str, int]]:
        issues = []
        for line in text.strip().splitlines():
            parts = line.split()
            if len(parts) < 5:
                continue
            mount = parts[0]
            pct_str = parts[4].rstrip("%")
            try:
                pct = int(pct_str)
                if pct >= 80:
                    issues.append((mount, pct))
            except ValueError:
                continue
        return issues

    def _parse_memory(self, text: str) -> dict:
        for line in text.splitlines():
            if line.startswith("Mem:"):
                parts = line.split()
                try:
                    return {
                        "total": int(parts[1]),
                        "used": int(parts[2]),
                        "free": int(parts[3]),
                    }
                except (IndexError, ValueError):
                    pass
        return {}
