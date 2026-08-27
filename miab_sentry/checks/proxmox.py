"""Proxmox VE node, guest and storage checks."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from miab_sentry.checks.base import BaseCheck, CheckResult
from miab_sentry.checks.parsing import human_bytes, to_float, to_int

if TYPE_CHECKING:
    from miab_sentry.profiles.base import BaseProfile
    from miab_sentry.ssh.executor import SSHExecutor

STORAGE_WARN_PCT = 85
STORAGE_CRIT_PCT = 93


class ProxmoxNodeCheck(BaseCheck):
    NAME = "pve_node"
    TITLE = "Узел Proxmox"
    DESCRIPTION = "Состояние узла Proxmox: версия, аптайм, загрузка CPU и памяти."

    async def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        r = await executor.run_check("pve_node_status", profile)
        # The command already asks for JSON; the previous version ignored that
        # and dumped the first 600 characters of stdout into details.
        data = self._parse_json(r.stdout)
        if data is None:
            return self._unknown(host, "pvesh не вернул корректный JSON", {"exit_code": r.exit_code})

        ver_r = await executor.run_check("pve_version", profile)
        cpu = to_float(data.get("cpu")) or 0.0
        mem = data.get("memory") or {}
        mem_total, mem_used = to_int(mem.get("total")), to_int(mem.get("used"))
        mem_pct = round(mem_used / mem_total * 100) if mem_total and mem_used else None

        details = {
            "version": ver_r.stdout.strip().splitlines()[0] if ver_r.stdout.strip() else "?",
            "cpu_pct": round(cpu * 100, 1),
            "memory_used": human_bytes(mem_used),
            "memory_total": human_bytes(mem_total),
            "memory_pct": mem_pct,
            "uptime_hours": round((to_int(data.get("uptime")) or 0) / 3600),
        }

        problems = []
        status = "ok"
        if mem_pct is not None and mem_pct >= 90:
            problems.append(f"память узла занята на {mem_pct}%")
            status = "warning"
        if cpu >= 0.9:
            problems.append(f"CPU узла загружен на {round(cpu * 100)}%")
            status = "warning"

        summary = "; ".join(problems) if problems else (
            f"узел в норме, CPU {details['cpu_pct']}%, память {mem_pct}%"
        )
        return self._result(host, status, summary, details)

    @staticmethod
    def _parse_json(text: str):
        try:
            data = json.loads((text or "").strip())
        except (ValueError, TypeError):
            return None
        return data if isinstance(data, dict) else None


class ProxmoxGuestsCheck(BaseCheck):
    NAME = "pve_guests"
    TITLE = "Гости Proxmox"
    DESCRIPTION = "Виртуальные машины (qm) и контейнеры (pct): какие запущены, какие остановлены."

    async def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        vm_r = await executor.run_check("pve_vm_list", profile)
        ct_r = await executor.run_check("pve_ct_list", profile)

        vms = self._parse_qm(vm_r.stdout)
        cts = self._parse_pct(ct_r.stdout)
        if not vms and not ct_r.stdout.strip():
            return self._unknown(host, "не удалось получить список гостей")

        stopped = [g for g in vms + cts if g["status"] not in ("running",)]
        details = {
            "vm_count": len(vms),
            "ct_count": len(cts),
            "stopped": [{"id": g["id"], "name": g["name"], "type": g["type"]} for g in stopped],
            "running": len(vms) + len(cts) - len(stopped),
        }

        if stopped:
            status = "warning"
            names = ", ".join(f"{g['name']}({g['id']})" for g in stopped[:5])
            summary = f"остановлено {len(stopped)} из {len(vms) + len(cts)}: {names}"
        else:
            status = "ok"
            summary = f"все {len(vms) + len(cts)} гостей запущены ({len(vms)} VM, {len(cts)} CT)"
        return self._result(host, status, summary, details)

    @staticmethod
    def _parse_qm(text: str) -> list[dict]:
        """`qm list`: VMID NAME STATUS MEM(MB) BOOTDISK(GB) PID."""
        out = []
        for line in (text or "").splitlines()[1:]:
            cols = line.split()
            if len(cols) < 3 or to_int(cols[0]) is None:
                continue
            out.append({"id": cols[0], "name": cols[1], "status": cols[2], "type": "VM"})
        return out

    @staticmethod
    def _parse_pct(text: str) -> list[dict]:
        """`pct list`: VMID Status Lock Name.

        Note the column order differs from `qm list` - status comes second and
        name last. The previous implementation ran both through the qm parser,
        so container names were read out of the status column.
        """
        out = []
        for line in (text or "").splitlines()[1:]:
            cols = line.split()
            if len(cols) < 2 or to_int(cols[0]) is None:
                continue
            name = cols[-1] if len(cols) >= 3 else ""
            out.append({"id": cols[0], "name": name, "status": cols[1], "type": "CT"})
        return out


class ProxmoxStorageCheck(BaseCheck):
    NAME = "pve_storage"
    TITLE = "Хранилища Proxmox"
    DESCRIPTION = "Заполнение хранилищ Proxmox и их доступность."

    async def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        r = await executor.run_check("pve_storage", profile)
        stores = self._parse(r.stdout)
        if not stores:
            return self._unknown(host, "не удалось разобрать вывод pvesm status")

        details = {"storages": stores, "count": len(stores)}
        worst = max(stores, key=lambda s: s["used_pct"])
        inactive = [s["name"] for s in stores if not s["active"]]

        if inactive:
            status = "error"
            summary = f"неактивные хранилища: {', '.join(inactive)}"
        elif worst["used_pct"] >= STORAGE_CRIT_PCT:
            status = "error"
            summary = f"хранилище {worst['name']} заполнено на {worst['used_pct']}%"
        elif worst["used_pct"] >= STORAGE_WARN_PCT:
            status = "warning"
            summary = f"хранилище {worst['name']} заполнено на {worst['used_pct']}%"
        else:
            status = "ok"
            summary = f"{len(stores)} хранилищ, максимум заполнения {worst['used_pct']}%"
        return self._result(host, status, summary, details, r.stdout)

    @staticmethod
    def _parse(text: str) -> list[dict]:
        """`pvesm status`: Name Type Status Total Used Available %.

        The percentage column carries a '%' suffix; calling int() on '12.34%'
        raised ValueError and silently dropped every row in the old parser.
        """
        stores = []
        for line in (text or "").splitlines()[1:]:
            cols = line.split()
            if len(cols) < 7:
                continue
            pct = to_float(cols[6])
            if pct is None:
                continue
            stores.append(
                {
                    "name": cols[0],
                    "type": cols[1],
                    "active": cols[2].lower() == "active",
                    "total": human_bytes(to_int(cols[3])),
                    "used": human_bytes(to_int(cols[4])),
                    "used_pct": round(pct),
                }
            )
        return stores
