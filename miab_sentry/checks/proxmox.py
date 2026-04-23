from __future__ import annotations

from typing import TYPE_CHECKING

from .base import BaseCheck, CheckResult

if TYPE_CHECKING:
    from miab_sentry.ssh.executor import SSHExecutor
    from miab_sentry.profiles.base import BaseProfile


class ProxmoxNodeCheck(BaseCheck):
    NAME = "proxmox_node"
    DESCRIPTION = "Proxmox node health: CPU, memory, storage"

    def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        try:
            r = executor.run_check("pve_node_status", profile)
        except Exception as e:
            return self._error_result(host, f"SSH error: {e}")

        return CheckResult(
            host=host,
            check_name=self.NAME,
            status="ok" if r.ok else "warning",
            summary="статус Proxmox узла",
            details={"output": r.stdout[:600]},
            raw=r.stdout[:1000],
        )


class ProxmoxVMsCheck(BaseCheck):
    NAME = "proxmox_vms"
    DESCRIPTION = "Proxmox VM and CT list with running status"

    def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        try:
            vm_r = executor.run_check("pve_vm_list", profile)
            ct_r = executor.run_check("pve_ct_list", profile)
        except Exception as e:
            return self._error_result(host, f"SSH error: {e}")

        vms = self._parse_list(vm_r.stdout)
        cts = self._parse_list(ct_r.stdout)
        stopped = [v for v in vms + cts if v.get("status") == "stopped"]

        status = "warning" if stopped else "ok"
        summary = (
            f"VMs: {len(vms)}, CTs: {len(cts)}"
            + (f", остановлено: {len(stopped)}" if stopped else "")
        )

        return CheckResult(
            host=host,
            check_name=self.NAME,
            status=status,
            summary=summary,
            details={"vms": vms, "cts": cts, "stopped": stopped},
        )

    def _parse_list(self, text: str) -> list[dict]:
        results = []
        for line in text.strip().splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 3:
                results.append({"id": parts[0], "name": parts[1], "status": parts[2]})
        return results


class ProxmoxStorageCheck(BaseCheck):
    NAME = "proxmox_storage"
    DESCRIPTION = "Proxmox storage usage per datastore"

    def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        try:
            r = executor.run_check("pve_storage_status", profile)
        except Exception as e:
            return self._error_result(host, f"SSH error: {e}")

        stores = self._parse_storage(r.stdout)
        critical = [s for s in stores if s.get("pct", 0) >= 90]

        status = "error" if critical else ("warning" if any(s.get("pct", 0) >= 80 for s in stores) else "ok")
        summary = (
            f"хранилища заполнены критически: {', '.join(s['name'] for s in critical)}"
            if critical
            else f"хранилищ: {len(stores)}, все в норме"
        )

        return CheckResult(
            host=host,
            check_name=self.NAME,
            status=status,
            summary=summary,
            details={"stores": stores},
        )

    def _parse_storage(self, text: str) -> list[dict]:
        results = []
        for line in text.strip().splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 4:
                pct_str = parts[-1].rstrip("%")
                try:
                    results.append({"name": parts[0], "pct": int(pct_str)})
                except ValueError:
                    pass
        return results
