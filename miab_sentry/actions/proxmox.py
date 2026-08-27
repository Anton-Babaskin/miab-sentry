"""Start and stop Proxmox guests.

These commands existed in the previous draft's whitelist with no action class,
no confirmation flow, and no validation of the guest id.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from miab_sentry.actions.base import BaseAction
from miab_sentry.ssh.executor import SSHConnectionError

if TYPE_CHECKING:
    from miab_sentry.checks.base import CheckResult
    from miab_sentry.profiles.base import BaseProfile
    from miab_sentry.ssh.executor import SSHExecutor


class _GuestAction(BaseAction):
    COMMAND = ""
    PARAM = "vmid"
    VERB = ""

    async def execute(
        self, executor: "SSHExecutor", profile: "BaseProfile", **params
    ) -> "CheckResult":
        host = executor.host_alias
        guest_id = params.get(self.PARAM)
        if not profile.has_command(self.COMMAND):
            return self._result(host, "error", "профиль хоста не Proxmox")
        try:
            # The id is validated by the command spec's VMID ParamType before
            # it reaches a shell.
            r = await executor.run_action(self.COMMAND, profile, **{self.PARAM: guest_id})
        except SSHConnectionError as exc:
            return self._result(host, "error", f"{self.VERB} {guest_id} не удался: {exc}")
        return self._result(
            host, "ok" if r.ok else "error",
            f"{self.VERB} {guest_id} выполнен" if r.ok
            else f"{self.VERB} {guest_id} вернул код {r.exit_code}",
            {self.PARAM: guest_id, "exit_code": r.exit_code}, r.stdout + r.stderr,
        )


class ProxmoxVMStartAction(_GuestAction):
    NAME = "pve_vm_start"
    TITLE = "Запуск VM"
    COMMAND = "pve_vm_start"
    VERB = "запуск VM"


class ProxmoxVMStopAction(_GuestAction):
    NAME = "pve_vm_stop"
    TITLE = "Остановка VM"
    COMMAND = "pve_vm_stop"
    VERB = "остановка VM"


class ProxmoxCTStartAction(_GuestAction):
    NAME = "pve_ct_start"
    TITLE = "Запуск CT"
    COMMAND = "pve_ct_start"
    PARAM = "ctid"
    VERB = "запуск CT"


class ProxmoxCTStopAction(_GuestAction):
    NAME = "pve_ct_stop"
    TITLE = "Остановка CT"
    COMMAND = "pve_ct_stop"
    PARAM = "ctid"
    VERB = "остановка CT"
