"""Proxmox VE node profile.

Set ``profile: proxmox`` in inventory. VM/CT lifecycle commands are marked
mutating, so they are reachable only through the confirmation flow -- the
previous draft exposed them with no confirmation and no id validation.
"""

from __future__ import annotations

from miab_sentry.profiles.base import CommandSpec
from miab_sentry.profiles.generic import GenericLinuxProfile
from miab_sentry.ssh.params import STORAGE, VMID

S = CommandSpec

_BASE = GenericLinuxProfile.COMMANDS


class ProxmoxProfile(GenericLinuxProfile):
    COMMANDS = {
        **{
            k: _BASE[k]
            for k in (
                "uptime", "load", "memory", "disk", "reboot_required", "kernel",
                "cpu_count",
                "updates_list", "security_updates",
                "service_status", "service_info",
                "fail2ban_status", "fail2ban_jail",
                "restart_service", "install_updates", "reboot_host",
            )
        },
        "pve_version": S("pveversion 2>&1"),
        "pve_node_status": S("pvesh get /nodes/localhost/status --output-format json 2>&1"),
        "pve_vm_list": S("qm list 2>&1"),
        "pve_ct_list": S("pct list 2>&1"),
        "pve_storage": S("pvesm status 2>&1"),
        "pve_cluster": S("pvecm status 2>&1"),
        "pve_tasks": S("pvesh get /nodes/localhost/tasks --limit 15 --output-format json 2>&1"),
        # ── mutating: confirmation required ─────────────────────────────────
        "pve_vm_start": S("qm start -- $vmid 2>&1", {"vmid": VMID}, mutating=True, timeout=180),
        "pve_vm_stop": S("qm shutdown -- $vmid 2>&1", {"vmid": VMID}, mutating=True, timeout=300),
        "pve_ct_start": S("pct start -- $ctid 2>&1", {"ctid": VMID}, mutating=True, timeout=180),
        "pve_ct_stop": S("pct shutdown -- $ctid 2>&1", {"ctid": VMID}, mutating=True, timeout=300),
        "pve_storage_detail": S(
            "pvesm list -- $storage 2>&1 | head -n 30", {"storage": STORAGE}
        ),
    }

    MAIL_SERVICES: list[str] = []
    PVE_SERVICES = ["pveproxy", "pvedaemon", "pvestatd", "pve-cluster"]

    ALLOWED_RESTART_SERVICES = {
        "pveproxy",
        "pvedaemon",
        "pvestatd",
        "pve-cluster",
        "pve-firewall",
        "fail2ban",
        "ssh",
        "sshd",
    }

    SUPPORTED_CHECKS = {
        "system",
        "updates",
        "services",
        "fail2ban",
        "pve_node",
        "pve_guests",
        "pve_storage",
    }
