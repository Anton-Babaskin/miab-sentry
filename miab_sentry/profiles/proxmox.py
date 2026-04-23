from .generic import GenericLinuxProfile


class ProxmoxProfile(GenericLinuxProfile):
    """
    Proxmox VE profile.
    Uses pvesh / qm / pct CLI tools available on Proxmox nodes.
    """

    COMMANDS = {
        **GenericLinuxProfile.COMMANDS,

        # Node
        "pve_node_status": "pvesh get /nodes/$(hostname)/status --output-format json 2>&1 | head -50",
        "pve_version": "pveversion 2>&1",
        "pve_cluster_status": "pvecm status 2>&1 || echo 'standalone node'",

        # VMs
        "pve_vm_list": "qm list 2>&1",
        "pve_vm_status": "qm status $vmid 2>&1",

        # Containers
        "pve_ct_list": "pct list 2>&1",
        "pve_ct_status": "pct status $ctid 2>&1",

        # Storage
        "pve_storage_status": "pvesm status 2>&1",
        "pve_storage_detail": "pvesm list $storage 2>&1 | head -30",

        # Backup/tasks
        "pve_tasks": "pvesh get /nodes/$(hostname)/tasks --limit 10 --output-format json 2>&1 | head -60",
        "pve_backup_jobs": "cat /etc/vzdump.conf 2>/dev/null | head -30",

        # Recent errors
        "pve_errors": "journalctl -p err --since '24 hours ago' --no-pager 2>/dev/null | tail -30",

        # Actions
        "pve_vm_start": "qm start $vmid 2>&1",
        "pve_vm_stop": "qm stop $vmid 2>&1",
        "pve_ct_start": "pct start $ctid 2>&1",
        "pve_ct_stop": "pct stop $ctid 2>&1",
    }

    MAIL_SERVICES: list[str] = []

    ALLOWED_RESTART_SERVICES = GenericLinuxProfile.ALLOWED_RESTART_SERVICES | {
        "pve-cluster",
        "pvedaemon",
        "pvestatd",
        "corosync",
    }
