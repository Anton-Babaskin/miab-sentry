"""WireGuard / OpenVPN gateway profile.

Set ``profile: vpn`` in inventory. Mail checks are deliberately absent from
SUPPORTED_CHECKS -- asking a VPN gateway about its mail queue is meaningless,
and the registry uses that set to decide which commands to offer.
"""

from __future__ import annotations

from miab_sentry.profiles.base import CommandSpec
from miab_sentry.profiles.generic import GenericLinuxProfile
from miab_sentry.ssh.params import COUNT, IDENT, IFACE

S = CommandSpec

_BASE = GenericLinuxProfile.COMMANDS


class VPNProfile(GenericLinuxProfile):
    COMMANDS = {
        # Only the system-level commands carry over; mail commands are dropped
        # so they cannot be invoked against a host that has no mail stack.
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
        # `wg show` prints one 'peer:' line per peer. The previous
        # implementation counted lines matching peer OR endpoint, which
        # double-counted every connected peer.
        "wg_show": S("wg show -- $iface 2>&1", {"iface": IFACE}),
        "wg_peer_count": S(
            "wg show -- $iface peers 2>/dev/null | grep -c .", {"iface": IFACE}
        ),
        "wg_transfer": S("wg show -- $iface transfer 2>&1", {"iface": IFACE}),
        "wg_interfaces": S("wg show interfaces 2>&1"),
        "iface_state": S(
            "ip -o link show dev $iface 2>&1 | head -n 1", {"iface": IFACE}
        ),
        "openvpn_clients": S(
            "cat /var/log/openvpn/openvpn-status.log 2>/dev/null | head -n $limit",
            {"limit": COUNT},
        ),
        "vpn_errors": S(
            "journalctl -u wg-quick@$iface -u openvpn --since '24 hours ago' "
            "-p err --no-pager 2>/dev/null | tail -n $limit",
            {"iface": IFACE, "limit": COUNT},
        ),
        "firewall_status": S("nft list ruleset 2>/dev/null | head -n 40"),
    }

    VPN_SERVICES = ["wg-quick@wg0", "openvpn"]
    MAIL_SERVICES: list[str] = []

    ALLOWED_RESTART_SERVICES = {
        "wg-quick@wg0",
        "wg-quick@wg1",
        "openvpn",
        "fail2ban",
        "nftables",
        "ssh",
        "sshd",
    }

    SUPPORTED_CHECKS = {
        "system",
        "updates",
        "services",
        "fail2ban",
        "vpn_status",
        "vpn_traffic",
    }
