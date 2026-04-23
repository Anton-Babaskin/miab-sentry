from .generic import GenericLinuxProfile


class VPNProfile(GenericLinuxProfile):
    """
    VPN server profile (WireGuard / OpenVPN).
    Extends generic Linux with VPN-specific commands.
    Set profile: vpn in inventory for WireGuard-based hosts.
    """

    COMMANDS = {
        **GenericLinuxProfile.COMMANDS,

        # WireGuard
        "vpn_service_status": "systemctl is-active wg-quick@wg0 2>&1 || systemctl is-active wireguard 2>&1",
        "vpn_peers": "wg show 2>&1",
        "vpn_traffic": "wg show all transfer 2>&1",
        "vpn_interface": "ip addr show wg0 2>&1 || ip addr show tun0 2>&1",

        # OpenVPN fallback
        "openvpn_status": "systemctl is-active openvpn 2>&1",
        "openvpn_clients": "cat /var/run/openvpn/openvpn-status.log 2>/dev/null | grep ^CLIENT_LIST | tail -20",

        # Firewall
        "firewall_status": "ufw status numbered 2>&1 || iptables -L -n --line-numbers 2>&1 | head -40",

        # Recent errors
        "vpn_errors": "journalctl -u wg-quick@wg0 -u wireguard --since '1 hour ago' --no-pager 2>/dev/null | tail -30",
    }

    MAIL_SERVICES: list[str] = []

    VPN_SERVICES = ["wg-quick@wg0", "wireguard", "openvpn"]

    ALLOWED_RESTART_SERVICES = GenericLinuxProfile.ALLOWED_RESTART_SERVICES | {
        "wg-quick@wg0",
        "wireguard",
        "openvpn",
    }
