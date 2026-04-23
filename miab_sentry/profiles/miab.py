from .generic import GenericLinuxProfile


class MIABProfile(GenericLinuxProfile):
    """
    Mail-in-a-Box profile.
    Uses MIAB management scripts where available; falls back to standard Linux.
    MIAB stores logs in /var/log/syslog, backups in /home/user-data/backups.
    """

    COMMANDS = {
        **GenericLinuxProfile.COMMANDS,

        # MIAB uses syslog, not mail.log
        "mail_errors_out": (
            "grep -E 'status=(bounced|deferred)|Connection (refused|timed out)' "
            "/var/log/syslog 2>/dev/null | tail -60"
        ),
        "mail_errors_out_count": (
            "grep -cE 'status=bounced' /var/log/syslog 2>/dev/null || echo 0"
        ),
        "mail_deferred_count": (
            "grep -cE 'status=deferred' /var/log/syslog 2>/dev/null || echo 0"
        ),
        "mail_errors_in": (
            "grep -E 'reject:|NOQUEUE' /var/log/syslog 2>/dev/null | tail -60"
        ),
        "mail_errors_in_count": (
            "grep -cE 'reject:|NOQUEUE' /var/log/syslog 2>/dev/null || echo 0"
        ),
        "stats_senders": (
            "grep 'status=sent' /var/log/syslog 2>/dev/null "
            "| grep -oP 'from=<\\K[^>]+' | sort | uniq -c | sort -rn | head -20"
        ),
        "stats_domains": (
            "grep 'status=sent' /var/log/syslog 2>/dev/null "
            "| grep -oP 'to=<[^@>]+@\\K[^>]+' | sort | uniq -c | sort -rn | head -20"
        ),
        "mailq_count": "postqueue -p 2>/dev/null | tail -1",
        "mailq_deferred_count": (
            "postqueue -p 2>/dev/null | grep -c '^!' 2>/dev/null || echo 0"
        ),
        "mailq_deferred_list": (
            "postqueue -p 2>/dev/null | grep -A4 '^!' | head -80"
        ),

        # MIAB-specific backup check
        "backup_stat": (
            "stat -c '%Y %n' $backup_path/encrypted 2>/dev/null "
            "|| stat -c '%Y %n' $backup_path 2>/dev/null || echo 'missing'"
        ),
        "backup_ls": "ls -lth $backup_path 2>/dev/null | head -10",

        # MIAB status via management CLI
        "miab_status": (
            "cd /home/user-data && "
            "python3 /usr/local/lib/mailinabox/management/status_checks.py 2>/dev/null | head -60"
        ),

        # TLS certs stored by MIAB
        "miab_tls_certs": "ls -la /home/user-data/ssl/ 2>/dev/null",

        # MIAB nsd / bind for DNS
        "dns_status": "systemctl is-active nsd 2>&1 || systemctl is-active bind9 2>&1",
    }

    MAIL_SERVICES = [
        "postfix",
        "dovecot",
        "spamassassin",
        "opendkim",
        "nginx",
        "fail2ban",
        "nsd",
        "postgrey",
    ]

    ALLOWED_RESTART_SERVICES = GenericLinuxProfile.ALLOWED_RESTART_SERVICES | {
        "nsd",
        "postgrey",
        "mailinabox",
    }

    DEFAULT_BACKUP_PATH = "/home/user-data/backups"
