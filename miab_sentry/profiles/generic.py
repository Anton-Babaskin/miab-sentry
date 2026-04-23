from .base import BaseProfile


class GenericLinuxProfile(BaseProfile):
    COMMANDS = {
        # --- System ---
        "uptime": "uptime",
        "reboot_required": "test -f /var/run/reboot-required && echo yes || echo no",
        "disk_usage": "df -h --output=target,size,used,avail,pcent | tail -n +2",
        "memory_usage": "free -m",
        "cpu_load": "cat /proc/loadavg",
        "uname": "uname -srm",

        # --- Updates ---
        "updates_count": "apt list --upgradable 2>/dev/null | grep -c upgradable || echo 0",
        "updates_list": "apt list --upgradable 2>/dev/null | grep upgradable | head -40",
        "security_updates_count": (
            "apt list --upgradable 2>/dev/null | grep -c security || echo 0"
        ),

        # --- Services ---
        "service_status": "systemctl is-active $service 2>&1",
        "service_info": (
            "systemctl show $service "
            "--property=ActiveState,SubState,ExecMainPID,ActiveEnterTimestamp,LoadState 2>&1"
        ),

        # --- Mail queue ---
        "mailq_count": "postqueue -p 2>/dev/null | tail -1",
        "mailq_deferred_count": (
            "postqueue -p 2>/dev/null | grep -c '^!' 2>/dev/null || echo 0"
        ),
        "mailq_deferred_list": (
            "postqueue -p 2>/dev/null | grep -A4 '^!' | head -80"
        ),
        "mailq_list": "postqueue -p 2>/dev/null | head -60",

        # --- Mail logs: outbound ---
        "mail_errors_out": (
            "grep -E 'status=(bounced|deferred)|Connection (refused|timed out)|relay=none' "
            "/var/log/mail.log 2>/dev/null | tail -60"
        ),
        "mail_errors_out_count": (
            "grep -cE 'status=bounced' /var/log/mail.log 2>/dev/null || echo 0"
        ),
        "mail_deferred_count": (
            "grep -cE 'status=deferred' /var/log/mail.log 2>/dev/null || echo 0"
        ),

        # --- Mail logs: inbound ---
        "mail_errors_in": (
            "grep -E 'reject:|NOQUEUE' /var/log/mail.log 2>/dev/null | tail -60"
        ),
        "mail_errors_in_count": (
            "grep -cE 'reject:|NOQUEUE' /var/log/mail.log 2>/dev/null || echo 0"
        ),

        # --- Sender/domain stats ---
        "stats_senders": (
            "grep 'status=sent' /var/log/mail.log 2>/dev/null "
            "| grep -oP 'from=<\\K[^>]+' | sort | uniq -c | sort -rn | head -20"
        ),
        "stats_domains": (
            "grep 'status=sent' /var/log/mail.log 2>/dev/null "
            "| grep -oP 'to=<[^@>]+@\\K[^>]+' | sort | uniq -c | sort -rn | head -20"
        ),

        # --- Fail2ban ---
        "fail2ban_status": "fail2ban-client status 2>&1",
        "fail2ban_jail": "fail2ban-client status $jail 2>&1",

        # --- TLS ---
        "tls_cert_dates": (
            "echo | openssl s_client -connect $domain:$port -servername $domain "
            "-timeout 10 2>/dev/null | openssl x509 -noout -dates 2>/dev/null"
        ),

        # --- Backup ---
        "backup_stat": "stat -c '%Y %n' $backup_path 2>/dev/null || echo 'missing'",
        "backup_ls": "ls -lth $backup_path 2>/dev/null | head -10",

        # --- Actions (mutating) ---
        "restart_service": "systemctl restart $service 2>&1",
        "install_updates": (
            "DEBIAN_FRONTEND=noninteractive apt-get upgrade -y "
            "-o Dpkg::Options::='--force-confdef' "
            "-o Dpkg::Options::='--force-confold' 2>&1 | tail -30"
        ),
        "reboot_host": "shutdown -r +1 'Scheduled reboot by miab-sentry' 2>&1",
    }

    MAIL_SERVICES = [
        "postfix",
        "dovecot",
        "spamassassin",
        "opendkim",
        "opendmarc",
        "nginx",
        "fail2ban",
    ]

    ALLOWED_RESTART_SERVICES = {
        "postfix",
        "dovecot",
        "spamassassin",
        "opendkim",
        "opendmarc",
        "nginx",
        "fail2ban",
        "clamav-daemon",
    }
