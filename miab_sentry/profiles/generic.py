"""Generic Linux (Debian/Ubuntu) profile.

Every command here is read-only unless explicitly marked ``mutating``.
Literal shell dollars are written ``$$`` so ``string.Template`` leaves them
alone -- e.g. awk's ``$$1`` renders as ``$1``.
"""

from __future__ import annotations

from miab_sentry.profiles.base import BaseProfile, CommandSpec
from miab_sentry.ssh.params import ABS_PATH, COUNT, HOSTNAME, IDENT, PORT

S = CommandSpec

GENERIC_CHECKS = {
    "system",
    "updates",
    "services",
    "mail_queue",
    "mail_deferred",
    "mail_errors_out",
    "mail_errors_in",
    "stats_senders",
    "stats_domains",
    "fail2ban",
    "tls",
    "backup",
}


class GenericLinuxProfile(BaseProfile):
    COMMANDS: dict[str, CommandSpec] = {
        # ── system ──────────────────────────────────────────────────────────
        "uptime": S("uptime -p 2>/dev/null; uptime"),
        "load": S("cat /proc/loadavg"),
        "memory": S("free -b"),
        "disk": S("df -PB1 -x tmpfs -x devtmpfs"),
        "reboot_required": S(
            "test -f /var/run/reboot-required && echo REBOOT_REQUIRED || echo NO_REBOOT"
        ),
        "kernel": S("uname -sr"),
        "cpu_count": S("nproc 2>/dev/null || echo 1"),
        # ── updates ─────────────────────────────────────────────────────────
        # `apt-get -s upgrade` is a dry run; counting "^Inst" lines is exact,
        # unlike grepping apt's human-readable summary.
        "updates_list": S("apt-get -s -q -o Debug::NoLocking=1 upgrade 2>/dev/null | grep '^Inst'"),
        # Security updates come from the *-security suites; matching the origin
        # avoids false hits on package names containing the word 'security'.
        "security_updates": S(
            "apt-get -s -q -o Debug::NoLocking=1 upgrade 2>/dev/null "
            "| grep '^Inst' | grep -E '(-security|Debian-Security)'"
        ),
        # ── services ────────────────────────────────────────────────────────
        "service_status": S("systemctl is-active -- $service 2>&1", {"service": IDENT}),
        "service_info": S(
            "systemctl show -p ActiveState -p SubState -p NRestarts -- $service 2>&1",
            {"service": IDENT},
        ),
        # ── mail queue ──────────────────────────────────────────────────────
        "mailq_summary": S("postqueue -p 2>&1 | tail -n 1"),
        # The deferred spool is the authoritative count. The previous
        # implementation used `grep -c '^!'`, but postfix appends '!' to the
        # queue ID for *held* mail, so that counter was always zero.
        "mailq_deferred_count": S(
            "find /var/spool/postfix/deferred -type f 2>/dev/null | wc -l"
        ),
        "mailq_deferred_reasons": S(
            "postqueue -p 2>/dev/null | grep -oE '^[[:space:]]*\\(.*\\)$$' | head -n $limit",
            {"limit": COUNT},
        ),
        "postfix_present": S("command -v postqueue >/dev/null 2>&1 && echo YES || echo NO"),
        # ── mail log analysis ───────────────────────────────────────────────
        "mail_errors_out": S(
            "grep -h ' status=\\(bounced\\|deferred\\)' /var/log/mail.log 2>/dev/null "
            "| tail -n $limit",
            {"limit": COUNT},
        ),
        "mail_errors_in": S(
            "grep -hE 'NOQUEUE: reject|warning:.*SASL|lost connection after' "
            "/var/log/mail.log 2>/dev/null | tail -n $limit",
            {"limit": COUNT},
        ),
        "stats_senders": S(
            "grep -hoE 'from=<[^>]+>' /var/log/mail.log 2>/dev/null "
            "| sed 's/from=<//; s/>//' | grep -v '^$$' | sort | uniq -c | sort -rn "
            "| head -n $limit",
            {"limit": COUNT},
        ),
        "stats_domains": S(
            "grep -hoE 'to=<[^>]+>' /var/log/mail.log 2>/dev/null "
            "| sed 's/.*@//; s/>//' | grep -v '^$$' | sort | uniq -c | sort -rn "
            "| head -n $limit",
            {"limit": COUNT},
        ),
        # ── fail2ban ────────────────────────────────────────────────────────
        "fail2ban_status": S("fail2ban-client status 2>&1"),
        "fail2ban_jail": S("fail2ban-client status -- $jail 2>&1", {"jail": IDENT}),
        # ── TLS ─────────────────────────────────────────────────────────────
        # -servername sends SNI; </dev/null closes stdin so s_client exits.
        "tls_cert_dates": S(
            "echo | timeout 15 openssl s_client -connect $domain:$port "
            "-servername $domain 2>/dev/null | openssl x509 -noout -dates -subject 2>&1",
            {"domain": HOSTNAME, "port": PORT},
        ),
        # ── backup ──────────────────────────────────────────────────────────
        # The newest *file underneath* the directory, not the directory's own
        # mtime -- a backup dir is touched even when every backup inside failed.
        "backup_newest": S(
            "find $backup_path -type f -printf '%T@ %p\\n' 2>/dev/null "
            "| sort -rn | head -n 1",
            {"backup_path": ABS_PATH},
        ),
        "backup_count": S(
            "find $backup_path -type f 2>/dev/null | wc -l", {"backup_path": ABS_PATH}
        ),
        "backup_size": S(
            "du -sb $backup_path 2>/dev/null | cut -f1", {"backup_path": ABS_PATH}
        ),
        "backup_present": S(
            "test -d $backup_path && echo YES || echo NO", {"backup_path": ABS_PATH}
        ),
        # ── mutating ────────────────────────────────────────────────────────
        "restart_service": S(
            "systemctl restart -- $service 2>&1", {"service": IDENT}, mutating=True
        ),
        "install_updates": S(
            "DEBIAN_FRONTEND=noninteractive apt-get -y "
            "-o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "
            "upgrade 2>&1 | tail -n 40",
            mutating=True,
            timeout=1800,
        ),
        "reboot_host": S("systemd-run --on-active=5 systemctl reboot 2>&1", mutating=True),
    }

    MAIL_SERVICES = ["postfix", "dovecot"]

    ALLOWED_RESTART_SERVICES = {
        "postfix",
        "dovecot",
        "nginx",
        "fail2ban",
        "ssh",
        "sshd",
        "cron",
        "systemd-resolved",
    }

    SUPPORTED_CHECKS = set(GENERIC_CHECKS)
