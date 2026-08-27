"""Mail-in-a-Box profile.

Inherits the generic Linux whitelist and overrides the parts where MIAB has
its own layout or management CLI: a fixed backup path, its own service set,
and `management/status_checks.py` for an authoritative health verdict.
"""

from __future__ import annotations

from miab_sentry.profiles.base import CommandSpec
from miab_sentry.profiles.generic import GENERIC_CHECKS, GenericLinuxProfile

S = CommandSpec

MIAB_ROOT = "/root/mailinabox"
MIAB_BACKUP_PATH = "/home/user-data/backup"


class MIABProfile(GenericLinuxProfile):
    """Mail-in-a-Box on Ubuntu."""

    DEFAULT_BACKUP_PATH = MIAB_BACKUP_PATH

    COMMANDS = {
        **GenericLinuxProfile.COMMANDS,
        # MIAB ships its own status checks; this is the same verdict the admin
        # panel shows, so it beats re-deriving health from raw systemd state.
        "miab_status": S(
            f"cd {MIAB_ROOT} && management/status_checks.py 2>&1 | tail -n 60"
        ),
        "miab_version": S(f"cat {MIAB_ROOT}/VERSION 2>/dev/null || echo unknown"),
        # MIAB writes duplicity backups here and records the plan in backup.py.
        "miab_backup_status": S(
            f"cd {MIAB_ROOT} && management/backup.py --status 2>&1 | tail -n 30"
        ),
        # Its mail log is the standard location, but roundcube/dovecot detail
        # lives in the MIAB-specific tool.
        "miab_mail_log": S(
            f"cd {MIAB_ROOT} && management/mail_log.py -t 1 2>&1 | tail -n 40"
        ),
    }

    MAIL_SERVICES = [
        "postfix",
        "dovecot",
        "nginx",
        "php8.0-fpm",
        "opendkim",
        "opendmarc",
        "nsd",
    ]

    ALLOWED_RESTART_SERVICES = GenericLinuxProfile.ALLOWED_RESTART_SERVICES | {
        "opendkim",
        "opendmarc",
        "nsd",
        "php8.0-fpm",
        "php8.1-fpm",
        "php8.2-fpm",
        "spampd",
        "postgrey",
    }

    SUPPORTED_CHECKS = set(GENERIC_CHECKS) | {"miab_status"}
