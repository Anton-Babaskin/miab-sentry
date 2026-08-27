"""Check registry.

One place maps a check name to its implementation. The registry also produces
the catalogue handed to the LLM for check selection, so the model can never
name a check that does not exist.
"""

from __future__ import annotations

from typing import Optional

from miab_sentry.checks.backup import BackupCheck
from miab_sentry.checks.base import BaseCheck, CheckMeta, CheckResult, worst_status
from miab_sentry.checks.fail2ban import Fail2banCheck
from miab_sentry.checks.mail import (
    MailDeferredCheck,
    MailErrorsInCheck,
    MailErrorsOutCheck,
    MailQueueCheck,
    StatsDomainsCheck,
    StatsSendersCheck,
)
from miab_sentry.checks.miab import MIABStatusCheck
from miab_sentry.checks.proxmox import (
    ProxmoxGuestsCheck,
    ProxmoxNodeCheck,
    ProxmoxStorageCheck,
)
from miab_sentry.checks.services import ServicesCheck
from miab_sentry.checks.system import SystemCheck
from miab_sentry.checks.tls import TLSCheck
from miab_sentry.checks.updates import UpdatesCheck
from miab_sentry.checks.vpn import VPNStatusCheck, VPNTrafficCheck

_CHECK_CLASSES: list[type[BaseCheck]] = [
    SystemCheck,
    UpdatesCheck,
    ServicesCheck,
    MailQueueCheck,
    MailDeferredCheck,
    MailErrorsOutCheck,
    MailErrorsInCheck,
    StatsSendersCheck,
    StatsDomainsCheck,
    Fail2banCheck,
    TLSCheck,
    BackupCheck,
    MIABStatusCheck,
    VPNStatusCheck,
    VPNTrafficCheck,
    ProxmoxNodeCheck,
    ProxmoxGuestsCheck,
    ProxmoxStorageCheck,
]

ALL_CHECKS: dict[str, type[BaseCheck]] = {c.NAME: c for c in _CHECK_CLASSES}


def get_check(name: str) -> Optional[BaseCheck]:
    cls = ALL_CHECKS.get(name)
    return cls() if cls else None


def check_names() -> list[str]:
    return list(ALL_CHECKS)


def catalogue(supported: set[str] | None = None) -> list[CheckMeta]:
    """Check metadata, optionally narrowed to what a profile supports.

    This is what the LLM sees when choosing checks - names and descriptions
    only, never commands or parser details.
    """
    metas = [cls.meta() for cls in _CHECK_CLASSES]
    if supported is None:
        return metas
    return [m for m in metas if m.name in supported]


__all__ = [
    "ALL_CHECKS",
    "BaseCheck",
    "CheckMeta",
    "CheckResult",
    "catalogue",
    "check_names",
    "get_check",
    "worst_status",
]
