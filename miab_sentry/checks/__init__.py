from .base import BaseCheck, CheckResult, CheckMeta
from .system import SystemCheck
from .updates import UpdatesCheck
from .services import ServicesCheck
from .mail import (
    MailQueueCheck,
    MailDeferredCheck,
    MailErrorsOutCheck,
    MailErrorsInCheck,
    StatsSendersCheck,
    StatsDomainsCheck,
)
from .fail2ban import Fail2banCheck
from .tls import TLSCheck
from .backup import BackupCheck

ALL_CHECKS: dict[str, BaseCheck] = {
    "system": SystemCheck(),
    "updates": UpdatesCheck(),
    "services": ServicesCheck(),
    "mail_queue": MailQueueCheck(),
    "mail_deferred": MailDeferredCheck(),
    "mail_errors_out": MailErrorsOutCheck(),
    "mail_errors_in": MailErrorsInCheck(),
    "stats_senders": StatsSendersCheck(),
    "stats_domains": StatsDomainsCheck(),
    "fail2ban": Fail2banCheck(),
    "tls": TLSCheck(),
    "backup": BackupCheck(),
}


def get_check(name: str) -> BaseCheck | None:
    return ALL_CHECKS.get(name)


__all__ = ["BaseCheck", "CheckResult", "CheckMeta", "ALL_CHECKS", "get_check"]
