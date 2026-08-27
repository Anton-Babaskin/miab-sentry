"""TLS certificate expiry."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Optional

from miab_sentry.checks.base import BaseCheck, CheckResult

if TYPE_CHECKING:
    from miab_sentry.profiles.base import BaseProfile
    from miab_sentry.ssh.executor import SSHExecutor

WARN_DAYS = 21
CRIT_DAYS = 7
MAX_DOMAINS = 6

_NOT_AFTER_RE = re.compile(r"notAfter=(.+)")
_DATE_FORMATS = ("%b %d %H:%M:%S %Y %Z", "%b %d %H:%M:%S %Y")


class TLSCheck(BaseCheck):
    NAME = "tls"
    TITLE = "TLS-сертификаты"
    DESCRIPTION = (
        "Срок действия TLS-сертификатов почтовых доменов: "
        "сколько дней осталось до истечения."
    )

    async def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        extra = executor.host_info.extra
        domains = extra.tls_domains or [executor.host_info.host]
        port = extra.tls_port

        certs: list[dict] = []
        failures: list[str] = []

        for domain in domains[:MAX_DOMAINS]:
            r = await executor.run_check("tls_cert_dates", profile, domain=domain, port=port)
            expiry = self._parse_expiry(r.stdout)
            if expiry is None:
                failures.append(domain)
                continue
            days = (expiry - datetime.now(timezone.utc)).days
            certs.append(
                {"domain": domain, "expires": expiry.date().isoformat(), "days_left": days}
            )

        details = {"certificates": certs, "unreachable": failures, "port": port}

        if not certs:
            return self._unknown(
                host,
                f"не удалось получить сертификат ни для одного домена: {', '.join(failures) or '—'}",
                details,
            )

        # `days_left == 0` means it expires today. The previous implementation
        # mapped a falsy 0 to 999 via `or`, turning the most urgent case into
        # the least urgent one.
        soonest = min(certs, key=lambda c: c["days_left"])
        days = soonest["days_left"]

        if days < 0:
            status = "error"
            summary = f"сертификат {soonest['domain']} истёк {abs(days)} дн. назад"
        elif days <= CRIT_DAYS:
            status = "error"
            summary = f"сертификат {soonest['domain']} истекает через {days} дн."
        elif days <= WARN_DAYS:
            status = "warning"
            summary = f"сертификат {soonest['domain']} истекает через {days} дн."
        else:
            status = "ok"
            summary = f"минимальный срок — {days} дн. ({soonest['domain']})"

        if failures:
            summary += f"; недоступны: {', '.join(failures)}"
            if status == "ok":
                status = "warning"

        return self._result(host, status, summary, details)

    @staticmethod
    def _parse_expiry(text: str) -> Optional[datetime]:
        m = _NOT_AFTER_RE.search(text or "")
        if not m:
            return None
        raw = m.group(1).strip()
        for fmt in _DATE_FORMATS:
            try:
                dt = datetime.strptime(raw, fmt)
            except ValueError:
                continue
            return dt.replace(tzinfo=timezone.utc)
        return None
