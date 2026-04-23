from __future__ import annotations

import re
from datetime import datetime
from typing import TYPE_CHECKING

from .base import BaseCheck, CheckResult

if TYPE_CHECKING:
    from miab_sentry.ssh.executor import SSHExecutor
    from miab_sentry.profiles.base import BaseProfile

# openssl date format: "notAfter=Jan  1 00:00:00 2026 GMT"
_DATE_FORMATS = ["%b %d %H:%M:%S %Y %Z", "%b  %d %H:%M:%S %Y %Z"]


class TLSCheck(BaseCheck):
    NAME = "tls"
    DESCRIPTION = "TLS certificate expiry for configured domains"

    def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        host_info = executor.host_info

        domains: list[str] = host_info.extra.get("tls_domains", [host_info.host])
        port: int = host_info.extra.get("tls_port", 443)

        if not domains:
            return CheckResult(
                host=host,
                check_name=self.NAME,
                status="unknown",
                summary="нет доменов для проверки TLS (добавьте tls_domains в inventory)",
                details={},
            )

        cert_results: list[dict] = []
        overall_status = "ok"
        problems = []

        for domain in domains[:5]:
            try:
                r = executor.run_check("tls_cert_dates", profile, domain=domain, port=port)
                expiry = self._parse_expiry(r.stdout)
                days_left = self._days_until(expiry) if expiry else None

                entry = {"domain": domain, "expiry": expiry, "days_left": days_left}
                cert_results.append(entry)

                if days_left is None:
                    problems.append(f"{domain}: не удалось получить сертификат")
                    overall_status = "error"
                elif days_left < 7:
                    problems.append(f"{domain}: истекает через {days_left} дн")
                    overall_status = "error"
                elif days_left < 30:
                    problems.append(f"{domain}: истекает через {days_left} дн")
                    if overall_status == "ok":
                        overall_status = "warning"

            except Exception as e:
                cert_results.append({"domain": domain, "error": str(e)})
                problems.append(f"{domain}: ошибка проверки")
                overall_status = "error"

        if overall_status == "ok":
            min_days = min((c.get("days_left") or 999 for c in cert_results), default=0)
            summary = f"TLS в порядке, минимум {min_days} дн до истечения"
        else:
            summary = "; ".join(problems)

        return CheckResult(
            host=host,
            check_name=self.NAME,
            status=overall_status,
            summary=summary,
            details={"certificates": cert_results, "port": port},
        )

    def _parse_expiry(self, text: str) -> str | None:
        m = re.search(r"notAfter=(.+)", text)
        if not m:
            return None
        return m.group(1).strip()

    def _days_until(self, date_str: str) -> int | None:
        for fmt in _DATE_FORMATS:
            try:
                dt = datetime.strptime(date_str, fmt)
                return (dt - datetime.utcnow()).days
            except ValueError:
                continue
        return None
