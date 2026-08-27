"""Mail-in-a-Box's own status checks.

MIAB ships `management/status_checks.py`, the same routine its admin panel
uses. Its verdict is more authoritative than anything we could re-derive from
systemd state, so we parse it rather than duplicate it.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

from miab_sentry.checks.base import BaseCheck, CheckResult

if TYPE_CHECKING:
    from miab_sentry.profiles.base import BaseProfile
    from miab_sentry.ssh.executor import SSHExecutor

# status_checks.py prefixes each line with a symbol: ✓ ok, ✖ error, ? warning.
_OK = ("✓", "√")
_ERR = ("✖", "✗", "x")
_WARN = ("?",)


class MIABStatusCheck(BaseCheck):
    NAME = "miab_status"
    TITLE = "Статус Mail-in-a-Box"
    DESCRIPTION = (
        "Встроенная диагностика Mail-in-a-Box (management/status_checks.py): "
        "DNS, DKIM/SPF/DMARC, сертификаты, состояние сервисов и репутация IP."
    )

    async def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        if not profile.has_command("miab_status"):
            return self._unknown(host, "профиль хоста не Mail-in-a-Box")

        r = await executor.run_check("miab_status", profile)
        if not r.stdout.strip():
            return self._unknown(host, "status_checks.py не вернул вывода")

        errors, warnings, oks = self._classify(r.stdout)
        details = {
            "errors": errors[:10],
            "warnings": warnings[:10],
            "ok_count": len(oks),
            "error_count": len(errors),
            "warning_count": len(warnings),
        }

        if errors:
            status = "error"
            summary = f"{len(errors)} проблем по данным MIAB: {errors[0]}"
        elif warnings:
            status = "warning"
            summary = f"{len(warnings)} предупреждений MIAB: {warnings[0]}"
        else:
            status = "ok"
            summary = f"MIAB не сообщает о проблемах ({len(oks)} проверок пройдено)"
        return self._result(host, status, summary, details, r.stdout)

    @staticmethod
    def _classify(text: str) -> tuple[list[str], list[str], list[str]]:
        errors: list[str] = []
        warnings: list[str] = []
        oks: list[str] = []
        for line in (text or "").splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            marker, rest = stripped[0], stripped[1:].strip()
            body = re.sub(r"\s+", " ", rest)[:200]
            if marker in _ERR:
                errors.append(body)
            elif marker in _WARN:
                warnings.append(body)
            elif marker in _OK:
                oks.append(body)
        return errors, warnings, oks
