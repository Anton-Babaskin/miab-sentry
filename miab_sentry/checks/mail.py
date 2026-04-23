from __future__ import annotations

import re
from typing import TYPE_CHECKING

from .base import BaseCheck, CheckResult

if TYPE_CHECKING:
    from miab_sentry.ssh.executor import SSHExecutor
    from miab_sentry.profiles.base import BaseProfile


class MailQueueCheck(BaseCheck):
    NAME = "mail_queue"
    DESCRIPTION = "Total mail queue size (active + deferred)"

    def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        try:
            count_r = executor.run_check("mailq_count", profile)
            deferred_r = executor.run_check("mailq_deferred_count", profile)
        except Exception as e:
            return self._error_result(host, f"SSH error: {e}")

        total = self._parse_queue_total(count_r.stdout)
        deferred = self._parse_int(deferred_r.stdout)

        if total == 0:
            status, summary = "ok", "очередь пуста"
        elif deferred > 20:
            status = "warning"
            summary = f"в очереди {total} писем, отложено {deferred}"
        elif total > 100:
            status = "warning"
            summary = f"очередь растёт: {total} писем"
        else:
            status = "ok"
            summary = f"очередь: {total} писем, отложено {deferred}"

        return CheckResult(
            host=host,
            check_name=self.NAME,
            status=status,
            summary=summary,
            details={"total": total, "deferred": deferred},
        )

    def _parse_queue_total(self, text: str) -> int:
        m = re.search(r"(\d+)\s+Request", text)
        if m:
            return int(m.group(1))
        if "Mail queue is empty" in text or "is empty" in text.lower():
            return 0
        return self._parse_int(text)

    def _parse_int(self, text: str) -> int:
        for line in reversed(text.strip().splitlines()):
            try:
                return int(line.strip())
            except ValueError:
                continue
        return 0


class MailDeferredCheck(BaseCheck):
    NAME = "mail_deferred"
    DESCRIPTION = "Deferred mail queue: count and top rejection reasons"

    def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        try:
            count_r = executor.run_check("mailq_deferred_count", profile)
            list_r = executor.run_check("mailq_deferred_list", profile)
        except Exception as e:
            return self._error_result(host, f"SSH error: {e}")

        count = self._parse_int(count_r.stdout)
        reasons = self._extract_reasons(list_r.stdout)

        if count == 0:
            status, summary = "ok", "отложенных писем нет"
        elif count > 50:
            status = "error"
            summary = f"критически много отложенных писем: {count}"
        else:
            status = "warning"
            summary = f"отложено {count} писем"

        return CheckResult(
            host=host,
            check_name=self.NAME,
            status=status,
            summary=summary,
            details={"count": count, "top_reasons": reasons},
            raw=list_r.stdout[:2000],
        )

    def _parse_int(self, text: str) -> int:
        for line in reversed(text.strip().splitlines()):
            try:
                return int(line.strip())
            except ValueError:
                continue
        return 0

    def _extract_reasons(self, text: str) -> list[str]:
        reasons: dict[str, int] = {}
        for line in text.splitlines():
            if line.startswith("(") and line.endswith(")"):
                reason = line[1:-1][:120]
                reasons[reason] = reasons.get(reason, 0) + 1
        return [f"{v}x: {k}" for k, v in sorted(reasons.items(), key=lambda x: -x[1])][:5]


class MailErrorsOutCheck(BaseCheck):
    NAME = "mail_errors_out"
    DESCRIPTION = "Outbound mail errors: bounces, deferrals, relay rejections"

    def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        try:
            count_r = executor.run_check("mail_errors_out_count", profile)
            deferred_count_r = executor.run_check("mail_deferred_count", profile)
            raw_r = executor.run_check("mail_errors_out", profile)
        except Exception as e:
            return self._error_result(host, f"SSH error: {e}")

        bounces = self._parse_int(count_r.stdout)
        deferred = self._parse_int(deferred_count_r.stdout)
        top_domains = self._extract_reject_domains(raw_r.stdout)
        top_errors = self._extract_error_codes(raw_r.stdout)

        total = bounces + deferred
        if total == 0:
            status, summary = "ok", "исходящих ошибок нет"
        elif bounces > 10:
            status = "error"
            summary = f"много отказов: {bounces} bounced, {deferred} deferred"
        else:
            status = "warning"
            summary = f"исходящие ошибки: {bounces} bounced, {deferred} deferred"

        return CheckResult(
            host=host,
            check_name=self.NAME,
            status=status,
            summary=summary,
            details={
                "bounced": bounces,
                "deferred": deferred,
                "top_reject_domains": top_domains,
                "top_error_codes": top_errors,
            },
            raw=raw_r.stdout[:2000],
        )

    def _parse_int(self, text: str) -> int:
        for line in reversed(text.strip().splitlines()):
            try:
                return int(line.strip())
            except ValueError:
                continue
        return 0

    def _extract_reject_domains(self, text: str) -> list[str]:
        domains: dict[str, int] = {}
        for line in text.splitlines():
            m = re.search(r"to=<[^@>]+@([^>]+)>", line)
            if m:
                d = m.group(1).lower()
                domains[d] = domains.get(d, 0) + 1
        return [f"{v}x {k}" for k, v in sorted(domains.items(), key=lambda x: -x[1])][:5]

    def _extract_error_codes(self, text: str) -> list[str]:
        codes: dict[str, int] = {}
        for line in text.splitlines():
            m = re.search(r"said: (\d{3} \d\.\d\.\d[^;(]*)", line)
            if not m:
                m = re.search(r"(5\d\d \d\.\d\.\d\S*)", line)
            if m:
                code = m.group(1)[:80].strip()
                codes[code] = codes.get(code, 0) + 1
        return [f"{v}x: {k}" for k, v in sorted(codes.items(), key=lambda x: -x[1])][:3]


class MailErrorsInCheck(BaseCheck):
    NAME = "mail_errors_in"
    DESCRIPTION = "Inbound mail errors: NOQUEUE, policy rejections, spam blocks"

    def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        try:
            count_r = executor.run_check("mail_errors_in_count", profile)
            raw_r = executor.run_check("mail_errors_in", profile)
        except Exception as e:
            return self._error_result(host, f"SSH error: {e}")

        count = self._parse_int(count_r.stdout)
        reject_reasons = self._extract_reject_reasons(raw_r.stdout)

        if count == 0:
            status, summary = "ok", "входящих отказов нет"
        elif count > 100:
            status = "warning"
            summary = f"много входящих отказов: {count} (возможно атака)"
        else:
            status = "ok"
            summary = f"входящих отказов: {count}"

        return CheckResult(
            host=host,
            check_name=self.NAME,
            status=status,
            summary=summary,
            details={"count": count, "top_reasons": reject_reasons},
            raw=raw_r.stdout[:2000],
        )

    def _parse_int(self, text: str) -> int:
        for line in reversed(text.strip().splitlines()):
            try:
                return int(line.strip())
            except ValueError:
                continue
        return 0

    def _extract_reject_reasons(self, text: str) -> list[str]:
        reasons: dict[str, int] = {}
        for line in text.splitlines():
            m = re.search(r"reject: .+?; (.+?)(?:from=|$)", line)
            if m:
                r = m.group(1)[:100].strip()
                reasons[r] = reasons.get(r, 0) + 1
        return [f"{v}x: {k}" for k, v in sorted(reasons.items(), key=lambda x: -x[1])][:5]


class StatsSendersCheck(BaseCheck):
    NAME = "stats_senders"
    DESCRIPTION = "Top senders by sent message count (last mail log)"

    def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        try:
            r = executor.run_check("stats_senders", profile)
        except Exception as e:
            return self._error_result(host, f"SSH error: {e}")

        entries = self._parse_counts(r.stdout)
        total = sum(c for c, _ in entries)

        return CheckResult(
            host=host,
            check_name=self.NAME,
            status="ok",
            summary=f"топ отправителей, всего отправлено: {total}",
            details={"top_senders": [{"count": c, "sender": s} for c, s in entries]},
            raw=r.stdout[:2000],
        )

    def _parse_counts(self, text: str) -> list[tuple[int, str]]:
        results = []
        for line in text.strip().splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) == 2:
                try:
                    results.append((int(parts[0]), parts[1]))
                except ValueError:
                    pass
        return results[:10]


class StatsDomainsCheck(BaseCheck):
    NAME = "stats_domains"
    DESCRIPTION = "Top recipient domains by sent message count"

    def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        try:
            r = executor.run_check("stats_domains", profile)
        except Exception as e:
            return self._error_result(host, f"SSH error: {e}")

        entries = self._parse_counts(r.stdout)
        total = sum(c for c, _ in entries)

        return CheckResult(
            host=host,
            check_name=self.NAME,
            status="ok",
            summary=f"топ доменов-получателей, всего: {total}",
            details={"top_domains": [{"count": c, "domain": d} for c, d in entries]},
            raw=r.stdout[:2000],
        )

    def _parse_counts(self, text: str) -> list[tuple[int, str]]:
        results = []
        for line in text.strip().splitlines():
            parts = line.strip().split(None, 1)
            if len(parts) == 2:
                try:
                    results.append((int(parts[0]), parts[1]))
                except ValueError:
                    pass
        return results[:10]
