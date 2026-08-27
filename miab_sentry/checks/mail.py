"""Mail queue, delivery errors, and sender/recipient statistics."""

from __future__ import annotations

import re
from collections import Counter
from typing import TYPE_CHECKING

from miab_sentry.checks.base import BaseCheck, CheckResult
from miab_sentry.checks.parsing import first_int, last_int

if TYPE_CHECKING:
    from miab_sentry.profiles.base import BaseProfile
    from miab_sentry.ssh.executor import SSHExecutor

QUEUE_WARN = 50
QUEUE_CRIT = 500
DEFERRED_WARN = 20
DEFERRED_CRIT = 200
LOG_LINES = 400
TOP_N = 10

_SMTP_CODE_RE = re.compile(r"\b([45]\d\d)[ -]")
_ENHANCED_RE = re.compile(r"\b([45]\.\d{1,3}\.\d{1,3})\b")
_TO_DOMAIN_RE = re.compile(r"to=<[^@>]*@([^>]+)>")
_RELAY_RE = re.compile(r"relay=([^,\s]+)")


async def _postfix_present(executor, profile) -> bool:
    r = await executor.run_check("postfix_present", profile)
    return "YES" in r.stdout


class MailQueueCheck(BaseCheck):
    NAME = "mail_queue"
    TITLE = "Почтовая очередь"
    DESCRIPTION = (
        "Общий размер очереди Postfix: сколько писем ожидает отправки "
        "и не растёт ли очередь."
    )

    async def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        if not await _postfix_present(executor, profile):
            # Previously an absent postfix produced empty output, parsed to 0,
            # and was reported as "queue is empty, OK".
            return self._unknown(host, "postfix не установлен или postqueue недоступен")

        r = await executor.run_check("mailq_summary", profile)
        text = r.stdout.strip()
        if not text:
            return self._unknown(host, "postqueue не вернул данных")

        if "Mail queue is empty" in text:
            count = 0
        else:
            # Summary line: '-- 42 Kbytes in 7 Requests.'
            m = re.search(r"in (\d+) Request", text)
            count = int(m.group(1)) if m else (first_int(text) or 0)

        details = {"queued": count, "summary_line": text}
        if count >= QUEUE_CRIT:
            status, summary = "error", f"очередь {count} писем — доставка встала"
        elif count >= QUEUE_WARN:
            status, summary = "warning", f"очередь растёт: {count} писем"
        elif count:
            status, summary = "ok", f"в очереди {count} писем"
        else:
            status, summary = "ok", "очередь пуста"
        return self._result(host, status, summary, details, r.stdout)


class MailDeferredCheck(BaseCheck):
    NAME = "mail_deferred"
    TITLE = "Отложенные письма"
    DESCRIPTION = (
        "Письма в deferred-очереди Postfix и причины, по которым "
        "принимающие серверы их отклоняют."
    )

    async def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        if not await _postfix_present(executor, profile):
            return self._unknown(host, "postfix не установлен")

        # Counted from the deferred spool directory. The previous
        # implementation ran `grep -c '^!'` over postqueue output, but postfix
        # appends '!' to the queue ID for *held* mail, so it always read zero.
        count_r = await executor.run_check("mailq_deferred_count", profile)
        count = last_int(count_r.stdout)
        if count is None:
            return self._unknown(host, "не удалось прочитать deferred-очередь")

        reasons_r = await executor.run_check("mailq_deferred_reasons", profile, limit=60)
        reasons = self._parse_reasons(reasons_r.stdout)

        details = {
            "deferred": count,
            "top_reasons": [{"reason": t, "count": c} for t, c in reasons[:TOP_N]],
        }

        if count >= DEFERRED_CRIT:
            status = "error"
        elif count >= DEFERRED_WARN:
            status = "warning"
        else:
            status = "ok"

        if count == 0:
            summary = "отложенных писем нет"
        else:
            top = f"; чаще всего: {reasons[0][0]}" if reasons else ""
            summary = f"отложено {count} писем{top}"
        return self._result(host, status, summary, details, reasons_r.stdout)

    @staticmethod
    def _parse_reasons(text: str) -> list[tuple[str, int]]:
        """Reason lines are parenthesised and indented under each queue entry."""
        counter: Counter[str] = Counter()
        for line in (text or "").splitlines():
            line = line.strip()
            if not (line.startswith("(") and line.endswith(")")):
                continue
            reason = line[1:-1].strip()
            # Collapse per-message noise so reasons actually aggregate.
            reason = re.sub(r"\b[0-9A-F]{8,}\b", "<id>", reason)
            reason = re.sub(r"\S+@\S+", "<addr>", reason)
            if reason:
                counter[reason[:160]] += 1
        return counter.most_common()


class MailErrorsOutCheck(BaseCheck):
    NAME = "mail_errors_out"
    TITLE = "Ошибки исходящей почты"
    DESCRIPTION = (
        "Отклонённые и отложенные исходящие письма: какие домены отказывают "
        "и с какими SMTP-кодами (например 550 5.7.1 от gmail.com)."
    )

    async def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        r = await executor.run_check("mail_errors_out", profile, limit=LOG_LINES)
        if r.exit_code not in (0, 1):
            return self._unknown(host, "не удалось прочитать /var/log/mail.log")

        lines = [ln for ln in r.stdout.splitlines() if ln.strip()]
        if not lines:
            return self._result(
                host, "ok", "исходящих ошибок за последнее время нет", {"errors": 0}
            )

        bounced = sum(1 for ln in lines if "status=bounced" in ln)
        deferred = sum(1 for ln in lines if "status=deferred" in ln)
        domains = Counter(m.group(1).lower() for ln in lines for m in [_TO_DOMAIN_RE.search(ln)] if m)
        codes = Counter(m.group(1) for ln in lines for m in [_ENHANCED_RE.search(ln)] if m)
        smtp = Counter(m.group(1) for ln in lines for m in [_SMTP_CODE_RE.search(ln)] if m)

        details = {
            "errors": len(lines),
            "bounced": bounced,
            "deferred": deferred,
            "top_domains": [{"domain": d, "count": c} for d, c in domains.most_common(TOP_N)],
            "top_codes": [{"code": c, "count": n} for c, n in codes.most_common(5)],
            "top_smtp_codes": [{"code": c, "count": n} for c, n in smtp.most_common(5)],
        }

        status = "error" if bounced > 20 else "warning" if lines else "ok"
        worst_domain = domains.most_common(1)
        worst_code = codes.most_common(1)
        bits = [f"{len(lines)} проблемных доставок ({bounced} отказов, {deferred} отложено)"]
        if worst_domain:
            bits.append(f"чаще всего {worst_domain[0][0]}")
        if worst_code:
            bits.append(f"код {worst_code[0][0]}")
        return self._result(host, status, ", ".join(bits), details, r.stdout)


class MailErrorsInCheck(BaseCheck):
    NAME = "mail_errors_in"
    TITLE = "Ошибки входящей почты"
    DESCRIPTION = (
        "Отклонённые входящие подключения: reject-правила, неудачные SASL-логины, "
        "оборванные соединения."
    )

    async def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        r = await executor.run_check("mail_errors_in", profile, limit=LOG_LINES)
        if r.exit_code not in (0, 1):
            return self._unknown(host, "не удалось прочитать /var/log/mail.log")

        lines = [ln for ln in r.stdout.splitlines() if ln.strip()]
        if not lines:
            return self._result(
                host, "ok", "входящих ошибок за последнее время нет", {"errors": 0}
            )

        rejects = sum(1 for ln in lines if "NOQUEUE: reject" in ln)
        sasl = sum(1 for ln in lines if "SASL" in ln)
        lost = sum(1 for ln in lines if "lost connection" in ln)
        reasons = Counter()
        for ln in lines:
            m = re.search(r"NOQUEUE: reject: [^;]+; (.+?)(?: from=| to=|$)", ln)
            if m:
                reasons[m.group(1).strip()[:160]] += 1

        details = {
            "errors": len(lines),
            "rejects": rejects,
            "sasl_failures": sasl,
            "lost_connections": lost,
            "top_reasons": [{"reason": t, "count": c} for t, c in reasons.most_common(TOP_N)],
        }
        # Repeated SASL failures are the signal worth escalating: that is a
        # credential-stuffing attempt, not ordinary spam rejection.
        status = "warning" if sasl > 20 or rejects > 100 else "ok"
        summary = (
            f"{rejects} отклонено, {sasl} неудачных SASL-логинов, "
            f"{lost} оборванных соединений"
        )
        return self._result(host, status, summary, details, r.stdout)


class _StatsCheck(BaseCheck):
    """Shared implementation for the two log-statistics checks."""

    COMMAND = ""
    LABEL = ""
    KEY = ""

    async def run(self, executor: "SSHExecutor", profile: "BaseProfile") -> CheckResult:
        host = executor.host_alias
        r = await executor.run_check(self.COMMAND, profile, limit=TOP_N)
        if r.exit_code not in (0, 1):
            return self._unknown(host, "не удалось прочитать /var/log/mail.log")

        rows = self._parse(r.stdout)
        if not rows:
            return self._result(
                host, "ok", f"нет данных по {self.LABEL} за период", {self.KEY: []}
            )

        total = sum(c for _, c in rows)
        top = rows[0]
        details = {
            self.KEY: [{"name": n, "count": c} for n, c in rows],
            "total": total,
        }
        summary = f"всего {total}; лидер — {top[0]} ({top[1]})"
        return self._result(host, "ok", summary, details, r.stdout)

    @staticmethod
    def _parse(text: str) -> list[tuple[str, int]]:
        """`uniq -c | sort -rn` output: '   42 name'."""
        rows = []
        for line in (text or "").splitlines():
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            count = first_int(parts[0])
            name = parts[1].strip()
            if count is not None and name:
                rows.append((name, count))
        return rows


class StatsSendersCheck(_StatsCheck):
    NAME = "stats_senders"
    TITLE = "Статистика отправителей"
    DESCRIPTION = "Кто отправляет больше всего писем с этого сервера — топ адресов."
    COMMAND = "stats_senders"
    LABEL = "отправителям"
    KEY = "top_senders"


class StatsDomainsCheck(_StatsCheck):
    NAME = "stats_domains"
    TITLE = "Статистика доменов"
    DESCRIPTION = "В какие домены уходит больше всего писем — топ получателей."
    COMMAND = "stats_domains"
    LABEL = "доменам"
    KEY = "top_domains"
