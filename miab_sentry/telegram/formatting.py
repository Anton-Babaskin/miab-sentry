from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from miab_sentry.checks.base import CheckResult

STATUS_EMOJI = {
    "ok": "✅",
    "warning": "⚠️",
    "error": "🔴",
    "unknown": "❓",
}

STATUS_LABEL = {
    "ok": "OK",
    "warning": "Warning",
    "error": "Critical",
    "unknown": "Unknown",
}

_SEVERITY = {"ok": 0, "unknown": 1, "warning": 2, "error": 3}


def _worst(results: list["CheckResult"]) -> str:
    return max((r.status for r in results), key=lambda s: _SEVERITY[s], default="unknown")


def format_check_results(
    results: list["CheckResult"],
    host_alias: str,
    llm_summary: str = "",
) -> str:
    if not results:
        return "Нет данных."

    worst = _worst(results)
    emoji = STATUS_EMOJI[worst]
    label = STATUS_LABEL[worst]

    lines: list[str] = [
        f"*Хост:* `{host_alias}`",
        f"*Статус:* {emoji} {label}",
        "",
    ]

    if llm_summary:
        lines += ["*Анализ (AI):*", llm_summary, ""]

    findings = _collect_findings(results)
    if findings:
        lines.append("*Находки:*")
        lines.extend(f"— {f}" for f in findings)
        lines.append("")

    steps = _suggest_steps(results)
    if steps:
        lines.append("*Следующие шаги:*")
        lines.extend(f"— {s}" for s in steps)

    return "\n".join(lines)


def format_action_result(result: "CheckResult", host_alias: str) -> str:
    emoji = STATUS_EMOJI[result.status]
    lines = [
        f"*Хост:* `{host_alias}`",
        f"*Статус:* {emoji} {STATUS_LABEL[result.status]}",
        "",
        result.summary,
    ]
    return "\n".join(lines)


def format_hosts_list(hosts) -> str:
    if not hosts:
        return "Инвентарь пуст."
    lines = ["*Серверы:*", ""]
    for h in hosts:
        tags = f"  `[{', '.join(h.tags)}]`" if h.tags else ""
        lines.append(f"• `{h.alias}` — {h.host}:{h.port} `[{h.profile}]`{tags}")
    return "\n".join(lines)


def format_confirmation(action_type: str, params: dict, host_alias: str) -> str:
    labels = {
        "restart_service": f"перезапустить сервис *{params.get('service', '')}*",
        "install_updates": "установить все доступные обновления",
        "reboot": "перезагрузить сервер",
    }
    label = labels.get(action_type, action_type)
    return (
        f"⚠️ *Подтвердите действие*\n\n"
        f"Хост: `{host_alias}`\n"
        f"Действие: {label}\n\n"
        f"Действие необратимо. Подтвердите или отмените."
    )


def _collect_findings(results: list["CheckResult"]) -> list[str]:
    findings: list[str] = []
    for r in results:
        d = r.details

        if r.check_name == "system":
            if d.get("reboot_required"):
                findings.append("⚡ Требуется перезагрузка")
            for issue in d.get("disk_issues", []):
                findings.append(f"💾 Диск {issue['mount']}: {issue['pct']}%")
            load = d.get("load_1m", 0)
            if load > 4:
                findings.append(f"🔥 Нагрузка CPU: {load}")

        elif r.check_name == "updates":
            total = d.get("total", 0)
            sec = d.get("security", 0)
            if total > 0:
                findings.append(
                    f"📦 Обновлений: {total}" + (f" ({sec} security)" if sec else "")
                )

        elif r.check_name == "services":
            for svc in d.get("down", []):
                findings.append(f"🔴 Сервис не активен: `{svc}`")

        elif r.check_name == "mail_queue":
            total = d.get("total", 0)
            deferred = d.get("deferred", 0)
            if total > 0:
                findings.append(f"📬 Очередь: {total} писем, отложено: {deferred}")

        elif r.check_name == "mail_deferred":
            count = d.get("count", 0)
            if count > 0:
                findings.append(f"📭 Отложено: {count} писем")
                for reason in d.get("top_reasons", [])[:2]:
                    findings.append(f"  ↳ {reason}")

        elif r.check_name == "mail_errors_out":
            bounced = d.get("bounced", 0)
            deferred = d.get("deferred", 0)
            if bounced + deferred > 0:
                findings.append(f"📤 Исходящие ошибки: {bounced} bounced, {deferred} deferred")
                for domain in d.get("top_reject_domains", [])[:3]:
                    findings.append(f"  ↳ {domain}")

        elif r.check_name == "mail_errors_in":
            count = d.get("count", 0)
            if count > 100:
                findings.append(f"📥 Входящих отказов: {count} (возможна атака)")
            elif count > 0:
                findings.append(f"📥 Входящих отказов: {count}")

        elif r.check_name == "fail2ban":
            if not d.get("running", True):
                findings.append("🚨 fail2ban не запущен")
            else:
                total = d.get("total_banned", 0)
                if total > 0:
                    findings.append(f"🔒 Заблокировано IP: {total}")

        elif r.check_name == "tls":
            for cert in d.get("certificates", []):
                days = cert.get("days_left")
                domain = cert.get("domain", "?")
                if days is not None and days < 30:
                    findings.append(f"🔐 TLS {domain}: истекает через {days} дн")

        elif r.check_name == "backup":
            age = d.get("age_hours")
            if age and age > 24:
                findings.append(f"💿 Бэкап: {int(age)} ч назад (устарел)")

        elif r.status in ("warning", "error"):
            findings.append(f"• {r.summary}")

    return findings


def _suggest_steps(results: list["CheckResult"]) -> list[str]:
    steps: list[str] = []
    for r in results:
        d = r.details
        if r.check_name == "system":
            if d.get("reboot_required"):
                steps.append("Выполните /reboot для перезагрузки")
            if d.get("disk_issues"):
                steps.append("Проверьте заполненность дисков: /system")
        elif r.check_name == "updates" and d.get("total", 0) > 0:
            steps.append("Установите обновления: /upgrade <host>")
        elif r.check_name == "mail_errors_out" and d.get("bounced", 0) > 0:
            steps.append("Проверьте SPF/DKIM/DMARC записи")
            steps.append("Просмотрите очередь: /mailq_deferred <host>")
        elif r.check_name == "tls":
            for cert in d.get("certificates", []):
                if (cert.get("days_left") or 999) < 14:
                    steps.append(f"Срочно обновите TLS для {cert['domain']}")
        elif r.check_name == "backup" and r.status != "ok":
            steps.append("Проверьте настройки и статус резервного копирования")
    return steps
