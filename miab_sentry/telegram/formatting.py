"""Rendering check results for Telegram.

Response contract, applied uniformly to every command and to natural-language
answers: **Заголовок / Статус / Сводка / Находки / Что делать / Действия**.

Rules enforced here:

* Raw log lines are never rendered. Only ``CheckResult.summary`` and derived
  values from ``details`` reach the operator.
* Every dynamic value is MarkdownV2-escaped. The previous implementation used
  legacy Markdown with unescaped service names, domains and exception strings,
  so a single stray underscore made Telegram reject the whole message.
* Output is capped below Telegram's 4096-character limit.
"""

from __future__ import annotations

import re
from typing import Iterable

from miab_sentry.checks.base import CheckResult, worst_status

TELEGRAM_LIMIT = 4096
_SAFE_LIMIT = 3900

STATUS_LABEL = {
    "ok": "✅ Норма",
    "warning": "⚠️ Предупреждение",
    "error": "🔴 Критично",
    "unknown": "❔ Неизвестно",
}

_MDV2_SPECIALS = r"_*[]()~`>#+-=|{}.!"
_ESCAPE_RE = re.compile(f"([{re.escape(_MDV2_SPECIALS)}])")


def esc(text) -> str:
    """Escape text for Telegram MarkdownV2."""
    return _ESCAPE_RE.sub(r"\\\1", str(text))


def _truncate(text: str) -> str:
    if len(text) <= _SAFE_LIMIT:
        return text
    cut = text[:_SAFE_LIMIT].rsplit("\n", 1)[0]
    return cut + "\n\n" + esc("… сообщение сокращено")


def _bullets(items: Iterable[str], limit: int = 8) -> list[str]:
    out = []
    for i, item in enumerate(items):
        if i >= limit:
            out.append("• …")
            break
        out.append(f"• {item}")
    return out


# ── findings: turn structured details into short operator-facing lines ──────

def _findings_for(result: CheckResult) -> list[str]:
    d = result.details
    name = result.check_name
    out: list[str] = []

    if name == "system":
        load = d.get("load") or {}
        if load:
            per_core = f" ({load['per_core']} на ядро)" if load.get("per_core") else ""
            out.append(f"Нагрузка: *{esc(load.get('1min'))}*{esc(per_core)}")
        mem = d.get("memory") or {}
        if mem:
            out.append(f"Память: *{esc(mem['used_pct'])}%* ({esc(mem['used_h'])} из {esc(mem['total_h'])})")
        for disk in (d.get("disks") or [])[:4]:
            out.append(f"Диск {esc(disk['mount'])}: *{esc(disk['used_pct'])}%* из {esc(disk['size_h'])}")
        if d.get("reboot_required"):
            out.append("Требуется *перезагрузка*")

    elif name == "updates":
        out.append(f"Всего обновлений: *{esc(d.get('total', 0))}*")
        if d.get("security"):
            out.append(f"Из них security: *{esc(d['security'])}*")
            pkgs = d.get("security_packages") or []
            if pkgs:
                out.append(f"Пакеты: {esc(', '.join(pkgs[:6]))}")
        if d.get("reboot_required"):
            out.append("Требуется *перезагрузка*")

    elif name == "services":
        out.append(f"Активно: *{esc(d.get('active', 0))}* из *{esc(d.get('total', 0))}*")
        for unit in (d.get("inactive") or [])[:6]:
            state = (d.get("states") or {}).get(unit, "?")
            out.append(f"❌ {esc(unit)}: *{esc(state)}*")
        for unit, n in list((d.get("restarts") or {}).items())[:4]:
            out.append(f"↻ {esc(unit)}: перезапусков *{esc(n)}*")

    elif name == "mail_queue":
        out.append(f"В очереди: *{esc(d.get('queued', 0))}* писем")

    elif name == "mail_deferred":
        out.append(f"Отложено: *{esc(d.get('deferred', 0))}*")
        for r in (d.get("top_reasons") or [])[:4]:
            out.append(f"{esc(r['count'])}× {esc(r['reason'][:110])}")

    elif name == "mail_errors_out":
        out.append(
            f"Проблемных доставок: *{esc(d.get('errors', 0))}* "
            f"(отказов {esc(d.get('bounced', 0))}, отложено {esc(d.get('deferred', 0))})"
        )
        for row in (d.get("top_domains") or [])[:4]:
            out.append(f"→ {esc(row['domain'])}: *{esc(row['count'])}*")
        for row in (d.get("top_codes") or [])[:3]:
            out.append(f"Код {esc(row['code'])}: {esc(row['count'])}")

    elif name == "mail_errors_in":
        out.append(f"Отклонено: *{esc(d.get('rejects', 0))}*")
        if d.get("sasl_failures"):
            out.append(f"Неудачных SASL-логинов: *{esc(d['sasl_failures'])}*")
        for row in (d.get("top_reasons") or [])[:3]:
            out.append(f"{esc(row['count'])}× {esc(row['reason'][:110])}")

    elif name in ("stats_senders", "stats_domains"):
        # These previously computed their data and discarded it: the formatter
        # had no branch for them, so the operator saw only a status line.
        key = "top_senders" if name == "stats_senders" else "top_domains"
        for row in (d.get(key) or [])[:8]:
            out.append(f"{esc(row['name'])}: *{esc(row['count'])}*")
        if d.get("total"):
            out.append(f"Всего: *{esc(d['total'])}*")

    elif name == "fail2ban":
        out.append(f"Активных jail: *{esc(d.get('jail_count', 0))}*")
        out.append(f"Забанено адресов: *{esc(d.get('total_banned', 0))}*")
        for jail, n in list((d.get("banned_by_jail") or {}).items())[:5]:
            if n:
                out.append(f"{esc(jail)}: *{esc(n)}*")
        for jail in (d.get("rejected_jail_names") or [])[:3]:
            out.append(f"⚠️ пропущен jail с недопустимым именем: {esc(jail)}")

    elif name == "tls":
        for cert in (d.get("certificates") or [])[:5]:
            out.append(
                f"{esc(cert['domain'])}: *{esc(cert['days_left'])}* дн\\. "
                f"(до {esc(cert['expires'])})"
            )
        for dom in (d.get("unreachable") or [])[:3]:
            out.append(f"❌ недоступен: {esc(dom)}")

    elif name == "backup":
        out.append(f"Возраст: *{esc(d.get('age_hours', '?'))}* ч\\.")
        if d.get("file_count") is not None:
            out.append(f"Файлов: *{esc(d['file_count'])}*, объём {esc(d.get('total_size', '?'))}")
        if d.get("newest_file"):
            out.append(f"Последний: {esc(str(d['newest_file'])[:80])}")

    elif name == "miab_status":
        out.append(
            f"Ошибок: *{esc(d.get('error_count', 0))}*, "
            f"предупреждений: *{esc(d.get('warning_count', 0))}*"
        )
        for item in (d.get("errors") or [])[:4]:
            out.append(f"❌ {esc(item[:120])}")
        for item in (d.get("warnings") or [])[:3]:
            out.append(f"⚠️ {esc(item[:120])}")

    elif name == "vpn_status":
        out.append(f"Интерфейс {esc(d.get('interface', '?'))}: "
                   f"{'поднят' if d.get('link_up') else '*не поднят*'}")
        if d.get("peers") is not None:
            out.append(f"Пиров: *{esc(d['peers'])}*, неактивных: {esc(d.get('stale_peers', 0))}")

    elif name == "vpn_traffic":
        out.append(f"Пиров: *{esc(d.get('peer_count', 0))}*")
        out.append(f"Принято {esc(d.get('total_rx', '?'))}, отправлено {esc(d.get('total_tx', '?'))}")

    elif name == "pve_node":
        out.append(f"CPU: *{esc(d.get('cpu_pct', '?'))}%*, память: *{esc(d.get('memory_pct', '?'))}%*")
        out.append(f"Версия: {esc(d.get('version', '?'))}")

    elif name == "pve_guests":
        out.append(f"Запущено: *{esc(d.get('running', 0))}*, "
                   f"VM {esc(d.get('vm_count', 0))} / CT {esc(d.get('ct_count', 0))}")
        for g in (d.get("stopped") or [])[:5]:
            out.append(f"⏹ {esc(g['type'])} {esc(g['id'])} {esc(g['name'])}")

    elif name == "pve_storage":
        for s in (d.get("storages") or [])[:6]:
            flag = "" if s["active"] else " ❌неактивно"
            out.append(f"{esc(s['name'])}: *{esc(s['used_pct'])}%* из {esc(s['total'])}{esc(flag)}")

    if not out:
        # Fall back to the check's own summary so no check ever renders empty.
        out.append(esc(result.summary))
    return out


_NEXT_STEPS = {
    "mail_deferred": [
        "Проверить SPF/DKIM/DMARC для домена отправителя",
        "Посмотреть /mail_errors_out — какие домены отказывают",
    ],
    "mail_errors_out": [
        "Проверить репутацию IP и записи SPF/DKIM/DMARC",
        "Если отказывает один домен — смотреть его политику в кодах отказа",
    ],
    "mail_errors_in": [
        "При росте SASL-ошибок — проверить fail2ban и сменить скомпрометированные пароли",
    ],
    "tls": ["Обновить сертификат до истечения срока", "Проверить автопродление certbot/MIAB"],
    "backup": ["Проверить лог задания бэкапа", "Убедиться, что хватает места на диске"],
    "services": ["Перезапустить упавший сервис через /restart", "Посмотреть journalctl -u <сервис>"],
    "system": ["Освободить место на заполненных дисках", "Перезагрузить, если ядро обновлено"],
    "updates": ["Установить обновления через /upgrade"],
    "fail2ban": ["Проверить источники брутфорса", "Убедиться, что нужные jail включены"],
    "vpn_status": ["Проверить, что интерфейс поднят и ключи пиров актуальны"],
    "pve_storage": ["Освободить место или расширить хранилище"],
    "pve_guests": ["Проверить, почему гости остановлены"],
}


def _next_steps(results: list[CheckResult]) -> list[str]:
    steps: list[str] = []
    for r in results:
        if r.status in ("ok",):
            continue
        for step in _NEXT_STEPS.get(r.check_name, []):
            if step not in steps:
                steps.append(step)
    return steps


# ── top-level renderers ─────────────────────────────────────────────────────

def format_check_results(
    results: list[CheckResult],
    host: str,
    title: str = "",
    llm_summary: str = "",
) -> str:
    if not results:
        return f"*{esc(title or 'Проверка')}* — {esc(host)}\nСтатус: {esc(STATUS_LABEL['unknown'])}\n\nНет данных\\."

    status = worst_status(results)
    lines = [
        f"*{esc(title or 'Проверка')}* — `{esc(host)}`",
        f"Статус: {STATUS_LABEL[status]}",
        "",
        "*Сводка*",
    ]

    if llm_summary:
        lines.append(esc(llm_summary))
    else:
        for r in results:
            lines.append(f"• {esc(r.summary)}")

    findings: list[str] = []
    budget = 22
    for r in results:
        if budget <= 0:
            findings.append("…")
            break
        block = _findings_for(r)[:budget]
        if len(results) > 1:
            findings.append(f"\n_{esc(r.check_name)}_")
        findings.extend(f"• {line}" for line in block)
        budget -= len(block)
    if findings:
        lines += ["", "*Находки*"] + findings

    steps = _next_steps(results)
    if steps:
        lines += ["", "*Что делать*"] + _bullets([esc(s) for s in steps], limit=5)

    return _truncate("\n".join(lines))


def format_action_result(result: CheckResult, title: str = "") -> str:
    lines = [
        f"*{esc(title or result.check_name)}* — `{esc(result.host)}`",
        f"Статус: {STATUS_LABEL.get(result.status, STATUS_LABEL['unknown'])}",
        "",
        "*Сводка*",
        esc(result.summary),
    ]
    extras = {k: v for k, v in (result.details or {}).items() if k != "allowed"}
    if extras:
        lines += ["", "*Детали*"] + _bullets(
            [f"{esc(k)}: {esc(v)}" for k, v in list(extras.items())[:6]]
        )
    if result.details.get("allowed"):
        lines += ["", "*Разрешены*", esc(", ".join(result.details["allowed"]))]
    return _truncate("\n".join(lines))


def format_confirmation(description: str, ttl_seconds: int) -> str:
    return (
        f"*Подтверждение действия*\n\n"
        f"Будет выполнено: {esc(description)}\n\n"
        f"Подтвердите в течение {esc(ttl_seconds)} секунд\\."
    )


def format_hosts(hosts, title: str = "Серверы") -> str:
    if not hosts:
        return f"*{esc(title)}*\n\nInventory пуст\\."
    lines = [f"*{esc(title)}*", ""]
    for h in hosts:
        tags = f" _{esc(' '.join(h.tags))}_" if h.tags else ""
        lines.append(f"• `{esc(h.alias)}` — {esc(h.host)} \\[{esc(h.profile)}\\]{tags}")
    return _truncate("\n".join(lines))


def format_error(message: str, host: str = "") -> str:
    where = f" — `{esc(host)}`" if host else ""
    return f"*Ошибка*{where}\n\n{esc(message)}"


def format_raw(result: CheckResult) -> str:
    """Raw output, shown only on explicit operator request."""
    if not result.raw:
        return esc("Сырой вывод для этой проверки не сохранён.")
    body = result.raw[:3000]
    return f"*Сырой вывод* — `{esc(result.check_name)}`\n```\n{body}\n```"
