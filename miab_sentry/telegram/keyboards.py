"""Inline keyboards, generated from the command registry.

All callback_data is ``kind:payload`` with ``:`` as the separator. Host aliases
are validated as identifiers at inventory load, so they never contain ``:`` and
positional splitting is safe. Telegram caps callback_data at 64 bytes, which
:func:`_data` enforces rather than letting the API reject the message.
"""

from __future__ import annotations

from telegram import InlineKeyboardButton, InlineKeyboardMarkup

from miab_sentry.core.registry import ROUTES, SECTIONS, RouteKind, sections_for_profile

CB_LIMIT = 64


def _data(*parts: str) -> str:
    data = ":".join(str(p) for p in parts)
    if len(data.encode()) > CB_LIMIT:  # pragma: no cover - guarded by alias validation
        raise ValueError(f"callback_data too long: {data!r}")
    return data


def main_menu(host: str, supported_checks: set[str]) -> InlineKeyboardMarkup:
    """Sections available for this host's profile."""
    grouped = sections_for_profile(supported_checks)
    rows = []
    row: list[InlineKeyboardButton] = []
    for key in SECTIONS:
        if key not in grouped:
            continue
        row.append(InlineKeyboardButton(SECTIONS[key], callback_data=_data("sec", key, host)))
        if len(row) == 2:
            rows.append(row)
            row = []
    if row:
        rows.append(row)
    rows.append([InlineKeyboardButton("🖧 Другой сервер", callback_data=_data("hosts"))])
    return InlineKeyboardMarkup(rows)


def section_menu(section: str, host: str, supported_checks: set[str]) -> InlineKeyboardMarkup:
    grouped = sections_for_profile(supported_checks)
    rows = []
    row: list[InlineKeyboardButton] = []
    for route in grouped.get(section, []):
        if route.kind is RouteKind.ACTION and route.args:
            # Commands taking a free argument (e.g. /restart <service>) cannot
            # be reduced to a single button; they stay typed.
            continue
        kind = "act" if route.kind is RouteKind.ACTION else "run"
        row.append(
            InlineKeyboardButton(route.title, callback_data=_data(kind, route.command, host))
        )
        if len(row) == 2:
            rows.append(row)
            row = []
    if row:
        rows.append(row)
    rows.append([InlineKeyboardButton("‹ Назад", callback_data=_data("menu", host))])
    return InlineKeyboardMarkup(rows)


def host_list(aliases: list[str]) -> InlineKeyboardMarkup:
    rows = []
    row: list[InlineKeyboardButton] = []
    for alias in aliases[:40]:
        row.append(InlineKeyboardButton(alias, callback_data=_data("host", alias)))
        if len(row) == 2:
            rows.append(row)
            row = []
    if row:
        rows.append(row)
    return InlineKeyboardMarkup(rows)


def confirmation(action_id: str) -> InlineKeyboardMarkup:
    return InlineKeyboardMarkup(
        [
            [
                InlineKeyboardButton("✅ Подтвердить", callback_data=_data("ok", action_id)),
                InlineKeyboardButton("❌ Отмена", callback_data=_data("no", action_id)),
            ]
        ]
    )


def followup(host: str, check_names: list[str], supported: set[str]) -> InlineKeyboardMarkup | None:
    """Context-sensitive next actions after a check result.

    Buttons are real callbacks that run the follow-up command, not hints.
    """
    suggestions: list[tuple[str, str]] = []

    def add(command: str) -> None:
        route = ROUTES.get(command)
        if not route or any(c == command for c, _ in suggestions):
            return
        if route.kind is RouteKind.CHECKS and not set(route.checks) <= supported:
            return
        suggestions.append((command, route.title))

    for name in check_names:
        if name in ("mail_queue", "mail_deferred"):
            add("mailq_deferred")
            add("mail_errors_out")
        elif name == "mail_errors_out":
            add("stats_domains")
            add("tls")
        elif name == "mail_errors_in":
            add("fail2ban")
        elif name == "updates":
            add("upgrade")
        elif name == "services":
            add("system")
        elif name == "system":
            add("updates")
        elif name in ("vpn_status", "vpn_traffic"):
            add("vpn")
        elif name.startswith("pve_"):
            add("pve")

    if not suggestions:
        return None

    rows = []
    row: list[InlineKeyboardButton] = []
    for command, title in suggestions[:4]:
        kind = "act" if ROUTES[command].kind is RouteKind.ACTION else "run"
        row.append(InlineKeyboardButton(title, callback_data=_data(kind, command, host)))
        if len(row) == 2:
            rows.append(row)
            row = []
    if row:
        rows.append(row)
    rows.append([InlineKeyboardButton("☰ Меню", callback_data=_data("menu", host))])
    return InlineKeyboardMarkup(rows)
