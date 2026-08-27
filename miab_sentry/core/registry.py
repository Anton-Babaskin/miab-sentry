"""The single source of truth for commands.

Everything that needs to know "what commands exist and what do they do" reads
this table: Telegram handler registration, the /start help text, Telegram's
command autocomplete, the inline keyboards, and the callback router.

The previous implementation kept four copies of this mapping -- a dead
`router.py`, a list of one-line handler wrappers, a `check_map` inside the
callback handler, and a hand-written help string -- which drifted apart.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class RouteKind(Enum):
    CHECKS = "checks"
    ACTION = "action"


@dataclass(frozen=True)
class Route:
    command: str
    title: str
    description: str
    kind: RouteKind
    checks: tuple[str, ...] = ()
    action: str = ""
    # Positional arguments the command takes before the host alias,
    # e.g. /restart <service> <host>.
    args: tuple[str, ...] = ()
    # Section in the inline menu; None hides it from menus.
    section: Optional[str] = None

    @property
    def usage(self) -> str:
        parts = [f"/{self.command}"] + [f"<{a}>" for a in self.args] + ["<хост>"]
        return " ".join(parts)


def _c(command, title, description, checks, section=None):
    return Route(
        command=command,
        title=title,
        description=description,
        kind=RouteKind.CHECKS,
        checks=tuple(checks),
        section=section,
    )


def _a(command, title, description, action, args=(), section=None):
    return Route(
        command=command,
        title=title,
        description=description,
        kind=RouteKind.ACTION,
        action=action,
        args=tuple(args),
        section=section,
    )


SECTIONS: dict[str, str] = {
    "mail": "📬 Почта",
    "system": "🖥 Система",
    "security": "🔐 Безопасность",
    "backup": "📦 Бэкапы",
    "updates": "⚙️ Обновления",
    "virt": "🧱 Виртуализация",
    "vpn": "🔒 VPN",
}

ROUTES: dict[str, Route] = {
    r.command: r
    for r in [
        _c("health", "Здоровье", "Сводная проверка: система, сервисы, очередь",
           ["system", "services", "mail_queue"], "system"),
        _c("system", "Система", "CPU, память, диски, аптайм", ["system"], "system"),
        _c("services", "Сервисы", "Состояние systemd-юнитов", ["services"], "system"),
        _c("updates", "Обновления", "Доступные обновления пакетов", ["updates"], "updates"),
        _c("mailq", "Очередь", "Размер почтовой очереди", ["mail_queue"], "mail"),
        _c("mailq_deferred", "Отложенные", "Отложенные письма и причины",
           ["mail_deferred"], "mail"),
        _c("mail_errors_out", "Ошибки исходящей", "Отказы при отправке",
           ["mail_errors_out"], "mail"),
        _c("mail_errors_in", "Ошибки входящей", "Отклонённые входящие соединения",
           ["mail_errors_in"], "mail"),
        _c("stats_senders", "Топ отправителей", "Кто больше всех отправляет",
           ["stats_senders"], "mail"),
        _c("stats_domains", "Топ доменов", "Куда уходит больше всего писем",
           ["stats_domains"], "mail"),
        _c("fail2ban", "fail2ban", "Забаненные адреса и активные jail",
           ["fail2ban"], "security"),
        _c("tls", "TLS", "Срок действия сертификатов", ["tls"], "security"),
        _c("backup", "Бэкапы", "Свежесть резервных копий", ["backup"], "backup"),
        _c("miab", "Статус MIAB", "Встроенная диагностика Mail-in-a-Box",
           ["miab_status"], "system"),
        _c("vpn", "VPN", "Состояние интерфейса и пиров", ["vpn_status", "vpn_traffic"], "vpn"),
        _c("pve", "Proxmox", "Узел, гости и хранилища",
           ["pve_node", "pve_guests", "pve_storage"], "virt"),
        _a("restart", "Перезапуск сервиса", "Перезапустить сервис",
           "restart_service", args=("сервис",), section="system"),
        _a("upgrade", "Обновить", "Установить обновления пакетов",
           "install_updates", section="updates"),
        _a("reboot", "Перезагрузка", "Перезагрузить хост", "reboot_host", section="system"),
    ]
}


def resolve(command: str) -> Optional[Route]:
    """Look up a route by command name or '/command ...' text."""
    if not command:
        return None
    head = command.lstrip("/").split()
    if not head:
        return None
    # Strip the @botname suffix Telegram adds in group chats.
    return ROUTES.get(head[0].split("@")[0])


def routes_for_profile(supported_checks: set[str]) -> list[Route]:
    """Routes whose checks the profile actually supports.

    Actions are always offered; a check route is offered only if every check it
    runs exists for that profile, so a WireGuard box is never shown /mailq.
    """
    out = []
    for route in ROUTES.values():
        if route.kind is RouteKind.ACTION:
            out.append(route)
        elif route.checks and set(route.checks) <= supported_checks:
            out.append(route)
    return out


def sections_for_profile(supported_checks: set[str]) -> dict[str, list[Route]]:
    grouped: dict[str, list[Route]] = {}
    for route in routes_for_profile(supported_checks):
        if route.section:
            grouped.setdefault(route.section, []).append(route)
    return grouped


def check_routes() -> list[Route]:
    return [r for r in ROUTES.values() if r.kind is RouteKind.CHECKS]


def action_routes() -> list[Route]:
    return [r for r in ROUTES.values() if r.kind is RouteKind.ACTION]


def telegram_command_list() -> list[tuple[str, str]]:
    """Pairs for Application.bot.set_my_commands, so autocomplete works."""
    return [(r.command, r.description[:256]) for r in ROUTES.values()]
