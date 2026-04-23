from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class RouteType(Enum):
    CHECK = "check"
    ACTION = "action"
    SPECIAL = "special"  # hosts listing, etc.


@dataclass
class Route:
    route_type: RouteType
    check_names: list[str] = field(default_factory=list)
    action_name: str = ""


COMMAND_ROUTES: dict[str, Route] = {
    # Special
    "hosts": Route(route_type=RouteType.SPECIAL),

    # Check commands
    "health": Route(RouteType.CHECK, ["system", "services", "mail_queue"]),
    "system": Route(RouteType.CHECK, ["system"]),
    "updates": Route(RouteType.CHECK, ["updates"]),
    "services": Route(RouteType.CHECK, ["services"]),
    "mailq": Route(RouteType.CHECK, ["mail_queue"]),
    "mailq_deferred": Route(RouteType.CHECK, ["mail_deferred"]),
    "mail_errors_out": Route(RouteType.CHECK, ["mail_errors_out"]),
    "mail_errors_in": Route(RouteType.CHECK, ["mail_errors_in"]),
    "stats_senders": Route(RouteType.CHECK, ["stats_senders"]),
    "stats_domains": Route(RouteType.CHECK, ["stats_domains"]),
    "fail2ban": Route(RouteType.CHECK, ["fail2ban"]),
    "tls": Route(RouteType.CHECK, ["tls"]),
    "backup": Route(RouteType.CHECK, ["backup"]),

    # Action commands (require confirmation)
    "restart": Route(RouteType.ACTION, action_name="restart_service"),
    "upgrade": Route(RouteType.ACTION, action_name="install_updates"),
    "reboot": Route(RouteType.ACTION, action_name="reboot"),
}


def resolve(command: str) -> Optional[Route]:
    return COMMAND_ROUTES.get(command.lstrip("/").split()[0])
