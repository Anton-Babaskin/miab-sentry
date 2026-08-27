from __future__ import annotations

from typing import Optional

from miab_sentry.actions.base import (
    ACTION_TTL_SECONDS,
    BaseAction,
    ConfirmOutcome,
    PendingAction,
    PendingActionStore,
)
from miab_sentry.actions.proxmox import (
    ProxmoxCTStartAction,
    ProxmoxCTStopAction,
    ProxmoxVMStartAction,
    ProxmoxVMStopAction,
)
from miab_sentry.actions.reboot import RebootAction
from miab_sentry.actions.services import RestartServiceAction
from miab_sentry.actions.updates import InstallUpdatesAction

_ACTION_CLASSES: list[type[BaseAction]] = [
    RestartServiceAction,
    InstallUpdatesAction,
    RebootAction,
    ProxmoxVMStartAction,
    ProxmoxVMStopAction,
    ProxmoxCTStartAction,
    ProxmoxCTStopAction,
]

ALL_ACTIONS: dict[str, type[BaseAction]] = {a.NAME: a for a in _ACTION_CLASSES}


def get_action(name: str) -> Optional[BaseAction]:
    cls = ALL_ACTIONS.get(name)
    return cls() if cls else None


def action_names() -> list[str]:
    return list(ALL_ACTIONS)


__all__ = [
    "ACTION_TTL_SECONDS",
    "ALL_ACTIONS",
    "BaseAction",
    "ConfirmOutcome",
    "PendingAction",
    "PendingActionStore",
    "get_action",
    "action_names",
]
