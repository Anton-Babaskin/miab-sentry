from __future__ import annotations

from abc import ABC
from string import Template


class CommandKeyError(KeyError):
    pass


class BaseProfile(ABC):
    """
    Defines the whitelist of allowed SSH commands for a server profile.
    All commands are string templates; substitution happens via render().
    No command can be executed unless its key exists in COMMANDS.
    """

    COMMANDS: dict[str, str] = {}
    MAIL_SERVICES: list[str] = []
    ALLOWED_RESTART_SERVICES: set[str] = set()

    def render(self, key: str, **kwargs) -> str:
        if key not in self.COMMANDS:
            raise CommandKeyError(
                f"Command key {key!r} not in profile {self.__class__.__name__}. "
                f"Available: {sorted(self.COMMANDS)}"
            )
        return Template(self.COMMANDS[key]).safe_substitute(**kwargs)

    def has_command(self, key: str) -> bool:
        return key in self.COMMANDS

    def command_keys(self) -> set[str]:
        return set(self.COMMANDS.keys())

    def can_restart(self, service: str) -> bool:
        return service in self.ALLOWED_RESTART_SERVICES
