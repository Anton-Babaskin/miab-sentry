"""
Server profiles: the whitelist of commands a host may be asked to run.

A profile maps a stable *key* to a :class:`CommandSpec`. Nothing outside a
profile can construct a command, and a spec's parameters are validated and
quoted before substitution -- so neither operator config nor remote output can
turn an approved command shape into a different command.
"""

from __future__ import annotations

import logging
from abc import ABC
from dataclasses import dataclass, field
from string import Template

from miab_sentry.ssh.params import ParamType, ParamValidationError

logger = logging.getLogger(__name__)


class CommandKeyError(KeyError):
    """The requested command key is not in this profile's whitelist."""


@dataclass(frozen=True)
class CommandSpec:
    """One approved command shape.

    ``template`` is a :class:`string.Template` using ``$name`` placeholders.
    Every placeholder must have a matching entry in ``params``; the constructor
    enforces this so a typo cannot silently produce an unsubstituted command.

    ``mutating`` marks commands that change remote state. The executor refuses
    to run these through the read-only path, so a mutation can only happen via
    an action that went through confirmation.
    """

    template: str
    params: dict[str, ParamType] = field(default_factory=dict)
    mutating: bool = False
    # Commands like `apt-get upgrade` legitimately outlive the default timeout.
    timeout: int | None = None

    def __post_init__(self) -> None:
        placeholders = self.placeholders()
        declared = set(self.params)
        if placeholders != declared:
            missing = placeholders - declared
            extra = declared - placeholders
            raise ValueError(
                f"CommandSpec parameter mismatch for {self.template!r}: "
                f"undeclared={sorted(missing)} unused={sorted(extra)}"
            )

    def placeholders(self) -> set[str]:
        return {
            m.group("named") or m.group("braced")
            for m in Template.pattern.finditer(self.template)
            if m.group("named") or m.group("braced")
        }

    def render(self, **kwargs) -> str:
        """Validate and quote every parameter, then substitute.

        Raises ParamValidationError if any value is rejected, or KeyError if a
        declared parameter was not supplied.
        """
        safe: dict[str, str] = {}
        for name, param_type in self.params.items():
            if name not in kwargs:
                raise ParamValidationError(f"missing required parameter {name!r}")
            safe[name] = param_type.quote(kwargs[name])
        unexpected = set(kwargs) - set(self.params)
        if unexpected:
            raise ParamValidationError(
                f"unexpected parameters for this command: {sorted(unexpected)}"
            )
        # substitute (not safe_substitute): __post_init__ guarantees full coverage,
        # so a KeyError here is a genuine bug rather than something to paper over.
        return Template(self.template).substitute(**safe)


class BaseProfile(ABC):
    """Base class for host profiles.

    Subclasses populate :attr:`COMMANDS`. Lookups are resolved through the MRO
    so a profile can inherit a parent's whitelist and override selectively.
    """

    COMMANDS: dict[str, CommandSpec] = {}
    MAIL_SERVICES: list[str] = []
    ALLOWED_RESTART_SERVICES: set[str] = set()
    # Checks that make sense for this profile; used by the registry and the LLM
    # check catalogue so a WireGuard box is never asked about mail queues.
    SUPPORTED_CHECKS: set[str] = set()

    @classmethod
    def spec(cls, key: str) -> CommandSpec:
        try:
            return cls.COMMANDS[key]
        except KeyError:
            raise CommandKeyError(
                f"command key {key!r} is not whitelisted in {cls.__name__}. "
                f"Available: {sorted(cls.COMMANDS)}"
            ) from None

    def render(self, key: str, **kwargs) -> str:
        return self.spec(key).render(**kwargs)

    def is_mutating(self, key: str) -> bool:
        return self.spec(key).mutating

    def timeout_for(self, key: str) -> int | None:
        return self.spec(key).timeout

    def has_command(self, key: str) -> bool:
        return key in self.COMMANDS

    def command_keys(self) -> set[str]:
        return set(self.COMMANDS)

    def can_restart(self, service: str) -> bool:
        return service in self.ALLOWED_RESTART_SERVICES

    def supports(self, check_name: str) -> bool:
        return check_name in self.SUPPORTED_CHECKS
