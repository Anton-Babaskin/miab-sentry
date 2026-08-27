from __future__ import annotations

from miab_sentry.profiles.base import BaseProfile, CommandKeyError, CommandSpec
from miab_sentry.profiles.generic import GenericLinuxProfile
from miab_sentry.profiles.miab import MIABProfile
from miab_sentry.profiles.proxmox import ProxmoxProfile
from miab_sentry.profiles.vpn import VPNProfile

_REGISTRY: dict[str, type[BaseProfile]] = {
    "generic": GenericLinuxProfile,
    "miab": MIABProfile,
    "vpn": VPNProfile,
    "proxmox": ProxmoxProfile,
}


class UnknownProfileError(KeyError):
    """The inventory named a profile that does not exist."""


def get_profile(name: str) -> BaseProfile:
    """Instantiate a profile by name.

    Fails closed: an unknown name raises rather than silently degrading to the
    generic profile, which would run the wrong command set against a host.
    """
    try:
        return _REGISTRY[name]()
    except KeyError:
        raise UnknownProfileError(
            f"unknown profile {name!r}; available: {sorted(_REGISTRY)}"
        ) from None


def profile_names() -> list[str]:
    return sorted(_REGISTRY)


__all__ = [
    "BaseProfile",
    "CommandSpec",
    "CommandKeyError",
    "GenericLinuxProfile",
    "MIABProfile",
    "VPNProfile",
    "ProxmoxProfile",
    "UnknownProfileError",
    "get_profile",
    "profile_names",
]
