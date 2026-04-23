from .base import BaseProfile
from .generic import GenericLinuxProfile
from .miab import MIABProfile

_REGISTRY: dict[str, BaseProfile] = {
    "generic": GenericLinuxProfile(),
    "miab": MIABProfile(),
}


def get_profile(name: str) -> BaseProfile:
    return _REGISTRY.get(name, _REGISTRY["generic"])


__all__ = ["BaseProfile", "GenericLinuxProfile", "MIABProfile", "get_profile"]
