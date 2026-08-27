"""
Validation and quoting for values interpolated into remote shell commands.

The whitelist in ``profiles`` guarantees only that the *shape* of a command is
approved. It says nothing about the values substituted into it. Every value
reaching a command string passes through a ``ParamType`` here, which:

1. rejects values that do not match the expected shape, and
2. hands back a canonical string that the caller wraps in ``shlex.quote``.

Both steps matter. Quoting alone is sufficient to stop shell injection, but
validation turns a silently mangled command into a loud, auditable refusal --
and keeps values sourced from *remote output* (fail2ban jail names, systemd
unit names) from ever reaching a shell in an unexpected form.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from typing import Any, Callable


class ParamValidationError(ValueError):
    """A value failed validation and must not reach a shell."""


# Characters that must never appear in any parameter, regardless of type.
# NUL and newline are the two that survive naive quoting schemes; the C0
# control range is rejected because no legitimate value contains it.
_FORBIDDEN = re.compile(r"[\x00-\x1f\x7f]")

_IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@+-]{0,63}$")
_LABEL_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_VMID_RE = re.compile(r"^[1-9][0-9]{0,9}$")
_STORAGE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,15}$")
# Path characters we accept. Deliberately an allowlist: shell metacharacters
# are quoted safely, but a backup path containing them is always a mistake or
# an attack, and refusing early gives a far clearer error than a weird stat.
_PATH_RE = re.compile(r"^/[A-Za-z0-9._@+:,=/ -]{0,4095}$")


@dataclass(frozen=True)
class ParamType:
    """A named validator producing a canonical, quote-ready string."""

    name: str
    _validator: Callable[[Any], str]

    def validate(self, value: Any) -> str:
        """Return the canonical string form, or raise ParamValidationError."""
        if value is None:
            raise ParamValidationError(f"{self.name}: value is required")
        if isinstance(value, str) and _FORBIDDEN.search(value):
            raise ParamValidationError(
                f"{self.name}: control characters are not allowed"
            )
        return self._validator(value)

    def quote(self, value: Any) -> str:
        """Validate, then return a shell-safe token."""
        return shlex.quote(self.validate(value))


def _ident(value: Any) -> str:
    text = str(value)
    if not _IDENT_RE.match(text):
        raise ParamValidationError(
            f"identifier {text!r} is not allowed "
            "(expected letters, digits, and . _ @ + - up to 64 chars)"
        )
    return text


def _hostname(value: Any) -> str:
    text = str(value).rstrip(".")
    if not text or len(text) > 253:
        raise ParamValidationError(f"hostname {value!r} has invalid length")
    for label in text.split("."):
        if not _LABEL_RE.match(label):
            raise ParamValidationError(f"hostname {value!r} has an invalid label {label!r}")
    return text


def _port(value: Any) -> str:
    # bool is an int subclass; reject it explicitly so True does not become "1".
    if isinstance(value, bool):
        raise ParamValidationError("port must be an integer, not a boolean")
    try:
        port = int(value)
    except (TypeError, ValueError) as exc:
        raise ParamValidationError(f"port {value!r} is not an integer") from exc
    if not 1 <= port <= 65535:
        raise ParamValidationError(f"port {port} is out of range 1-65535")
    return str(port)


def _abs_path(value: Any) -> str:
    text = str(value)
    if not text.startswith("/"):
        raise ParamValidationError(f"path {text!r} must be absolute")
    if not _PATH_RE.match(text):
        raise ParamValidationError(
            f"path {text!r} contains characters that are not allowed "
            "(letters, digits, and . _ @ + : , = / - and space)"
        )
    if ".." in text.split("/"):
        raise ParamValidationError(f"path {text!r} must not contain '..'")
    return text


def _vmid(value: Any) -> str:
    text = str(value)
    if not _VMID_RE.match(text):
        raise ParamValidationError(f"VM/CT id {text!r} must be a positive integer")
    return text


def _storage(value: Any) -> str:
    text = str(value)
    if not _STORAGE_RE.match(text):
        raise ParamValidationError(f"storage id {text!r} is not allowed")
    return text


def _iface(value: Any) -> str:
    text = str(value)
    if not _IFACE_RE.match(text):
        raise ParamValidationError(f"interface name {text!r} is not allowed")
    return text


def _count(value: Any) -> str:
    """A small non-negative integer, for things like `tail -n`."""
    if isinstance(value, bool):
        raise ParamValidationError("count must be an integer, not a boolean")
    try:
        n = int(value)
    except (TypeError, ValueError) as exc:
        raise ParamValidationError(f"count {value!r} is not an integer") from exc
    if not 0 <= n <= 100000:
        raise ParamValidationError(f"count {n} is out of range 0-100000")
    return str(n)


IDENT = ParamType("ident", _ident)
HOSTNAME = ParamType("hostname", _hostname)
PORT = ParamType("port", _port)
ABS_PATH = ParamType("path", _abs_path)
VMID = ParamType("vmid", _vmid)
STORAGE = ParamType("storage", _storage)
IFACE = ParamType("iface", _iface)
COUNT = ParamType("count", _count)

__all__ = [
    "ParamValidationError",
    "ParamType",
    "IDENT",
    "HOSTNAME",
    "PORT",
    "ABS_PATH",
    "VMID",
    "STORAGE",
    "IFACE",
    "COUNT",
]
