"""Configuration and inventory models.

Everything an operator can write in YAML is validated here, at load time.
In particular :class:`HostExtra` gives ``extra`` a real schema -- previously it
was an untyped ``dict`` whose values were annotated ``int`` but never coerced,
which let a config file smuggle shell metacharacters into remote commands.
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal, Optional

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from miab_sentry.ssh.params import (
    ABS_PATH,
    HOSTNAME,
    IDENT,
    PORT,
    STORAGE,
    VMID,
    ParamValidationError,
)

ProfileName = Literal["miab", "generic", "vpn", "proxmox"]


class ConfigError(Exception):
    """Configuration or inventory could not be loaded."""


class TelegramConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str
    allowed_users: list[int] = Field(default_factory=list)
    # Optional second gate: when set, the bot ignores chats not listed here.
    allowed_chats: list[int] = Field(default_factory=list)


class SSHConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    connect_timeout: int = 10
    command_timeout: int = 30
    # Mutating commands (apt upgrade) legitimately run far longer than a check.
    action_timeout: int = 900
    # Cap on bytes read from a single command, so a runaway `cat` cannot
    # exhaust the control node's memory.
    max_output_bytes: int = 1_048_576
    strict_host_key_checking: bool = True
    known_hosts_path: Optional[str] = None
    # Reuse an authenticated connection across checks in the same batch.
    connection_idle_ttl: int = 60


class LLMConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: Literal["off", "anthropic", "openai", "openrouter"] = "off"
    api_key: str = ""
    # Model used to explain results in natural language.
    model: str = ""
    # Cheaper model used only to pick which checks to run. Falls back to `model`.
    dispatch_model: str = ""
    base_url: str = ""
    # Whether deterministic /commands also get an LLM summary. Off by default:
    # the formatter is fully capable on its own and this costs money per call.
    summarize_commands: bool = False
    request_timeout: int = 30
    max_retries: int = 2

    def effective_dispatch_model(self) -> str:
        return self.dispatch_model or self.model


class StorageConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    db_path: str = "data/audit.db"


class AppConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    telegram: TelegramConfig
    ssh: SSHConfig = Field(default_factory=SSHConfig)
    llm: LLMConfig = Field(default_factory=LLMConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)


def _validated(param_type, value, field_name: str):
    """Run a shell-parameter validator during config parsing.

    Catching bad values here means an operator sees the problem at startup
    rather than as a mangled command months later.
    """
    try:
        param_type.validate(value)
    except ParamValidationError as exc:
        raise ValueError(f"{field_name}: {exc}") from exc
    return value


class HostExtra(BaseModel):
    """Per-host options. Every field that reaches a shell is validated."""

    model_config = ConfigDict(extra="forbid")

    tls_domains: list[str] = Field(default_factory=list)
    tls_port: int = 443
    backup_path: Optional[str] = None
    # WireGuard / OpenVPN
    vpn_interface: str = "wg0"
    # Proxmox
    vmids: list[int] = Field(default_factory=list)
    storages: list[str] = Field(default_factory=list)

    @field_validator("tls_domains")
    @classmethod
    def _check_domains(cls, v: list[str]) -> list[str]:
        return [_validated(HOSTNAME, d, "tls_domains") for d in v]

    @field_validator("tls_port")
    @classmethod
    def _check_port(cls, v: int) -> int:
        return _validated(PORT, v, "tls_port")

    @field_validator("backup_path")
    @classmethod
    def _check_backup_path(cls, v: Optional[str]) -> Optional[str]:
        return None if v is None else _validated(ABS_PATH, v, "backup_path")

    @field_validator("vpn_interface")
    @classmethod
    def _check_iface(cls, v: str) -> str:
        from miab_sentry.ssh.params import IFACE

        return _validated(IFACE, v, "vpn_interface")

    @field_validator("vmids")
    @classmethod
    def _check_vmids(cls, v: list[int]) -> list[int]:
        return [_validated(VMID, i, "vmids") for i in v]

    @field_validator("storages")
    @classmethod
    def _check_storages(cls, v: list[str]) -> list[str]:
        return [_validated(STORAGE, s, "storages") for s in v]


class InventoryHost(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alias: str
    host: str
    port: int = 22
    user: str
    key_path: str
    profile: ProfileName = "generic"
    tags: list[str] = Field(default_factory=list)
    extra: HostExtra = Field(default_factory=HostExtra)

    @field_validator("alias")
    @classmethod
    def _check_alias(cls, v: str) -> str:
        # The alias is a dict key and a callback_data component; ':' would break
        # callback parsing, and it is never part of a legitimate alias.
        return _validated(IDENT, v, "alias")

    @field_validator("host")
    @classmethod
    def _check_host(cls, v: str) -> str:
        # Accept an IP or a hostname; both satisfy the hostname grammar.
        return _validated(HOSTNAME, v, "host")

    @field_validator("port")
    @classmethod
    def _check_port(cls, v: int) -> int:
        return _validated(PORT, v, "port")

    @field_validator("user")
    @classmethod
    def _check_user(cls, v: str) -> str:
        return _validated(IDENT, v, "user")


class Inventory(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hosts: list[InventoryHost] = Field(default_factory=list)

    @field_validator("hosts")
    @classmethod
    def _unique_aliases(cls, v: list[InventoryHost]) -> list[InventoryHost]:
        seen = set()
        for h in v:
            if h.alias in seen:
                raise ValueError(f"duplicate host alias {h.alias!r}")
            seen.add(h.alias)
        return v

    def get(self, alias: str) -> Optional[InventoryHost]:
        for h in self.hosts:
            if h.alias == alias:
                return h
        return None

    def aliases(self) -> list[str]:
        return [h.alias for h in self.hosts]


def _load_yaml(path: str, what: str) -> dict:
    p = Path(path)
    if not p.exists():
        raise ConfigError(f"{what} file not found: {path}")
    try:
        data = yaml.safe_load(p.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise ConfigError(f"{what} file {path} is not valid YAML: {exc}") from exc
    if data is None:
        raise ConfigError(f"{what} file {path} is empty")
    if not isinstance(data, dict):
        raise ConfigError(f"{what} file {path} must contain a mapping at the top level")
    return data


def load_config(path: str) -> AppConfig:
    try:
        return AppConfig(**_load_yaml(path, "config"))
    except ConfigError:
        raise
    except Exception as exc:
        raise ConfigError(f"invalid config in {path}: {exc}") from exc


def load_inventory(path: str) -> Inventory:
    try:
        return Inventory(**_load_yaml(path, "inventory"))
    except ConfigError:
        raise
    except Exception as exc:
        raise ConfigError(f"invalid inventory in {path}: {exc}") from exc
