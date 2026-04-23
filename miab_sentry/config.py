from __future__ import annotations

from typing import Literal, Optional
import yaml
from pydantic import BaseModel, Field


class TelegramConfig(BaseModel):
    token: str
    allowed_users: list[int]


class SSHConfig(BaseModel):
    connect_timeout: int = 10
    command_timeout: int = 30
    banner_timeout: int = 15
    strict_host_key_checking: bool = False


class LLMConfig(BaseModel):
    provider: Literal["off", "anthropic", "openai", "openrouter"] = "off"
    api_key: str = ""
    model: str = ""
    dispatch_model: str = ""
    base_url: str = ""
    summarize_commands: bool = False


class StorageConfig(BaseModel):
    db_path: str = "data/audit.db"


class AppConfig(BaseModel):
    telegram: TelegramConfig
    ssh: SSHConfig = Field(default_factory=SSHConfig)
    llm: LLMConfig = Field(default_factory=LLMConfig)
    storage: StorageConfig = Field(default_factory=StorageConfig)


class InventoryHost(BaseModel):
    alias: str
    host: str
    port: int = 22
    user: str
    key_path: str
    profile: Literal["miab", "generic"] = "generic"
    tags: list[str] = Field(default_factory=list)
    extra: dict = Field(default_factory=dict)


class Inventory(BaseModel):
    hosts: list[InventoryHost] = Field(default_factory=list)

    def get(self, alias: str) -> Optional[InventoryHost]:
        for h in self.hosts:
            if h.alias == alias:
                return h
        return None

    def aliases(self) -> list[str]:
        return [h.alias for h in self.hosts]


def load_config(path: str = "config.yaml") -> AppConfig:
    with open(path) as f:
        data = yaml.safe_load(f)
    return AppConfig(**data)


def load_inventory(path: str = "inventory.yaml") -> Inventory:
    with open(path) as f:
        data = yaml.safe_load(f) or {}
    hosts = [InventoryHost(**h) for h in data.get("hosts", [])]
    return Inventory(hosts=hosts)
