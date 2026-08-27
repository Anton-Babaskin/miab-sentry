"""Shared fixtures.

The SSH layer is always faked: tests exercise parsers and control flow against
recorded command output, never a real host.
"""

from __future__ import annotations

import pytest

from miab_sentry.config import AppConfig, Inventory, InventoryHost
from miab_sentry.profiles import get_profile
from miab_sentry.ssh.executor import SSHResult


class FakeExecutor:
    """Stands in for SSHExecutor.

    Commands are resolved by whitelist key, so a test that names a key the
    profile does not define fails loudly instead of silently passing.
    """

    def __init__(self, host: InventoryHost, outputs: dict[str, SSHResult | str]):
        self._host = host
        self._outputs = outputs
        self.calls: list[tuple[str, dict]] = []
        self.actions: list[tuple[str, dict]] = []

    @property
    def host_alias(self) -> str:
        return self._host.alias

    @property
    def host_info(self) -> InventoryHost:
        return self._host

    def _lookup(self, key: str) -> SSHResult:
        value = self._outputs.get(key)
        if value is None:
            # Absent key models "command produced nothing", which must lead a
            # check to report unknown rather than a healthy zero.
            return SSHResult(stdout="", stderr="", exit_code=1, duration_ms=1)
        if isinstance(value, SSHResult):
            return value
        return SSHResult(stdout=value, stderr="", exit_code=0, duration_ms=1)

    async def run_check(self, key: str, profile, **kwargs) -> SSHResult:
        profile.spec(key)  # enforce the whitelist exactly as the real executor does
        self.calls.append((key, kwargs))
        return self._lookup(key)

    async def run_action(self, key: str, profile, **kwargs) -> SSHResult:
        profile.spec(key)
        self.actions.append((key, kwargs))
        return self._lookup(key)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return None


@pytest.fixture
def miab_host() -> InventoryHost:
    return InventoryHost(
        alias="miab-prod",
        host="mail.example.com",
        user="root",
        key_path="/tmp/key",
        profile="miab",
        extra={"tls_domains": ["mail.example.com"], "backup_path": "/home/user-data/backup"},
    )


@pytest.fixture
def generic_host() -> InventoryHost:
    return InventoryHost(
        alias="web-01", host="192.0.2.10", user="root", key_path="/tmp/key", profile="generic"
    )


@pytest.fixture
def inventory(miab_host, generic_host) -> Inventory:
    return Inventory(hosts=[miab_host, generic_host])


@pytest.fixture
def config(tmp_path) -> AppConfig:
    return AppConfig(
        telegram={"token": "t", "allowed_users": [1]},
        storage={"db_path": str(tmp_path / "audit.db")},
    )


@pytest.fixture
def miab_profile():
    return get_profile("miab")


@pytest.fixture
def make_executor(miab_host):
    def _make(outputs: dict, host=None):
        return FakeExecutor(host or miab_host, outputs)

    return _make
