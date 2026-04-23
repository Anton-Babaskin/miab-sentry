from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from typing import Optional, TYPE_CHECKING

import paramiko

if TYPE_CHECKING:
    from miab_sentry.config import InventoryHost, SSHConfig
    from miab_sentry.profiles.base import BaseProfile

logger = logging.getLogger(__name__)


class CommandNotAllowed(Exception):
    pass


class SSHConnectionError(Exception):
    pass


@dataclass
class SSHResult:
    stdout: str
    stderr: str
    exit_code: int
    duration_ms: int

    @property
    def ok(self) -> bool:
        return self.exit_code == 0


class SSHExecutor:
    """
    Executes whitelisted commands on a remote host via SSH.
    Only commands rendered by a profile's whitelist can be run.
    """

    def __init__(self, host: "InventoryHost", ssh_config: "SSHConfig"):
        self._host = host
        self._cfg = ssh_config
        self._client: Optional[paramiko.SSHClient] = None

    @property
    def host_alias(self) -> str:
        return self._host.alias

    @property
    def host_info(self) -> "InventoryHost":
        return self._host

    def run_check(self, key: str, profile: "BaseProfile", **kwargs) -> SSHResult:
        """
        Render command from profile whitelist by key, then execute.
        Raises CommandNotAllowed if key is not in the profile.
        """
        command = profile.render(key, **kwargs)
        return self._execute(command)

    def _get_client(self) -> paramiko.SSHClient:
        if self._client is not None:
            transport = self._client.get_transport()
            if transport and transport.is_active():
                return self._client
            self._client = None

        client = paramiko.SSHClient()
        if self._cfg.strict_host_key_checking:
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
        else:
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

        try:
            client.connect(
                hostname=self._host.host,
                port=self._host.port,
                username=self._host.user,
                key_filename=self._host.key_path,
                timeout=self._cfg.connect_timeout,
                banner_timeout=self._cfg.banner_timeout,
                look_for_keys=False,
                allow_agent=False,
            )
        except Exception as e:
            raise SSHConnectionError(
                f"Cannot connect to {self._host.alias} ({self._host.host}:{self._host.port}): {e}"
            ) from e

        self._client = client
        return client

    def _execute(self, command: str) -> SSHResult:
        client = self._get_client()
        t0 = time.monotonic()
        try:
            _, stdout_ch, stderr_ch = client.exec_command(
                command, timeout=self._cfg.command_timeout
            )
            out = stdout_ch.read().decode("utf-8", errors="replace")
            err = stderr_ch.read().decode("utf-8", errors="replace")
            code = stdout_ch.channel.recv_exit_status()
        except Exception as e:
            self._client = None
            raise SSHConnectionError(f"Command execution failed on {self._host.alias}: {e}") from e

        duration_ms = int((time.monotonic() - t0) * 1000)
        logger.debug(
            "SSH[%s] exit=%d dur=%dms cmd=%r",
            self._host.alias, code, duration_ms, command[:100],
        )
        return SSHResult(stdout=out, stderr=err, exit_code=code, duration_ms=duration_ms)

    def close(self):
        if self._client:
            try:
                self._client.close()
            except Exception:
                pass
            self._client = None

    def __enter__(self) -> "SSHExecutor":
        return self

    def __exit__(self, *_):
        self.close()
