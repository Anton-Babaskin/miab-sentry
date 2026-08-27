"""Asynchronous SSH execution of whitelisted commands.

Design notes:

* **asyncssh, not paramiko.** The bot runs on a single asyncio event loop;
  a blocking SSH client either freezes every user or needs a thread pool.
* **Wall-clock timeouts.** ``asyncio.wait_for`` bounds the whole command,
  including process exit -- not just a socket read, which is all the previous
  implementation bounded.
* **Bounded output.** Output is read in chunks up to ``max_output_bytes`` so a
  runaway command cannot exhaust the control node's memory.
* **Mutating commands are gated.** ``run_check`` refuses any command marked
  ``mutating``; only ``run_action``, reached through the confirmation flow,
  may run them.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Optional

import asyncssh

if TYPE_CHECKING:
    from miab_sentry.config import InventoryHost, SSHConfig
    from miab_sentry.profiles.base import BaseProfile

logger = logging.getLogger(__name__)

_CHUNK = 65536


class CommandNotAllowed(Exception):
    """A mutating command was requested through the read-only path."""


class SSHConnectionError(Exception):
    """The host could not be reached, authenticated, or the command failed to run."""


class SSHTimeout(SSHConnectionError):
    """The command exceeded its wall-clock budget."""


@dataclass
class SSHResult:
    stdout: str
    stderr: str
    exit_code: int
    duration_ms: int
    truncated: bool = False

    @property
    def ok(self) -> bool:
        return self.exit_code == 0


async def _read_capped(stream, limit: int) -> tuple[str, bool]:
    """Read up to ``limit`` bytes-worth of text; report whether we stopped early."""
    parts: list[str] = []
    total = 0
    while total < limit:
        chunk = await stream.read(min(_CHUNK, limit - total))
        if not chunk:
            return "".join(parts), False
        parts.append(chunk)
        total += len(chunk)
    return "".join(parts)[:limit], True


class SSHExecutor:
    """Runs whitelisted commands on one host, reusing an authenticated connection."""

    def __init__(self, host: "InventoryHost", ssh_config: "SSHConfig"):
        self._host = host
        self._cfg = ssh_config
        self._conn: Optional[asyncssh.SSHClientConnection] = None
        self._last_used: float = 0.0
        self._lock = asyncio.Lock()

    @property
    def host_alias(self) -> str:
        return self._host.alias

    @property
    def host_info(self) -> "InventoryHost":
        return self._host

    # ── public API ──────────────────────────────────────────────────────────

    async def run_check(self, key: str, profile: "BaseProfile", **kwargs) -> SSHResult:
        """Run a read-only whitelisted command.

        Raises CommandKeyError if the key is not whitelisted, ParamValidationError
        if any argument is rejected, and CommandNotAllowed if the command mutates
        state (those must go through the confirmation flow).
        """
        spec = profile.spec(key)
        if spec.mutating:
            raise CommandNotAllowed(
                f"{key!r} changes remote state and cannot run as a check; "
                "it must go through a confirmed action"
            )
        return await self._run(spec.render(**kwargs), self._cfg.command_timeout)

    async def run_action(self, key: str, profile: "BaseProfile", **kwargs) -> SSHResult:
        """Run a whitelisted command that may mutate state.

        Callers are responsible for having obtained operator confirmation.
        """
        spec = profile.spec(key)
        timeout = spec.timeout or (
            self._cfg.action_timeout if spec.mutating else self._cfg.command_timeout
        )
        return await self._run(spec.render(**kwargs), timeout)

    async def close(self) -> None:
        async with self._lock:
            await self._close_locked()

    async def __aenter__(self) -> "SSHExecutor":
        return self

    async def __aexit__(self, *_) -> None:
        await self.close()

    # ── internals ───────────────────────────────────────────────────────────

    async def _close_locked(self) -> None:
        if self._conn is not None:
            conn, self._conn = self._conn, None
            conn.close()
            try:
                await conn.wait_closed()
            except Exception:  # noqa: BLE001 - closing must never raise upward
                logger.debug("error while closing connection to %s", self._host.alias)

    def _known_hosts(self):
        """Resolve asyncssh's known_hosts argument.

        ``None`` disables verification entirely. That is a real MITM exposure
        for a bot holding root keys, so it is opt-in and logged loudly.
        """
        if not self._cfg.strict_host_key_checking:
            logger.warning(
                "host key verification is DISABLED for %s - "
                "set ssh.strict_host_key_checking: true in production",
                self._host.alias,
            )
            return None
        if self._cfg.known_hosts_path:
            return self._cfg.known_hosts_path
        return ()  # asyncssh default: ~/.ssh/known_hosts

    async def _connect(self) -> asyncssh.SSHClientConnection:
        try:
            return await asyncio.wait_for(
                asyncssh.connect(
                    host=self._host.host,
                    port=self._host.port,
                    username=self._host.user,
                    client_keys=[self._host.key_path],
                    known_hosts=self._known_hosts(),
                    # Never fall back to an agent or ambient keys: the key in
                    # inventory is the only credential this host should use.
                    agent_path=None,
                ),
                timeout=self._cfg.connect_timeout,
            )
        except asyncio.TimeoutError as exc:
            raise SSHTimeout(
                f"{self._host.alias}: connection timed out after "
                f"{self._cfg.connect_timeout}s"
            ) from exc
        except asyncssh.HostKeyNotVerifiable as exc:
            raise SSHConnectionError(
                f"{self._host.alias}: host key not verifiable ({exc}). "
                "Add the key to known_hosts, or set ssh.known_hosts_path."
            ) from exc
        except asyncssh.PermissionDenied as exc:
            raise SSHConnectionError(
                f"{self._host.alias}: SSH authentication failed for "
                f"{self._host.user} with key {self._host.key_path} ({exc})"
            ) from exc
        except (OSError, asyncssh.Error) as exc:
            raise SSHConnectionError(
                f"{self._host.alias}: cannot connect to "
                f"{self._host.host}:{self._host.port} ({exc})"
            ) from exc

    async def _get_conn(self) -> asyncssh.SSHClientConnection:
        now = time.monotonic()
        if self._conn is not None:
            idle = now - self._last_used
            if idle > self._cfg.connection_idle_ttl:
                await self._close_locked()
            else:
                return self._conn
        self._conn = await self._connect()
        return self._conn

    async def _run(self, command: str, timeout: int) -> SSHResult:
        async with self._lock:
            conn = await self._get_conn()
            t0 = time.monotonic()
            try:
                result = await asyncio.wait_for(
                    self._exec(conn, command), timeout=timeout
                )
            except asyncio.TimeoutError as exc:
                # The connection state is unknown after a timeout; drop it so the
                # next command starts clean rather than inheriting a stuck channel.
                await self._close_locked()
                raise SSHTimeout(
                    f"{self._host.alias}: command exceeded {timeout}s and was abandoned"
                ) from exc
            except (OSError, asyncssh.Error) as exc:
                await self._close_locked()
                raise SSHConnectionError(
                    f"{self._host.alias}: command failed to run ({exc})"
                ) from exc

            self._last_used = time.monotonic()
            stdout, stderr, exit_code, truncated = result
            duration_ms = int((self._last_used - t0) * 1000)
            logger.debug(
                "ssh[%s] exit=%s dur=%dms truncated=%s cmd=%.120s",
                self._host.alias, exit_code, duration_ms, truncated, command,
            )
            return SSHResult(
                stdout=stdout,
                stderr=stderr,
                exit_code=exit_code,
                duration_ms=duration_ms,
                truncated=truncated,
            )

    async def _exec(self, conn, command: str) -> tuple[str, str, int, bool]:
        limit = self._cfg.max_output_bytes
        async with conn.create_process(command, encoding="utf-8", errors="replace") as proc:
            # Read both streams concurrently: draining one fully before the other
            # can deadlock when the second fills its window.
            (out, out_trunc), (err, _) = await asyncio.gather(
                _read_capped(proc.stdout, limit),
                _read_capped(proc.stderr, max(limit // 8, 4096)),
            )
            await proc.wait()
            exit_code = proc.exit_status
        # A command killed by a signal reports exit_status None.
        return out, err, -1 if exit_code is None else exit_code, out_trunc
