"""Executor gating. The transport itself is asyncssh's concern, not ours."""

import pytest

from miab_sentry.profiles import get_profile
from miab_sentry.profiles.base import CommandKeyError
from miab_sentry.ssh.executor import CommandNotAllowed, SSHExecutor
from miab_sentry.ssh.params import ParamValidationError


@pytest.fixture
def executor(miab_host, config):
    return SSHExecutor(miab_host, config.ssh)


async def test_unknown_command_key_never_connects(executor, miab_profile):
    """Validation happens before any network activity."""
    with pytest.raises(CommandKeyError):
        await executor.run_check("rm_rf_slash", miab_profile)
    assert executor._conn is None


async def test_mutating_command_is_refused_on_the_check_path(executor, miab_profile):
    """reboot_host must not be reachable except through a confirmed action."""
    with pytest.raises(CommandNotAllowed):
        await executor.run_check("reboot_host", miab_profile)
    with pytest.raises(CommandNotAllowed):
        await executor.run_check("install_updates", miab_profile)
    with pytest.raises(CommandNotAllowed):
        await executor.run_check("restart_service", miab_profile, service="postfix")
    assert executor._conn is None


async def test_bad_parameter_never_connects(executor, miab_profile):
    with pytest.raises(ParamValidationError):
        await executor.run_check("service_status", miab_profile, service="postfix; reboot")
    assert executor._conn is None


def test_every_mutating_command_has_an_action():
    """A mutating whitelist entry with no action class is unreachable by design
    -- or worse, reachable with no confirmation. Neither should exist."""
    from miab_sentry.actions import ALL_ACTIONS

    for name in ("generic", "miab", "vpn", "proxmox"):
        profile = get_profile(name)
        for key, spec in profile.COMMANDS.items():
            if spec.mutating:
                assert key in ALL_ACTIONS, f"{name}.{key} mutates but has no action class"


def test_action_timeouts_exceed_check_timeouts(config):
    """apt upgrade under the 30s check timeout always 'failed' while still running."""
    profile = get_profile("generic")
    assert profile.timeout_for("install_updates") > config.ssh.command_timeout
