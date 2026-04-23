"""Tests for SSHExecutor whitelist enforcement (no real SSH needed)."""
import pytest
from unittest.mock import MagicMock, patch

from miab_sentry.ssh.executor import SSHExecutor, CommandNotAllowed, SSHResult
from miab_sentry.profiles.generic import GenericLinuxProfile
from miab_sentry.profiles.base import CommandKeyError
from miab_sentry.config import InventoryHost, SSHConfig


def _make_host() -> InventoryHost:
    return InventoryHost(
        alias="test",
        host="127.0.0.1",
        port=22,
        user="root",
        key_path="/tmp/key",
        profile="generic",
    )


def _make_config() -> SSHConfig:
    return SSHConfig(connect_timeout=5, command_timeout=10, strict_host_key_checking=False)


class TestProfileWhitelist:
    def test_render_known_key(self):
        profile = GenericLinuxProfile()
        cmd = profile.render("uptime")
        assert cmd == "uptime"

    def test_render_unknown_key_raises(self):
        profile = GenericLinuxProfile()
        with pytest.raises(CommandKeyError):
            profile.render("rm_rf_everything")

    def test_render_with_substitution(self):
        profile = GenericLinuxProfile()
        cmd = profile.render("service_status", service="postfix")
        assert "postfix" in cmd
        assert "$service" not in cmd

    def test_can_restart_allowed(self):
        profile = GenericLinuxProfile()
        assert profile.can_restart("postfix") is True

    def test_can_restart_denied(self):
        profile = GenericLinuxProfile()
        assert profile.can_restart("sshd") is False


class TestSSHExecutorMocked:
    @patch("paramiko.SSHClient")
    def test_run_check_calls_profile_render(self, mock_ssh_cls):
        mock_client = MagicMock()
        mock_ssh_cls.return_value = mock_client

        stdout_mock = MagicMock()
        stdout_mock.read.return_value = b"up 5 days"
        stdout_mock.channel.recv_exit_status.return_value = 0
        stderr_mock = MagicMock()
        stderr_mock.read.return_value = b""

        mock_client.exec_command.return_value = (None, stdout_mock, stderr_mock)

        host = _make_host()
        config = _make_config()
        profile = GenericLinuxProfile()

        executor = SSHExecutor(host, config)
        executor._client = mock_client  # bypass connect

        result = executor.run_check("uptime", profile)
        assert result.stdout == "up 5 days"
        assert result.exit_code == 0

    def test_unknown_key_raises_before_ssh(self):
        host = _make_host()
        config = _make_config()
        profile = GenericLinuxProfile()

        executor = SSHExecutor(host, config)
        # No SSH connection should be established for invalid key
        with pytest.raises(CommandKeyError):
            executor.run_check("__nonexistent__", profile)
