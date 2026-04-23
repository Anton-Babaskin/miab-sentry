"""Tests for check parsers using fixture SSH output (no real SSH)."""
import pytest
from unittest.mock import MagicMock

from miab_sentry.checks.system import SystemCheck
from miab_sentry.checks.updates import UpdatesCheck
from miab_sentry.checks.services import ServicesCheck
from miab_sentry.checks.mail import MailQueueCheck, MailDeferredCheck, MailErrorsOutCheck
from miab_sentry.checks.fail2ban import Fail2banCheck
from miab_sentry.checks.tls import TLSCheck
from miab_sentry.checks.backup import BackupCheck
from miab_sentry.ssh.executor import SSHResult
from miab_sentry.profiles.generic import GenericLinuxProfile


def _mock_executor(responses: dict) -> MagicMock:
    """Mock SSHExecutor that returns predefined SSHResults per command key."""
    profile = GenericLinuxProfile()
    executor = MagicMock()
    executor.host_alias = "test-host"
    executor.host_info = MagicMock()
    executor.host_info.alias = "test-host"
    executor.host_info.extra = {}

    def run_check(key, _profile, **kwargs):
        text = responses.get(key, "")
        return SSHResult(stdout=text, stderr="", exit_code=0, duration_ms=10)

    executor.run_check.side_effect = run_check
    return executor


class TestSystemCheck:
    def test_ok_system(self):
        executor = _mock_executor({
            "uptime": " 10:00:00 up 5 days,  1 user,  load average: 0.50, 0.40, 0.35",
            "reboot_required": "no",
            "disk_usage": "/       100G   40G   60G   40%\n/boot    1G  200M  800M   20%",
            "memory_usage": "Mem:          8192        2048        4096          512        2048        5632",
            "cpu_load": "0.50 0.40 0.35 1/100 1234",
        })
        result = SystemCheck().run(executor, GenericLinuxProfile())
        assert result.status == "ok"
        assert result.details["reboot_required"] is False
        assert result.details["load_1m"] == 0.5

    def test_warning_reboot_required(self):
        executor = _mock_executor({
            "uptime": " 10:00:00 up 1 day,  1 user,  load average: 0.10",
            "reboot_required": "yes",
            "disk_usage": "/    100G  10G  90G  10%",
            "memory_usage": "Mem: 8192 2048 4096 0 512 5632",
            "cpu_load": "0.10 0.10 0.10 1/50 111",
        })
        result = SystemCheck().run(executor, GenericLinuxProfile())
        assert result.status == "warning"
        assert result.details["reboot_required"] is True

    def test_error_disk_full(self):
        executor = _mock_executor({
            "uptime": " 10:00:00 up 1 day,  load average: 0.10",
            "reboot_required": "no",
            "disk_usage": "/    100G  97G   3G   97%",
            "memory_usage": "Mem: 8192 2048 4096 0 512 5632",
            "cpu_load": "0.10 0.10 0.10 1/50 111",
        })
        result = SystemCheck().run(executor, GenericLinuxProfile())
        assert result.status == "error"


class TestUpdatesCheck:
    def test_no_updates(self):
        executor = _mock_executor({
            "updates_count": "0",
            "security_updates_count": "0",
            "updates_list": "",
        })
        result = UpdatesCheck().run(executor, GenericLinuxProfile())
        assert result.status == "ok"
        assert result.details["total"] == 0

    def test_security_updates(self):
        executor = _mock_executor({
            "updates_count": "5",
            "security_updates_count": "3",
            "updates_list": "pkg1/jammy-security 1.0 amd64 [upgradable from: 0.9]\n" * 3,
        })
        result = UpdatesCheck().run(executor, GenericLinuxProfile())
        assert result.status == "warning"
        assert result.details["security"] == 3


class TestMailQueueCheck:
    def test_empty_queue(self):
        executor = _mock_executor({
            "mailq_count": "Mail queue is empty",
            "mailq_deferred_count": "0",
        })
        result = MailQueueCheck().run(executor, GenericLinuxProfile())
        assert result.status == "ok"
        assert result.details["total"] == 0

    def test_queue_with_deferred(self):
        executor = _mock_executor({
            "mailq_count": "-- 27 Kbytes in 27 Requests.",
            "mailq_deferred_count": "27",
        })
        result = MailQueueCheck().run(executor, GenericLinuxProfile())
        assert result.status == "warning"
        assert result.details["deferred"] == 27


class TestFail2banCheck:
    def test_not_running(self):
        ex = MagicMock()
        ex.host_alias = "test"
        ex.run_check.return_value = SSHResult(
            stdout="Connection refused", stderr="", exit_code=1, duration_ms=5
        )
        result = Fail2banCheck().run(ex, GenericLinuxProfile())
        assert result.status == "error"

    def test_running_with_jails(self):
        def run_check(key, profile, **kwargs):
            if key == "fail2ban_status":
                return SSHResult(
                    stdout="Status\n|- Number of jail:      2\n`- Jail list:   sshd, postfix-sasl",
                    stderr="", exit_code=0, duration_ms=5,
                )
            return SSHResult(
                stdout="Status for the jail: sshd\n|- Currently banned: 3\n`- Total banned: 10",
                stderr="", exit_code=0, duration_ms=5,
            )

        ex = MagicMock()
        ex.host_alias = "test"
        ex.run_check.side_effect = run_check
        result = Fail2banCheck().run(ex, GenericLinuxProfile())
        assert result.status == "ok"
        assert result.details["running"] is True
        assert "sshd" in result.details["jails"]


class TestActionsAllowlist:
    def test_restart_blocked_for_sshd(self):
        from miab_sentry.actions.services import RestartServiceAction
        profile = GenericLinuxProfile()

        ex = MagicMock()
        ex.host_alias = "test"

        result = RestartServiceAction().execute(ex, profile, "sshd")
        assert result.status == "error"
        assert "не разрешён" in result.summary
        ex.run_check.assert_not_called()

    def test_restart_allowed_for_postfix(self):
        from miab_sentry.actions.services import RestartServiceAction
        profile = GenericLinuxProfile()

        ex = MagicMock()
        ex.host_alias = "test"
        ex.run_check.return_value = SSHResult(stdout="", stderr="", exit_code=0, duration_ms=5)

        result = RestartServiceAction().execute(ex, profile, "postfix")
        assert result.status == "ok"
        ex.run_check.assert_called_once()
