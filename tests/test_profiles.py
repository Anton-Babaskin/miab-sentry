"""Tests for profile command rendering and whitelist correctness."""
import pytest

from miab_sentry.profiles.base import CommandKeyError
from miab_sentry.profiles.generic import GenericLinuxProfile
from miab_sentry.profiles.miab import MIABProfile
from miab_sentry.profiles import get_profile


class TestGenericProfile:
    def setup_method(self):
        self.profile = GenericLinuxProfile()

    def test_all_required_keys_present(self):
        required = {
            "uptime", "reboot_required", "disk_usage", "memory_usage",
            "updates_count", "updates_list", "service_status",
            "mailq_count", "mailq_deferred_count", "mail_errors_out",
            "mail_errors_in", "stats_senders", "stats_domains",
            "fail2ban_status", "tls_cert_dates", "backup_stat",
            "restart_service", "install_updates", "reboot_host",
        }
        for key in required:
            assert key in self.profile.COMMANDS, f"Missing command key: {key}"

    def test_no_dollar_in_rendered_uptime(self):
        cmd = self.profile.render("uptime")
        assert "$" not in cmd

    def test_service_substitution(self):
        cmd = self.profile.render("service_status", service="nginx")
        assert "nginx" in cmd

    def test_tls_substitution(self):
        cmd = self.profile.render("tls_cert_dates", domain="example.com", port=443)
        assert "example.com" in cmd
        assert "443" in cmd

    def test_backup_substitution(self):
        cmd = self.profile.render("backup_stat", backup_path="/var/backups")
        assert "/var/backups" in cmd

    def test_mail_services_not_empty(self):
        assert len(self.profile.MAIL_SERVICES) > 0

    def test_allowed_restart_services(self):
        assert "postfix" in self.profile.ALLOWED_RESTART_SERVICES
        assert "sshd" not in self.profile.ALLOWED_RESTART_SERVICES


class TestMIABProfile:
    def setup_method(self):
        self.profile = MIABProfile()

    def test_inherits_generic_commands(self):
        assert "uptime" in self.profile.COMMANDS

    def test_overrides_mail_log_path(self):
        cmd = self.profile.render("mail_errors_out")
        assert "syslog" in cmd

    def test_miab_specific_backup_path(self):
        cmd = self.profile.render("backup_stat", backup_path="/home/user-data/backups")
        assert "/home/user-data/backups" in cmd

    def test_nsd_in_services(self):
        assert "nsd" in self.profile.MAIL_SERVICES


class TestProfileRegistry:
    def test_get_miab(self):
        p = get_profile("miab")
        assert isinstance(p, MIABProfile)

    def test_get_generic(self):
        p = get_profile("generic")
        assert isinstance(p, GenericLinuxProfile)

    def test_unknown_returns_generic(self):
        p = get_profile("nonexistent")
        assert isinstance(p, GenericLinuxProfile)
