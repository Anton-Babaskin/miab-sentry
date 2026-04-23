"""Tests for response formatting and response policy compliance."""
import pytest
from datetime import datetime

from miab_sentry.checks.base import CheckResult
from miab_sentry.telegram.formatting import (
    format_check_results,
    format_action_result,
    format_hosts_list,
    format_confirmation,
)


def _result(check_name, status, summary="ok", details=None) -> CheckResult:
    return CheckResult(
        host="test-host",
        check_name=check_name,
        status=status,
        summary=summary,
        details=details or {},
        timestamp=datetime.utcnow(),
    )


class TestFormatCheckResults:
    def test_ok_status(self):
        results = [_result("system", "ok", "система в норме")]
        text = format_check_results(results, "myhost")
        assert "myhost" in text
        assert "✅" in text
        assert "OK" in text

    def test_warning_status(self):
        results = [_result("updates", "warning", "доступно 5 обновлений",
                           details={"total": 5, "security": 2, "packages": []})]
        text = format_check_results(results, "myhost")
        assert "⚠️" in text
        assert "Warning" in text

    def test_error_status(self):
        results = [_result("services", "error", "сервисы не активны: postfix",
                           details={"down": ["postfix"], "statuses": {}, "total": 1})]
        text = format_check_results(results, "myhost")
        assert "🔴" in text
        assert "Critical" in text

    def test_worst_status_wins(self):
        results = [
            _result("system", "ok"),
            _result("services", "error", "постфикс упал", details={"down": ["postfix"], "statuses": {}, "total": 1}),
            _result("mail_queue", "warning"),
        ]
        text = format_check_results(results, "myhost")
        assert "🔴" in text

    def test_no_raw_logs_in_output(self):
        results = [
            CheckResult(
                host="test",
                check_name="system",
                status="ok",
                summary="ok",
                details={},
                raw="SENSITIVE LOG DATA nobody should see in summary",
                timestamp=datetime.utcnow(),
            )
        ]
        text = format_check_results(results, "test")
        assert "SENSITIVE LOG DATA" not in text

    def test_llm_summary_appears(self):
        results = [_result("system", "warning", "нагрузка высокая")]
        text = format_check_results(results, "host", llm_summary="Высокая нагрузка связана с индексацией.")
        assert "AI" in text
        assert "индексацией" in text

    def test_reboot_required_finding(self):
        results = [_result("system", "warning", "требуется перезагрузка",
                           details={"reboot_required": True, "load_1m": 0.5, "disk_issues": []})]
        text = format_check_results(results, "host")
        assert "перезагрузка" in text.lower()

    def test_disk_finding(self):
        results = [_result("system", "error", "диск / 97%",
                           details={"disk_issues": [{"mount": "/", "pct": 97}],
                                    "reboot_required": False, "load_1m": 0.1})]
        text = format_check_results(results, "host")
        assert "97" in text

    def test_steps_suggested_on_updates(self):
        results = [_result("updates", "ok", "5 обновлений",
                           details={"total": 5, "security": 0, "packages": []})]
        text = format_check_results(results, "host")
        assert "upgrade" in text.lower() or "обновлени" in text.lower()


class TestFormatConfirmation:
    def test_contains_host_and_action(self):
        text = format_confirmation("restart_service", {"service": "postfix"}, "prod-server")
        assert "prod-server" in text
        assert "postfix" in text
        assert "Подтвердите" in text

    def test_reboot_confirmation(self):
        text = format_confirmation("reboot", {}, "prod-server")
        assert "перезагрузить" in text


class TestFormatHostsList:
    def test_empty_inventory(self):
        text = format_hosts_list([])
        assert "пуст" in text.lower()

    def test_lists_all_hosts(self):
        from miab_sentry.config import InventoryHost
        hosts = [
            InventoryHost(alias="srv1", host="1.2.3.4", user="root", key_path="/key"),
            InventoryHost(alias="srv2", host="5.6.7.8", user="admin", key_path="/key2"),
        ]
        text = format_hosts_list(hosts)
        assert "srv1" in text
        assert "srv2" in text
