"""Tests for action confirmation flow and pending action store."""
import time
import pytest
from datetime import datetime, timedelta

from miab_sentry.actions.base import (
    create_pending,
    get_pending,
    consume_pending,
    PendingAction,
    _PENDING,
)


def _clear():
    _PENDING.clear()


class TestPendingActions:
    def setup_method(self):
        _clear()

    def test_create_and_get(self):
        action = create_pending("restart_service", {"service": "postfix"}, 12345, "host1")
        found = get_pending(action.action_id)
        assert found is not None
        assert found.action_type == "restart_service"
        assert found.params["service"] == "postfix"

    def test_consume_removes_action(self):
        action = create_pending("reboot", {}, 1, "host1")
        consumed = consume_pending(action.action_id)
        assert consumed is not None
        assert get_pending(action.action_id) is None

    def test_missing_action_returns_none(self):
        assert get_pending("nonexistent-uuid") is None
        assert consume_pending("nonexistent-uuid") is None

    def test_expired_action_returns_none(self):
        action = create_pending("reboot", {}, 1, "host1")
        # Manually expire it
        _PENDING[action.action_id] = PendingAction(
            action_id=action.action_id,
            action_type="reboot",
            params={},
            requester_id=1,
            host="host1",
            expires_at=datetime.utcnow() - timedelta(seconds=1),
        )
        assert get_pending(action.action_id) is None

    def test_expired_action_is_cleaned_up(self):
        action = create_pending("install_updates", {}, 1, "host1")
        _PENDING[action.action_id] = PendingAction(
            action_id=action.action_id,
            action_type="install_updates",
            params={},
            requester_id=1,
            host="host1",
            expires_at=datetime.utcnow() - timedelta(seconds=1),
        )
        get_pending(action.action_id)
        assert action.action_id not in _PENDING
