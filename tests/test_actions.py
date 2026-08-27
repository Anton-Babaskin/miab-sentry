"""Confirmation lifecycle."""

from datetime import datetime, timedelta, timezone

from miab_sentry.actions import ConfirmOutcome, PendingActionStore
from miab_sentry.actions.services import RestartServiceAction

OWNER = 1
STRANGER = 2


def test_owner_can_confirm():
    store = PendingActionStore()
    action = store.create("reboot_host", {}, OWNER, "h")
    got, outcome = store.consume(action.action_id, OWNER)
    assert outcome is ConfirmOutcome.OK and got.action_type == "reboot_host"


def test_another_user_cannot_destroy_a_pending_action():
    """The previous code popped the entry before checking the requester, so any
    allowlisted user tapping Confirm silently voided someone else's action."""
    store = PendingActionStore()
    action = store.create("reboot_host", {}, OWNER, "h")

    got, outcome = store.consume(action.action_id, STRANGER)
    assert got is None and outcome is ConfirmOutcome.WRONG_USER
    assert len(store) == 1, "the action must survive a stranger's tap"

    got, outcome = store.consume(action.action_id, OWNER)
    assert outcome is ConfirmOutcome.OK


def test_confirmation_cannot_be_replayed():
    store = PendingActionStore()
    action = store.create("reboot_host", {}, OWNER, "h")
    store.consume(action.action_id, OWNER)
    assert store.consume(action.action_id, OWNER)[1] is ConfirmOutcome.NOT_FOUND


def test_expired_action_is_refused():
    store = PendingActionStore(ttl_seconds=1)
    action = store.create("reboot_host", {}, OWNER, "h")
    action.expires_at = datetime.now(timezone.utc) - timedelta(seconds=1)
    assert store.consume(action.action_id, OWNER)[1] is ConfirmOutcome.EXPIRED


def test_expired_entries_are_swept_without_being_looked_up():
    """They used to accumulate forever unless someone happened to query them."""
    store = PendingActionStore(ttl_seconds=1)
    stale = store.create("reboot_host", {}, OWNER, "h")
    stale.expires_at = datetime.now(timezone.utc) - timedelta(seconds=5)
    store.create("reboot_host", {}, OWNER, "h2")  # create() sweeps
    assert len(store) == 1


def test_describe_names_the_target():
    store = PendingActionStore()
    action = store.create("restart_service", {"service": "postfix"}, OWNER, "miab-prod")
    assert "postfix" in action.describe() and "miab-prod" in action.describe()


async def test_restart_revalidates_the_allowlist(make_executor, miab_profile):
    """The action does not trust the pending record's service name."""
    ex = make_executor({})
    result = await RestartServiceAction().execute(ex, miab_profile, service="not-allowed")
    assert result.status == "error"
    assert not ex.actions, "no command may run for a disallowed service"


async def test_restart_reports_service_that_fails_to_come_back(make_executor, miab_profile):
    from miab_sentry.ssh.executor import SSHResult

    ex = make_executor(
        {"restart_service": SSHResult("", "", 0, 5), "service_status": "failed"}
    )
    result = await RestartServiceAction().execute(ex, miab_profile, service="postfix")
    assert result.status == "warning" and result.details["state"] == "failed"
