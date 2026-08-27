"""The registry is the single source of truth; these tests keep it honest."""

import pytest

from miab_sentry.actions import ALL_ACTIONS
from miab_sentry.checks import ALL_CHECKS
from miab_sentry.core.registry import (
    ROUTES,
    RouteKind,
    resolve,
    routes_for_profile,
    telegram_command_list,
)
from miab_sentry.profiles import get_profile, profile_names


def test_every_route_names_real_checks():
    for route in ROUTES.values():
        for check in route.checks:
            assert check in ALL_CHECKS, f"/{route.command} names unknown check {check}"


def test_every_action_route_names_a_real_action():
    for route in ROUTES.values():
        if route.kind is RouteKind.ACTION:
            assert route.action in ALL_ACTIONS, f"/{route.command} -> {route.action}"


def test_every_check_in_a_profile_exists():
    for name in profile_names():
        unknown = get_profile(name).SUPPORTED_CHECKS - set(ALL_CHECKS)
        assert not unknown, f"profile {name} claims unknown checks {unknown}"


@pytest.mark.parametrize("bad", ["", "/", "   ", "/unknown"])
def test_resolve_handles_garbage(bad):
    """resolve('') used to raise IndexError from ''.split()[0]."""
    assert resolve(bad) is None


def test_resolve_strips_the_group_chat_bot_suffix():
    assert resolve("/health@MyBot miab-prod").command == "health"


def test_mail_routes_are_hidden_from_non_mail_profiles():
    vpn = {r.command for r in routes_for_profile(get_profile("vpn").SUPPORTED_CHECKS)}
    assert "mailq" not in vpn and "tls" not in vpn
    assert "vpn" in vpn

    miab = {r.command for r in routes_for_profile(get_profile("miab").SUPPORTED_CHECKS)}
    assert {"mailq", "tls", "backup", "miab"} <= miab


def test_actions_are_offered_on_every_profile():
    for name in profile_names():
        commands = {r.command for r in routes_for_profile(get_profile(name).SUPPORTED_CHECKS)}
        assert {"restart", "upgrade", "reboot"} <= commands


def test_telegram_command_list_is_within_api_limits():
    for name, description in telegram_command_list():
        assert 1 <= len(name) <= 32 and name.islower()
        assert 1 <= len(description) <= 256


def test_usage_string_mentions_required_arguments():
    assert ROUTES["restart"].usage == "/restart <сервис> <хост>"
    assert ROUTES["health"].usage == "/health <хост>"


def test_sections_are_known():
    from miab_sentry.core.registry import SECTIONS

    for route in ROUTES.values():
        if route.section:
            assert route.section in SECTIONS
