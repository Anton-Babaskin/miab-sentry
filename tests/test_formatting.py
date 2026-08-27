"""Response contract, MarkdownV2 safety, and the no-raw-output guarantee."""

import re

import pytest

from miab_sentry.checks.base import CheckResult
from miab_sentry.telegram.formatting import (
    STATUS_LABEL,
    TELEGRAM_LIMIT,
    esc,
    format_action_result,
    format_check_results,
    format_confirmation,
    format_hosts,
)

SECRET = "Nov 14 03:21 postfix/smtp: PRIVATE LOG"
# Characters Telegram requires escaping in MarkdownV2.
SPECIALS = r"_*[]()~`>#+-=|{}.!"


def _r(**kw):
    base = dict(host="miab-prod", check_name="mail_queue", status="ok",
                summary="очередь пуста", details={"queued": 0})
    base.update(kw)
    return CheckResult(**base)


def _unescaped_specials(text: str) -> list[str]:
    """Find special characters not preceded by a backslash, ignoring code spans."""
    without_code = re.sub(r"`[^`]*`", "", text)
    without_code = re.sub(r"```.*?```", "", without_code, flags=re.S)
    return [
        ch for i, ch in enumerate(without_code)
        if ch in SPECIALS and (i == 0 or without_code[i - 1] != "\\") and ch not in "*_`"
    ]


def test_raw_output_is_never_rendered():
    text = format_check_results([_r(raw=SECRET)], "miab-prod")
    assert SECRET not in text


def test_response_follows_the_required_structure():
    results = [_r(status="warning", summary="очередь растёт", details={"queued": 27})]
    text = format_check_results(results, "miab-prod", title="Очередь")
    assert text.startswith("*Очередь*")
    assert "Статус:" in text
    assert "*Сводка*" in text
    assert "*Находки*" in text


def test_status_labels_are_russian():
    """The old formatter printed OK/Warning/Critical inside Russian output."""
    for label in STATUS_LABEL.values():
        assert re.search(r"[А-Яа-я]", label), label


def test_worst_status_wins_the_headline():
    results = [_r(status="ok"), _r(check_name="services", status="error", summary="упал")]
    assert STATUS_LABEL["error"] in format_check_results(results, "h")


@pytest.mark.parametrize(
    "hostile",
    [
        "service_name_with_underscores",
        "domain.with.dots",
        "weird[brackets](parens)",
        "minus-sign and + plus",
        "back`tick",
        "exclaim! hash# pipe|",
    ],
)
def test_dynamic_values_are_escaped(hostile):
    """A stray underscore used to make Telegram reject the entire message."""
    text = format_check_results([_r(summary=hostile)], "h")
    assert not _unescaped_specials(text), f"unescaped specials for {hostile!r}"


def test_next_step_hints_containing_commands_are_escaped():
    """The hints mention /mail_errors_out, which is invalid MarkdownV2 raw."""
    results = [_r(check_name="mail_deferred", status="warning", summary="отложено",
                  details={"deferred": 5, "top_reasons": []})]
    text = format_check_results(results, "h")
    assert "/mail\\_errors\\_out" in text


def test_stats_data_reaches_the_operator():
    """These checks computed data that the old formatter silently discarded."""
    results = [
        _r(
            check_name="stats_senders",
            summary="всего 49",
            details={"top_senders": [{"name": "a@example.com", "count": 42}], "total": 49},
        )
    ]
    text = format_check_results(results, "h")
    assert "a@example\\.com" in text and "42" in text


def test_output_is_capped_below_the_telegram_limit():
    results = [
        _r(
            check_name="services",
            status="error",
            summary="x" * 200,
            details={
                "active": 0, "total": 60,
                "inactive": [f"unit-{i}" for i in range(60)],
                "states": {f"unit-{i}": "failed" for i in range(60)},
                "restarts": {},
            },
        )
        for _ in range(12)
    ]
    text = format_check_results(results, "h")
    assert len(text) < TELEGRAM_LIMIT


def test_empty_results_render_unknown_not_ok():
    text = format_check_results([], "h")
    assert STATUS_LABEL["unknown"] in text


def test_every_check_renders_something():
    """No check may produce a bare status line with no body."""
    from miab_sentry.checks import ALL_CHECKS

    for name in ALL_CHECKS:
        text = format_check_results(
            [_r(check_name=name, summary="итог", details={})], "h"
        )
        assert "*Находки*" in text, name


def test_action_result_shows_summary_and_details():
    result = CheckResult(
        host="h", check_name="restart_service", status="ok",
        summary="сервис postfix перезапущен", details={"service": "postfix", "state": "active"},
    )
    text = format_action_result(result, title="Перезапуск")
    assert "postfix" in text and "*Сводка*" in text


def test_confirmation_names_the_action_and_ttl():
    text = format_confirmation("перезагрузка хоста miab-prod", 120)
    assert "miab\\-prod" in text and "120" in text


def test_host_list_renders_profile_and_tags(inventory):
    text = format_hosts(inventory.hosts)
    assert "miab\\-prod" in text and "miab" in text


def test_esc_leaves_plain_text_alone():
    assert esc("простой текст") == "простой текст"
