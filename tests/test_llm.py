"""LLM layer: the raw-output invariant, provider selection, and degradation."""

import json

import pytest

from miab_sentry.checks.base import CheckResult
from miab_sentry.config import LLMConfig
from miab_sentry.llm import create_llm_provider
from miab_sentry.llm.base import (
    MAX_DETAILS_CHARS,
    build_check_payload,
    build_explain_user_message,
    select_tool_schema,
)
from miab_sentry.llm.off import OffProvider

SECRET = "Nov 14 03:21:07 mail postfix/smtp: PRIVATE LOG LINE"


def _result(**kw):
    base = dict(
        host="h", check_name="mail_queue", status="warning",
        summary="очередь растёт", details={"queued": 27}, raw=SECRET,
    )
    base.update(kw)
    return CheckResult(**base)


# ── the invariant the README promises ───────────────────────────────────────

def test_raw_output_is_never_in_the_payload():
    """Asserted on the payload builder, not the formatter.

    The old suite tested the formatter and left this path uncovered, so the
    guarantee rested on a comment.
    """
    payload = build_check_payload([_result()])
    blob = json.dumps(payload, ensure_ascii=False)
    assert SECRET not in blob
    assert "raw" not in payload[0]


def test_raw_is_not_in_the_explain_message():
    message = build_explain_user_message("что случилось?", [_result()], "h")
    assert SECRET not in message
    assert "очередь растёт" in message


def test_payload_stays_valid_json_when_details_are_large():
    """The old builder sliced the concatenated string at 1200 chars, routinely
    cutting mid-token and handing the model malformed JSON."""
    big = _result(details={"huge": "x" * 9000, "small": 1, "medium": "y" * 50})
    payload = build_check_payload([big])
    blob = json.dumps(payload, ensure_ascii=False)
    json.loads(blob)  # must not raise
    assert len(blob) < MAX_DETAILS_CHARS * 3
    assert payload[0]["details"]["_truncated"] is True
    # Whole values are kept or dropped, never halved.
    assert payload[0]["details"].get("small") == 1


def test_tool_schema_is_stable_across_calls():
    """A per-profile enum would invalidate the prompt cache on every request."""
    a = select_tool_schema(["tls", "system", "mail_queue"])
    b = select_tool_schema(["mail_queue", "system", "tls"])
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def test_tool_schema_constrains_checks_to_the_registry():
    from miab_sentry.checks import check_names

    schema = select_tool_schema(check_names())
    enum = schema["input_schema"]["properties"]["checks"]["items"]["enum"]
    assert set(enum) == set(check_names())
    assert schema["input_schema"]["additionalProperties"] is False


# ── off provider: the default, and it must be harmless ──────────────────────

async def test_off_provider_returns_no_checks_and_no_text():
    provider = OffProvider()
    assert provider.is_available is False
    assert await provider.select_checks("q", "h", "miab", []) == []
    assert await provider.explain("q", [_result()], "h") == ""
    assert await provider.summarize([_result()], "h") == ""
    await provider.aclose()


# ── factory degrades instead of failing startup ─────────────────────────────

def test_provider_off_by_default():
    assert isinstance(create_llm_provider(LLMConfig()), OffProvider)


def test_missing_api_key_degrades_to_off():
    provider = create_llm_provider(LLMConfig(provider="anthropic", api_key=""))
    assert isinstance(provider, OffProvider)


def test_unknown_provider_degrades_to_off():
    config = LLMConfig()
    object.__setattr__(config, "provider", "nonsense")
    assert isinstance(create_llm_provider(config), OffProvider)


def test_dispatch_model_falls_back_to_model():
    config = LLMConfig(provider="anthropic", api_key="k", model="m1")
    assert config.effective_dispatch_model() == "m1"
    config2 = LLMConfig(provider="anthropic", api_key="k", model="m1", dispatch_model="cheap")
    assert config2.effective_dispatch_model() == "cheap"


@pytest.mark.parametrize("provider", ["anthropic", "openai", "openrouter"])
def test_configured_providers_construct_with_a_timeout(provider):
    """An unset timeout means the SDK default of 10 minutes."""
    instance = create_llm_provider(
        LLMConfig(provider=provider, api_key="k", request_timeout=15),
        ["system", "tls"],
    )
    assert not isinstance(instance, OffProvider)
    assert instance._client.timeout == 15


def test_anthropic_defaults_to_the_cheap_model():
    provider = create_llm_provider(LLMConfig(provider="anthropic", api_key="k"), ["system"])
    assert provider._model == "claude-haiku-4-5"


def test_openrouter_gets_its_base_url_automatically():
    provider = create_llm_provider(LLMConfig(provider="openrouter", api_key="k"), ["system"])
    assert "openrouter.ai" in str(provider._client.base_url)


# ── response handling that used to crash ────────────────────────────────────

def test_empty_content_does_not_raise():
    """content[0].text raises IndexError on an empty response, which happens."""
    from miab_sentry.llm.anthropic_provider import _text_of

    class Msg:
        content = []
        stop_reason = "end_turn"

    assert _text_of(Msg()) == ""


def test_non_text_first_block_does_not_raise():
    from miab_sentry.llm.anthropic_provider import _text_of

    class Block:
        type = "tool_use"

    class Text:
        type = "text"
        text = "ответ"

    class Msg:
        content = [Block(), Text()]
        stop_reason = "end_turn"

    assert _text_of(Msg()) == "ответ"


def test_refusal_is_surfaced_not_silently_empty():
    from miab_sentry.llm.anthropic_provider import _text_of
    from miab_sentry.llm.base import LLMError

    class Msg:
        content = []
        stop_reason = "refusal"

    with pytest.raises(LLMError):
        _text_of(Msg())


def test_openai_none_content_does_not_raise():
    """message.content is None on a content-filter finish."""
    from miab_sentry.llm.openai_provider import OpenAIProvider

    class Message:
        content = None

    class Choice:
        message = Message()

    class Response:
        choices = [Choice()]

    assert OpenAIProvider._text_of(Response()) == ""
