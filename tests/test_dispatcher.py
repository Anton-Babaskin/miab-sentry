"""Dispatcher orchestration: audit coverage, the agent path, error containment."""

import pytest

from miab_sentry.checks.base import CheckResult
from miab_sentry.core.dispatcher import Actor, Dispatcher
from miab_sentry.llm.base import LLMError, LLMProvider
from miab_sentry.llm.off import OffProvider
from miab_sentry.storage.audit import EVENT_ACTION, EVENT_CHECK, EVENT_NLP, AuditLog
from tests.conftest import FakeExecutor

ACTOR = Actor(user_id=1, username="op", chat_id=10)


class StubLLM(LLMProvider):
    """Records what it was asked and returns scripted answers."""

    name = "stub"

    def __init__(self, chosen=None, explanation="объяснение", fail=False):
        self.chosen = chosen if chosen is not None else ["tls"]
        self.explanation = explanation
        self.fail = fail
        self.seen_payloads: list = []

    @property
    def is_available(self) -> bool:
        return True

    async def select_checks(self, question, host, profile_name, applicable):
        if self.fail:
            raise LLMError("boom")
        self.applicable = applicable
        return self.chosen

    async def explain(self, question, results, host):
        self.seen_payloads.append(results)
        return self.explanation

    async def summarize(self, results, host):
        return "краткая сводка"


@pytest.fixture
def audit(tmp_path):
    return AuditLog(str(tmp_path / "audit.db"))


@pytest.fixture
def patched_executor(monkeypatch, miab_host):
    """Replace the real SSH executor with a scripted one."""
    outputs = {}

    def install(new_outputs):
        outputs.clear()
        outputs.update(new_outputs)

    def factory(host, ssh_config):
        return FakeExecutor(host, outputs)

    monkeypatch.setattr("miab_sentry.core.dispatcher.SSHExecutor", factory)
    return install


async def test_unknown_host_is_audited(config, inventory, audit):
    """The old code returned early here and wrote no audit row at all."""
    d = Dispatcher(config, inventory, OffProvider(), audit)
    run = await d.run_checks(["system"], "nope", ACTOR, "system")
    assert not run.ok and "не найден" in run.error
    rows = audit.recent()
    assert rows and rows[0]["event"] == EVENT_CHECK and rows[0]["success"] == 0


async def test_unknown_host_action_is_audited(config, inventory, audit):
    d = Dispatcher(config, inventory, OffProvider(), audit)
    result = await d.run_action("reboot_host", {}, "nope", ACTOR)
    assert result.status == "error"
    rows = audit.recent()
    assert rows[0]["event"] == EVENT_ACTION and rows[0]["success"] == 0


async def test_action_parameters_are_recorded(config, inventory, audit, patched_executor):
    """You could previously see that a service was restarted, never which one."""
    patched_executor({"restart_service": "", "service_status": "active"})
    d = Dispatcher(config, inventory, OffProvider(), audit)
    await d.run_action("restart_service", {"service": "postfix"}, "miab-prod", ACTOR)
    row = audit.recent()[0]
    assert "postfix" in (row["params"] or "")


async def test_empty_result_set_is_not_recorded_as_success(config, inventory, audit):
    """all([]) is True, which is how zero checks used to become 'success'."""
    d = Dispatcher(config, inventory, OffProvider(), audit)
    run = await d.run_checks(["nonexistent_check"], "miab-prod", ACTOR, "x")
    assert not run.ok
    assert audit.recent()[0]["success"] == 0


async def test_one_failing_check_does_not_sink_the_batch(
    config, inventory, audit, patched_executor, monkeypatch
):
    patched_executor({"postfix_present": "YES", "mailq_summary": "Mail queue is empty"})

    from miab_sentry.checks.system import SystemCheck

    async def explode(self, executor, profile):
        raise RuntimeError("parser bug")

    monkeypatch.setattr(SystemCheck, "run", explode)

    d = Dispatcher(config, inventory, OffProvider(), audit)
    run = await d.run_checks(["system", "mail_queue"], "miab-prod", ACTOR, "health")
    statuses = {r.check_name: r.status for r in run.results}
    assert statuses["system"] == "error"
    assert statuses["mail_queue"] == "ok"


async def test_checks_unsupported_by_the_profile_are_refused(config, inventory, audit):
    """A VPN box must not be asked about mail queues."""
    from miab_sentry.config import Inventory, InventoryHost

    inv = Inventory(
        hosts=[InventoryHost(alias="vpn-gw", host="v.example.com", user="root",
                             key_path="/k", profile="vpn")]
    )
    d = Dispatcher(config, inv, OffProvider(), audit)
    run = await d.run_checks(["mail_queue"], "vpn-gw", ACTOR, "mailq")
    assert not run.ok and "недоступны" in run.error


# ── the agent path ──────────────────────────────────────────────────────────

async def test_llm_selects_checks_instead_of_a_fixed_set(
    config, inventory, audit, patched_executor
):
    """The old handler ran system+services+mail_queue+mail_errors_out for every
    question, so a TLS question never ran the TLS check."""
    patched_executor({"tls_cert_dates": "notAfter=Mar  3 12:00:00 2030 GMT"})
    llm = StubLLM(chosen=["tls"])
    d = Dispatcher(config, inventory, llm, audit)

    run = await d.answer_question("какие сертификаты истекают?", "miab-prod", ACTOR)
    assert [r.check_name for r in run.results] == ["tls"]
    assert run.llm_summary == "объяснение"


async def test_llm_choices_are_filtered_against_the_registry(
    config, inventory, audit, patched_executor
):
    """Never run something just because the model named it."""
    patched_executor({"tls_cert_dates": "notAfter=Mar  3 12:00:00 2030 GMT"})
    llm = StubLLM(chosen=["tls", "rm_rf", "definitely_not_a_check"])
    d = Dispatcher(config, inventory, llm, audit)
    run = await d.answer_question("вопрос", "miab-prod", ACTOR)
    assert [r.check_name for r in run.results] == ["tls"]


async def test_llm_choosing_nothing_yields_a_helpful_error(config, inventory, audit):
    d = Dispatcher(config, inventory, StubLLM(chosen=[]), audit)
    run = await d.answer_question("непонятный вопрос", "miab-prod", ACTOR)
    assert not run.ok and "уточните" in run.error


async def test_llm_failure_does_not_crash_the_request(config, inventory, audit):
    d = Dispatcher(config, inventory, StubLLM(fail=True), audit)
    run = await d.answer_question("вопрос", "miab-prod", ACTOR)
    assert not run.ok and "LLM" in run.error


async def test_nlp_query_is_audited_with_the_selected_checks(
    config, inventory, audit, patched_executor
):
    patched_executor({"tls_cert_dates": "notAfter=Mar  3 12:00:00 2030 GMT"})
    d = Dispatcher(config, inventory, StubLLM(chosen=["tls"]), audit)
    await d.answer_question("сертификаты?", "miab-prod", ACTOR)
    nlp_rows = audit.recent(event=EVENT_NLP)
    assert nlp_rows and "tls" in nlp_rows[0]["params"]


async def test_free_text_is_refused_when_llm_is_off(config, inventory, audit):
    d = Dispatcher(config, inventory, OffProvider(), audit)
    run = await d.answer_question("что там с почтой?", "miab-prod", ACTOR)
    assert not run.ok and "LLM" in run.error


async def test_summarize_is_off_unless_configured(config, inventory, audit):
    from miab_sentry.core.dispatcher import CheckRun

    run = CheckRun(host="h", results=[CheckResult(host="h", check_name="c", status="ok", summary="s")])
    d = Dispatcher(config, inventory, StubLLM(), audit)
    assert await d.summarize(run) == ""

    config.llm.summarize_commands = True
    assert await d.summarize(run) == "краткая сводка"
