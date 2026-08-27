"""Authorisation. Previously the entire telegram package had no tests at all.

These drive the real handler factory with lightweight stand-ins for Telegram's
Update objects, so the decorator, the audit calls and the callback behaviour are
all exercised.
"""

from dataclasses import dataclass, field
from typing import Optional

import pytest

from miab_sentry.core.dispatcher import Dispatcher
from miab_sentry.llm.off import OffProvider
from miab_sentry.storage.audit import EVENT_DENIED, AuditLog
from miab_sentry.telegram.handlers import SessionStore, create_handlers

ALLOWED = 1
STRANGER = 999


@dataclass
class FakeMessage:
    text: str = ""
    replies: list = field(default_factory=list)
    edits: list = field(default_factory=list)

    async def reply_text(self, text, **kw):
        self.replies.append(text)
        return self

    async def edit_text(self, text, **kw):
        self.edits.append(text)
        return self


@dataclass
class FakeQuery:
    data: str
    message: FakeMessage
    answers: list = field(default_factory=list)

    async def answer(self, text=None, **kw):
        self.answers.append(text)


@dataclass
class FakeUser:
    id: int
    username: str = "u"
    full_name: str = "U"


@dataclass
class FakeChat:
    id: int = 10


@dataclass
class FakeUpdate:
    effective_user: Optional[FakeUser]
    message: Optional[FakeMessage] = None
    callback_query: Optional[FakeQuery] = None
    effective_chat: FakeChat = field(default_factory=FakeChat)

    @property
    def effective_message(self):
        return self.message or (self.callback_query.message if self.callback_query else None)


class Ctx:
    args: list = []


@pytest.fixture
def wired(config, inventory, tmp_path):
    audit = AuditLog(str(tmp_path / "audit.db"))
    dispatcher = Dispatcher(config, inventory, OffProvider(), audit)
    handlers, on_error = create_handlers(config, dispatcher, audit)
    by_command = {}
    callback_handler = None
    text_handler = None
    for h in handlers:
        if hasattr(h, "commands") and h.commands:
            for c in h.commands:
                by_command[c] = h.callback
        elif type(h).__name__ == "CallbackQueryHandler":
            callback_handler = h.callback
        elif type(h).__name__ == "MessageHandler":
            text_handler = h.callback
    return audit, by_command, callback_handler, text_handler


async def test_stranger_is_refused_on_a_command(wired):
    audit, commands, _, _ = wired
    msg = FakeMessage(text="/hosts")
    update = FakeUpdate(effective_user=FakeUser(STRANGER), message=msg)
    await commands["hosts"](update, Ctx())
    assert msg.replies and "Доступ запрещён" in msg.replies[0]


async def test_refusal_is_audited(wired):
    """The single most important thing to log here, and it was not logged."""
    audit, commands, _, _ = wired
    msg = FakeMessage(text="/reboot miab-prod")
    await commands["reboot"](FakeUpdate(effective_user=FakeUser(STRANGER), message=msg), Ctx())
    rows = audit.recent(event=EVENT_DENIED)
    assert rows and rows[0]["user_id"] == STRANGER and rows[0]["success"] == 0


async def test_stranger_is_refused_on_a_callback(wired):
    audit, _, on_callback, _ = wired
    msg = FakeMessage()
    query = FakeQuery(data="run:health:miab-prod", message=msg)
    await on_callback(FakeUpdate(effective_user=FakeUser(STRANGER), callback_query=query), Ctx())
    assert query.answers == ["Доступ запрещён"]
    # Crucially, the stranger must not rewrite an authorised operator's message.
    assert not msg.edits


async def test_stranger_callback_is_audited(wired):
    audit, _, on_callback, _ = wired
    query = FakeQuery(data="act:reboot:miab-prod", message=FakeMessage())
    await on_callback(FakeUpdate(effective_user=FakeUser(STRANGER), callback_query=query), Ctx())
    assert audit.recent(event=EVENT_DENIED)


async def test_stranger_is_refused_on_free_text(wired):
    audit, _, _, on_text = wired
    msg = FakeMessage(text="проверь очередь")
    await on_text(FakeUpdate(effective_user=FakeUser(STRANGER), message=msg), Ctx())
    assert "Доступ запрещён" in msg.replies[0]
    assert audit.recent(event=EVENT_DENIED)


async def test_update_without_a_user_is_ignored_not_crashed(wired):
    """Channel posts have no effective_user; this used to raise AttributeError
    into a swallowed traceback because no error handler was registered."""
    audit, commands, _, _ = wired
    msg = FakeMessage(text="/hosts")
    await commands["hosts"](FakeUpdate(effective_user=None, message=msg), Ctx())
    assert not msg.replies


async def test_allowed_user_gets_through(wired):
    audit, commands, _, _ = wired
    msg = FakeMessage(text="/hosts")
    await commands["hosts"](FakeUpdate(effective_user=FakeUser(ALLOWED), message=msg), Ctx())
    assert msg.replies and "Доступ запрещён" not in msg.replies[0]


async def test_allowed_chats_narrows_access(config, inventory, tmp_path):
    config.telegram.allowed_chats = [777]
    audit = AuditLog(str(tmp_path / "a.db"))
    dispatcher = Dispatcher(config, inventory, OffProvider(), audit)
    handlers, _ = create_handlers(config, dispatcher, audit)
    hosts = next(h.callback for h in handlers if getattr(h, "commands", None) == frozenset({"hosts"}))

    msg = FakeMessage(text="/hosts")
    update = FakeUpdate(effective_user=FakeUser(ALLOWED), message=msg, effective_chat=FakeChat(id=10))
    await hosts(update, Ctx())
    assert "Доступ запрещён" in msg.replies[0]

    ok_msg = FakeMessage(text="/hosts")
    ok = FakeUpdate(effective_user=FakeUser(ALLOWED), message=ok_msg, effective_chat=FakeChat(id=777))
    await hosts(ok, Ctx())
    assert "Доступ запрещён" not in ok_msg.replies[0]


async def test_restart_rejects_a_service_outside_the_allowlist(wired):
    audit, commands, _, _ = wired
    msg = FakeMessage(text="/restart evil miab-prod")

    class C:
        args = ["evil; rm -rf /", "miab-prod"]

    await commands["restart"](FakeUpdate(effective_user=FakeUser(ALLOWED), message=msg), C())
    assert "не разрешён" in msg.replies[0]


async def test_free_text_without_llm_points_at_the_menu(wired):
    audit, _, _, on_text = wired
    msg = FakeMessage(text="что там с почтой на miab-prod")
    await on_text(FakeUpdate(effective_user=FakeUser(ALLOWED), message=msg), Ctx())
    assert any("LLM" in r for r in msg.replies)


def test_session_store_is_bounded():
    store = SessionStore(max_entries=2)
    store.set(1, "a")
    store.set(2, "b")
    store.set(3, "c")
    assert store.get(1) is None and store.get(3) == "c"
