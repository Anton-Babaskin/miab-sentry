"""Telegram handlers.

Handlers are generated from :mod:`miab_sentry.core.registry`, so adding a
command means adding one row to the registry rather than editing four places.

Authorisation is a single decorator applied to every entry point -- commands,
callbacks and free text alike -- and every refusal is written to the audit log.
"""

from __future__ import annotations

import functools
import logging
from collections import OrderedDict
from typing import Awaitable, Callable, Optional

from telegram import Update
from telegram.constants import ParseMode
from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    ContextTypes,
    MessageHandler,
    filters,
)

from miab_sentry.actions import ConfirmOutcome, PendingActionStore
from miab_sentry.core.dispatcher import Actor, CheckRun, Dispatcher
from miab_sentry.core.registry import ROUTES, RouteKind, resolve
from miab_sentry.profiles import UnknownProfileError, get_profile
from miab_sentry.telegram import formatting as fmt
from miab_sentry.telegram import keyboards as kb

logger = logging.getLogger(__name__)

MD = ParseMode.MARKDOWN_V2
MAX_SESSIONS = 5000


class SessionStore:
    """Remembers each user's last selected host.

    Bounded, so a public bot cannot grow this without limit; entries are plain
    conveniences and losing them on restart is harmless.
    """

    def __init__(self, max_entries: int = MAX_SESSIONS):
        self._data: "OrderedDict[int, str]" = OrderedDict()
        self._max = max_entries

    def get(self, user_id: int) -> Optional[str]:
        if user_id in self._data:
            self._data.move_to_end(user_id)
            return self._data[user_id]
        return None

    def set(self, user_id: int, host: str) -> None:
        self._data[user_id] = host
        self._data.move_to_end(user_id)
        while len(self._data) > self._max:
            self._data.popitem(last=False)


def create_handlers(config, dispatcher: Dispatcher, audit) -> list:
    allowed_users = set(config.telegram.allowed_users)
    allowed_chats = set(config.telegram.allowed_chats)
    sessions = SessionStore()
    pending = PendingActionStore()

    # ── authorisation ───────────────────────────────────────────────────────

    def _actor(update: Update) -> Optional[Actor]:
        user = update.effective_user
        if user is None:
            # Channel posts and anonymous group admins have no user; there is
            # nobody to authorise, so the update is simply not for us.
            return None
        chat = update.effective_chat
        return Actor(
            user_id=user.id,
            username=user.username or user.full_name or str(user.id),
            chat_id=chat.id if chat else None,
        )

    def authorised(handler: Callable[..., Awaitable[None]]):
        @functools.wraps(handler)
        async def wrapper(update: Update, context: ContextTypes.DEFAULT_TYPE):
            actor = _actor(update)
            if actor is None:
                return
            if actor.user_id not in allowed_users or (
                allowed_chats and actor.chat_id not in allowed_chats
            ):
                what = (
                    update.callback_query.data
                    if update.callback_query
                    else (update.message.text if update.message else "?")
                )
                audit.denied(actor.user_id, actor.username, actor.chat_id, str(what)[:200])
                logger.warning(
                    "denied user=%s chat=%s data=%r", actor.user_id, actor.chat_id, str(what)[:80]
                )
                # Answer callbacks so the client stops spinning, but do not
                # rewrite the message: in a group that would let a stranger
                # clobber an authorised operator's result.
                if update.callback_query:
                    await update.callback_query.answer("Доступ запрещён", show_alert=True)
                elif update.message:
                    await update.message.reply_text("⛔ Доступ запрещён.")
                return
            return await handler(update, context, actor)

        return wrapper

    # ── shared helpers ──────────────────────────────────────────────────────

    def _supported(host_alias: str) -> set[str]:
        host = dispatcher.inventory.get(host_alias)
        if host is None:
            return set()
        try:
            return get_profile(host.profile).SUPPORTED_CHECKS
        except UnknownProfileError:
            return set()

    def _resolve_host(args: list[str], actor: Actor) -> Optional[str]:
        """Host is the last positional argument, else the session default."""
        if args:
            candidate = args[-1]
            if dispatcher.inventory.get(candidate):
                return candidate
        return sessions.get(actor.user_id)

    async def _send_run(target, run: CheckRun, title: str, host: str, edit: bool):
        if not run.ok:
            text, markup = fmt.format_error(run.error, host), None
        else:
            run.llm_summary = run.llm_summary or await dispatcher.summarize(run)
            text = fmt.format_check_results(
                run.results, host, title=title, llm_summary=run.llm_summary
            )
            markup = kb.followup(host, [r.check_name for r in run.results], _supported(host))
        if edit:
            await target.edit_text(text, parse_mode=MD, reply_markup=markup)
        else:
            await target.reply_text(text, parse_mode=MD, reply_markup=markup)

    async def _run_checks(update, actor, route, host: str, message=None):
        placeholder = message or await update.effective_message.reply_text(
            fmt.esc(f"⏳ Опрашиваю {host}…"), parse_mode=MD
        )
        sessions.set(actor.user_id, host)
        run = await dispatcher.run_checks(
            list(route.checks), host, actor, command=route.command
        )
        await _send_run(placeholder, run, route.title, host, edit=True)

    async def _ask_confirmation(update, actor, action_type: str, params: dict, host: str, message=None):
        action = pending.create(
            action_type=action_type,
            params=params,
            requester_id=actor.user_id,
            host=host,
            chat_id=actor.chat_id,
        )
        from miab_sentry.actions.base import ACTION_TTL_SECONDS

        text = fmt.format_confirmation(action.describe(), ACTION_TTL_SECONDS)
        markup = kb.confirmation(action.action_id)
        if message:
            await message.edit_text(text, parse_mode=MD, reply_markup=markup)
        else:
            await update.effective_message.reply_text(text, parse_mode=MD, reply_markup=markup)

    async def _need_host(update, message=None):
        aliases = dispatcher.inventory.aliases()
        text = fmt.esc("Укажи сервер:")
        markup = kb.host_list(aliases)
        if message:
            await message.edit_text(text, parse_mode=MD, reply_markup=markup)
        else:
            await update.effective_message.reply_text(text, parse_mode=MD, reply_markup=markup)

    # ── commands ────────────────────────────────────────────────────────────

    @authorised
    async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE, actor: Actor):
        host = sessions.get(actor.user_id)
        lines = [
            "*miab\\-sentry*",
            "",
            fmt.esc("Диагностика почтовых серверов по SSH."),
            fmt.esc("Напиши вопрос обычным текстом или выбери раздел ниже."),
        ]
        if host:
            await update.effective_message.reply_text(
                "\n".join(lines) + f"\n\n{fmt.esc('Текущий сервер:')} `{fmt.esc(host)}`",
                parse_mode=MD,
                reply_markup=kb.main_menu(host, _supported(host)),
            )
        else:
            await update.effective_message.reply_text("\n".join(lines), parse_mode=MD)
            await _need_host(update)

    @authorised
    async def cmd_help(update: Update, context: ContextTypes.DEFAULT_TYPE, actor: Actor):
        lines = ["*Команды*", ""]
        for route in ROUTES.values():
            lines.append(f"`{fmt.esc(route.usage)}` — {fmt.esc(route.description)}")
        await update.effective_message.reply_text("\n".join(lines), parse_mode=MD)

    @authorised
    async def cmd_hosts(update: Update, context: ContextTypes.DEFAULT_TYPE, actor: Actor):
        await update.effective_message.reply_text(
            fmt.format_hosts(dispatcher.inventory.hosts),
            parse_mode=MD,
            reply_markup=kb.host_list(dispatcher.inventory.aliases()),
        )

    def make_command_handler(route):
        @authorised
        async def handler(update: Update, context: ContextTypes.DEFAULT_TYPE, actor: Actor):
            args = context.args or []
            if route.kind is RouteKind.ACTION and route.args:
                # e.g. /restart <service> <host>
                if len(args) < len(route.args) + 1:
                    await update.effective_message.reply_text(
                        fmt.format_error(f"Использование: {route.usage}"), parse_mode=MD
                    )
                    return
                params = dict(zip(("service",), args[: len(route.args)]))
                host = args[-1]
                if not dispatcher.inventory.get(host):
                    await update.effective_message.reply_text(
                        fmt.format_error(f"хост {host} не найден"), parse_mode=MD
                    )
                    return
                service = params.get("service")
                profile = get_profile(dispatcher.inventory.get(host).profile)
                if not profile.can_restart(service):
                    await update.effective_message.reply_text(
                        fmt.format_error(
                            f"сервис {service} не разрешён. Разрешены: "
                            f"{', '.join(sorted(profile.ALLOWED_RESTART_SERVICES))}"
                        ),
                        parse_mode=MD,
                    )
                    return
                sessions.set(actor.user_id, host)
                await _ask_confirmation(update, actor, route.action, params, host)
                return

            host = _resolve_host(args, actor)
            if not host:
                await _need_host(update)
                return
            if route.kind is RouteKind.ACTION:
                sessions.set(actor.user_id, host)
                await _ask_confirmation(update, actor, route.action, {}, host)
            else:
                await _run_checks(update, actor, route, host)

        return handler

    # ── callbacks ───────────────────────────────────────────────────────────

    @authorised
    async def on_callback(update: Update, context: ContextTypes.DEFAULT_TYPE, actor: Actor):
        query = update.callback_query
        await query.answer()
        parts = (query.data or "").split(":")
        kind = parts[0] if parts else ""

        try:
            if kind == "hosts":
                await _need_host(update, message=query.message)

            elif kind == "host" and len(parts) >= 2:
                host = parts[1]
                if not dispatcher.inventory.get(host):
                    await query.message.edit_text(
                        fmt.format_error(f"хост {host} не найден"), parse_mode=MD
                    )
                    return
                sessions.set(actor.user_id, host)
                await query.message.edit_text(
                    f"{fmt.esc('Сервер:')} `{fmt.esc(host)}`",
                    parse_mode=MD,
                    reply_markup=kb.main_menu(host, _supported(host)),
                )

            elif kind == "menu" and len(parts) >= 2:
                host = parts[1]
                await query.message.edit_text(
                    f"{fmt.esc('Сервер:')} `{fmt.esc(host)}`",
                    parse_mode=MD,
                    reply_markup=kb.main_menu(host, _supported(host)),
                )

            elif kind == "sec" and len(parts) >= 3:
                section, host = parts[1], parts[2]
                await query.message.edit_text(
                    f"{fmt.esc('Сервер:')} `{fmt.esc(host)}`",
                    parse_mode=MD,
                    reply_markup=kb.section_menu(section, host, _supported(host)),
                )

            elif kind == "run" and len(parts) >= 3:
                route = ROUTES.get(parts[1])
                host = parts[2]
                if route is None:
                    return
                await query.message.edit_text(
                    fmt.esc(f"⏳ Опрашиваю {host}…"), parse_mode=MD
                )
                await _run_checks(update, actor, route, host, message=query.message)

            elif kind == "act" and len(parts) >= 3:
                route = ROUTES.get(parts[1])
                host = parts[2]
                if route is None or route.kind is not RouteKind.ACTION:
                    return
                await _ask_confirmation(
                    update, actor, route.action, {}, host, message=query.message
                )

            elif kind in ("ok", "no") and len(parts) >= 2:
                action_id = parts[1]
                action, outcome = pending.consume(action_id, actor.user_id)
                if outcome is ConfirmOutcome.WRONG_USER:
                    # The entry is left intact: the initiator can still confirm.
                    await query.answer("Подтвердить может только инициатор", show_alert=True)
                    return
                if outcome is not ConfirmOutcome.OK:
                    await query.message.edit_text(
                        fmt.format_error("действие устарело или не найдено"), parse_mode=MD
                    )
                    return
                if kind == "no":
                    await query.message.edit_text(
                        fmt.esc(f"Отменено: {action.describe()}"), parse_mode=MD
                    )
                    return
                await query.message.edit_text(
                    fmt.esc(f"⏳ Выполняю: {action.describe()}…"), parse_mode=MD
                )
                result = await dispatcher.run_action(
                    action.action_type, action.params, action.host, actor
                )
                await query.message.edit_text(
                    fmt.format_action_result(result), parse_mode=MD
                )
        except Exception:  # noqa: BLE001 - a callback must never die silently
            logger.exception("callback %r failed", query.data)
            await query.message.reply_text(
                fmt.format_error("внутренняя ошибка при обработке действия"), parse_mode=MD
            )

    # ── free text: the agent path ───────────────────────────────────────────

    @authorised
    async def on_text(update: Update, context: ContextTypes.DEFAULT_TYPE, actor: Actor):
        text = (update.effective_message.text or "").strip()
        if not text:
            return

        # An alias mentioned in the message wins over the session default.
        host = next(
            (a for a in dispatcher.inventory.aliases() if a.lower() in text.lower()),
            None,
        ) or sessions.get(actor.user_id)
        if not host:
            await _need_host(update)
            return
        sessions.set(actor.user_id, host)

        if not dispatcher.llm.is_available:
            await update.effective_message.reply_text(
                fmt.esc("LLM отключён. Выбери проверку в меню или посмотри /help."),
                parse_mode=MD,
                reply_markup=kb.main_menu(host, _supported(host)),
            )
            return

        placeholder = await update.effective_message.reply_text(
            fmt.esc(f"🤔 Подбираю проверки для {host}…"), parse_mode=MD
        )
        run = await dispatcher.answer_question(text, host, actor)
        await _send_run(placeholder, run, "Ответ", host, edit=True)

    # ── error handler ───────────────────────────────────────────────────────

    async def on_error(update: object, context: ContextTypes.DEFAULT_TYPE) -> None:
        logger.exception("unhandled error while processing update", exc_info=context.error)

    handlers = [
        CommandHandler("start", cmd_start),
        CommandHandler("help", cmd_help),
        CommandHandler("hosts", cmd_hosts),
    ]
    handlers += [
        CommandHandler(route.command, make_command_handler(route))
        for route in ROUTES.values()
    ]
    handlers += [
        CallbackQueryHandler(on_callback),
        MessageHandler(filters.TEXT & ~filters.COMMAND, on_text),
    ]
    return handlers, on_error
