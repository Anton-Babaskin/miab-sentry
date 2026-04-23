"""
All Telegram handlers: slash commands, inline callbacks, text messages.
Authentication is checked at the top of every public handler.
"""
from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from telegram import Update
from telegram.ext import (
    ContextTypes,
    CommandHandler,
    CallbackQueryHandler,
    MessageHandler,
    filters,
)

from miab_sentry.actions.base import create_pending, consume_pending
from miab_sentry.telegram import formatting as fmt
from miab_sentry.telegram import keyboards as kb

if TYPE_CHECKING:
    from miab_sentry.config import AppConfig, Inventory
    from miab_sentry.core.dispatcher import Dispatcher
    from miab_sentry.llm.base import LLMProvider

logger = logging.getLogger(__name__)

# ── Per-user session: remember last used host and section ────────────────────
_session: dict[int, dict] = {}  # user_id → {"host": str, "section": str}


def _get_session(user_id: int) -> dict:
    return _session.setdefault(user_id, {})


def _set_host(user_id: int, host: str):
    _get_session(user_id)["host"] = host


def _get_host(user_id: int, args: list[str]) -> tuple[str | None, str | None]:
    if args:
        return args[-1], None
    host = _get_session(user_id).get("host")
    if host:
        return host, None
    return None, "Укажи хост: `/command <host>` или выбери через меню /start"


# ── Auth ─────────────────────────────────────────────────────────────────────

def _is_allowed(user_id: int, allowed: list[int]) -> bool:
    return user_id in allowed


# ── Handler factory ───────────────────────────────────────────────────────────

def create_handlers(
    config: "AppConfig",
    inventory: "Inventory",
    dispatcher: "Dispatcher",
    llm: "LLMProvider",
) -> list:
    allowed = config.telegram.allowed_users

    # ── Helpers ──────────────────────────────────────────────────────────────

    async def _auth(update: Update) -> bool:
        if not _is_allowed(update.effective_user.id, allowed):
            await update.effective_message.reply_text("⛔ Доступ запрещён.")
            return False
        return True

    async def _run_checks_and_reply(
        update: Update,
        context: ContextTypes.DEFAULT_TYPE,
        check_names: list[str],
        host_alias: str,
        command: str,
    ):
        user = update.effective_user
        _set_host(user.id, host_alias)

        msg = await update.effective_message.reply_text(
            f"⏳ Проверяю `{host_alias}`…", parse_mode="Markdown"
        )

        results = await dispatcher.run_checks(
            check_names=check_names,
            host_alias=host_alias,
            user_id=user.id,
            username=user.username or str(user.id),
            command=command,
        )

        llm_summary = dispatcher.llm_summarize(results)
        text = fmt.format_check_results(results, host_alias, llm_summary)
        keyboard = kb.followup(host_alias, [r.check_name for r in results])

        await msg.edit_text(text, parse_mode="Markdown", reply_markup=keyboard)

    async def _send_action_confirm(update, action_type, params, host_alias):
        user = update.effective_user
        action = create_pending(
            action_type=action_type,
            params=params,
            requester_id=user.id,
            host=host_alias,
        )
        params["action_id"] = action.action_id
        text = fmt.format_confirmation(action_type, params, host_alias)
        keyboard = kb.confirmation(action.action_id)
        await update.effective_message.reply_text(text, parse_mode="Markdown", reply_markup=keyboard)

    # ── /start ────────────────────────────────────────────────────────────────

    async def cmd_start(update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await _auth(update):
            return
        await update.message.reply_text(
            "👋 *miab-sentry* — MailOps агент\n\n"
            "Выбери раздел в меню или используй /команды.\n"
            "Список хостов: /hosts",
            parse_mode="Markdown",
            reply_markup=kb.MAIN_MENU_KEYBOARD,
        )

    # ── /hosts ────────────────────────────────────────────────────────────────

    async def cmd_hosts(update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await _auth(update):
            return
        text = fmt.format_hosts_list(inventory.hosts)
        await update.message.reply_text(text, parse_mode="Markdown")

    # ── Check commands ────────────────────────────────────────────────────────

    async def _check_cmd(
        update: Update, context: ContextTypes.DEFAULT_TYPE,
        check_names: list[str], cmd: str
    ):
        if not await _auth(update):
            return
        user = update.effective_user
        host_alias, err = _get_host(user.id, context.args or [])
        if err:
            await update.message.reply_text(err, parse_mode="Markdown")
            return
        await _run_checks_and_reply(update, context, check_names, host_alias, cmd)

    async def cmd_health(u, c): await _check_cmd(u, c, ["system", "services", "mail_queue"], "health")
    async def cmd_system(u, c): await _check_cmd(u, c, ["system"], "system")
    async def cmd_updates(u, c): await _check_cmd(u, c, ["updates"], "updates")
    async def cmd_services(u, c): await _check_cmd(u, c, ["services"], "services")
    async def cmd_mailq(u, c): await _check_cmd(u, c, ["mail_queue"], "mailq")
    async def cmd_mailq_deferred(u, c): await _check_cmd(u, c, ["mail_deferred"], "mailq_deferred")
    async def cmd_mail_errors_out(u, c): await _check_cmd(u, c, ["mail_errors_out"], "mail_errors_out")
    async def cmd_mail_errors_in(u, c): await _check_cmd(u, c, ["mail_errors_in"], "mail_errors_in")
    async def cmd_stats_senders(u, c): await _check_cmd(u, c, ["stats_senders"], "stats_senders")
    async def cmd_stats_domains(u, c): await _check_cmd(u, c, ["stats_domains"], "stats_domains")
    async def cmd_fail2ban(u, c): await _check_cmd(u, c, ["fail2ban"], "fail2ban")
    async def cmd_tls(u, c): await _check_cmd(u, c, ["tls"], "tls")
    async def cmd_backup(u, c): await _check_cmd(u, c, ["backup"], "backup")

    # ── Action commands ───────────────────────────────────────────────────────

    async def cmd_restart(update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await _auth(update):
            return
        args = context.args or []
        if len(args) < 2:
            await update.message.reply_text(
                "Использование: `/restart <service> <host>`", parse_mode="Markdown"
            )
            return
        service, host_alias = args[0], args[1]
        from miab_sentry.profiles import get_profile
        profile = get_profile(inventory.get(host_alias).profile if inventory.get(host_alias) else "generic")
        if not profile.can_restart(service):
            await update.message.reply_text(
                f"❌ Сервис `{service}` не разрешён.\n"
                f"Разрешены: `{', '.join(sorted(profile.ALLOWED_RESTART_SERVICES))}`",
                parse_mode="Markdown",
            )
            return
        await _send_action_confirm(update, "restart_service", {"service": service}, host_alias)

    async def cmd_upgrade(update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await _auth(update):
            return
        host_alias, err = _get_host(update.effective_user.id, context.args or [])
        if err:
            await update.message.reply_text(err, parse_mode="Markdown")
            return
        await _send_action_confirm(update, "install_updates", {}, host_alias)

    async def cmd_reboot(update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await _auth(update):
            return
        host_alias, err = _get_host(update.effective_user.id, context.args or [])
        if err:
            await update.message.reply_text(err, parse_mode="Markdown")
            return
        await _send_action_confirm(update, "reboot", {}, host_alias)

    # ── Callback query handler (menus + confirmations) ───────────────────────

    async def handle_callback(update: Update, context: ContextTypes.DEFAULT_TYPE):
        query = update.callback_query
        await query.answer()

        user = update.effective_user
        if not _is_allowed(user.id, allowed):
            await query.edit_message_text("⛔ Доступ запрещён.")
            return

        data: str = query.data

        # Main menu navigation
        if data == "menu:main":
            await query.edit_message_text(
                "Выбери раздел:", reply_markup=_section_selection_kb()
            )
            return

        # Section button from reply keyboard → show host selection
        if data.startswith("section:"):
            section = data.split(":", 1)[1]
            if not inventory.hosts:
                await query.edit_message_text("Инвентарь пуст.")
                return
            await query.edit_message_text(
                f"{kb.SECTION_LABELS.get(section, section)} — выбери хост:",
                reply_markup=kb.host_selection(inventory.hosts, section),
            )
            return

        # Host selected for a section
        if data.startswith("host:"):
            _, host_alias, section = data.split(":", 2)
            _set_host(user.id, host_alias)
            menu_fn = kb.SECTION_MENUS.get(section)
            if menu_fn:
                await query.edit_message_text(
                    f"Хост: `{host_alias}`\nВыбери действие:",
                    parse_mode="Markdown",
                    reply_markup=menu_fn(host_alias),
                )
            return

        # Back to host selection
        if data.startswith("back:"):
            section = data.split(":", 1)[1]
            await query.edit_message_text(
                f"{kb.SECTION_LABELS.get(section, section)} — выбери хост:",
                reply_markup=kb.host_selection(inventory.hosts, section),
            )
            return

        # Run a check via button
        if data.startswith("run:"):
            _, check_cmd, host_alias = data.split(":", 2)
            _set_host(user.id, host_alias)

            check_map = {
                "health": ["system", "services", "mail_queue"],
                "system": ["system"],
                "updates": ["updates"],
                "services": ["services"],
                "mailq": ["mail_queue"],
                "mailq_deferred": ["mail_deferred"],
                "mail_errors_out": ["mail_errors_out"],
                "mail_errors_in": ["mail_errors_in"],
                "stats_senders": ["stats_senders"],
                "stats_domains": ["stats_domains"],
                "fail2ban": ["fail2ban"],
                "tls": ["tls"],
                "backup": ["backup"],
            }
            check_names = check_map.get(check_cmd)
            if not check_names:
                await query.edit_message_text(f"Неизвестная проверка: {check_cmd}")
                return

            await query.edit_message_text(f"⏳ Проверяю `{host_alias}`…", parse_mode="Markdown")
            results = await dispatcher.run_checks(
                check_names=check_names,
                host_alias=host_alias,
                user_id=user.id,
                username=user.username or str(user.id),
                command=check_cmd,
            )
            llm_summary = dispatcher.llm_summarize(results)
            text = fmt.format_check_results(results, host_alias, llm_summary)
            keyboard = kb.followup(host_alias, [r.check_name for r in results])
            await query.edit_message_text(text, parse_mode="Markdown", reply_markup=keyboard)
            return

        # Action via button (sends confirmation)
        if data.startswith("action:"):
            _, action_name, host_alias = data.split(":", 2)
            _set_host(user.id, host_alias)
            action_map = {
                "upgrade": ("install_updates", {}),
                "reboot": ("reboot", {}),
            }
            if action_name not in action_map:
                await query.edit_message_text(f"Неизвестное действие: {action_name}")
                return
            action_type, params = action_map[action_name]
            action = create_pending(
                action_type=action_type,
                params=params,
                requester_id=user.id,
                host=host_alias,
            )
            params["action_id"] = action.action_id
            text = fmt.format_confirmation(action_type, params, host_alias)
            await query.edit_message_text(
                text, parse_mode="Markdown", reply_markup=kb.confirmation(action.action_id)
            )
            return

        # Confirm or cancel a pending action
        if data.startswith("confirm:") or data.startswith("cancel:"):
            prefix, action_id = data.split(":", 1)
            action = consume_pending(action_id)

            if action is None:
                await query.edit_message_text("⏰ Действие устарело или уже выполнено.")
                return

            if action.requester_id != user.id:
                await query.edit_message_text("⛔ Подтвердить может только инициатор.")
                return

            if prefix == "cancel":
                await query.edit_message_text("❌ Действие отменено.")
                return

            await query.edit_message_text(
                f"⏳ Выполняю на `{action.host}`…", parse_mode="Markdown"
            )
            result = await dispatcher.run_action(
                action_type=action.action_type,
                params=action.params,
                host_alias=action.host,
                user_id=user.id,
                username=user.username or str(user.id),
            )
            text = fmt.format_action_result(result, action.host)
            await query.edit_message_text(text, parse_mode="Markdown")
            return

    # ── Text message handler (section menu buttons + unknown text) ───────────

    async def handle_text(update: Update, context: ContextTypes.DEFAULT_TYPE):
        if not await _auth(update):
            return
        text = update.message.text.strip()

        # Map reply keyboard buttons to section selections
        section_map = {
            "📬 Почта": "mail",
            "🖥 Серверы": "system",
            "🔐 Безопасность": "security",
            "📦 Бэкапы": "backup",
            "⚙️ Обновления": "updates",
            "📋 Все команды": None,
        }

        if text in section_map:
            section = section_map[text]
            if section is None:
                # Show command list
                await update.message.reply_text(
                    "*Доступные команды:*\n\n"
                    "/health /system /updates /services\n"
                    "/mailq /mailq\\_deferred /mail\\_errors\\_out /mail\\_errors\\_in\n"
                    "/stats\\_senders /stats\\_domains\n"
                    "/fail2ban /tls /backup\n"
                    "/restart <service> <host>\n"
                    "/upgrade <host> /reboot <host>\n"
                    "/hosts",
                    parse_mode="Markdown",
                )
                return

            if not inventory.hosts:
                await update.message.reply_text("Инвентарь пуст.")
                return

            await update.message.reply_text(
                f"{kb.SECTION_LABELS.get(section, section)} — выбери хост:",
                reply_markup=kb.host_selection(inventory.hosts, section),
            )
            return

        # Unknown text: guide user
        if not llm.is_available:
            await update.message.reply_text(
                "Используй кнопки меню или /команды.\n"
                "Список хостов: /hosts",
                reply_markup=kb.MAIN_MENU_KEYBOARD,
            )
        else:
            # LLM available: explain results of a quick health check for last known host
            user = update.effective_user
            host_alias = _get_session(user.id).get("host")
            if not host_alias:
                await update.message.reply_text(
                    "Укажи хост сначала — используй меню или /hosts",
                    reply_markup=kb.MAIN_MENU_KEYBOARD,
                )
                return

            msg = await update.message.reply_text(
                f"🤔 Запрашиваю данные с `{host_alias}` и анализирую…",
                parse_mode="Markdown",
            )
            results = await dispatcher.run_checks(
                check_names=["system", "services", "mail_queue", "mail_errors_out"],
                host_alias=host_alias,
                user_id=user.id,
                username=user.username or str(user.id),
                command=f"nlp:{text[:40]}",
            )
            explanation = ""
            try:
                explanation = llm.explain(text, results, host_alias)
            except Exception as e:
                logger.error("LLM explain error: %s", e)

            response = fmt.format_check_results(results, host_alias, llm_summary=explanation)
            keyboard = kb.followup(host_alias, [r.check_name for r in results])
            await msg.edit_text(response, parse_mode="Markdown", reply_markup=keyboard)

    # ── Helper: inline section selection ────────────────────────────────────

    def _section_selection_kb():
        from telegram import InlineKeyboardButton, InlineKeyboardMarkup
        return InlineKeyboardMarkup([
            [
                InlineKeyboardButton("📬 Почта", callback_data="section:mail"),
                InlineKeyboardButton("🖥 Серверы", callback_data="section:system"),
            ],
            [
                InlineKeyboardButton("🔐 Безопасность", callback_data="section:security"),
                InlineKeyboardButton("📦 Бэкапы", callback_data="section:backup"),
            ],
            [
                InlineKeyboardButton("⚙️ Обновления", callback_data="section:updates"),
            ],
        ])

    # ── Register all handlers ─────────────────────────────────────────────────

    return [
        CommandHandler("start", cmd_start),
        CommandHandler("hosts", cmd_hosts),
        CommandHandler("health", cmd_health),
        CommandHandler("system", cmd_system),
        CommandHandler("updates", cmd_updates),
        CommandHandler("services", cmd_services),
        CommandHandler("mailq", cmd_mailq),
        CommandHandler("mailq_deferred", cmd_mailq_deferred),
        CommandHandler("mail_errors_out", cmd_mail_errors_out),
        CommandHandler("mail_errors_in", cmd_mail_errors_in),
        CommandHandler("stats_senders", cmd_stats_senders),
        CommandHandler("stats_domains", cmd_stats_domains),
        CommandHandler("fail2ban", cmd_fail2ban),
        CommandHandler("tls", cmd_tls),
        CommandHandler("backup", cmd_backup),
        CommandHandler("restart", cmd_restart),
        CommandHandler("upgrade", cmd_upgrade),
        CommandHandler("reboot", cmd_reboot),
        CallbackQueryHandler(handle_callback),
        MessageHandler(filters.TEXT & ~filters.COMMAND, handle_text),
    ]
