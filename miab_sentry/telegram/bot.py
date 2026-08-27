"""Telegram application wiring."""

from __future__ import annotations

import logging

from telegram import BotCommand
from telegram.ext import Application, ApplicationBuilder

from miab_sentry.core.registry import telegram_command_list
from miab_sentry.telegram.handlers import create_handlers

logger = logging.getLogger(__name__)


async def _post_init(app: Application) -> None:
    """Publish the command list so Telegram offers autocomplete."""
    try:
        await app.bot.set_my_commands(
            [BotCommand(name, desc) for name, desc in telegram_command_list()]
        )
    except Exception:  # noqa: BLE001 - autocomplete is a nicety, not a dependency
        logger.warning("could not publish command list", exc_info=True)


def build_app(config, dispatcher, audit) -> Application:
    app = (
        ApplicationBuilder()
        .token(config.telegram.token)
        .post_init(_post_init)
        # Handle updates concurrently: one slow SSH batch must not queue behind
        # or block another operator's request.
        .concurrent_updates(True)
        .build()
    )
    handlers, error_handler = create_handlers(config, dispatcher, audit)
    for handler in handlers:
        app.add_handler(handler)
    # Without this, exceptions inside handlers vanish into PTB's default logger
    # and the operator sees nothing at all.
    app.add_error_handler(error_handler)
    return app
