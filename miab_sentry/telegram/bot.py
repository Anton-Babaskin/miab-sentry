from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from telegram.ext import Application

from miab_sentry.telegram.handlers import create_handlers

if TYPE_CHECKING:
    from miab_sentry.config import AppConfig, Inventory
    from miab_sentry.core.dispatcher import Dispatcher
    from miab_sentry.llm.base import LLMProvider

logger = logging.getLogger(__name__)


def build_app(
    config: "AppConfig",
    inventory: "Inventory",
    dispatcher: "Dispatcher",
    llm: "LLMProvider",
) -> Application:
    app = (
        Application.builder()
        .token(config.telegram.token)
        .build()
    )

    for handler in create_handlers(config, inventory, dispatcher, llm):
        app.add_handler(handler)

    logger.info("Bot built with %d allowed users", len(config.telegram.allowed_users))
    return app
