from __future__ import annotations

import argparse
import logging
import sys

from miab_sentry.config import load_config, load_inventory
from miab_sentry.core.dispatcher import Dispatcher
from miab_sentry.llm import create_llm_provider
from miab_sentry.storage.audit import AuditLog
from miab_sentry.telegram.bot import build_app

logging.basicConfig(
    format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
    level=logging.INFO,
    stream=sys.stdout,
)
logger = logging.getLogger(__name__)


def main() -> None:
    parser = argparse.ArgumentParser(description="miab-sentry MailOps agent")
    parser.add_argument("--config", default="config.yaml", help="Path to config.yaml")
    parser.add_argument("--inventory", default="inventory.yaml", help="Path to inventory.yaml")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate config/inventory and exit without starting the bot",
    )
    args = parser.parse_args()

    logger.info("Loading config: %s", args.config)
    config = load_config(args.config)

    logger.info("Loading inventory: %s", args.inventory)
    inventory = load_inventory(args.inventory)
    logger.info("Inventory: %d host(s)", len(inventory.hosts))

    if args.dry_run:
        logger.info("Dry run OK — config and inventory are valid.")
        return

    llm = create_llm_provider(config.llm)
    if llm.is_available:
        logger.info("LLM provider: %s / model: %s", config.llm.provider, config.llm.model)
    else:
        logger.info("LLM disabled (provider=off or no api_key)")

    audit = AuditLog(config.storage.db_path)
    dispatcher = Dispatcher(config, inventory, llm, audit)
    app = build_app(config, inventory, dispatcher, llm)

    logger.info("Starting bot (polling)…")
    app.run_polling(drop_pending_updates=True)


if __name__ == "__main__":
    main()
