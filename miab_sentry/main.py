"""Entry point."""

from __future__ import annotations

import argparse
import logging
import sys

from miab_sentry.checks import check_names
from miab_sentry.config import ConfigError, load_config, load_inventory
from miab_sentry.core.dispatcher import Dispatcher
from miab_sentry.llm import create_llm_provider
from miab_sentry.profiles import UnknownProfileError, get_profile
from miab_sentry.storage.audit import AuditLog

logger = logging.getLogger("miab_sentry")


def _setup_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)-8s %(name)s: %(message)s",
    )
    # These are chatty at DEBUG and drown out our own logs.
    for noisy in ("httpx", "httpcore", "asyncssh", "telegram.ext.Application"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


def _validate(config, inventory) -> list[str]:
    """Checks that can be made without touching the network."""
    problems: list[str] = []
    if not config.telegram.allowed_users:
        problems.append(
            "telegram.allowed_users пуст — бот никого не пустит. Добавьте свой Telegram user id."
        )
    if not inventory.hosts:
        problems.append("inventory не содержит ни одного хоста")
    for host in inventory.hosts:
        try:
            get_profile(host.profile)
        except UnknownProfileError as exc:
            problems.append(f"{host.alias}: {exc}")
    if config.llm.provider != "off" and not config.llm.api_key:
        problems.append(
            f"llm.provider={config.llm.provider}, но llm.api_key пуст — LLM будет отключён"
        )
    if not config.ssh.strict_host_key_checking:
        problems.append(
            "ssh.strict_host_key_checking выключен — соединения уязвимы для MITM. "
            "Включите его и заполните known_hosts."
        )
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(prog="miab-sentry")
    parser.add_argument("--config", default="config.yaml")
    parser.add_argument("--inventory", default="inventory.yaml")
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Проверить конфигурацию и inventory, ничего не запуская",
    )
    parser.add_argument("-v", "--verbose", action="store_true")
    args = parser.parse_args()

    _setup_logging(args.verbose)

    try:
        config = load_config(args.config)
        inventory = load_inventory(args.inventory)
    except ConfigError as exc:
        logger.error("%s", exc)
        return 2

    problems = _validate(config, inventory)
    for problem in problems:
        logger.warning("конфигурация: %s", problem)

    if args.dry_run:
        print(f"config:    {args.config} — OK")
        print(f"inventory: {args.inventory} — {len(inventory.hosts)} хостов")
        for host in inventory.hosts:
            print(f"  • {host.alias:20} {host.host}:{host.port} профиль={host.profile}")
        print(f"llm:       {config.llm.provider}")
        print(f"проверок:  {len(check_names())}")
        if problems:
            print("\nПредупреждения:")
            for problem in problems:
                print(f"  ! {problem}")
        return 0

    try:
        audit = AuditLog(config.storage.db_path)
    except Exception as exc:  # noqa: BLE001
        logger.error("не удалось открыть журнал аудита %s: %s", config.storage.db_path, exc)
        return 3

    llm = create_llm_provider(config.llm, check_names())
    logger.info(
        "LLM: %s%s", llm.name,
        f" (модель {config.llm.model or 'по умолчанию'})" if llm.is_available else " — отключён",
    )

    dispatcher = Dispatcher(config, inventory, llm, audit)

    # Imported here so `--dry-run` works without python-telegram-bot installed.
    from miab_sentry.telegram.bot import build_app

    app = build_app(config, dispatcher, audit)
    logger.info("запуск бота, хостов в inventory: %d", len(inventory.hosts))
    try:
        app.run_polling(drop_pending_updates=True)
    except KeyboardInterrupt:  # pragma: no cover
        logger.info("остановка по Ctrl+C")
    return 0


if __name__ == "__main__":
    sys.exit(main())
