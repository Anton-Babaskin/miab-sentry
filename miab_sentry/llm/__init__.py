"""LLM provider factory.

The SDKs are imported lazily so `provider: off` -- the default -- runs with
neither package installed.
"""

from __future__ import annotations

import logging

from miab_sentry.llm.base import LLMError, LLMProvider
from miab_sentry.llm.off import OffProvider

logger = logging.getLogger(__name__)


def create_llm_provider(config, all_check_names: list[str] | None = None) -> LLMProvider:
    """Build a provider from config, degrading to Off rather than failing to start.

    A misconfigured LLM must never prevent the bot from booting: the
    deterministic commands are the core of the product and work without it.
    """
    provider = config.provider
    if provider == "off":
        return OffProvider()

    if not config.api_key:
        logger.error("llm.provider is %r but llm.api_key is empty; disabling LLM", provider)
        return OffProvider()

    try:
        if provider == "anthropic":
            from miab_sentry.llm.anthropic_provider import AnthropicProvider

            return AnthropicProvider(
                api_key=config.api_key,
                model=config.model,
                dispatch_model=config.effective_dispatch_model(),
                all_check_names=all_check_names,
                timeout=config.request_timeout,
                max_retries=config.max_retries,
            )

        if provider in ("openai", "openrouter"):
            from miab_sentry.llm.openai_provider import OpenAIProvider

            base_url = config.base_url or (
                "https://openrouter.ai/api/v1" if provider == "openrouter" else ""
            )
            return OpenAIProvider(
                api_key=config.api_key,
                model=config.model,
                dispatch_model=config.effective_dispatch_model(),
                base_url=base_url,
                all_check_names=all_check_names,
                timeout=config.request_timeout,
                max_retries=config.max_retries,
            )
    except ImportError as exc:
        logger.error(
            "LLM provider %r requires an SDK that is not installed (%s); disabling LLM. "
            "Install with: pip install 'miab-sentry[%s]'",
            provider, exc, "anthropic" if provider == "anthropic" else "openai",
        )
        return OffProvider()

    logger.error("unknown llm.provider %r; disabling LLM", provider)
    return OffProvider()


__all__ = ["LLMError", "LLMProvider", "OffProvider", "create_llm_provider"]
