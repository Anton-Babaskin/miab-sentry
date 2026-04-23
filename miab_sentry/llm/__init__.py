from __future__ import annotations

from miab_sentry.config import LLMConfig
from .base import LLMProvider
from .off import OffProvider


def create_llm_provider(config: LLMConfig) -> LLMProvider:
    """
    Factory. Returns OffProvider if disabled or api_key missing.
    Deferred imports ensure LLM SDK packages are optional dependencies.
    """
    if config.provider == "off" or not config.api_key:
        return OffProvider()

    if config.provider == "anthropic":
        from .anthropic_provider import AnthropicProvider
        return AnthropicProvider(api_key=config.api_key, model=config.model)

    if config.provider in ("openai", "openrouter"):
        from .openai_provider import OpenAIProvider
        return OpenAIProvider(
            api_key=config.api_key,
            model=config.model,
            base_url=config.base_url or None,
        )

    return OffProvider()


__all__ = ["LLMProvider", "OffProvider", "create_llm_provider"]
