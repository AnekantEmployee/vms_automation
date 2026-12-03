"""
LLM Manager — Mistral-only provider for CrewAI agents and direct LLM calls.
"""

import logging
from typing import Any, Dict, Optional, Tuple

from main_config.mistral_config import (
    MISTRAL_API_KEYS,
    MISTRAL_MODELS,
    generate_with_mistral,
    get_current_key,
    get_current_model,
    get_mistral_llm,
    rotate_key,
)

logger = logging.getLogger(__name__)
logger.info(f"LLM Config loaded: {len(MISTRAL_API_KEYS)} Mistral key(s), model={get_current_model()}")


def _is_rate_limit_error(error: Exception) -> bool:
    err = str(error).lower()
    return any(x in err for x in ["429", "rate limit", "rate_limit", "quota", "too many requests", "capacity"])


def get_master_llm(temperature: float = 0.3, **kwargs) -> Tuple[Any, str]:
    """Return (CrewAI LLM instance, 'mistral')."""
    llm = get_mistral_llm(temperature=temperature)
    if llm is None:
        raise RuntimeError("No MISTRAL_API_KEY configured in .env")
    return llm, "mistral"


def get_next_llm(failed_provider: str = "mistral", temperature: float = 0.3, **kwargs) -> Tuple[Any, str]:
    """Rotate Mistral key if available and return (CrewAI LLM instance, 'mistral')."""
    rotate_key()
    return get_master_llm(temperature=temperature)


def llm_call(prompt: str, temperature: float = 0.3, json_mode: bool = False, **kwargs) -> str:
    """Direct text completion via Mistral."""
    text, _ = generate_with_mistral(prompt=prompt, temperature=temperature, json_mode=json_mode)
    return text


def get_llm_status() -> Dict[str, Any]:
    return {
        "provider": "mistral",
        "model": get_current_model(),
        "keys_configured": len(MISTRAL_API_KEYS),
    }
