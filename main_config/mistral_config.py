"""
Mistral AI configuration and client utilities.

Environment variables:
    MISTRAL_API_KEY      - Primary Mistral API key
    MISTRAL_API_KEY_1..7 - Additional keys for rotation (optional)
    MISTRAL_MODEL        - Model override (default: mistral-small-latest)
    MISTRAL_TEMPERATURE  - Temperature override (default: 0.7)
"""

import os
import time
import random
import logging
import threading
from collections import deque
from typing import Optional

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Configuration constants
# ---------------------------------------------------------------------------

MISTRAL_MODEL = os.getenv("MISTRAL_MODEL", "mistral-small-latest")
MISTRAL_TEMPERATURE = float(os.getenv("MISTRAL_TEMPERATURE", "0.7"))
MISTRAL_TIMEOUT = int(os.getenv("MISTRAL_TIMEOUT", "120"))
MISTRAL_MAX_RETRIES = int(os.getenv("MISTRAL_MAX_RETRIES", "6"))
MISTRAL_RETRY_DELAY = float(os.getenv("MISTRAL_RETRY_DELAY", "6.0"))
MISTRAL_MAX_RETRY_DELAY = float(os.getenv("MISTRAL_MAX_RETRY_DELAY", "45.0"))

# Rate limiting configuration
MISTRAL_MAX_CONCURRENT = int(os.getenv("MISTRAL_MAX_CONCURRENT", "1"))
MISTRAL_MIN_REQUEST_INTERVAL = float(os.getenv("MISTRAL_MIN_REQUEST_INTERVAL", "2.5"))
MISTRAL_RPM_LIMIT = int(os.getenv("MISTRAL_RPM_LIMIT", "24"))
MISTRAL_TPM_LIMIT = int(os.getenv("MISTRAL_TPM_LIMIT", "110000"))

MISTRAL_MODELS = [
    MISTRAL_MODEL,
]

MISTRAL_API_KEYS = [
    os.getenv("MISTRAL_API_KEY"),
    os.getenv("MISTRAL_API_KEY_1"),
    os.getenv("MISTRAL_API_KEY_2"),
    os.getenv("MISTRAL_API_KEY_3"),
    os.getenv("MISTRAL_API_KEY_4"),
    os.getenv("MISTRAL_API_KEY_5"),
    os.getenv("MISTRAL_API_KEY_6"),
    os.getenv("MISTRAL_API_KEY_7"),
]
MISTRAL_API_KEYS = [k for k in MISTRAL_API_KEYS if k]

_current_key_index = 0
_current_model_index = 0
_rotation_lock = threading.Lock()


class _MistralRateLimiter:
    """Thread-safe rate limiter for Mistral API calls."""

    def __init__(self):
        self._semaphore = threading.BoundedSemaphore(max(1, MISTRAL_MAX_CONCURRENT))
        self._state_lock = threading.Lock()
        self._last_request_time: float = 0.0
        self._cooldown_until: float = 0.0
        self._window: deque = deque()

    def _prune_window(self, now: float) -> None:
        cutoff = now - 60.0
        while self._window and self._window[0][0] < cutoff:
            self._window.popleft()

    def acquire(self, estimated_tokens: int = 1000) -> None:
        self._semaphore.acquire()
        try:
            while True:
                wait_seconds = 0.0
                wait_reason = ""

                with self._state_lock:
                    now = time.monotonic()
                    self._prune_window(now)

                    if now < self._cooldown_until:
                        wait_seconds = max(wait_seconds, self._cooldown_until - now)
                        wait_reason = "429 cooldown"

                    elapsed_since_last = now - self._last_request_time
                    if self._last_request_time > 0 and elapsed_since_last < MISTRAL_MIN_REQUEST_INTERVAL:
                        interval_wait = MISTRAL_MIN_REQUEST_INTERVAL - elapsed_since_last
                        if interval_wait > wait_seconds:
                            wait_seconds = interval_wait
                            wait_reason = "RPS interval pacing"

                    if len(self._window) >= MISTRAL_RPM_LIMIT:
                        oldest_ts = self._window[0][0]
                        rpm_wait = max(0.5, (oldest_ts + 60.0) - now + 0.2)
                        if rpm_wait > wait_seconds:
                            wait_seconds = rpm_wait
                            wait_reason = f"RPM limit ({len(self._window)}/{MISTRAL_RPM_LIMIT})"

                    window_tokens = sum(t for _, t in self._window)
                    if self._window and (window_tokens + estimated_tokens) > MISTRAL_TPM_LIMIT:
                        tokens_needed = (window_tokens + estimated_tokens) - MISTRAL_TPM_LIMIT
                        freed = 0
                        target_ts = self._window[0][0]
                        for ts, tok in self._window:
                            freed += tok
                            target_ts = ts
                            if freed >= tokens_needed:
                                break
                        tpm_wait = max(1.0, (target_ts + 60.0) - now + 0.5)
                        if tpm_wait > wait_seconds:
                            wait_seconds = tpm_wait
                            wait_reason = f"TPM limit ({window_tokens + estimated_tokens}/{MISTRAL_TPM_LIMIT})"

                    if wait_seconds <= 0:
                        self._last_request_time = time.monotonic()
                        return

                if wait_seconds > 1.0:
                    logger.info(f"Mistral rate limiter: waiting {wait_seconds:.1f}s ({wait_reason})")
                time.sleep(min(wait_seconds, 15.0))
        except Exception:
            self._semaphore.release()
            raise

    def release(self, actual_tokens: int = 0, hit_rate_limit: bool = False, retry_delay: float = 0.0) -> None:
        try:
            with self._state_lock:
                now = time.monotonic()
                self._prune_window(now)
                self._last_request_time = now

                if actual_tokens > 0:
                    self._window.append((now, actual_tokens))
                    if actual_tokens >= 15000:
                        extra_pause = min(4.0, (actual_tokens / 10000.0) * 1.2)
                        self._cooldown_until = max(self._cooldown_until, now + extra_pause)

                if retry_delay > 0:
                    self._cooldown_until = max(self._cooldown_until, now + retry_delay)
        finally:
            self._semaphore.release()


_mistral_rate_limiter = _MistralRateLimiter()


def get_current_key() -> Optional[str]:
    if not MISTRAL_API_KEYS:
        return None
    return MISTRAL_API_KEYS[_current_key_index % len(MISTRAL_API_KEYS)]


def get_current_model() -> str:
    return MISTRAL_MODELS[_current_model_index % len(MISTRAL_MODELS)]


def rotate_key() -> Optional[str]:
    global _current_key_index
    with _rotation_lock:
        if len(MISTRAL_API_KEYS) > 1:
            _current_key_index = (_current_key_index + 1) % len(MISTRAL_API_KEYS)
    return get_current_key()


def generate_with_mistral(
    prompt: str,
    api_key: Optional[str] = None,
    model: Optional[str] = None,
    temperature: Optional[float] = None,
    json_mode: bool = False,
    timeout: Optional[int] = None,
) -> tuple[str, dict]:
    """Generate a completion using Mistral via langchain-mistralai with rate limiting."""
    if not MISTRAL_API_KEYS and not api_key:
        logger.warning("Mistral skipped: no MISTRAL_API_KEY configured.")
        return "", {}

    try:
        from langchain_mistralai.chat_models import ChatMistralAI
        from langchain_core.messages import HumanMessage
    except ImportError:
        logger.warning("langchain-mistralai not installed. Run: pip install langchain-mistralai")
        return "", {}

    primary_key = api_key or get_current_key()
    if not primary_key:
        return "", {}

    chosen_model = model or get_current_model()
    chosen_temp = temperature if temperature is not None else MISTRAL_TEMPERATURE
    chosen_timeout = timeout if timeout is not None else MISTRAL_TIMEOUT
    estimated_tokens = max(500, (len(prompt) // 4) + 500)

    retry_count = 0
    retry_delay = MISTRAL_RETRY_DELAY

    while retry_count <= MISTRAL_MAX_RETRIES:
        actual_tokens = 0
        hit_rate_limit = False
        wait_with_jitter = 0.0

        _mistral_rate_limiter.acquire(estimated_tokens=estimated_tokens)
        try:
            kwargs = dict(
                model=chosen_model,
                api_key=primary_key,
                temperature=chosen_temp,
                timeout=chosen_timeout,
                max_retries=0,
            )
            if json_mode:
                kwargs["model_kwargs"] = {"response_format": {"type": "json_object"}}

            llm = ChatMistralAI(**kwargs)
            response = llm.invoke([HumanMessage(content=prompt)])
            text = response.content

            token_usage = {}
            if hasattr(response, "response_metadata"):
                usage = response.response_metadata.get("token_usage", {})
                token_usage = {
                    "input_tokens": usage.get("prompt_tokens", 0),
                    "output_tokens": usage.get("completion_tokens", 0),
                }

            actual_tokens = (
                token_usage.get("input_tokens", 0) + token_usage.get("output_tokens", 0)
            ) or estimated_tokens

            return text, token_usage

        except Exception as e:
            err = str(e)
            err_lower = err.lower()
            is_quota = any(x in err_lower for x in ["429", "quota", "rate_limit", "rate limit", "too many requests", "capacity"])
            is_timeout = any(x in err_lower for x in ["timeout", "timed out", "502", "503", "504", "server disconnected", "connection reset"])

            if (is_quota or is_timeout) and retry_count < MISTRAL_MAX_RETRIES:
                retry_count += 1
                hit_rate_limit = is_quota
                jitter = random.uniform(1.0, 3.5)
                wait_with_jitter = min(MISTRAL_MAX_RETRY_DELAY, retry_delay) + jitter
                logger.warning(f"Mistral {chosen_model} retry {retry_count}/{MISTRAL_MAX_RETRIES} in {wait_with_jitter:.1f}s: {err[:100]}")
                retry_delay = min(MISTRAL_MAX_RETRY_DELAY, retry_delay * 1.8)
                continue
            else:
                logger.warning(f"Mistral {chosen_model} failed: {err[:120]}")
                return "", {}
        finally:
            _mistral_rate_limiter.release(
                actual_tokens=actual_tokens,
                hit_rate_limit=hit_rate_limit,
                retry_delay=wait_with_jitter,
            )

    return "", {}


def get_mistral_llm(
    api_key: Optional[str] = None,
    temperature: Optional[float] = None,
    model: Optional[str] = None,
):
    """Return a CrewAI-compatible LLM instance for Mistral."""
    key = api_key or get_current_key()
    if not key:
        return None

    try:
        from crewai import LLM
        chosen_model = model or get_current_model()
        chosen_temp = temperature if temperature is not None else MISTRAL_TEMPERATURE

        return LLM(
            model=f"mistral/{chosen_model}",
            api_key=key,
            temperature=chosen_temp,
            timeout=MISTRAL_TIMEOUT,
            max_retries=MISTRAL_MAX_RETRIES,
        )
    except Exception as e:
        logger.warning(f"Failed to create Mistral LLM instance: {e}")
        return None
