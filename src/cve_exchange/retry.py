"""Standardized retry configuration for CVE Exchange.

This module provides consistent retry strategies across all data sources.
It uses tenacity for robust retry logic with:
- Exponential backoff
- Jitter to prevent thundering herd
- Configurable retry conditions based on exception types

Usage:
    from cve_exchange.retry import with_retry, STANDARD_RETRY

    @with_retry()
    async def fetch_data():
        ...

    # Or with custom settings:
    @with_retry(max_attempts=5, min_wait=10)
    async def fetch_nvd_data():
        ...
"""

from __future__ import annotations

import logging
from functools import wraps
from typing import TYPE_CHECKING, ParamSpec, TypeVar

from tenacity import (
    before_sleep_log,
    retry,
    retry_if_exception_type,
    stop_after_attempt,
    wait_exponential_jitter,
)

from .exceptions import (
    RETRYABLE_EXCEPTIONS,
    RateLimitError,
)

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable
    from typing import Any

logger = logging.getLogger(__name__)

P = ParamSpec("P")
T = TypeVar("T")


# =============================================================================
# RETRY CONFIGURATIONS
# =============================================================================

# Standard retry for most sources (3 attempts, 2-30s backoff)
STANDARD_RETRY = {
    "attempts": 3,
    "min_wait": 2,
    "max_wait": 30,
    "jitter": 2,  # Random jitter up to 2 seconds
}

# Aggressive retry for rate-limited APIs (5 attempts, 10-120s backoff)
RATE_LIMITED_RETRY = {
    "attempts": 5,
    "min_wait": 10,
    "max_wait": 120,
    "jitter": 5,
}

# Light retry for fast APIs (2 attempts, 1-10s backoff)
LIGHT_RETRY = {
    "attempts": 2,
    "min_wait": 1,
    "max_wait": 10,
    "jitter": 1,
}

# No retry (for operations that shouldn't be retried)
NO_RETRY = {
    "attempts": 1,
    "min_wait": 0,
    "max_wait": 0,
    "jitter": 0,
}


# =============================================================================
# RETRY DECORATORS
# =============================================================================


def with_retry(
    *,
    max_attempts: int = STANDARD_RETRY["attempts"],
    min_wait: float = STANDARD_RETRY["min_wait"],
    max_wait: float = STANDARD_RETRY["max_wait"],
    jitter: float = STANDARD_RETRY["jitter"],
    retry_exceptions: tuple[type[Exception], ...] = RETRYABLE_EXCEPTIONS,
    log_retries: bool = True,
) -> Callable[[Callable[P, Awaitable[T]]], Callable[P, Awaitable[T]]]:
    """Decorator for retry logic with exponential backoff.

    Args:
        max_attempts: Maximum number of retry attempts (default: 3)
        min_wait: Minimum wait time in seconds (default: 2)
        max_wait: Maximum wait time in seconds (default: 30)
        jitter: Maximum random jitter in seconds (default: 2)
        retry_exceptions: Tuple of exception types to retry on
        log_retries: Whether to log retry attempts (default: True)

    Example:
        @with_retry(max_attempts=5, min_wait=10)
        async def fetch_nvd():
            ...

        @with_retry(retry_exceptions=(RateLimitError,))
        async def fetch_api():
            ...
    """
    def decorator(func: Callable[P, Awaitable[T]]) -> Callable[P, Awaitable[T]]:
        retry_decorator = retry(
            stop=stop_after_attempt(max_attempts),
            wait=wait_exponential_jitter(initial=min_wait, max=max_wait, jitter=jitter),
            retry=retry_if_exception_type(retry_exceptions),
            before_sleep=before_sleep_log(logger, logging.WARNING) if log_retries else None,
            reraise=True,
        )

        @wraps(func)
        async def wrapper(*args: P.args, **kwargs: P.kwargs) -> T:
            return await retry_decorator(func)(*args, **kwargs)

        return wrapper

    return decorator


def with_standard_retry() -> Callable[[Callable[P, Awaitable[T]]], Callable[P, Awaitable[T]]]:
    """Standard retry decorator (3 attempts, 2-30s backoff)."""
    return with_retry(
        max_attempts=STANDARD_RETRY["attempts"],
        min_wait=STANDARD_RETRY["min_wait"],
        max_wait=STANDARD_RETRY["max_wait"],
        jitter=STANDARD_RETRY["jitter"],
    )


def with_rate_limit_retry() -> Callable[[Callable[P, Awaitable[T]]], Callable[P, Awaitable[T]]]:
    """Retry decorator for rate-limited APIs (5 attempts, 10-120s backoff)."""
    return with_retry(
        max_attempts=RATE_LIMITED_RETRY["attempts"],
        min_wait=RATE_LIMITED_RETRY["min_wait"],
        max_wait=RATE_LIMITED_RETRY["max_wait"],
        jitter=RATE_LIMITED_RETRY["jitter"],
    )


def with_light_retry() -> Callable[[Callable[P, Awaitable[T]]], Callable[P, Awaitable[T]]]:
    """Light retry decorator (2 attempts, 1-10s backoff)."""
    return with_retry(
        max_attempts=LIGHT_RETRY["attempts"],
        min_wait=LIGHT_RETRY["min_wait"],
        max_wait=LIGHT_RETRY["max_wait"],
        jitter=LIGHT_RETRY["jitter"],
    )


# =============================================================================
# TENACITY DECORATORS (for direct use)
# =============================================================================


def standard_retry():
    """Tenacity retry decorator for standard sources.

    Usage:
        @standard_retry()
        async def fetch_data():
            ...
    """
    return retry(
        stop=stop_after_attempt(STANDARD_RETRY["attempts"]),
        wait=wait_exponential_jitter(
            initial=STANDARD_RETRY["min_wait"],
            max=STANDARD_RETRY["max_wait"],
            jitter=STANDARD_RETRY["jitter"],
        ),
        retry=retry_if_exception_type(RETRYABLE_EXCEPTIONS),
        before_sleep=before_sleep_log(logger, logging.WARNING),
        reraise=True,
    )


def rate_limited_retry():
    """Tenacity retry decorator for rate-limited APIs like NVD.

    Usage:
        @rate_limited_retry()
        async def fetch_nvd():
            ...
    """
    return retry(
        stop=stop_after_attempt(RATE_LIMITED_RETRY["attempts"]),
        wait=wait_exponential_jitter(
            initial=RATE_LIMITED_RETRY["min_wait"],
            max=RATE_LIMITED_RETRY["max_wait"],
            jitter=RATE_LIMITED_RETRY["jitter"],
        ),
        retry=retry_if_exception_type(RETRYABLE_EXCEPTIONS + (RateLimitError,)),
        before_sleep=before_sleep_log(logger, logging.WARNING),
        reraise=True,
    )


def light_retry():
    """Tenacity retry decorator for fast APIs (fewer retries, shorter waits).

    Usage:
        @light_retry()
        async def fetch_vendor_feed():
            ...
    """
    return retry(
        stop=stop_after_attempt(LIGHT_RETRY["attempts"]),
        wait=wait_exponential_jitter(
            initial=LIGHT_RETRY["min_wait"],
            max=LIGHT_RETRY["max_wait"],
            jitter=LIGHT_RETRY["jitter"],
        ),
        retry=retry_if_exception_type(RETRYABLE_EXCEPTIONS),
        before_sleep=before_sleep_log(logger, logging.WARNING),
        reraise=True,
    )


# =============================================================================
# CONTEXT MANAGERS
# =============================================================================


class RetryContext:
    """Context manager for manual retry logic.

    Usage:
        async with RetryContext(max_attempts=3) as ctx:
            while ctx.should_retry():
                try:
                    result = await fetch_data()
                    break
                except FetchError as e:
                    ctx.record_error(e)
    """

    def __init__(
        self,
        max_attempts: int = 3,
        min_wait: float = 2,
        max_wait: float = 30,
    ) -> None:
        self.max_attempts = max_attempts
        self.min_wait = min_wait
        self.max_wait = max_wait
        self.attempt = 0
        self.errors: list[Exception] = []

    async def __aenter__(self) -> RetryContext:
        return self

    async def __aexit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool:
        return False  # Don't suppress exceptions

    def should_retry(self) -> bool:
        """Check if another retry attempt should be made."""
        return self.attempt < self.max_attempts

    def record_error(self, error: Exception) -> None:
        """Record an error and increment attempt counter."""
        self.attempt += 1
        self.errors.append(error)

    def get_wait_time(self) -> float:
        """Calculate wait time with exponential backoff."""
        import random

        base = min(self.min_wait * (2 ** (self.attempt - 1)), self.max_wait)
        jitter = random.uniform(0, base * 0.1)  # 10% jitter
        return base + jitter

    async def wait(self) -> None:
        """Wait before next retry attempt."""
        import asyncio

        wait_time = self.get_wait_time()
        logger.debug(f"Waiting {wait_time:.1f}s before retry {self.attempt + 1}/{self.max_attempts}")
        await asyncio.sleep(wait_time)
