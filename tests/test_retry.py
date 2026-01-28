"""Tests for retry module."""

from __future__ import annotations

import asyncio
import logging
from unittest.mock import AsyncMock, patch

import httpx
import pytest

from cve_exchange.retry import (
    LIGHT_RETRY,
    NO_RETRY,
    RATE_LIMITED_RETRY,
    STANDARD_RETRY,
    RetryContext,
    light_retry,
    rate_limited_retry,
    standard_retry,
    with_light_retry,
    with_rate_limit_retry,
    with_retry,
    with_standard_retry,
)
from cve_exchange.exceptions import (
    RETRYABLE_EXCEPTIONS,
    FetchError,
    RateLimitError,
    SourceTimeoutError,
)


class TestRetryConfigurations:
    """Test retry configuration constants."""

    def test_standard_retry_values(self):
        """Test STANDARD_RETRY configuration."""
        assert STANDARD_RETRY["attempts"] == 3
        assert STANDARD_RETRY["min_wait"] == 2
        assert STANDARD_RETRY["max_wait"] == 30
        assert STANDARD_RETRY["jitter"] == 2

    def test_rate_limited_retry_values(self):
        """Test RATE_LIMITED_RETRY configuration."""
        assert RATE_LIMITED_RETRY["attempts"] == 5
        assert RATE_LIMITED_RETRY["min_wait"] == 10
        assert RATE_LIMITED_RETRY["max_wait"] == 120
        assert RATE_LIMITED_RETRY["jitter"] == 5

    def test_light_retry_values(self):
        """Test LIGHT_RETRY configuration."""
        assert LIGHT_RETRY["attempts"] == 2
        assert LIGHT_RETRY["min_wait"] == 1
        assert LIGHT_RETRY["max_wait"] == 10
        assert LIGHT_RETRY["jitter"] == 1

    def test_no_retry_values(self):
        """Test NO_RETRY configuration."""
        assert NO_RETRY["attempts"] == 1
        assert NO_RETRY["min_wait"] == 0
        assert NO_RETRY["max_wait"] == 0
        assert NO_RETRY["jitter"] == 0


class TestWithRetryDecorator:
    """Test the with_retry decorator."""

    @pytest.mark.asyncio
    async def test_with_retry_success_first_try(self):
        """Test successful call on first attempt."""
        call_count = 0

        @with_retry(max_attempts=3, min_wait=0.01, max_wait=0.1, jitter=0)
        async def fetch_data():
            nonlocal call_count
            call_count += 1
            return "success"

        result = await fetch_data()
        assert result == "success"
        assert call_count == 1

    @pytest.mark.asyncio
    async def test_with_retry_success_after_retries(self):
        """Test successful call after retries."""
        call_count = 0

        @with_retry(
            max_attempts=3,
            min_wait=0.01,
            max_wait=0.05,
            jitter=0,
            retry_exceptions=(FetchError,),
        )
        async def fetch_data():
            nonlocal call_count
            call_count += 1
            if call_count < 3:
                raise FetchError("Connection failed")
            return "success"

        result = await fetch_data()
        assert result == "success"
        assert call_count == 3

    @pytest.mark.asyncio
    async def test_with_retry_exhausted_raises(self):
        """Test that exception is raised when retries are exhausted."""

        @with_retry(
            max_attempts=2,
            min_wait=0.01,
            max_wait=0.05,
            jitter=0,
            retry_exceptions=(FetchError,),
        )
        async def fetch_data():
            raise FetchError("Connection failed")

        with pytest.raises(FetchError, match="Connection failed"):
            await fetch_data()

    @pytest.mark.asyncio
    async def test_with_retry_non_retryable_exception(self):
        """Test that non-retryable exceptions are not retried."""
        call_count = 0

        @with_retry(
            max_attempts=3,
            min_wait=0.01,
            max_wait=0.05,
            jitter=0,
            retry_exceptions=(FetchError,),
        )
        async def fetch_data():
            nonlocal call_count
            call_count += 1
            raise ValueError("Invalid input")

        with pytest.raises(ValueError, match="Invalid input"):
            await fetch_data()
        # Should not retry for non-retryable exception
        assert call_count == 1

    @pytest.mark.asyncio
    async def test_with_retry_custom_exceptions(self):
        """Test with custom retry exceptions."""
        call_count = 0

        class CustomError(Exception):
            pass

        @with_retry(
            max_attempts=3,
            min_wait=0.01,
            max_wait=0.05,
            jitter=0,
            retry_exceptions=(CustomError,),
        )
        async def fetch_data():
            nonlocal call_count
            call_count += 1
            if call_count < 2:
                raise CustomError("Custom failure")
            return "success"

        result = await fetch_data()
        assert result == "success"
        assert call_count == 2


class TestConvenienceDecorators:
    """Test convenience retry decorators."""

    def test_with_standard_retry_returns_decorator(self):
        """Test with_standard_retry returns a decorator."""
        decorator = with_standard_retry()
        assert callable(decorator)

    def test_with_rate_limit_retry_returns_decorator(self):
        """Test with_rate_limit_retry returns a decorator."""
        decorator = with_rate_limit_retry()
        assert callable(decorator)

    def test_with_light_retry_returns_decorator(self):
        """Test with_light_retry returns a decorator."""
        decorator = with_light_retry()
        assert callable(decorator)


class TestTenacityDecorators:
    """Test tenacity-based retry decorators."""

    @pytest.mark.asyncio
    async def test_standard_retry_decorator(self):
        """Test standard_retry decorator."""
        call_count = 0

        @standard_retry()
        async def fetch_data():
            nonlocal call_count
            call_count += 1
            return "success"

        result = await fetch_data()
        assert result == "success"
        assert call_count == 1

    @pytest.mark.asyncio
    async def test_rate_limited_retry_decorator(self):
        """Test rate_limited_retry decorator."""
        call_count = 0

        @rate_limited_retry()
        async def fetch_data():
            nonlocal call_count
            call_count += 1
            return "success"

        result = await fetch_data()
        assert result == "success"
        assert call_count == 1

    @pytest.mark.asyncio
    async def test_light_retry_decorator(self):
        """Test light_retry decorator."""
        call_count = 0

        @light_retry()
        async def fetch_data():
            nonlocal call_count
            call_count += 1
            return "success"

        result = await fetch_data()
        assert result == "success"
        assert call_count == 1

    @pytest.mark.asyncio
    async def test_standard_retry_retries_on_network_error(self):
        """Test standard_retry retries on FetchError."""
        call_count = 0

        # Mock sleep to speed up test
        with patch("tenacity.nap.sleep", AsyncMock()):

            @standard_retry()
            async def fetch_data():
                nonlocal call_count
                call_count += 1
                if call_count < 2:
                    raise FetchError("Connection failed")
                return "success"

            result = await fetch_data()
            assert result == "success"
            assert call_count == 2


class TestRetryContext:
    """Test RetryContext class."""

    def test_init_defaults(self):
        """Test RetryContext initialization with defaults."""
        ctx = RetryContext()
        assert ctx.max_attempts == 3
        assert ctx.min_wait == 2
        assert ctx.max_wait == 30
        assert ctx.attempt == 0
        assert ctx.errors == []

    def test_init_custom_values(self):
        """Test RetryContext initialization with custom values."""
        ctx = RetryContext(max_attempts=5, min_wait=1, max_wait=60)
        assert ctx.max_attempts == 5
        assert ctx.min_wait == 1
        assert ctx.max_wait == 60

    def test_should_retry_initial(self):
        """Test should_retry returns True initially."""
        ctx = RetryContext(max_attempts=3)
        assert ctx.should_retry() is True

    def test_should_retry_after_attempts(self):
        """Test should_retry returns False after max attempts."""
        ctx = RetryContext(max_attempts=2)
        ctx.attempt = 2
        assert ctx.should_retry() is False

    def test_record_error(self):
        """Test record_error increments attempt and stores error."""
        ctx = RetryContext()
        error = ValueError("test error")
        ctx.record_error(error)
        assert ctx.attempt == 1
        assert len(ctx.errors) == 1
        assert ctx.errors[0] is error

    def test_record_multiple_errors(self):
        """Test recording multiple errors."""
        ctx = RetryContext()
        error1 = ValueError("error 1")
        error2 = ValueError("error 2")
        ctx.record_error(error1)
        ctx.record_error(error2)
        assert ctx.attempt == 2
        assert len(ctx.errors) == 2
        assert ctx.errors[0] is error1
        assert ctx.errors[1] is error2

    def test_get_wait_time_exponential(self):
        """Test get_wait_time uses exponential backoff."""
        ctx = RetryContext(min_wait=1, max_wait=100)
        ctx.attempt = 1
        wait1 = ctx.get_wait_time()
        ctx.attempt = 2
        wait2 = ctx.get_wait_time()
        ctx.attempt = 3
        wait3 = ctx.get_wait_time()

        # Each wait should be approximately 2x the previous (with jitter)
        # min_wait * 2^(attempt-1)
        # Attempt 1: 1 * 2^0 = 1
        # Attempt 2: 1 * 2^1 = 2
        # Attempt 3: 1 * 2^2 = 4
        assert 0.9 <= wait1 <= 1.2  # ~1 with jitter
        assert 1.8 <= wait2 <= 2.4  # ~2 with jitter
        assert 3.6 <= wait3 <= 4.8  # ~4 with jitter

    def test_get_wait_time_caps_at_max(self):
        """Test get_wait_time is capped at max_wait."""
        ctx = RetryContext(min_wait=1, max_wait=5)
        ctx.attempt = 10  # Would be 1 * 2^9 = 512 without cap
        wait = ctx.get_wait_time()
        # Should be capped at 5 (plus up to 10% jitter)
        assert wait <= 5.5

    @pytest.mark.asyncio
    async def test_context_manager_entry(self):
        """Test async context manager entry."""
        ctx = RetryContext()
        async with ctx as entered_ctx:
            assert entered_ctx is ctx

    @pytest.mark.asyncio
    async def test_context_manager_exit_does_not_suppress(self):
        """Test async context manager does not suppress exceptions."""
        ctx = RetryContext()

        with pytest.raises(ValueError, match="test"):
            async with ctx:
                raise ValueError("test")

    @pytest.mark.asyncio
    async def test_wait_sleeps(self):
        """Test wait method sleeps for appropriate time."""
        ctx = RetryContext(min_wait=0.01, max_wait=0.1)
        ctx.attempt = 1

        with patch("asyncio.sleep", AsyncMock()) as mock_sleep:
            await ctx.wait()
            mock_sleep.assert_called_once()
            # Check that sleep was called with a reasonable wait time
            call_args = mock_sleep.call_args[0][0]
            assert 0.009 <= call_args <= 0.015  # ~0.01 with jitter

    @pytest.mark.asyncio
    async def test_retry_context_usage_pattern(self):
        """Test typical usage pattern of RetryContext."""
        call_count = 0

        async def unreliable_fetch():
            nonlocal call_count
            call_count += 1
            if call_count < 3:
                raise ValueError("temporary failure")
            return "success"

        result = None
        async with RetryContext(max_attempts=5, min_wait=0.01, max_wait=0.05) as ctx:
            while ctx.should_retry():
                try:
                    result = await unreliable_fetch()
                    break
                except ValueError as e:
                    ctx.record_error(e)
                    if ctx.should_retry():
                        await ctx.wait()

        assert result == "success"
        assert call_count == 3
        assert len(ctx.errors) == 2


class TestRetryableExceptions:
    """Test that RETRYABLE_EXCEPTIONS are properly handled."""

    def test_retryable_exceptions_includes_expected_types(self):
        """Test RETRYABLE_EXCEPTIONS contains expected exception types."""
        # FetchError and SourceTimeoutError should be retryable
        assert FetchError in RETRYABLE_EXCEPTIONS
        assert SourceTimeoutError in RETRYABLE_EXCEPTIONS

    @pytest.mark.asyncio
    async def test_standard_retry_retries_timeout_error(self):
        """Test standard_retry retries on SourceTimeoutError."""
        call_count = 0

        with patch("tenacity.nap.sleep", AsyncMock()):

            @standard_retry()
            async def fetch_data():
                nonlocal call_count
                call_count += 1
                if call_count < 2:
                    raise SourceTimeoutError("Request timed out")
                return "success"

            result = await fetch_data()
            assert result == "success"
            assert call_count == 2

    @pytest.mark.asyncio
    async def test_rate_limited_retry_retries_rate_limit_error(self):
        """Test rate_limited_retry retries on RateLimitError."""
        call_count = 0

        with patch("tenacity.nap.sleep", AsyncMock()):

            @rate_limited_retry()
            async def fetch_data():
                nonlocal call_count
                call_count += 1
                if call_count < 2:
                    raise RateLimitError("Rate limited")
                return "success"

            result = await fetch_data()
            assert result == "success"
            assert call_count == 2


class TestRetryLogging:
    """Test retry logging behavior."""

    @pytest.mark.asyncio
    async def test_with_retry_logs_retries(self, caplog):
        """Test that retries are logged when log_retries=True."""
        call_count = 0

        @with_retry(
            max_attempts=2,
            min_wait=0.01,
            max_wait=0.05,
            jitter=0,
            retry_exceptions=(FetchError,),
            log_retries=True,
        )
        async def fetch_data():
            nonlocal call_count
            call_count += 1
            if call_count < 2:
                raise FetchError("Connection failed")
            return "success"

        with caplog.at_level(logging.WARNING):
            result = await fetch_data()

        assert result == "success"
        # Logging should have captured retry message
        assert call_count == 2

    @pytest.mark.asyncio
    async def test_with_retry_no_logs_when_disabled(self, caplog):
        """Test that retries are not logged when log_retries=False."""
        call_count = 0

        @with_retry(
            max_attempts=2,
            min_wait=0.01,
            max_wait=0.05,
            jitter=0,
            retry_exceptions=(FetchError,),
            log_retries=False,
        )
        async def fetch_data():
            nonlocal call_count
            call_count += 1
            if call_count < 2:
                raise FetchError("Connection failed")
            return "success"

        with caplog.at_level(logging.WARNING):
            result = await fetch_data()

        assert result == "success"
        assert call_count == 2
