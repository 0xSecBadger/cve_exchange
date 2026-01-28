"""Custom exception hierarchy for CVE Exchange.

This module defines a structured exception hierarchy to replace bare `except Exception`
patterns throughout the codebase. The hierarchy enables:

1. Specific error handling per exception type
2. Proper propagation of KeyboardInterrupt and SystemExit
3. Consistent retry logic based on exception categories
4. Better error reporting and debugging

Exception Hierarchy:
    CVEExchangeError (base)
    ├── SourceError (data source errors)
    │   ├── FetchError (network/HTTP errors)
    │   │   ├── RateLimitError (429/rate limiting)
    │   │   ├── AuthenticationError (401/403)
    │   │   └── TimeoutError (connection/read timeout)
    │   ├── ParseError (data parsing errors)
    │   │   ├── JSONParseError
    │   │   ├── XMLParseError
    │   │   └── CSVParseError
    │   └── ValidationError (data validation errors)
    ├── DatabaseError (database operations)
    │   ├── ConnectionError
    │   ├── IntegrityError
    │   └── QueryError
    └── ConfigurationError (configuration issues)

Usage:
    from cve_exchange.exceptions import FetchError, ParseError, RateLimitError

    try:
        data = await fetch_source()
    except RateLimitError:
        await asyncio.sleep(60)  # Wait before retry
    except FetchError as e:
        logger.error(f"Network error: {e}")
    except ParseError as e:
        logger.warning(f"Bad data: {e}")
"""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from typing import Any


# =============================================================================
# BASE EXCEPTION
# =============================================================================


class CVEExchangeError(Exception):
    """Base exception for all CVE Exchange errors.

    All custom exceptions inherit from this class, allowing:
    - Catch-all for application errors: `except CVEExchangeError`
    - Proper propagation of KeyboardInterrupt, SystemExit, etc.
    """

    def __init__(self, message: str, *, context: dict[str, Any] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.context = context or {}

    def __str__(self) -> str:
        if self.context:
            ctx_str = ", ".join(f"{k}={v!r}" for k, v in self.context.items())
            return f"{self.message} [{ctx_str}]"
        return self.message


# =============================================================================
# SOURCE ERRORS - Data fetching and parsing
# =============================================================================


class SourceError(CVEExchangeError):
    """Base class for data source errors."""

    def __init__(
        self,
        message: str,
        *,
        source_name: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> None:
        ctx = context or {}
        if source_name:
            ctx["source"] = source_name
        super().__init__(message, context=ctx)
        self.source_name = source_name


# -----------------------------------------------------------------------------
# Fetch Errors (network/HTTP)
# -----------------------------------------------------------------------------


class FetchError(SourceError):
    """Error fetching data from a remote source.

    Covers network errors, HTTP errors, and connection issues.
    This is the base class for retryable network errors.
    """

    def __init__(
        self,
        message: str,
        *,
        url: str | None = None,
        status_code: int | None = None,
        source_name: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> None:
        ctx = context or {}
        if url:
            ctx["url"] = url
        if status_code:
            ctx["status_code"] = status_code
        super().__init__(message, source_name=source_name, context=ctx)
        self.url = url
        self.status_code = status_code


class RateLimitError(FetchError):
    """Rate limit exceeded (HTTP 429 or similar).

    This error signals that the source should be retried after a delay.
    The retry_after attribute indicates the recommended wait time.
    """

    def __init__(
        self,
        message: str = "Rate limit exceeded",
        *,
        url: str | None = None,
        retry_after: int | None = None,
        source_name: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> None:
        ctx = context or {}
        if retry_after:
            ctx["retry_after"] = retry_after
        super().__init__(
            message, url=url, status_code=429, source_name=source_name, context=ctx
        )
        self.retry_after = retry_after or 60  # Default 60 seconds


class AuthenticationError(FetchError):
    """Authentication or authorization error (HTTP 401/403).

    This error indicates missing or invalid credentials.
    Generally not retryable without fixing credentials.
    """

    def __init__(
        self,
        message: str = "Authentication failed",
        *,
        url: str | None = None,
        status_code: int = 401,
        source_name: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(
            message, url=url, status_code=status_code, source_name=source_name, context=ctx if (ctx := context) else None
        )


class SourceTimeoutError(FetchError):
    """Connection or read timeout.

    This error is typically retryable with exponential backoff.
    """

    def __init__(
        self,
        message: str = "Request timed out",
        *,
        url: str | None = None,
        timeout_seconds: float | None = None,
        source_name: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> None:
        ctx = context or {}
        if timeout_seconds:
            ctx["timeout"] = timeout_seconds
        super().__init__(message, url=url, source_name=source_name, context=ctx)
        self.timeout_seconds = timeout_seconds


# -----------------------------------------------------------------------------
# Parse Errors (data parsing)
# -----------------------------------------------------------------------------


class ParseError(SourceError):
    """Error parsing data from a source.

    Base class for all parsing-related errors.
    Generally not retryable - the data itself is malformed.
    """

    def __init__(
        self,
        message: str,
        *,
        raw_data: str | None = None,
        source_name: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> None:
        ctx = context or {}
        if raw_data:
            # Truncate for readability
            ctx["raw_data"] = raw_data[:100] + "..." if len(raw_data) > 100 else raw_data
        super().__init__(message, source_name=source_name, context=ctx)


class JSONParseError(ParseError):
    """Error parsing JSON data."""

    pass


class XMLParseError(ParseError):
    """Error parsing XML/RSS data."""

    pass


class CSVParseError(ParseError):
    """Error parsing CSV data."""

    pass


# -----------------------------------------------------------------------------
# Validation Errors
# -----------------------------------------------------------------------------


class ValidationError(SourceError):
    """Data validation error.

    Raised when data is successfully parsed but fails validation.
    For example: missing required fields, invalid CVE ID format, etc.
    """

    def __init__(
        self,
        message: str,
        *,
        field: str | None = None,
        value: Any | None = None,
        source_name: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> None:
        ctx = context or {}
        if field:
            ctx["field"] = field
        if value is not None:
            ctx["value"] = repr(value)[:50]
        super().__init__(message, source_name=source_name, context=ctx)
        self.field = field
        self.value = value


# =============================================================================
# DATABASE ERRORS
# =============================================================================


class DatabaseError(CVEExchangeError):
    """Base class for database errors."""

    pass


class DatabaseConnectionError(DatabaseError):
    """Error connecting to the database."""

    def __init__(
        self,
        message: str = "Database connection failed",
        *,
        db_path: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> None:
        ctx = context or {}
        if db_path:
            ctx["db_path"] = db_path
        super().__init__(message, context=ctx)


class DatabaseIntegrityError(DatabaseError):
    """Database integrity constraint violation."""

    pass


class DatabaseQueryError(DatabaseError):
    """Error executing a database query."""

    def __init__(
        self,
        message: str,
        *,
        query: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> None:
        ctx = context or {}
        if query:
            ctx["query"] = query[:100] + "..." if len(query) > 100 else query
        super().__init__(message, context=ctx)


# =============================================================================
# CONFIGURATION ERRORS
# =============================================================================


class ConfigurationError(CVEExchangeError):
    """Configuration-related errors."""

    def __init__(
        self,
        message: str,
        *,
        config_key: str | None = None,
        context: dict[str, Any] | None = None,
    ) -> None:
        ctx = context or {}
        if config_key:
            ctx["config_key"] = config_key
        super().__init__(message, context=ctx)


# =============================================================================
# HELPER FUNCTIONS
# =============================================================================


def wrap_httpx_error(
    exc: Exception,
    *,
    url: str | None = None,
    source_name: str | None = None,
) -> FetchError:
    """Convert httpx exceptions to CVE Exchange exceptions.

    Usage:
        try:
            response = await client.get(url)
        except httpx.HTTPError as e:
            raise wrap_httpx_error(e, url=url, source_name="nvd")
    """
    import httpx

    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code
        if status == 429:
            retry_after = exc.response.headers.get("Retry-After")
            return RateLimitError(
                f"Rate limit: {exc}",
                url=url,
                retry_after=int(retry_after) if retry_after and retry_after.isdigit() else None,
                source_name=source_name,
            )
        if status in (401, 403):
            return AuthenticationError(
                f"Auth error: {exc}",
                url=url,
                status_code=status,
                source_name=source_name,
            )
        return FetchError(
            str(exc),
            url=url,
            status_code=status,
            source_name=source_name,
        )

    if isinstance(exc, httpx.TimeoutException):
        return SourceTimeoutError(
            f"Timeout: {exc}",
            url=url,
            source_name=source_name,
        )

    if isinstance(exc, httpx.RequestError):
        return FetchError(
            f"Request error: {exc}",
            url=url,
            source_name=source_name,
        )

    # Fallback for unknown httpx errors
    return FetchError(
        str(exc),
        url=url,
        source_name=source_name,
    )


def check_github_403(
    response: "Any",
    *,
    url: str | None = None,
    source_name: str | None = None,
) -> FetchError:
    """Check a GitHub 403 response and return the appropriate exception.

    GitHub 403 can mean:
    - Rate limit exhausted (X-RateLimit-Remaining: 0)
    - Secondary rate limit (Retry-After header)
    - Authentication error (invalid/expired token)
    - Forbidden resource (no access)

    Args:
        response: httpx.Response object
        url: URL that was requested
        source_name: Name of the source adapter

    Returns:
        RateLimitError if rate limited, AuthenticationError otherwise
    """
    headers = response.headers

    # Check primary rate limit
    rate_remaining = headers.get("X-RateLimit-Remaining", "")
    if rate_remaining == "0":
        # Primary rate limit exhausted
        retry_after = None
        reset_time = headers.get("X-RateLimit-Reset")
        if reset_time and reset_time.isdigit():
            import time

            retry_after = max(0, int(reset_time) - int(time.time()))
        return RateLimitError(
            "GitHub API rate limit exceeded",
            url=url,
            retry_after=retry_after,
            source_name=source_name,
        )

    # Check secondary rate limit (abuse detection)
    retry_after_header = headers.get("Retry-After")
    if retry_after_header:
        retry_after = int(retry_after_header) if retry_after_header.isdigit() else 60
        return RateLimitError(
            "GitHub secondary rate limit (abuse detection)",
            url=url,
            retry_after=retry_after,
            source_name=source_name,
        )

    # Not rate limited - this is an auth/permission error
    return AuthenticationError(
        "GitHub API access denied (invalid token or forbidden resource)",
        url=url,
        status_code=403,
        source_name=source_name,
    )


def is_retryable(exc: Exception) -> bool:
    """Check if an exception is retryable.

    Returns True for transient errors that may succeed on retry:
    - Rate limiting
    - Timeouts
    - Network errors (non-auth)

    Returns False for:
    - Parse errors (bad data won't change)
    - Validation errors (same data will fail again)
    - Authentication errors (need new credentials)
    """
    # Check non-retryable types FIRST (more specific)
    # AuthenticationError is a subclass of FetchError, so order matters
    if isinstance(exc, (ParseError, ValidationError, AuthenticationError)):
        return False
    # Retryable types
    if isinstance(exc, (RateLimitError, SourceTimeoutError)):
        return True
    if isinstance(exc, FetchError):
        # Network errors are generally retryable
        return True
    # Unknown errors - conservative approach
    return False


# =============================================================================
# EXCEPTION GROUPS (for tenacity retry configuration)
# =============================================================================

# Exceptions that should trigger retry with backoff
RETRYABLE_EXCEPTIONS = (
    RateLimitError,
    SourceTimeoutError,
    FetchError,
)

# Exceptions that should be caught and logged but not crash
RECOVERABLE_EXCEPTIONS = (
    ParseError,
    ValidationError,
)

# All source-related exceptions
SOURCE_EXCEPTIONS = (
    SourceError,
)

# All CVE Exchange exceptions (use this instead of bare Exception)
ALL_EXCEPTIONS = (
    CVEExchangeError,
)
