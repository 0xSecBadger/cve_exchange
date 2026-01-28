"""Base source adapter for CVE Exchange."""

from __future__ import annotations

import hashlib
import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

import httpx

logger = logging.getLogger(__name__)


@dataclass
class SourceState:
    """State tracking for incremental sync."""

    source_name: str
    last_success_at: datetime | None = None
    cursor: str | None = None
    etag: str | None = None
    last_modified: str | None = None
    last_hash: str | None = None
    last_error: str | None = None


@dataclass
class FetchResult:
    """Result of a fetch operation."""

    items: list[dict[str, Any]]
    new_state: SourceState
    stats: dict[str, Any] = field(default_factory=dict)
    skipped: bool = False  # True if 304 Not Modified


class BaseSource(ABC):
    """Base class for all data sources.

    Provides common functionality for HTTP fetching, conditional requests,
    and content hash checking to reduce duplication across source adapters.
    """

    name: str = "base"
    supports_conditional: bool = False
    timeout: float = 60.0
    user_agent: str = "CVE-Exchange/1.0 (Security Intelligence Aggregator)"

    @abstractmethod
    async def fetch(self, state: SourceState | None = None) -> FetchResult:
        """Fetch data from the source."""
        pass

    @abstractmethod
    def normalize(self, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Normalize items to standard format."""
        pass

    def _get_http_headers(
        self,
        state: SourceState | None = None,
        accept: str = "*/*",
    ) -> dict[str, str]:
        """Get HTTP headers with conditional request headers if state exists.

        Args:
            state: Source state with etag/last_modified
            accept: Accept header value

        Returns:
            Headers dict ready for HTTP request
        """
        headers = {
            "User-Agent": self.user_agent,
            "Accept": accept,
        }
        if state:
            if state.etag:
                headers["If-None-Match"] = state.etag
            if state.last_modified:
                headers["If-Modified-Since"] = state.last_modified
        return headers

    def _check_not_modified(
        self,
        response: httpx.Response,
        state: SourceState,
    ) -> FetchResult | None:
        """Check if response is 304 Not Modified.

        Args:
            response: HTTP response
            state: Current source state

        Returns:
            FetchResult with skipped=True if 304, None otherwise
        """
        if response.status_code == 304:
            logger.info(f"[{self.name}] Not modified (304)")
            return FetchResult(
                items=[],
                new_state=state,
                skipped=True,
                stats={"skipped": True},
            )
        return None

    def _check_hash(
        self,
        content: bytes,
        state: SourceState,
    ) -> tuple[str, FetchResult | None]:
        """Check if content hash matches previous fetch.

        Args:
            content: Response content bytes
            state: Current source state

        Returns:
            Tuple of (content_hash, FetchResult if unchanged else None)
        """
        content_hash = hashlib.sha256(content).hexdigest()
        if content_hash == state.last_hash:
            logger.info(f"[{self.name}] Content unchanged (hash match)")
            return content_hash, FetchResult(
                items=[],
                new_state=state,
                skipped=True,
                stats={"skipped": True},
            )
        return content_hash, None

    def _create_success_state(
        self,
        response: httpx.Response,
        content_hash: str,
        cursor: str | None = None,
    ) -> SourceState:
        """Create a new state after successful fetch.

        Args:
            response: HTTP response with headers
            content_hash: SHA256 hash of content
            cursor: Optional cursor for pagination

        Returns:
            New SourceState with updated values
        """
        return SourceState(
            source_name=self.name,
            last_success_at=datetime.now(UTC),
            etag=response.headers.get("ETag"),
            last_modified=response.headers.get("Last-Modified"),
            last_hash=content_hash,
            cursor=cursor,
        )

    def _create_http_client(self, **kwargs: Any) -> httpx.AsyncClient:
        """Create an HTTP client with common settings.

        Args:
            **kwargs: Additional arguments for AsyncClient

        Returns:
            Configured httpx.AsyncClient
        """
        defaults = {
            "timeout": self.timeout,
            "follow_redirects": True,
            "max_redirects": 3,
        }
        defaults.update(kwargs)
        return httpx.AsyncClient(**defaults)
