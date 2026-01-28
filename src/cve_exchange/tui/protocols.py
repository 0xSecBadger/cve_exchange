"""Protocol definitions for TUI dependencies.

This module defines the interfaces that the TUI expects from its dependencies,
enabling loose coupling and dependency injection.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

if TYPE_CHECKING:
    from ..schemas import CVEStock, MarketIndex, TickerItem
    from ..schemas import MarketAlert as MarketAlertSchema


@runtime_checkable
class CVERepositoryProtocol(Protocol):
    """Protocol for CVE data access.

    Defines the interface that the TUI expects for reading CVE data.
    This allows the TUI to work with any implementation that follows this contract.
    """

    def get_cves(
        self,
        hours: int = 24,
        limit: int = 500,
        search: str | None = None,
    ) -> list[CVEStock]:
        """Get CVEs within a time window.

        Args:
            hours: Number of hours to look back
            limit: Maximum number of CVEs to return
            search: Optional search query

        Returns:
            List of CVEStock objects
        """
        ...

    def get_watchlist(self) -> list[CVEStock]:
        """Get all CVEs in the watchlist.

        Returns:
            List of CVEStock objects in the watchlist
        """
        ...

    def get_portfolio(self) -> list[CVEStock]:
        """Get all CVEs in the portfolio.

        Returns:
            List of CVEStock objects in the portfolio
        """
        ...

    def get_ticker_items(self, limit: int = 20) -> list[TickerItem]:
        """Get ticker items for display.

        Args:
            limit: Maximum number of items

        Returns:
            List of TickerItem objects
        """
        ...

    def get_market_index(self) -> MarketIndex:
        """Get the current market index.

        Returns:
            MarketIndex with current market statistics
        """
        ...

    def get_biggest_gainers(self, limit: int = 5) -> list[CVEStock]:
        """Get CVEs with biggest score increases.

        Args:
            limit: Maximum number of CVEs

        Returns:
            List of CVEStock objects
        """
        ...

    def get_biggest_losers(self, limit: int = 5) -> list[CVEStock]:
        """Get CVEs with biggest score decreases.

        Args:
            limit: Maximum number of CVEs

        Returns:
            List of CVEStock objects
        """
        ...

    def get_new_listings(self, hours: int = 24, limit: int = 10) -> list[CVEStock]:
        """Get newly published CVEs.

        Args:
            hours: Time window in hours
            limit: Maximum number of CVEs

        Returns:
            List of newly published CVEStock objects
        """
        ...

    def get_recent_alerts(self, limit: int = 5) -> list[MarketAlertSchema]:
        """Get recent market alerts.

        Args:
            limit: Maximum number of alerts

        Returns:
            List of MarketAlert objects
        """
        ...

    def count_cves_by_windows(
        self,
        windows: list[int],
        filters: dict[str, Any] | None = None,
    ) -> dict[int, int]:
        """Count CVEs in different time windows.

        Args:
            windows: List of hour windows to count
            filters: Optional filters to apply

        Returns:
            Dict mapping window hours to CVE count
        """
        ...


@runtime_checkable
class WatchlistRepositoryProtocol(Protocol):
    """Protocol for watchlist operations.

    Defines the interface for managing the user's watchlist.
    """

    def is_in_watchlist(self, cve_id: str) -> bool:
        """Check if a CVE is in the watchlist.

        Args:
            cve_id: The CVE ID to check

        Returns:
            True if in watchlist, False otherwise
        """
        ...

    def add_to_watchlist(self, cve_id: str) -> None:
        """Add a CVE to the watchlist.

        Args:
            cve_id: The CVE ID to add
        """
        ...

    def remove_from_watchlist(self, cve_id: str) -> None:
        """Remove a CVE from the watchlist.

        Args:
            cve_id: The CVE ID to remove
        """
        ...


@runtime_checkable
class PortfolioRepositoryProtocol(Protocol):
    """Protocol for portfolio operations.

    Defines the interface for managing the user's portfolio.
    """

    def add_to_portfolio(self, cve_id: str, category: str = "tracking") -> None:
        """Add a CVE to the portfolio.

        Args:
            cve_id: The CVE ID to add
            category: Portfolio category
        """
        ...


@runtime_checkable
class SyncServiceProtocol(Protocol):
    """Protocol for data synchronization.

    Defines the interface for syncing data from external sources.
    """

    async def quick_update(
        self,
        window_hours: float = 2.0,
        progress_callback: Callable[[str, int, int], None] | None = None,
    ) -> QuickUpdateResult:
        """Perform a quick update from NVD.

        Args:
            window_hours: Time window to fetch
            progress_callback: Optional callback for progress updates

        Returns:
            QuickUpdateResult with update statistics
        """
        ...


@runtime_checkable
class FullSyncServiceProtocol(Protocol):
    """Protocol for full data synchronization.

    Defines the interface for performing a complete sync of all data sources.
    """

    async def sync(self) -> dict[str, Any]:
        """Perform a full sync of all data sources.

        Returns:
            Dict with sync results including totals and per-source status
        """
        ...


class QuickUpdateResult(Protocol):
    """Protocol for quick update results."""

    success: bool
    cves_fetched: int
    cves_new: int
    cves_updated: int
    duration_seconds: float
    error: str | None


# Type alias for the combined database protocol
class DatabaseProtocol(
    CVERepositoryProtocol,
    WatchlistRepositoryProtocol,
    PortfolioRepositoryProtocol,
    Protocol,
):
    """Combined protocol for all database operations.

    This is what the TUI expects from its database dependency.
    The actual Database class implements all these methods.
    """

    pass
