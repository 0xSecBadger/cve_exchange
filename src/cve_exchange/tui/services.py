"""Service layer for TUI dependencies.

This module provides concrete implementations of the protocols defined in protocols.py.
It wraps the actual database and sync implementations, providing a clean abstraction layer.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from ..db import Database
    from ..schemas import CVEStock, MarketIndex, TickerItem
    from ..schemas import MarketAlert as MarketAlertSchema


@dataclass
class QuickUpdateResult:
    """Result of a quick update operation."""

    success: bool
    cves_fetched: int = 0
    cves_new: int = 0
    cves_updated: int = 0
    duration_seconds: float = 0.0
    error: str | None = None


class CVEService:
    """Service for CVE data access.

    Implements CVERepositoryProtocol by delegating to the actual Database.
    """

    def __init__(self, db: Database) -> None:
        """Initialize with a database instance.

        Args:
            db: The database instance to delegate to
        """
        self._db = db

    def get_cves(
        self,
        limit: int = 100,
        min_score: float = 0.0,
        hours: int | None = None,
        sort_by: str = "score",
        critical_only: bool = False,
    ) -> list[CVEStock]:
        """Get CVEs with flexible options.

        Args:
            limit: Maximum number of CVEs to return
            min_score: Minimum hot_score threshold
            hours: Filter to CVEs modified in last N hours
            sort_by: Sort order - 'score', 'recency', 'published', 'change'
            critical_only: If True, filter to only truly critical CVEs

        Returns:
            List of CVEStock objects
        """
        return self._db.get_cves(
            limit=limit,
            min_score=min_score,
            window_hours=float(hours) if hours else None,
            sort_by=sort_by,
            critical_only=critical_only,
        )

    def get_watchlist(self) -> list[CVEStock]:
        """Get all CVEs in the watchlist."""
        return self._db.get_watchlist()

    def get_portfolio(self) -> list[CVEStock]:
        """Get all CVEs in the portfolio."""
        return self._db.get_portfolio()

    def get_ticker_items(self, limit: int = 20) -> list[TickerItem]:
        """Get ticker items for display."""
        return self._db.get_ticker_items(limit=limit)

    def get_market_index(self) -> MarketIndex:
        """Get the current market index."""
        return self._db.get_market_index()

    def get_biggest_gainers(self, limit: int = 5) -> list[CVEStock]:
        """Get CVEs with biggest score increases."""
        return self._db.get_biggest_gainers(limit=limit)

    def get_biggest_losers(self, limit: int = 5) -> list[CVEStock]:
        """Get CVEs with biggest score decreases."""
        return self._db.get_biggest_losers(limit=limit)

    def get_new_listings(self, hours: int = 24, limit: int = 10) -> list[CVEStock]:
        """Get newly published CVEs."""
        return self._db.get_new_listings(hours=hours, limit=limit)

    def get_recent_alerts(self, limit: int = 5) -> list[MarketAlertSchema]:
        """Get recent market alerts."""
        return self._db.get_recent_alerts(limit=limit)

    def count_cves_by_windows(
        self,
        windows: list[int],
        filters: dict[str, Any] | None = None,
    ) -> dict[int, int]:
        """Count CVEs in different time windows.

        Args:
            windows: List of hour windows to count
            filters: Optional filters dict with keys like 'critical_only'

        Returns:
            Dict mapping window hours to CVE count
        """
        critical_only = filters.get("critical_only", False) if filters else False
        return self._db.count_cves_by_windows(
            window_hours_list=windows,
            critical_only=critical_only,
        )


class WatchlistService:
    """Service for watchlist operations.

    Implements WatchlistRepositoryProtocol by delegating to the actual Database.
    """

    def __init__(self, db: Database) -> None:
        """Initialize with a database instance.

        Args:
            db: The database instance to delegate to
        """
        self._db = db

    def is_in_watchlist(self, cve_id: str) -> bool:
        """Check if a CVE is in the watchlist."""
        return self._db.is_in_watchlist(cve_id)

    def add_to_watchlist(self, cve_id: str) -> None:
        """Add a CVE to the watchlist."""
        self._db.add_to_watchlist(cve_id)

    def remove_from_watchlist(self, cve_id: str) -> None:
        """Remove a CVE from the watchlist."""
        self._db.remove_from_watchlist(cve_id)


class PortfolioService:
    """Service for portfolio operations.

    Implements PortfolioRepositoryProtocol by delegating to the actual Database.
    """

    def __init__(self, db: Database) -> None:
        """Initialize with a database instance.

        Args:
            db: The database instance to delegate to
        """
        self._db = db

    def add_to_portfolio(self, cve_id: str, category: str = "tracking") -> None:
        """Add a CVE to the portfolio."""
        self._db.add_to_portfolio(cve_id, category=category)


class QuickUpdateService:
    """Service for quick data updates.

    Implements SyncServiceProtocol by delegating to QuickUpdater.
    """

    def __init__(self, db: Database) -> None:
        """Initialize with a database instance.

        Args:
            db: The database instance for the updater
        """
        self._db = db

    async def quick_update(
        self,
        window_hours: float = 2.0,
        progress_callback: Callable[[str, int, int], None] | None = None,
    ) -> QuickUpdateResult:
        """Perform a quick update from NVD."""
        from ..quick_update import QuickUpdater

        try:
            updater = QuickUpdater(self._db)
            result = await updater.quick_update(
                window_hours=window_hours,
                progress_callback=progress_callback,
            )
            return QuickUpdateResult(
                success=result.success,
                cves_fetched=result.cves_fetched,
                cves_new=result.cves_new,
                cves_updated=result.cves_updated,
                duration_seconds=result.duration_seconds,
                error=result.error,
            )
        except (KeyboardInterrupt, SystemExit):
            raise  # Let interrupts propagate
        except Exception as e:
            return QuickUpdateResult(success=False, error=str(e))


class FullSyncService:
    """Service for full data synchronization.

    Implements FullSyncServiceProtocol by delegating to DataSynchronizer.
    """

    def __init__(self, db: Database) -> None:
        """Initialize with a database instance.

        Args:
            db: The database instance for the synchronizer
        """
        self._db = db

    async def sync(self) -> dict[str, Any]:
        """Perform a full sync of all data sources."""
        from ..config import settings
        from ..sync import DataSynchronizer

        synchronizer = DataSynchronizer(self._db, settings)
        return await synchronizer.sync()


class TUIServices:
    """Container for all TUI services.

    This class provides a single point of access to all services needed by the TUI.
    It enables dependency injection and simplifies testing.
    """

    def __init__(self, db: Database) -> None:
        """Initialize all services with the database.

        Args:
            db: The database instance to use for all services
        """
        self.cve = CVEService(db)
        self.watchlist = WatchlistService(db)
        self.portfolio = PortfolioService(db)
        self.quick_update = QuickUpdateService(db)
        self.full_sync = FullSyncService(db)

        # Keep reference to raw db for backward compatibility during transition
        self._db = db

    @property
    def db(self) -> Database:
        """Get the underlying database (for backward compatibility)."""
        return self._db
