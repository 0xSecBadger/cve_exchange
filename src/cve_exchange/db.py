"""Database management for CVE Exchange."""

from __future__ import annotations

import json
import logging
from collections.abc import Generator
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

# Thread-safe database context using contextvars (replaces global _db)
# This provides proper isolation for tests and async code
_db_context: ContextVar[Database | None] = ContextVar("_db_context", default=None)

from sqlalchemy import create_engine, desc, event, func
from sqlalchemy.orm import Session, sessionmaker

from .json_utils import safe_json_loads
from .models import (
    CVE,
    Base,
    Intel,
    MarketAlert,
    Portfolio,
    PriceHistory,
    Watchlist,
)
from .schemas import CVEStock, ExploitLink, ExploitMaturity, MarketIndex, TickerItem, TrendDirection
from .schemas import MarketAlert as MarketAlertSchema


class Database:
    """Database manager for CVE Exchange."""

    def __init__(self, db_path: Path | str, echo: bool = False):
        self.db_path = Path(db_path)
        self.db_url = f"sqlite:///{self.db_path}"

        self.engine = create_engine(
            self.db_url,
            echo=echo,
            pool_pre_ping=True,
            connect_args={"check_same_thread": False},
        )

        @event.listens_for(self.engine, "connect")
        def set_sqlite_pragma(dbapi_connection: Any, connection_record: Any) -> None:
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA synchronous=NORMAL")
            cursor.execute("PRAGMA cache_size=-64000")
            cursor.close()

        self.SessionLocal = sessionmaker(
            bind=self.engine,
            autocommit=False,
            autoflush=False,
            expire_on_commit=False,
        )

    def create_tables(self) -> None:
        """Create all database tables."""
        Base.metadata.create_all(self.engine)

    @contextmanager
    def session(self) -> Generator[Session, None, None]:
        """Context manager for database sessions."""
        session = self.SessionLocal()
        try:
            yield session
            session.commit()
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def get_critical_cves(
        self,
        limit: int = 100,
        min_score: float = 50.0,
        window_hours: float | None = None,
    ) -> list[CVEStock]:
        """Get critical CVEs for the exchange floor."""
        with self.session() as session:
            query = (
                session.query(CVE, Intel)
                .outerjoin(Intel, CVE.cve_id == Intel.cve_id)
                .filter(Intel.hot_score >= min_score)
            )

            if window_hours:
                cutoff = datetime.now(UTC) - timedelta(hours=window_hours)
                query = query.filter(CVE.last_modified_at >= cutoff)

            query = query.order_by(desc(Intel.hot_score)).limit(limit)

            results = []
            for cve, intel in query.all():
                results.append(self._to_cve_stock(cve, intel))

            return results

    @staticmethod
    def _build_critical_filter():
        """Build SQLAlchemy filter for critical CVEs.

        A CVE is critical if ANY of these are true:
        - Hot score >= 35 (like CVE Intel Tracker)
        - KEV listed (always critical)
        - RCE vulnerability
        - Weaponized or public exploit
        - EPSS >= 10% (high exploitation probability)
        - CVSS >= 9.0 (critical severity)
        """
        from sqlalchemy import or_

        return or_(
            Intel.hot_score >= 35.0,
            Intel.kev == True,  # noqa: E712 - SQLite requires = 1, not IS 1
            Intel.is_rce == True,  # noqa: E712
            Intel.exploit_maturity == "weaponized-module",
            Intel.exploit_maturity == "exploit-public",
            Intel.epss >= 0.1,
            CVE.cvss_v3_score >= 9.0,
            CVE.cvss_v4_score >= 9.0,
        )

    @staticmethod
    def _apply_sort_order(query, sort_by: str):
        """Apply sort order to a CVE query."""
        sort_orders = {
            "recency": desc(CVE.last_modified_at),
            "published": desc(CVE.published_at),
            "change": desc(Intel.score_change),
            "score": desc(Intel.hot_score),
        }
        return query.order_by(sort_orders.get(sort_by, sort_orders["score"]))

    def get_cves(
        self,
        limit: int = 100,
        min_score: float = 0.0,
        window_hours: float | None = None,
        sort_by: str = "score",
        critical_only: bool = False,
    ) -> list[CVEStock]:
        """Get CVEs with flexible sorting options.

        Args:
            limit: Maximum number of CVEs to return
            min_score: Minimum hot_score threshold
            window_hours: Filter to CVEs modified in last N hours
            sort_by: Sort order - 'score', 'recency', 'published', 'change'
            critical_only: If True, filter to only truly critical CVEs
        """
        with self.session() as session:
            query = (
                session.query(CVE, Intel)
                .outerjoin(Intel, CVE.cve_id == Intel.cve_id)
                .filter(Intel.hot_score >= min_score)
            )

            if window_hours:
                cutoff = datetime.now(UTC) - timedelta(hours=window_hours)
                query = query.filter(CVE.last_modified_at >= cutoff)

            if critical_only:
                query = query.filter(self._build_critical_filter())

            query = self._apply_sort_order(query, sort_by)
            query = query.limit(limit)

            return [self._to_cve_stock(cve, intel) for cve, intel in query.all()]

    def get_new_listings(
        self,
        limit: int = 50,
        hours: int = 24,
        window_hours: float | None = None,
    ) -> list[CVEStock]:
        """Get recently created CVEs (new listings).

        Args:
            limit: Maximum number of CVEs to return
            hours: Hours to look back (alias for window_hours)
            window_hours: Hours to look back (takes precedence if provided)
        """
        # Support both 'hours' and 'window_hours' parameters
        hrs = window_hours if window_hours is not None else hours
        with self.session() as session:
            cutoff = datetime.now(UTC) - timedelta(hours=hrs)

            query = (
                session.query(CVE, Intel)
                .outerjoin(Intel, CVE.cve_id == Intel.cve_id)
                .filter(CVE.created_at >= cutoff)
                .order_by(desc(CVE.created_at))
                .limit(limit)
            )

            results = []
            for cve, intel in query.all():
                results.append(self._to_cve_stock(cve, intel))

            return results

    def get_ticker_items(self, limit: int = 20) -> list[TickerItem]:
        """Get items for the scrolling ticker with enhanced metadata."""
        with self.session() as session:
            # Join Intel with CVE to get vendor/product data
            query = (
                session.query(Intel, CVE)
                .join(CVE, Intel.cve_id == CVE.cve_id)
                .filter(Intel.hot_score >= 50.0)
                .order_by(desc(Intel.updated_at))
                .limit(limit)
            )

            items = []
            now = datetime.now(UTC)

            for intel, cve in query.all():
                # Build flags
                flags = []
                if intel.kev:
                    flags.append("KEV")
                if intel.is_rce:
                    flags.append("RCE")
                if intel.exploit_maturity == "weaponized-module":
                    flags.append("WEAPON")
                elif intel.exploit_maturity == "exploit-public":
                    flags.append("EXP")
                elif intel.exploit_maturity == "poc-public":
                    flags.append("POC")
                if intel.inthewild_reported:
                    flags.append("ITW")
                if intel.has_nuclei_template:
                    flags.append("N")

                # Get primary vuln type from vuln_types JSON
                vuln_type = None
                if intel.vuln_types:
                    try:
                        types = (
                            json.loads(intel.vuln_types)
                            if isinstance(intel.vuln_types, str)
                            else intel.vuln_types
                        )
                        if types:
                            vuln_type = types[0][:6]  # First type, abbreviated
                    except (json.JSONDecodeError, TypeError) as e:
                        logger.debug(f"Failed to parse vuln_types for ticker: {e}")

                # Get primary vendor (abbreviated)
                vendor = None
                if cve.vendors:
                    try:
                        vendors = (
                            json.loads(cve.vendors) if isinstance(cve.vendors, str) else cve.vendors
                        )
                        if vendors:
                            # Abbreviate vendor: "microsoft" -> "MSFT", "cisco" -> "CISC"
                            v = vendors[0].upper()
                            if v == "MICROSOFT":
                                vendor = "MSFT"
                            elif v == "CISCO":
                                vendor = "CISC"
                            elif v == "GOOGLE":
                                vendor = "GOOG"
                            elif v == "APPLE":
                                vendor = "AAPL"
                            elif v == "ORACLE":
                                vendor = "ORCL"
                            elif v == "ADOBE":
                                vendor = "ADBE"
                            elif v == "IBM":
                                vendor = "IBM"
                            elif v == "LINUX":
                                vendor = "LNX"
                            elif v == "APACHE":
                                vendor = "APCH"
                            elif v == "VMWARE":
                                vendor = "VMW"
                            else:
                                vendor = v[:4]  # First 4 chars
                    except (json.JSONDecodeError, TypeError) as e:
                        logger.debug(f"Failed to parse vendors for ticker: {e}")

                # Calculate age in hours
                age_hours = None
                ref_time = intel.updated_at or cve.last_modified_at
                if ref_time:
                    if ref_time.tzinfo is None:
                        ref_time = ref_time.replace(tzinfo=UTC)
                    delta = now - ref_time
                    age_hours = delta.total_seconds() / 3600.0

                items.append(
                    TickerItem(
                        cve_id=intel.cve_id,
                        score=intel.hot_score,
                        change=intel.score_change,
                        trend=TrendDirection(intel.trend_direction),
                        flags=flags,
                        vuln_type=vuln_type,
                        vendor=vendor,
                        age_hours=age_hours,
                    )
                )

            return items

    def get_market_index(self, window_hours: float = 24) -> MarketIndex:
        """Get market-wide statistics."""
        with self.session() as session:
            cutoff = datetime.now(UTC) - timedelta(hours=window_hours)

            # Total counts
            total_cves = session.query(CVE).count()
            total_intel = session.query(Intel).count()

            # Risk level counts
            total_critical = session.query(Intel).filter(Intel.hot_score >= 50.0).count()
            total_high = session.query(Intel).filter(Intel.hot_score >= 30.0).count()
            total_kev = session.query(Intel).filter(Intel.kev == True).count()  # noqa: E712
            total_rce = session.query(Intel).filter(Intel.is_rce == True).count()  # noqa: E712
            total_weaponized = (
                session.query(Intel).filter(Intel.exploit_maturity == "weaponized-module").count()
            )

            # Market movement - new listings (created in last window_hours)
            new_listings = session.query(CVE).filter(CVE.created_at >= cutoff).count()

            # CVEs modified in last window_hours
            modified_24h = session.query(CVE).filter(CVE.last_modified_at >= cutoff).count()

            # Average score across ALL CVEs (not just critical)
            avg_result = session.query(func.avg(Intel.hot_score)).scalar()
            avg_score = float(avg_result) if avg_result else 0.0

            # Average score of critical CVEs only
            avg_critical_result = (
                session.query(func.avg(Intel.hot_score)).filter(Intel.hot_score >= 50.0).scalar()
            )
            avg_critical_score = float(avg_critical_result) if avg_critical_result else 0.0

            max_result = session.query(func.max(Intel.hot_score)).scalar()
            max_score = float(max_result) if max_result else 0.0

            # Top sectors (vendors with most CVEs by score)
            top_sectors = []
            try:
                # Get high-score CVEs and count by vendor
                high_cves = (
                    session.query(CVE.vendors)
                    .join(Intel, CVE.cve_id == Intel.cve_id)
                    .filter(Intel.hot_score >= 30.0)
                    .all()
                )
                vendor_counts: dict[str, int] = {}
                for (vendors_json,) in high_cves:
                    if vendors_json:
                        try:
                            vendors = (
                                json.loads(vendors_json)
                                if isinstance(vendors_json, str)
                                else vendors_json
                            )
                            for vendor in vendors[:1]:  # Just primary vendor
                                vendor_counts[vendor] = vendor_counts.get(vendor, 0) + 1
                        except (json.JSONDecodeError, TypeError) as e:
                            logger.debug(f"Failed to parse vendor JSON in market index: {e}")
                # Sort and take top 5
                top_sectors = sorted(vendor_counts.items(), key=lambda x: -x[1])[:5]
            except Exception as e:
                logger.debug(f"Failed to compute top sectors for market index: {e}")

            return MarketIndex(
                total_cves=total_cves,
                total_intel=total_intel,
                total_critical=total_critical,
                total_high=total_high,
                total_kev=total_kev,
                total_rce=total_rce,
                total_weaponized=total_weaponized,
                new_listings_24h=new_listings,
                modified_24h=modified_24h,
                avg_hot_score=avg_score,
                avg_critical_score=avg_critical_score,
                max_hot_score=max_score,
                top_sectors=top_sectors,
            )

    def get_recent_alerts(self, limit: int = 10) -> list[MarketAlertSchema]:
        """Get recent market alerts."""
        with self.session() as session:
            alerts = (
                session.query(MarketAlert)
                .filter(MarketAlert.acknowledged == False)  # noqa: E712
                .order_by(desc(MarketAlert.created_at))
                .limit(limit)
                .all()
            )

            return [
                MarketAlertSchema(
                    id=a.id,
                    cve_id=a.cve_id,
                    alert_type=a.alert_type,
                    message=a.message,
                    severity=a.severity,
                    created_at=a.created_at,
                    acknowledged=a.acknowledged,
                )
                for a in alerts
            ]

    def get_top_movers(self, limit: int = 10) -> list[CVEStock]:
        """Get CVEs with biggest score changes - like top gainers/losers."""
        with self.session() as session:
            query = (
                session.query(CVE, Intel)
                .outerjoin(Intel, CVE.cve_id == Intel.cve_id)
                .filter(Intel.hot_score >= 30.0)
                .filter(Intel.score_change != 0)
                .order_by(desc(func.abs(Intel.score_change)))
                .limit(limit)
            )

            results = []
            for cve, intel in query.all():
                results.append(self._to_cve_stock(cve, intel))

            return results

    def get_cve(self, cve_id: str) -> CVEStock | None:
        """Get a single CVE by ID."""
        with self.session() as session:
            result = (
                session.query(CVE, Intel)
                .outerjoin(Intel, CVE.cve_id == Intel.cve_id)
                .filter(CVE.cve_id == cve_id)
                .first()
            )

            if result:
                cve, intel = result
                return self._to_cve_stock(cve, intel)

            return None

    def _to_cve_stock(self, cve: CVE, intel: Intel | None) -> CVEStock:
        """Convert DB models to CVEStock schema."""
        vendors = safe_json_loads(cve.vendors, default=[])
        products = safe_json_loads(cve.products, default=[])

        if intel:
            vuln_types = safe_json_loads(intel.vuln_types, default=[])
            exploit_links_raw = safe_json_loads(intel.exploit_links, default=[])
            exploit_links = [ExploitLink(**link) for link in exploit_links_raw]
            score_breakdown = safe_json_loads(intel.score_breakdown, default={})
            score_history_raw = safe_json_loads(intel.score_history, default=[])
            # Extract just the scores for sparkline display
            score_history = [h["score"] if isinstance(h, dict) else h for h in score_history_raw]

            return CVEStock(
                cve_id=cve.cve_id,
                title=cve.title,
                description=cve.description,
                vendors=vendors,
                products=products,
                vuln_types=vuln_types,
                cwe=cve.cwe,
                cvss_v3_score=cve.cvss_v3_score,
                cvss_v4_score=cve.cvss_v4_score,
                epss=intel.epss,
                epss_percentile=intel.epss_percentile,
                hot_score=intel.hot_score,
                previous_score=intel.previous_score,
                trend=TrendDirection(intel.trend_direction),
                score_change=intel.score_change,
                score_change_pct=intel.score_change_pct,
                score_history=score_history,
                kev=intel.kev,
                kev_date_added=intel.kev_date_added,
                is_rce=intel.is_rce,
                requires_auth=intel.requires_auth,
                attack_vector=intel.attack_vector,
                exploit_maturity=ExploitMaturity(intel.exploit_maturity),
                exploit_links=exploit_links,
                inthewild_reported=intel.inthewild_reported,
                ransomware_use=intel.ransomware_use,
                has_nuclei_template=intel.has_nuclei_template,
                score_breakdown=score_breakdown,
                published_at=cve.published_at,
                last_modified_at=cve.last_modified_at,
            )
        else:
            return CVEStock(
                cve_id=cve.cve_id,
                title=cve.title,
                description=cve.description,
                vendors=vendors,
                products=products,
                cwe=cve.cwe,
                cvss_v3_score=cve.cvss_v3_score,
                cvss_v4_score=cve.cvss_v4_score,
                published_at=cve.published_at,
                last_modified_at=cve.last_modified_at,
            )

    # === WATCHLIST METHODS ===

    def add_to_watchlist(self, cve_id: str, notes: str | None = None) -> bool:
        """Add a CVE to the watchlist."""
        with self.session() as session:
            # Check if already in watchlist
            existing = session.query(Watchlist).filter(Watchlist.cve_id == cve_id).first()
            if existing:
                return False

            # Get current score
            intel = session.query(Intel).filter(Intel.cve_id == cve_id).first()
            current_score = intel.hot_score if intel else None

            entry = Watchlist(
                cve_id=cve_id,
                notes=notes,
                price_at_add=current_score,
            )
            session.add(entry)
            return True

    def remove_from_watchlist(self, cve_id: str) -> bool:
        """Remove a CVE from the watchlist."""
        with self.session() as session:
            entry = session.query(Watchlist).filter(Watchlist.cve_id == cve_id).first()
            if entry:
                session.delete(entry)
                return True
            return False

    def is_in_watchlist(self, cve_id: str) -> bool:
        """Check if a CVE is in the watchlist."""
        with self.session() as session:
            return session.query(Watchlist).filter(Watchlist.cve_id == cve_id).first() is not None

    def get_watchlist(self) -> list[CVEStock]:
        """Get all CVEs in watchlist with full data."""
        with self.session() as session:
            # Single query with JOIN to avoid N+1 problem
            query_results = (
                session.query(Watchlist, CVE, Intel)
                .join(CVE, Watchlist.cve_id == CVE.cve_id)
                .outerjoin(Intel, CVE.cve_id == Intel.cve_id)
                .order_by(desc(Watchlist.added_at))
                .all()
            )

            results = []
            for watchlist_item, cve, intel in query_results:
                stock = self._to_cve_stock(cve, intel)
                # Add watchlist metadata
                stock.watchlist_notes = watchlist_item.notes
                stock.watchlist_entry_price = watchlist_item.price_at_add
                results.append(stock)
            return results

    # === PORTFOLIO METHODS ===

    def add_to_portfolio(
        self,
        cve_id: str,
        category: str = "tracking",
        priority: int = 0,
        notes: str | None = None,
    ) -> bool:
        """Add a CVE to the portfolio."""
        with self.session() as session:
            existing = session.query(Portfolio).filter(Portfolio.cve_id == cve_id).first()
            if existing:
                # Update existing
                existing.category = category
                existing.priority = priority
                if notes:
                    existing.notes = notes
                return True

            intel = session.query(Intel).filter(Intel.cve_id == cve_id).first()
            current_score = intel.hot_score if intel else None

            entry = Portfolio(
                cve_id=cve_id,
                category=category,
                priority=priority,
                entry_score=current_score,
                notes=notes,
            )
            session.add(entry)
            return True

    def remove_from_portfolio(self, cve_id: str) -> bool:
        """Remove a CVE from the portfolio."""
        with self.session() as session:
            entry = session.query(Portfolio).filter(Portfolio.cve_id == cve_id).first()
            if entry:
                session.delete(entry)
                return True
            return False

    def get_portfolio(self, category: str | None = None) -> list[CVEStock]:
        """Get portfolio CVEs with full data."""
        with self.session() as session:
            # Single query with JOIN to avoid N+1 problem
            query = (
                session.query(Portfolio, CVE, Intel)
                .join(CVE, Portfolio.cve_id == CVE.cve_id)
                .outerjoin(Intel, CVE.cve_id == Intel.cve_id)
            )
            if category:
                query = query.filter(Portfolio.category == category)
            query = query.order_by(desc(Portfolio.priority), desc(Portfolio.added_at))

            results = []
            for portfolio_item, cve, intel in query.all():
                stock = self._to_cve_stock(cve, intel)
                stock.portfolio_category = portfolio_item.category
                stock.portfolio_priority = portfolio_item.priority
                stock.portfolio_entry_score = portfolio_item.entry_score
                stock.portfolio_notes = portfolio_item.notes
                results.append(stock)
            return results

    def get_portfolio_summary(self) -> dict:
        """Get portfolio summary by category."""
        with self.session() as session:
            tracking = session.query(Portfolio).filter(Portfolio.category == "tracking").count()
            investigating = (
                session.query(Portfolio).filter(Portfolio.category == "investigating").count()
            )
            remediated = session.query(Portfolio).filter(Portfolio.category == "remediated").count()
            return {
                "tracking": tracking,
                "investigating": investigating,
                "remediated": remediated,
                "total": tracking + investigating + remediated,
            }

    # === TOP MOVERS ===

    def get_biggest_gainers(self, limit: int = 10) -> list[CVEStock]:
        """Get CVEs with biggest score increases - like top gainers."""
        with self.session() as session:
            query = (
                session.query(CVE, Intel)
                .outerjoin(Intel, CVE.cve_id == Intel.cve_id)
                .filter(Intel.score_change > 0)
                .filter(Intel.hot_score >= 30)
                .order_by(desc(Intel.score_change))
                .limit(limit)
            )

            results = []
            for cve, intel in query.all():
                results.append(self._to_cve_stock(cve, intel))
            return results

    def get_biggest_losers(self, limit: int = 10) -> list[CVEStock]:
        """Get CVEs with biggest score decreases - like top losers."""
        with self.session() as session:
            query = (
                session.query(CVE, Intel)
                .outerjoin(Intel, CVE.cve_id == Intel.cve_id)
                .filter(Intel.score_change < 0)
                .order_by(Intel.score_change)
                .limit(limit)
            )

            results = []
            for cve, intel in query.all():
                results.append(self._to_cve_stock(cve, intel))
            return results

    def get_price_history(self, cve_id: str, hours: int = 24) -> list[dict]:
        """Get price history for a CVE."""
        with self.session() as session:
            cutoff = datetime.now(UTC) - timedelta(hours=hours)
            history = (
                session.query(PriceHistory)
                .filter(PriceHistory.cve_id == cve_id)
                .filter(PriceHistory.timestamp >= cutoff)
                .order_by(PriceHistory.timestamp)
                .all()
            )

            return [
                {
                    "timestamp": h.timestamp.isoformat(),
                    "score": h.hot_score,
                    "epss": h.epss,
                    "maturity": h.exploit_maturity,
                }
                for h in history
            ]

    def count_cves_by_windows(
        self,
        window_hours_list: list[int],
        critical_only: bool = False,
    ) -> dict[int, int]:
        """Count CVEs for multiple time windows efficiently.

        Used by TimeWindowSelector to show CVE counts per window.
        Applies same filters as get_cves() for consistency.

        Args:
            window_hours_list: List of time windows in hours
            critical_only: If True, only count critical CVEs (matching get_cves filter)
        """
        now = datetime.now(UTC)
        counts = dict.fromkeys(window_hours_list, 0)

        with self.session() as session:
            for window_hours in window_hours_list:
                cutoff = now - timedelta(hours=window_hours)

                query = (
                    session.query(func.count(CVE.cve_id))
                    .outerjoin(Intel, CVE.cve_id == Intel.cve_id)
                    .filter(CVE.last_modified_at >= cutoff)
                )

                if critical_only:
                    query = query.filter(self._build_critical_filter())

                counts[window_hours] = query.scalar() or 0

        return counts

    def reenrich_empty_vendors(self, batch_size: int = 500) -> int:
        """Re-enrich CVEs with empty vendors by extracting from description.

        Returns number of CVEs updated.
        """
        import json

        from cve_exchange.sources.nvd import NVDSource

        nvd = NVDSource()
        updated_count = 0

        with self.session() as session:
            # Get CVEs with empty vendors
            cves_to_update = (
                session.query(CVE)
                .filter((CVE.vendors == "[]") | (CVE.vendors is None))
                .limit(batch_size)
                .all()
            )

            for cve in cves_to_update:
                if cve.description:
                    vendors = nvd._extract_vendors_from_description(cve.description)
                    if vendors:
                        cve.vendors = json.dumps(list(vendors))
                        updated_count += 1

            session.commit()

        return updated_count


def get_database() -> Database:
    """Get the database instance from context.

    Thread-safe: Uses contextvars for proper isolation in async/threaded code.
    """
    db = _db_context.get()
    if db is None:
        raise RuntimeError("Database not initialized. Call init_database() first.")
    return db


def init_database(db_path: Path | str, echo: bool = False) -> Database:
    """Initialize the database instance in context.

    Thread-safe: Uses contextvars for proper isolation in async/threaded code.
    """
    db = Database(db_path, echo=echo)
    db.create_tables()
    _db_context.set(db)
    return db


def close_database() -> None:
    """Close the database connection and clear context.

    Thread-safe: Uses contextvars for proper isolation.
    """
    db = _db_context.get()
    if db is not None:
        db.engine.dispose()
        _db_context.set(None)


# Alias for backward compatibility
DatabaseManager = Database
