"""Data synchronization module for CVE Exchange.

This module fetches data from all configured sources and updates the database.
It runs completely independently without any external dependencies.
"""

from __future__ import annotations

import asyncio
import contextlib
import fcntl
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from .classify import classify_cve, parse_cvss_vector
from .config import Settings
from .db import DatabaseManager
from .exceptions import (
    CVEExchangeError,
    DatabaseError,
    FetchError,
    ParseError,
    RateLimitError,
    SourceError,
    SourceTimeoutError,
    ValidationError,
)
from .json_utils import from_json as _from_json
from .json_utils import to_json as _to_json
from .logging_setup import Timer, get_logger, log_exception
from .models import CVE, Intel, MarketAlert, PriceHistory, RunLog
from .models import SourceState as SourceStateModel
from .schemas import ExploitMaturity as ExploitMaturitySchema
from .score import ScoreResult, calculate_hot_score
from .sources import (
    DEFAULT_SOURCES,
    FetchResult,
    SourceState,
    get_all_sources,
)

logger = get_logger("sync")


class SyncLock:
    """File-based lock to prevent concurrent syncs.

    Uses fcntl.flock() for cross-process locking on Unix systems.
    Lock file is stored in user-specific directory to prevent symlink attacks.
    """

    def __init__(self, lock_path: Path | None = None):
        if lock_path:
            self.lock_path = lock_path
        else:
            # Use user-specific cache directory (secure against symlink attacks)
            cache_dir = Path.home() / ".cache" / "cve_exchange"
            cache_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
            self.lock_path = cache_dir / "sync.lock"
        self._lock_file: object | None = None

    def __enter__(self) -> SyncLock:
        """Acquire exclusive lock, blocking until available."""
        self._lock_file = open(self.lock_path, "w")
        try:
            fcntl.flock(self._lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            logger.debug("Acquired sync lock")
        except BlockingIOError:
            logger.warning("Another sync is running, waiting for lock...")
            fcntl.flock(self._lock_file.fileno(), fcntl.LOCK_EX)
            logger.debug("Acquired sync lock after waiting")
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        """Release the lock."""
        if self._lock_file:
            fcntl.flock(self._lock_file.fileno(), fcntl.LOCK_UN)
            self._lock_file.close()
            self._lock_file = None
            logger.debug("Released sync lock")


class DataSynchronizer:
    """Synchronizes CVE data from all sources."""

    def __init__(self, db: DatabaseManager, settings: Settings):
        self.db = db
        self.settings = settings
        self._sources: dict[str, Any] | None = None
        logger.debug(f"DataSynchronizer initialized with db at {db.db_path}")

    def _get_sources(self) -> dict[str, Any]:
        """Get configured source instances."""
        if self._sources is None:
            # Pass tokens directly to avoid exposure in tracebacks
            self._sources = get_all_sources(
                github_token=os.getenv("GITHUB_TOKEN"),
                nvd_api_key=os.getenv("NVD_API_KEY"),
                attackerkb_api_key=os.getenv("ATTACKERKB_API_KEY"),
            )
            # Log configured status without exposing token values
            logger.debug(
                f"Loaded {len(self._sources)} source adapters "
                f"(github={'yes' if os.getenv('GITHUB_TOKEN') else 'no'}, "
                f"nvd={'yes' if os.getenv('NVD_API_KEY') else 'no'}, "
                f"akb={'yes' if os.getenv('ATTACKERKB_API_KEY') else 'no'})"
            )
        return self._sources

    def _load_source_state(self, session: Session, source_name: str) -> SourceState:
        """Load source state from database."""
        stmt = select(SourceStateModel).where(SourceStateModel.source_name == source_name)
        db_state = session.execute(stmt).scalar_one_or_none()

        if db_state:
            logger.debug(f"Loaded existing state for {source_name}: cursor={db_state.cursor}")
            return SourceState(
                source_name=source_name,
                last_success_at=db_state.last_success_at,
                cursor=db_state.cursor,
                etag=db_state.etag,
                last_modified=db_state.last_modified,
                last_hash=db_state.last_hash,
                last_error=db_state.last_error,
            )
        logger.debug(f"No existing state for {source_name}, starting fresh")
        return SourceState(source_name=source_name)

    def _save_source_state(self, session: Session, state: SourceState) -> None:
        """Save source state to database."""
        stmt = select(SourceStateModel).where(SourceStateModel.source_name == state.source_name)
        db_state = session.execute(stmt).scalar_one_or_none()

        if db_state:
            db_state.last_success_at = state.last_success_at
            db_state.cursor = state.cursor
            db_state.etag = state.etag
            db_state.last_modified = state.last_modified
            db_state.last_hash = state.last_hash
            db_state.last_error = state.last_error
            logger.debug(f"Updated state for {state.source_name}")
        else:
            db_state = SourceStateModel(
                source_name=state.source_name,
                last_success_at=state.last_success_at,
                cursor=state.cursor,
                etag=state.etag,
                last_modified=state.last_modified,
                last_hash=state.last_hash,
                last_error=state.last_error,
            )
            session.add(db_state)
            logger.debug(f"Created new state for {state.source_name}")

    async def _fetch_source(
        self,
        source_name: str,
        force: bool = False,
    ) -> tuple[str, FetchResult | None, str | None]:
        """Fetch data from a single source."""
        sources = self._get_sources()

        if source_name not in sources:
            logger.error(f"Unknown source: {source_name}")
            return source_name, None, f"Unknown source: {source_name}"

        source = sources[source_name]

        try:
            with self.db.session() as session:
                state = None if force else self._load_source_state(session, source_name)

            with Timer(logger, f"Fetch {source_name}"):
                result = await source.fetch(state)

            # Save new state
            with self.db.session() as session:
                self._save_source_state(session, result.new_state)
                session.commit()

            if result.skipped:
                logger.info(f"[{source_name}] Skipped (not modified)")
            else:
                logger.info(f"[{source_name}] Fetched {len(result.items)} items")

            return source_name, result, None

        except (KeyboardInterrupt, SystemExit):
            raise  # Let interrupts propagate
        except (SourceError, FetchError, RateLimitError, SourceTimeoutError) as e:
            log_exception(logger, e, f"fetching from {source_name}")
            return source_name, None, str(e)

    def _process_nvd_data(self, session: Session, items: list[dict]) -> int:
        """Process NVD CVE data."""
        count = 0
        for item in items:
            try:
                cve_id = item.get("cve_id")
                if not cve_id:
                    logger.debug("Skipping item without cve_id")
                    continue

                # Include CVEs that could be critical:
                # - All CVEs with CVSS >= 4.0 (medium and above)
                # - All CVEs without CVSS (might be newly published critical ones)
                # The scoring engine will naturally rank them by criticality
                cvss = item.get("cvss_v4_score") or item.get("cvss_v3_score")
                if cvss is not None and cvss < 4.0:
                    continue  # Skip only confirmed low-severity CVEs

                # Upsert CVE
                stmt = select(CVE).where(CVE.cve_id == cve_id)
                cve = session.execute(stmt).scalar_one_or_none()

                # Prepare JSON fields
                vendors_json = _to_json(item.get("vendors"))
                products_json = _to_json(item.get("products"))
                cpes_json = _to_json(item.get("cpes"))
                references_json = _to_json(item.get("references"))
                cwe_json = _to_json(item.get("cwe"))

                # Parse timestamps from NVD
                published_at = None
                last_modified_at = None
                if item.get("published_at"):
                    try:
                        published_at = datetime.fromisoformat(
                            item["published_at"].replace("Z", "+00:00")
                        )
                    except (ValueError, TypeError) as e:
                        logger.debug(f"Could not parse published_at for {cve_id}: {e}")

                if item.get("last_modified_at"):
                    try:
                        last_modified_at = datetime.fromisoformat(
                            item["last_modified_at"].replace("Z", "+00:00")
                        )
                    except (ValueError, TypeError) as e:
                        logger.debug(f"Could not parse last_modified_at for {cve_id}: {e}")

                # Use NVD timestamp if available, otherwise use now
                nvd_modified = last_modified_at or datetime.now(UTC)

                if cve:
                    cve.title = item.get("title") or cve.title
                    cve.description = item.get("description") or cve.description
                    cve.cvss_v3_score = item.get("cvss_v3_score")
                    cve.cvss_v3_vector = item.get("cvss_v3_vector")
                    cve.cvss_v4_score = item.get("cvss_v4_score")
                    cve.cwe = cwe_json
                    cve.vendors = vendors_json
                    cve.products = products_json
                    cve.cpes = cpes_json
                    cve.references = references_json
                    cve.last_modified_at = nvd_modified
                else:
                    cve = CVE(
                        cve_id=cve_id,
                        title=item.get("title"),
                        description=item.get("description"),
                        published_at=published_at,
                        last_modified_at=nvd_modified,
                        cvss_v3_score=item.get("cvss_v3_score"),
                        cvss_v3_vector=item.get("cvss_v3_vector"),
                        cvss_v4_score=item.get("cvss_v4_score"),
                        cwe=cwe_json,
                        vendors=vendors_json,
                        products=products_json,
                        cpes=cpes_json,
                        references=references_json,
                    )
                    session.add(cve)

                # Ensure Intel record exists and populate from CVSS
                intel_stmt = select(Intel).where(Intel.cve_id == cve_id)
                intel = session.execute(intel_stmt).scalar_one_or_none()
                if not intel:
                    intel = Intel(cve_id=cve_id)
                    session.add(intel)

                # Parse CVSS vector to extract attack characteristics
                cvss_vector = item.get("cvss_v4_vector") or item.get("cvss_v3_vector")
                if cvss_vector:
                    cvss_data = parse_cvss_vector(cvss_vector)
                    intel.attack_vector = cvss_data.attack_vector
                    intel.requires_auth = cvss_data.requires_auth
                    intel.user_interaction = cvss_data.user_interaction

                # Classify CVE for vuln_types and is_rce
                cwe_list = item.get("cwe", [])
                cwe_str = str(cwe_list[0]) if cwe_list else None
                classification = classify_cve(
                    description=item.get("description"),
                    cwe=cwe_str,
                    cvss_vector=cvss_vector,
                    cvss_score=item.get("cvss_v4_score") or item.get("cvss_v3_score"),
                )
                if classification.vuln_types:
                    intel.vuln_types = _to_json(classification.vuln_types)
                intel.is_rce = classification.is_rce

                count += 1

            except (ParseError, ValidationError, ValueError, TypeError, KeyError) as e:
                log_exception(logger, e, f"processing NVD item {item.get('cve_id', 'unknown')}")
                continue

        logger.debug(f"Processed {count} NVD items")
        return count

    def _process_kev_data(self, session: Session, items: list[dict]) -> int:
        """Process CISA KEV data."""
        count = 0
        for item in items:
            try:
                cve_id = item.get("cve_id")
                if not cve_id:
                    continue

                # Ensure CVE exists
                stmt = select(CVE).where(CVE.cve_id == cve_id)
                cve = session.execute(stmt).scalar_one_or_none()

                if not cve:
                    # Create CVE with KEV data
                    vendors_json = _to_json([item.get("vendor")] if item.get("vendor") else None)
                    products_json = _to_json([item.get("product")] if item.get("product") else None)

                    cve = CVE(
                        cve_id=cve_id,
                        title=item.get("vulnerability_name"),
                        description=item.get("short_description"),
                        vendors=vendors_json,
                        products=products_json,
                    )
                    session.add(cve)

                # Update Intel
                intel_stmt = select(Intel).where(Intel.cve_id == cve_id)
                intel = session.execute(intel_stmt).scalar_one_or_none()

                # Parse kev_date_added
                kev_date = None
                if item.get("kev_date_added"):
                    if isinstance(item["kev_date_added"], datetime):
                        kev_date = item["kev_date_added"]
                    elif isinstance(item["kev_date_added"], str):
                        with contextlib.suppress(ValueError, TypeError):
                            kev_date = datetime.fromisoformat(
                                item["kev_date_added"].replace("Z", "+00:00")
                            )

                if intel:
                    intel.kev = True
                    intel.kev_date_added = kev_date
                    intel.ransomware_use = item.get("known_ransomware", False)
                else:
                    intel = Intel(
                        cve_id=cve_id,
                        kev=True,
                        kev_date_added=kev_date,
                        ransomware_use=item.get("known_ransomware", False),
                    )
                    session.add(intel)

                count += 1

            except (ParseError, ValidationError, ValueError, TypeError, KeyError) as e:
                log_exception(logger, e, f"processing KEV item {item.get('cve_id', 'unknown')}")
                continue

        logger.debug(f"Processed {count} KEV items")
        return count

    def _process_epss_data(self, session: Session, items: list[dict]) -> int:
        """Process EPSS score data."""
        count = 0
        for item in items:
            try:
                cve_id = item.get("cve_id")
                if not cve_id:
                    continue

                epss = item.get("epss", 0)

                # Only process high EPSS scores (> 0.1 = 10% probability)
                if epss < 0.1:
                    continue

                # Update Intel if CVE exists
                intel_stmt = select(Intel).where(Intel.cve_id == cve_id)
                intel = session.execute(intel_stmt).scalar_one_or_none()

                if intel:
                    intel.epss = epss
                    intel.epss_percentile = item.get("epss_percentile")
                    count += 1
                else:
                    # Check if CVE exists
                    cve_stmt = select(CVE).where(CVE.cve_id == cve_id)
                    cve = session.execute(cve_stmt).scalar_one_or_none()
                    if cve:
                        intel = Intel(
                            cve_id=cve_id,
                            epss=epss,
                            epss_percentile=item.get("epss_percentile"),
                        )
                        session.add(intel)
                        count += 1

            except (ParseError, ValidationError, ValueError, TypeError, KeyError) as e:
                log_exception(logger, e, f"processing EPSS item {item.get('cve_id', 'unknown')}")
                continue

        logger.debug(f"Processed {count} EPSS items")
        return count

    def _process_exploit_data(
        self,
        session: Session,
        items: list[dict],
        source_name: str,
    ) -> int:
        """Process exploit/PoC data from various sources."""
        count = 0
        for item in items:
            try:
                cve_id = item.get("cve_id")
                if not cve_id:
                    continue

                # Update Intel if CVE exists
                intel_stmt = select(Intel).where(Intel.cve_id == cve_id)
                intel = session.execute(intel_stmt).scalar_one_or_none()

                exploit_maturity = item.get("exploit_maturity", "poc-public")
                exploit_link = item.get("exploit_link") or item.get("detection_link")

                if intel:
                    # Update exploit maturity (only upgrade, never downgrade)
                    maturity_order = {
                        "none": 0,
                        "claimed": 1,
                        "poc-public": 2,
                        "exploit-public": 3,
                        "weaponized-module": 4,
                    }
                    current_order = maturity_order.get(intel.exploit_maturity or "none", 0)
                    new_order = maturity_order.get(exploit_maturity, 0)

                    if new_order > current_order:
                        intel.exploit_maturity = exploit_maturity

                    # Add exploit link
                    if exploit_link:
                        # Parse existing links from JSON
                        existing_links = _from_json(intel.exploit_links) or []

                        # Ensure it's a list
                        if not isinstance(existing_links, list):
                            existing_links = [existing_links] if existing_links else []

                        # Prepare new link
                        new_link = (
                            exploit_link
                            if isinstance(exploit_link, dict)
                            else {"url": str(exploit_link)}
                        )

                        # Avoid duplicates
                        link_urls = {
                            link.get("url") if isinstance(link, dict) else link
                            for link in existing_links
                        }
                        if new_link.get("url") not in link_urls:
                            existing_links.append(new_link)
                            intel.exploit_links = _to_json(existing_links)

                    # Special flags
                    if item.get("has_metasploit"):
                        intel.has_metasploit = True
                    if item.get("has_nuclei_template"):
                        intel.has_nuclei_template = True
                        intel.nuclei_template_count = item.get("nuclei_template_count", 1)
                    if item.get("exploited_in_wild"):
                        intel.exploited_in_wild = True
                    if item.get("inthewild_reported"):
                        intel.inthewild_reported = True

                    count += 1
                else:
                    # Check if CVE exists
                    cve_stmt = select(CVE).where(CVE.cve_id == cve_id)
                    cve = session.execute(cve_stmt).scalar_one_or_none()
                    if cve:
                        # Prepare exploit links as JSON
                        exploit_links_json = None
                        if exploit_link:
                            link_data = (
                                exploit_link
                                if isinstance(exploit_link, dict)
                                else {"url": str(exploit_link)}
                            )
                            exploit_links_json = _to_json([link_data])

                        intel = Intel(
                            cve_id=cve_id,
                            exploit_maturity=exploit_maturity,
                            exploit_links=exploit_links_json,
                            has_metasploit=item.get("has_metasploit", False),
                            has_nuclei_template=item.get("has_nuclei_template", False),
                            nuclei_template_count=item.get("nuclei_template_count", 0),
                            exploited_in_wild=item.get("exploited_in_wild", False),
                            inthewild_reported=item.get("inthewild_reported", False),
                        )
                        session.add(intel)
                        count += 1

            except (ParseError, ValidationError, ValueError, TypeError, KeyError) as e:
                log_exception(
                    logger, e, f"processing {source_name} item {item.get('cve_id', 'unknown')}"
                )
                continue

        logger.debug(f"Processed {count} {source_name} items")
        return count

    def _classify_cves(self, session: Session) -> int:
        """Classify all CVEs to determine is_rce and vuln_types.

        Uses CWE codes and description keywords to detect:
        - RCE (Remote Code Execution)
        - Auth Bypass
        - Privilege Escalation
        - SQL Injection
        - SSRF
        - And other vulnerability types
        """
        count = 0
        # Single query with JOIN to avoid N+1 problem
        stmt = select(CVE, Intel).join(Intel, CVE.cve_id == Intel.cve_id)
        results = session.execute(stmt).all()

        for cve, intel in results:
            try:
                if intel:
                    # Classify based on CWE and description
                    classification = classify_cve(
                        description=cve.description,
                        cwe=cve.cwe,
                        cvss_vector=cve.cvss_v3_vector,
                        cvss_score=cve.cvss_v3_score,
                    )

                    # Update intel record
                    intel.is_rce = classification.is_rce
                    intel.vuln_types = _to_json(classification.vuln_types)

                    # Note: Evidence is stored as part of score_breakdown during scoring
                    # The Intel model doesn't have a separate evidence field

                    count += 1

            except (ParseError, ValidationError, ValueError, TypeError) as e:
                log_exception(logger, e, f"classifying CVE {cve.cve_id}")
                continue

        logger.info(f"Classified {count} CVEs")
        return count

    def _update_hot_scores(
        self,
        session: Session,
        *,
        days_threshold: int = 7,
        force_all: bool = False,
    ) -> int:
        """Update hot scores for CVEs with history tracking.

        Performance optimization: By default, only recalculates scores for:
        - CVEs modified within the last `days_threshold` days (their time-decay matters)
        - CVEs with intel updated recently

        This reduces database load from O(all_cves) to O(recent_cves) per sync cycle.
        Older CVEs with stable scores don't need frequent recalculation.

        Args:
            session: SQLAlchemy session
            days_threshold: Only update CVEs modified within this many days (default: 7)
            force_all: If True, update all CVEs regardless of age (for full refresh)

        Returns:
            Number of CVEs updated
        """
        count = 0
        now = datetime.now(UTC)

        # Base query with JOIN
        stmt = select(CVE, Intel).join(Intel, CVE.cve_id == Intel.cve_id)

        # Optimize: Only process recently modified CVEs unless forced
        if not force_all:
            cutoff_date = now - timedelta(days=days_threshold)
            # Include CVEs modified recently OR with recent intel updates
            stmt = stmt.where(
                (CVE.last_modified_at >= cutoff_date)
                | (CVE.updated_at >= cutoff_date)
                | (Intel.updated_at >= cutoff_date)
                # Also include CVEs with high scores (they need tracking)
                | (Intel.hot_score >= 50)
            )

        results = session.execute(stmt).all()
        total_to_process = len(results)

        if not force_all:
            logger.debug(
                f"Optimized scoring: processing {total_to_process} CVEs "
                f"(modified in last {days_threshold} days or hot score >= 50)"
            )

        for cve, intel in results:
            try:
                if intel:
                    old_score = intel.hot_score or 0

                    # Parse vuln_types from JSON
                    vuln_types = _from_json(intel.vuln_types) or []

                    # Calculate hours since modification
                    hours_since_modified = None
                    if cve.last_modified_at:
                        # Ensure last_modified_at is timezone-aware
                        last_mod = cve.last_modified_at
                        if last_mod.tzinfo is None:
                            last_mod = last_mod.replace(tzinfo=UTC)
                        hours_since_modified = (now - last_mod).total_seconds() / 3600

                    # Map exploit maturity string to enum
                    try:
                        exploit_maturity = ExploitMaturitySchema(intel.exploit_maturity or "none")
                    except ValueError:
                        exploit_maturity = ExploitMaturitySchema.NONE

                    # Call calculate_hot_score with correct parameters
                    cvss_score = cve.cvss_v4_score or cve.cvss_v3_score
                    score_result: ScoreResult = calculate_hot_score(
                        cvss_score=cvss_score,
                        epss=intel.epss,
                        kev=intel.kev,
                        exploit_maturity=exploit_maturity,
                        is_rce=intel.is_rce,
                        vuln_types=vuln_types,
                        requires_auth=intel.requires_auth,
                        attack_vector=intel.attack_vector,
                        user_interaction=intel.user_interaction,
                        inthewild=intel.inthewild_reported,
                        ransomware_use=intel.ransomware_use or False,
                        has_nuclei=intel.has_nuclei_template,
                        hours_since_modified=hours_since_modified,
                    )

                    hot_score = score_result.score

                    # Track score changes
                    intel.previous_score = old_score
                    intel.hot_score = hot_score
                    intel.score_change = hot_score - old_score

                    # Store score breakdown as JSON
                    intel.score_breakdown = _to_json(score_result.breakdown)

                    if old_score > 0:
                        intel.score_change_pct = ((hot_score - old_score) / old_score) * 100
                    else:
                        intel.score_change_pct = 0

                    # Update trend
                    if intel.score_change > 5:
                        intel.trend_direction = "up"
                    elif intel.score_change < -5:
                        intel.trend_direction = "down"
                    elif old_score == 0:
                        intel.trend_direction = "new"
                    else:
                        intel.trend_direction = "stable"

                    # Record price history for charts (only if score is significant)
                    # Idempotent: only create one record per CVE per hour to avoid duplicates
                    if hot_score >= 30:
                        # Check for existing record within the last hour
                        one_hour_ago = now - timedelta(hours=1)
                        existing_price = (
                            session.query(PriceHistory)
                            .filter(
                                PriceHistory.cve_id == cve.cve_id,
                                PriceHistory.timestamp >= one_hour_ago,
                            )
                            .first()
                        )
                        if existing_price:
                            # Update existing record instead of creating duplicate
                            existing_price.timestamp = now
                            existing_price.hot_score = hot_score
                            existing_price.epss = intel.epss
                            existing_price.exploit_maturity = intel.exploit_maturity or "none"
                        else:
                            price_record = PriceHistory(
                                cve_id=cve.cve_id,
                                timestamp=now,
                                hot_score=hot_score,
                                epss=intel.epss,
                                exploit_maturity=intel.exploit_maturity or "none",
                            )
                            session.add(price_record)

                        # Update score_history JSON for sparklines (keep last 24 points)
                        score_history = _from_json(intel.score_history) or []
                        score_history.append(
                            {
                                "ts": now.isoformat(),
                                "score": hot_score,
                            }
                        )
                        # Keep only last 24 data points
                        if len(score_history) > 24:
                            score_history = score_history[-24:]
                        intel.score_history = _to_json(score_history)

                    # Generate alerts for significant events
                    self._check_alerts(session, cve, intel, old_score, hot_score, now)

                    count += 1
            except (ParseError, ValidationError, ValueError, TypeError) as e:
                log_exception(logger, e, f"updating hot score for {cve.cve_id}")
                continue

        logger.info(f"Updated {count} hot scores")
        return count

    def _check_alerts(
        self,
        session: Session,
        cve: CVE,
        intel: Intel,
        old_score: float,
        new_score: float,
        now: datetime,
    ) -> None:
        """Check for alert conditions and create alerts."""
        alerts_to_create = []

        # New critical listing (score >= 70 and was 0 or new)
        if new_score >= 70 and old_score == 0:
            alerts_to_create.append(
                {
                    "cve_id": cve.cve_id,
                    "alert_type": "new_critical",
                    "message": f"New critical CVE listed: {cve.title or cve.cve_id} (Score: {new_score:.0f})",
                    "severity": "critical" if new_score >= 80 else "high",
                }
            )

        # Score spike (big increase)
        elif new_score - old_score >= 20:
            alerts_to_create.append(
                {
                    "cve_id": cve.cve_id,
                    "alert_type": "score_spike",
                    "message": f"Score spike: {cve.cve_id} jumped from {old_score:.0f} to {new_score:.0f} (+{new_score - old_score:.0f})",
                    "severity": "high",
                }
            )

        # KEV addition (newly added to KEV)
        if intel.kev and old_score > 0 and intel.score_change > 10:
            # Check if KEV boost was recent
            breakdown = _from_json(intel.score_breakdown) or {}
            if "kev" in breakdown and old_score < 60:
                alerts_to_create.append(
                    {
                        "cve_id": cve.cve_id,
                        "alert_type": "kev_added",
                        "message": f"Added to CISA KEV: {cve.cve_id} - Government confirmed exploitation",
                        "severity": "critical",
                    }
                )

        # Exploit upgrade (maturity increased)
        if (
            intel.exploit_maturity == "weaponized-module"
            and old_score > 0
            and intel.score_change > 5
        ):
            alerts_to_create.append(
                {
                    "cve_id": cve.cve_id,
                    "alert_type": "exploit_upgrade",
                    "message": f"Weaponized: {cve.cve_id} now has Metasploit/exploit module available",
                    "severity": "high",
                }
            )

        # Create alerts
        for alert_data in alerts_to_create:
            alert = MarketAlert(
                cve_id=alert_data["cve_id"],
                alert_type=alert_data["alert_type"],
                message=alert_data["message"],
                severity=alert_data["severity"],
                created_at=now,
            )
            session.add(alert)

    async def sync(
        self,
        sources: list[str] | None = None,
        force: bool = False,
    ) -> dict[str, Any]:
        """Synchronize data from all sources.

        Uses file-based locking to prevent concurrent syncs which could
        cause data corruption (duplicate entries, race conditions).

        Args:
            sources: List of source names to sync (None = all enabled)
            force: Force full refresh ignoring cached state

        Returns:
            Sync statistics and results
        """
        # Acquire exclusive lock to prevent concurrent syncs
        with SyncLock():
            return await self._sync_internal(sources, force)

    async def _sync_internal(
        self,
        sources: list[str] | None = None,
        force: bool = False,
    ) -> dict[str, Any]:
        """Internal sync implementation (must hold lock)."""
        started_at = datetime.now(UTC)
        sources_to_sync = sources or DEFAULT_SOURCES
        results: dict[str, Any] = {
            "started_at": started_at.isoformat(),
            "sources": {},
            "totals": {
                "cves_processed": 0,
                "intel_updated": 0,
                "errors": 0,
            },
        }

        # Create run log
        run_id = None
        try:
            with self.db.session() as session:
                run_log = RunLog(
                    started_at=started_at,
                    status="running",
                )
                session.add(run_log)
                session.commit()
                run_id = run_log.id
        except (DatabaseError, CVEExchangeError) as e:
            log_exception(logger, e, "creating run log")

        logger.info(f"Starting sync for sources: {', '.join(sources_to_sync)}")

        # Fetch from all sources in parallel for ~3x speedup
        with Timer(logger, "Fetching all sources in parallel"):
            fetch_tasks = [
                self._fetch_source(source_name, force)
                for source_name in sources_to_sync
            ]
            fetch_results = await asyncio.gather(*fetch_tasks, return_exceptions=True)

        # Process fetched results sequentially (DB operations need ordering)
        for fetch_result in fetch_results:
            # Handle exceptions from gather
            if isinstance(fetch_result, Exception):
                logger.error(f"Unexpected fetch error: {fetch_result}")
                results["totals"]["errors"] += 1
                continue

            source_name, result, error = fetch_result

            if error:
                results["sources"][source_name] = {"error": error}
                results["totals"]["errors"] += 1
                logger.error(f"[{source_name}] Error: {error}")
                continue

            if result is None or result.skipped:
                results["sources"][source_name] = {"skipped": True}
                continue

            # Process fetched data
            with Timer(logger, f"Processing {source_name}"):
                try:
                    with self.db.session() as session:
                        # Get source instance for normalization
                        source = self._get_sources().get(source_name)
                        if not source:
                            logger.warning(f"Source {source_name} not found")
                            continue

                        normalized = source.normalize(result.items)
                        count = 0

                        if source_name == "nvd":
                            count = self._process_nvd_data(session, normalized)
                        elif source_name == "cisa_kev":
                            count = self._process_kev_data(session, normalized)
                        elif source_name == "epss":
                            count = self._process_epss_data(session, normalized)
                        else:
                            # Exploit/PoC sources
                            count = self._process_exploit_data(session, normalized, source_name)

                        session.commit()

                        results["sources"][source_name] = {
                            "fetched": len(result.items),
                            "normalized": len(normalized),
                            "processed": count,
                        }
                        results["totals"]["cves_processed"] += count

                        logger.info(f"[{source_name}] Processed {count} items")

                except (SourceError, ParseError, ValidationError, DatabaseError) as e:
                    log_exception(logger, e, f"processing {source_name} data")
                    results["sources"][source_name] = {"error": str(e)}
                    results["totals"]["errors"] += 1

        # Classify CVEs (RCE detection, vuln_types)
        with Timer(logger, "Classifying CVEs"):
            try:
                with self.db.session() as session:
                    classified = self._classify_cves(session)
                    session.commit()
                    results["totals"]["classified"] = classified
            except (DatabaseError, CVEExchangeError) as e:
                log_exception(logger, e, "classifying CVEs")
                results["totals"]["errors"] += 1

        # Update hot scores
        with Timer(logger, "Updating hot scores"):
            try:
                with self.db.session() as session:
                    scores_updated = self._update_hot_scores(session)
                    session.commit()
                    results["totals"]["intel_updated"] = scores_updated
            except (DatabaseError, CVEExchangeError) as e:
                log_exception(logger, e, "updating hot scores")
                results["totals"]["errors"] += 1

        # Finalize run log
        finished_at = datetime.now(UTC)
        if run_id:
            try:
                with self.db.session() as session:
                    run_stmt = select(RunLog).where(RunLog.id == run_id)
                    existing_run_log = session.execute(run_stmt).scalar_one_or_none()
                    if existing_run_log:
                        existing_run_log.finished_at = finished_at
                        existing_run_log.status = "ok" if results["totals"]["errors"] == 0 else "partial"

                        # Serialize to JSON for database storage
                        existing_run_log.counts = _to_json(results["totals"])

                        error_list = [
                            {"source": k, "error": v.get("error")}
                            for k, v in results["sources"].items()
                            if v.get("error")
                        ]
                        existing_run_log.errors = _to_json(error_list) if error_list else None

                        session.commit()
            except (DatabaseError, CVEExchangeError) as e:
                log_exception(logger, e, "finalizing run log")

        results["finished_at"] = finished_at.isoformat()
        results["duration_seconds"] = (finished_at - started_at).total_seconds()

        logger.info(
            f"Sync completed in {results['duration_seconds']:.1f}s - "
            f"{results['totals']['cves_processed']} CVEs, "
            f"{results['totals']['intel_updated']} intel updated, "
            f"{results['totals']['errors']} errors"
        )
        return results


async def run_sync(
    db_path: str = "cve_exchange.db",
    sources: list[str] | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Run data synchronization.

    Args:
        db_path: Path to SQLite database
        sources: List of source names to sync
        force: Force full refresh

    Returns:
        Sync results dictionary
    """
    from .logging_setup import setup_logging

    # Ensure logging is set up
    setup_logging(level="INFO")

    logger.info(f"Initializing sync with database: {db_path}")

    settings = Settings()
    db = DatabaseManager(db_path)
    db.create_tables()

    syncer = DataSynchronizer(db, settings)
    return await syncer.sync(sources=sources, force=force)
