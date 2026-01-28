"""Quick Update module for fetching recent CVEs directly from TUI.

This module provides a lightweight, fast update mechanism that:
1. Fetches only CVEs modified in the last N hours from NVD
2. Performs minimal processing (no full classification)
3. Updates hot scores for new/modified CVEs only
4. Is designed to be called from the TUI without blocking
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import select

from .classify import classify_cve, parse_cvss_vector
from .db import DatabaseManager
from .exceptions import (
    FetchError,
    ParseError,
    RateLimitError,
    SourceError,
    SourceTimeoutError,
    ValidationError,
)
from .json_utils import from_json as _from_json
from .json_utils import to_json as _to_json
from .logging_setup import get_logger
from .models import CVE, Intel
from .schemas import ExploitMaturity as ExploitMaturitySchema
from .score import calculate_hot_score
from .sync import SyncLock

logger = get_logger("quick_update")


@dataclass
class QuickUpdateResult:
    """Result of a quick update operation."""

    success: bool
    cves_fetched: int = 0
    cves_processed: int = 0
    cves_new: int = 0
    cves_updated: int = 0
    duration_seconds: float = 0.0
    error: str | None = None
    most_recent_cve: str | None = None
    most_recent_time: datetime | None = None


class QuickUpdater:
    """Fast CVE updater for TUI integration."""

    NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def __init__(self, db: DatabaseManager):
        self.db = db
        self.api_key = os.getenv("NVD_API_KEY")
        # With API key: 50 requests/30s, without: 5 requests/30s
        self.request_delay = 1.0 if self.api_key else 6.5
        self.timeout = 30.0

    async def quick_update(
        self,
        window_hours: float = 2.0,
        progress_callback: Callable[[str, int, int], None] | None = None,
    ) -> QuickUpdateResult:
        """Perform a quick update of recent CVEs.

        Uses SyncLock to prevent concurrent operations that could corrupt data.

        Args:
            window_hours: Hours to look back (default 2 hours)
            progress_callback: Optional callback(status, current, total)

        Returns:
            QuickUpdateResult with statistics
        """
        started_at = datetime.now(UTC)
        result = QuickUpdateResult(success=False)

        try:
            # Step 1: Fetch from NVD (outside lock - read-only)
            if progress_callback:
                progress_callback("Fetching from NVD...", 0, 3)

            items = await self._fetch_nvd(window_hours)
            result.cves_fetched = len(items)

            if not items:
                result.success = True
                result.duration_seconds = (datetime.now(UTC) - started_at).total_seconds()
                return result

            # Acquire lock for database write operations
            with SyncLock():
                # Step 2: Process CVEs
                if progress_callback:
                    progress_callback(f"Processing {len(items)} CVEs...", 1, 3)

                new_count, updated_count, most_recent = self._process_cves(items)
                result.cves_new = new_count
                result.cves_updated = updated_count
                result.cves_processed = new_count + updated_count

                if most_recent:
                    result.most_recent_cve = most_recent[0]
                    result.most_recent_time = most_recent[1]

                # Step 3: Update scores for processed CVEs
                if progress_callback:
                    progress_callback("Updating scores...", 2, 3)

                cve_ids: list[str] = [
                    str(item.get("cve_id")) for item in items if item.get("cve_id")
                ]
                self._update_scores(cve_ids)

            if progress_callback:
                progress_callback("Done!", 3, 3)

            result.success = True
            result.duration_seconds = (datetime.now(UTC) - started_at).total_seconds()

            logger.info(
                f"Quick update completed: {result.cves_fetched} fetched, "
                f"{result.cves_new} new, {result.cves_updated} updated "
                f"in {result.duration_seconds:.1f}s"
            )

        except (KeyboardInterrupt, SystemExit):
            raise  # Let interrupts propagate
        except (SourceError, FetchError, RateLimitError, SourceTimeoutError, ParseError) as e:
            result.error = str(e)
            result.duration_seconds = (datetime.now(UTC) - started_at).total_seconds()
            logger.error(f"Quick update failed: {e}")

        return result

    async def _fetch_nvd(self, window_hours: float) -> list[dict]:
        """Fetch CVEs from NVD API."""
        end_date = datetime.now(UTC)
        start_date = end_date - timedelta(hours=window_hours)

        headers: dict[str, str] = {}
        if self.api_key:
            headers["apiKey"] = self.api_key

        params: dict[str, Any] = {
            "lastModStartDate": start_date.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "lastModEndDate": end_date.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "resultsPerPage": 2000,
        }

        logger.debug(
            f"Fetching NVD CVEs from {start_date.strftime('%H:%M')} "
            f"to {end_date.strftime('%H:%M')} UTC"
        )

        all_items = []
        start_index = 0

        async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=True, max_redirects=3) as client:
            while True:
                params["startIndex"] = start_index

                try:
                    response = await client.get(self.NVD_API_URL, params=params, headers=headers)

                    if response.status_code == 429:
                        logger.warning("NVD rate limit hit, waiting 30s...")
                        await asyncio.sleep(30)
                        continue

                    response.raise_for_status()

                except httpx.HTTPStatusError as e:
                    logger.error(f"NVD API error: {e}")
                    raise

                data = response.json()
                total_results = data.get("totalResults", 0)
                vulnerabilities = data.get("vulnerabilities", [])

                # Normalize items
                for vuln in vulnerabilities:
                    normalized = self._normalize_nvd_item(vuln)
                    if normalized:
                        all_items.append(normalized)

                logger.debug(f"Fetched {len(all_items)}/{total_results} CVEs")

                if len(all_items) >= total_results:
                    break

                start_index += 2000
                await asyncio.sleep(self.request_delay)

        return all_items

    def _normalize_nvd_item(self, item: dict) -> dict | None:
        """Normalize a single NVD CVE item."""
        try:
            cve_data = item.get("cve", {})
            cve_id = cve_data.get("id", "")

            if not cve_id.startswith("CVE-"):
                return None

            # Extract description
            descriptions = cve_data.get("descriptions", [])
            description = ""
            for desc in descriptions:
                if desc.get("lang") == "en":
                    description = desc.get("value", "")
                    break

            # Extract title from description
            title = ""
            if description:
                sentences = description.split(". ")
                if sentences:
                    title = sentences[0][:150]

            # Parse timestamps
            published = cve_data.get("published")
            modified = cve_data.get("lastModified")

            # Parse CVSS
            metrics = cve_data.get("metrics", {})
            cvss_v3_score = None
            cvss_v3_vector = None

            for key in ["cvssMetricV31", "cvssMetricV30"]:
                metric_list = metrics.get(key, [])
                for metric in metric_list:
                    cvss_data = metric.get("cvssData", {})
                    if cvss_data:
                        cvss_v3_score = cvss_data.get("baseScore")
                        cvss_v3_vector = cvss_data.get("vectorString")
                        break
                if cvss_v3_score:
                    break

            # Extract CWEs
            cwes = []
            weaknesses = cve_data.get("weaknesses", [])
            for weakness in weaknesses:
                for desc in weakness.get("description", []):
                    if desc.get("lang") == "en":
                        cwe = desc.get("value", "")
                        if cwe.startswith("CWE-"):
                            cwes.append(cwe)

            # Extract vendors/products from CPE
            vendors = set()
            products = set()
            configurations = cve_data.get("configurations", [])
            for config in configurations:
                for node in config.get("nodes", []):
                    for cpe_match in node.get("cpeMatch", []):
                        cpe = cpe_match.get("criteria", "")
                        parts = cpe.split(":")
                        if len(parts) >= 5:
                            if parts[3] != "*":
                                vendors.add(parts[3])
                            if parts[4] != "*":
                                products.add(parts[4])

            return {
                "cve_id": cve_id,
                "title": title,
                "description": description,
                "published_at": published,
                "last_modified_at": modified,
                "cvss_v3_score": cvss_v3_score,
                "cvss_v3_vector": cvss_v3_vector,
                "cwe": list(cwes),
                "vendors": list(vendors),
                "products": list(products),
            }

        except (ParseError, ValidationError, ValueError, TypeError, KeyError) as e:
            logger.debug(f"Error normalizing CVE item: {e}")
            return None

    def _process_cves(self, items: list[dict]) -> tuple[int, int, tuple[str, datetime] | None]:
        """Process CVE items into database.

        Returns:
            Tuple of (new_count, updated_count, (most_recent_id, most_recent_time))
        """
        new_count = 0
        updated_count = 0
        most_recent: tuple[str, datetime] | None = None

        with self.db.session() as session:
            for item in items:
                cve_id = item.get("cve_id")
                if not cve_id:
                    continue

                # Skip low severity CVEs (CVSS < 4.0)
                cvss = item.get("cvss_v3_score")
                if cvss is not None and cvss < 4.0:
                    continue

                # Parse timestamps
                published_at = None
                last_modified_at = None

                if item.get("published_at"):
                    with contextlib.suppress(ValueError, TypeError):
                        published_at = datetime.fromisoformat(
                            item["published_at"].replace("Z", "+00:00")
                        )

                if item.get("last_modified_at"):
                    with contextlib.suppress(ValueError, TypeError):
                        last_modified_at = datetime.fromisoformat(
                            item["last_modified_at"].replace("Z", "+00:00")
                        )

                # Track most recent
                if last_modified_at:
                    if most_recent is None or last_modified_at > most_recent[1]:
                        most_recent = (cve_id, last_modified_at)

                # Prepare JSON fields
                vendors_json = _to_json(item.get("vendors"))
                products_json = _to_json(item.get("products"))
                cwe_json = _to_json(item.get("cwe"))

                # Check if CVE exists
                stmt = select(CVE).where(CVE.cve_id == cve_id)
                cve = session.execute(stmt).scalar_one_or_none()

                if cve:
                    # Update existing
                    cve.title = item.get("title") or cve.title
                    cve.description = item.get("description") or cve.description
                    cve.cvss_v3_score = item.get("cvss_v3_score")
                    cve.cvss_v3_vector = item.get("cvss_v3_vector")
                    cve.cwe = cwe_json
                    cve.vendors = vendors_json
                    cve.products = products_json
                    cve.last_modified_at = last_modified_at or datetime.now(UTC)
                    updated_count += 1
                else:
                    # Create new
                    cve = CVE(
                        cve_id=cve_id,
                        title=item.get("title"),
                        description=item.get("description"),
                        published_at=published_at,
                        last_modified_at=last_modified_at or datetime.now(UTC),
                        cvss_v3_score=item.get("cvss_v3_score"),
                        cvss_v3_vector=item.get("cvss_v3_vector"),
                        cwe=cwe_json,
                        vendors=vendors_json,
                        products=products_json,
                    )
                    session.add(cve)
                    new_count += 1

                # Ensure Intel record exists and populate from CVSS
                intel_stmt = select(Intel).where(Intel.cve_id == cve_id)
                intel = session.execute(intel_stmt).scalar_one_or_none()
                if not intel:
                    intel = Intel(cve_id=cve_id)
                    session.add(intel)

                # Parse CVSS vector to extract attack characteristics
                cvss_vector = item.get("cvss_v3_vector")
                if cvss_vector:
                    cvss_data = parse_cvss_vector(cvss_vector)
                    intel.attack_vector = cvss_data.attack_vector
                    intel.requires_auth = cvss_data.requires_auth
                    intel.user_interaction = cvss_data.user_interaction

                # Classify CVE for vuln_types and is_rce
                classification = classify_cve(
                    description=item.get("description"),
                    cwe=str(item.get("cwe", [""])[0]) if item.get("cwe") else None,
                    cvss_vector=cvss_vector,
                    cvss_score=item.get("cvss_v3_score"),
                )
                if classification.vuln_types:
                    intel.vuln_types = json.dumps(classification.vuln_types)
                intel.is_rce = classification.is_rce

            session.commit()

        return new_count, updated_count, most_recent

    def _update_scores(self, cve_ids: list[str]) -> int:
        """Update hot scores for specific CVEs."""
        count = 0
        now = datetime.now(UTC)

        with self.db.session() as session:
            for cve_id in cve_ids:
                try:
                    # Get CVE and Intel
                    cve_stmt = select(CVE).where(CVE.cve_id == cve_id)
                    cve = session.execute(cve_stmt).scalar_one_or_none()
                    if not cve:
                        continue

                    intel_stmt = select(Intel).where(Intel.cve_id == cve_id)
                    intel = session.execute(intel_stmt).scalar_one_or_none()
                    if not intel:
                        continue

                    # Calculate hours since modification
                    hours_since_modified = None
                    if cve.last_modified_at:
                        last_mod = cve.last_modified_at
                        if last_mod.tzinfo is None:
                            last_mod = last_mod.replace(tzinfo=UTC)
                        hours_since_modified = (now - last_mod).total_seconds() / 3600

                    # Parse vuln_types
                    vuln_types = _from_json(intel.vuln_types) or []

                    # Get exploit maturity
                    try:
                        exploit_maturity = ExploitMaturitySchema(intel.exploit_maturity or "none")
                    except ValueError:
                        exploit_maturity = ExploitMaturitySchema.NONE

                    # Calculate score
                    old_score = intel.hot_score or 0
                    cvss_score = cve.cvss_v4_score or cve.cvss_v3_score

                    score_result = calculate_hot_score(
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

                    # Update Intel
                    intel.previous_score = old_score
                    intel.hot_score = score_result.score
                    intel.score_change = score_result.score - old_score
                    intel.score_breakdown = _to_json(score_result.breakdown)

                    # Update trend
                    if intel.score_change > 5:
                        intel.trend_direction = "up"
                    elif intel.score_change < -5:
                        intel.trend_direction = "down"
                    elif old_score == 0:
                        intel.trend_direction = "new"
                    else:
                        intel.trend_direction = "stable"

                    count += 1

                except (ParseError, ValidationError, ValueError, TypeError) as e:
                    logger.debug(f"Error updating score for {cve_id}: {e}")
                    continue

            session.commit()

        return count


async def quick_update(
    db_path: str,
    window_hours: float = 2.0,
    progress_callback: Callable[[str, int, int], None] | None = None,
) -> QuickUpdateResult:
    """Convenience function for quick update.

    Args:
        db_path: Path to database
        window_hours: Hours to look back
        progress_callback: Optional progress callback

    Returns:
        QuickUpdateResult
    """
    db = DatabaseManager(db_path)
    updater = QuickUpdater(db)
    return await updater.quick_update(window_hours, progress_callback)
