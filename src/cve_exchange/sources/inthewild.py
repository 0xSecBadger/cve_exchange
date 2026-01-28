"""InTheWild.io exploited vulnerabilities source adapter.

Uses the SQLite database from gmatuz/inthewilddb (hourly updates).
The API at inthewild.io/api/exploited is unreliable (often returns 503).
"""

from __future__ import annotations

import hashlib
import logging
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx

from ..constants import CVE_PATTERN
from ..exceptions import FetchError
from ..retry import standard_retry
from .base import BaseSource, FetchResult, SourceState

logger = logging.getLogger(__name__)


class InTheWildSource(BaseSource):
    """InTheWild.io actively exploited vulnerabilities source.

    Uses SQLite database download instead of unreliable API.
    Database: https://pub-4c1eae2a180542b19ea7c88f1e4ccf07.r2.dev/inthewild.db
    """

    name = "inthewild"
    supports_conditional = True

    # Database download URL (from gmatuz/inthewilddb)
    DB_URL = "https://pub-4c1eae2a180542b19ea7c88f1e4ccf07.r2.dev/inthewild.db"

    # Safe base directories for cache_dir validation
    SAFE_BASE_DIRS = [
        Path.home(),
        Path("/tmp"),
        Path("/var/tmp"),
    ]

    @staticmethod
    def _is_safe_path(path: Path) -> bool:
        """Check if path is under a safe base directory."""
        resolved = path.resolve()
        safe_bases = [
            Path.home().resolve(),
            Path("/tmp").resolve(),
            Path("/var/tmp").resolve(),
            Path.cwd().resolve(),
        ]
        return any(
            resolved == base or base in resolved.parents
            for base in safe_bases
        )

    def __init__(self, cache_dir: Path | str | None = None):
        self.timeout = 120.0  # Database download can be large
        if cache_dir:
            # Resolve to absolute path
            resolved = Path(cache_dir).resolve()
            # Security: Validate path is under a safe base directory
            # Prevents writes to sensitive locations like /etc, /usr, etc.
            if not self._is_safe_path(resolved):
                raise ValueError(
                    f"Invalid cache_dir: {cache_dir} - must be under home, cwd, /tmp, or /var/tmp"
                )
            self.cache_dir = resolved
        else:
            # Use user-specific data directory (safe by default)
            self.cache_dir = (Path.home() / ".cve_exchange" / "cache").resolve()
        self.cache_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.db_path = self.cache_dir / "inthewild.db"

    @standard_retry()
    async def _download_db(self, force: bool = False) -> bool:
        """Download the InTheWild database if needed.

        Args:
            force: Force download even if cache exists

        Returns:
            True if database is available, False otherwise
        """
        # Check if we need to download
        if not force and self.db_path.exists():
            # Refresh if older than 24 hours
            mtime = datetime.fromtimestamp(self.db_path.stat().st_mtime)
            if datetime.now() - mtime < timedelta(hours=24):
                logger.debug(f"[{self.name}] Using cached database")
                return True

        try:
            logger.info(f"[{self.name}] Downloading database from {self.DB_URL}")
            async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=True, max_redirects=3) as client:
                response = await client.get(self.DB_URL)
                response.raise_for_status()

                # Write to temp file first, then rename (atomic)
                temp_path = self.db_path.with_suffix(".tmp")
                temp_path.write_bytes(response.content)
                temp_path.rename(self.db_path)

                logger.info(
                    f"[{self.name}] Database downloaded ({self.db_path.stat().st_size / 1024 / 1024:.1f} MB)"
                )
                return True

        except httpx.HTTPError as e:
            logger.error(f"[{self.name}] Failed to download database: {e}")
            # Try to use existing cache even if stale
            return self.db_path.exists()

    async def fetch(self, state: SourceState | None = None) -> FetchResult:
        """Fetch exploited CVEs from InTheWild database."""
        state = state or SourceState(source_name=self.name)

        # Download/update database
        if not await self._download_db():
            error_msg = "Failed to download InTheWild database"
            logger.error(f"[{self.name}] {error_msg}")
            raise FetchError(
                error_msg,
                url=self.DB_URL,
                source_name=self.name,
            )

        items = []
        try:
            # Use context manager to ensure connection is properly closed
            with sqlite3.connect(str(self.db_path)) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()

                # Query all exploits, grouped by CVE ID
                cursor.execute("""
                    SELECT
                        id as cve_id,
                        GROUP_CONCAT(DISTINCT source) as sources,
                        GROUP_CONCAT(DISTINCT referenceURL) as urls,
                        MIN(timeStamp) as first_seen,
                        MAX(timeStamp) as last_seen,
                        COUNT(*) as report_count
                    FROM exploits
                    WHERE id LIKE 'CVE-%'
                    GROUP BY id
                """)

                for row in cursor.fetchall():
                    cve_id = row["cve_id"].upper()

                    if not CVE_PATTERN.match(cve_id):
                        continue

                    # Parse dates
                    first_seen = None
                    last_seen = None
                    try:
                        if row["first_seen"]:
                            first_seen = row["first_seen"]
                        if row["last_seen"]:
                            last_seen = row["last_seen"]
                    except (ValueError, AttributeError) as e:
                        logger.debug(f"[{self.name}] Failed to parse dates for {cve_id}: {e}")

                    # Parse sources and URLs
                    sources = row["sources"].split(",") if row["sources"] else []
                    urls = row["urls"].split(",") if row["urls"] else []

                    items.append(
                        {
                            "cve_id": cve_id,
                            "exploited_date": first_seen,
                            "last_seen": last_seen,
                            "sources": sources,
                            "exploit_urls": urls[:5],  # Limit to first 5 URLs
                            "report_count": row["report_count"],
                        }
                    )

            logger.info(f"[{self.name}] Loaded {len(items)} exploited CVEs from database")

        except sqlite3.Error as e:
            error_msg = f"Error reading InTheWild database: {e}"
            logger.error(f"[{self.name}] {error_msg}")
            raise FetchError(
                error_msg,
                source_name=self.name,
            ) from e

        # Compute hash of CVE IDs for change detection
        content_hash = hashlib.sha256(
            str(sorted([i["cve_id"] for i in items])).encode()
        ).hexdigest()

        if content_hash == state.last_hash:
            logger.info(f"[{self.name}] Content unchanged (hash match)")
            return FetchResult(
                items=[],
                new_state=state,
                skipped=True,
                stats={"skipped": True},
            )

        new_state = SourceState(
            source_name=self.name,
            last_success_at=datetime.now(UTC),
            last_hash=content_hash,
        )

        return FetchResult(
            items=items,
            new_state=new_state,
            stats={"total": len(items)},
        )

    def normalize(self, items: list[dict]) -> list[dict]:
        """Normalize InTheWild items to standard format."""
        normalized = []

        for item in items:
            try:
                # Handle both string (just CVE ID) and dict formats
                if isinstance(item, str):
                    cve_id = item
                    exploited_date = None
                    sources = []
                else:
                    cve_id = item.get("cve", "") or item.get("cve_id", "")
                    exploited_date = item.get("exploited_date") or item.get("date")
                    sources = item.get("sources", [])

                if not cve_id.startswith("CVE-"):
                    continue

                normalized.append(
                    {
                        "cve_id": cve_id,
                        "exploited_in_wild": True,
                        "exploited_date": exploited_date,
                        "wild_sources": sources,
                        "exploit_maturity": "exploit-public",
                        "source": "inthewild",
                    }
                )

            except (KeyError, TypeError, ValueError, AttributeError) as e:
                try:
                    cve_id = item.get("cve_id", "unknown") if isinstance(item, dict) else str(item)[:20]
                except (AttributeError, TypeError):
                    cve_id = "unknown"
                logger.warning(f"[{self.name}] Error normalizing {cve_id}: {type(e).__name__}: {e}")
                continue

        return normalized
