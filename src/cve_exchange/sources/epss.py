"""EPSS (Exploit Prediction Scoring System) source adapter."""

from __future__ import annotations

import csv
import gzip
import io
import logging

import httpx

from ..exceptions import CSVParseError, wrap_httpx_error
from ..retry import standard_retry
from .base import BaseSource, FetchResult, SourceState

logger = logging.getLogger(__name__)


class EPSSSource(BaseSource):
    """FIRST EPSS scores source."""

    name = "epss"
    supports_conditional = True

    def __init__(self):
        # Updated URL - old cyentia.com redirects to empiricalsecurity.com
        self.url = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
        self.timeout = 120.0  # Larger file, need more time

    @standard_retry()
    async def fetch(self, state: SourceState | None = None) -> FetchResult:
        """Fetch EPSS scores from FIRST."""
        state = state or SourceState(source_name=self.name)
        headers = self._get_http_headers(state, accept="application/gzip")

        try:
            async with self._create_http_client() as client:
                response = await client.get(self.url, headers=headers)

                # Handle 304 Not Modified
                not_modified = self._check_not_modified(response, state)
                if not_modified:
                    return not_modified

                response.raise_for_status()

                # Hash check
                content_hash, unchanged = self._check_hash(response.content, state)
                if unchanged:
                    return unchanged

                # Decompress and parse CSV
                try:
                    decompressed = gzip.decompress(response.content)
                    csv_content = decompressed.decode("utf-8")
                except (gzip.BadGzipFile, UnicodeDecodeError) as e:
                    raise CSVParseError(
                        f"Failed to decompress EPSS data: {e}",
                        source_name=self.name,
                    ) from e

                # Parse CSV
                try:
                    reader = csv.DictReader(io.StringIO(csv_content))
                    items = list(reader)
                except csv.Error as e:
                    raise CSVParseError(
                        f"Failed to parse EPSS CSV: {e}",
                        source_name=self.name,
                    ) from e

                logger.info(f"[{self.name}] Fetched {len(items)} EPSS scores")

                return FetchResult(
                    items=items,
                    new_state=self._create_success_state(response, content_hash),
                    stats={"total": len(items)},
                )

        except httpx.HTTPError as e:
            raise wrap_httpx_error(e, url=self.url, source_name=self.name) from e

    def normalize(self, items: list[dict]) -> list[dict]:
        """Normalize EPSS items to standard format."""
        normalized = []

        for item in items:
            try:
                cve_id = item.get("cve", "")
                if not cve_id.startswith("CVE-"):
                    continue

                epss_str = item.get("epss", "0")
                percentile_str = item.get("percentile", "0")

                normalized.append(
                    {
                        "cve_id": cve_id,
                        "epss": float(epss_str),
                        "epss_percentile": float(percentile_str),
                        "source": "epss",
                    }
                )

            except (KeyError, TypeError, ValueError, AttributeError) as e:
                try:
                    cve_id = item.get("cve", "unknown") if item else "null_item"
                except (AttributeError, TypeError):
                    cve_id = "unknown"
                logger.warning(f"[{self.name}] Error normalizing {cve_id}: {type(e).__name__}: {e}")
                continue

        return normalized
