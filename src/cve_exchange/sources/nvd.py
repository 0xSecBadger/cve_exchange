"""NVD (National Vulnerability Database) source adapter."""

from __future__ import annotations

import asyncio
import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from ..data import get_compiled_vendor_patterns
from ..exceptions import (
    RateLimitError,
    wrap_httpx_error,
)
from ..retry import rate_limited_retry
from .base import BaseSource, FetchResult, SourceState

logger = logging.getLogger(__name__)

# =============================================================================
# PERF: Pre-compiled vendor patterns for description extraction
# Loaded from external YAML config for easier maintenance
# Compiled once at module load instead of on every method call
# =============================================================================
_VENDOR_PATTERNS_COMPILED = get_compiled_vendor_patterns()

# Pre-compiled fallback patterns for description extraction
_PATTERN_PRODUCT_IS = re.compile(
    r"^([A-Z][a-zA-Z0-9_-]+(?:\s+[A-Z][a-zA-Z0-9_-]+)?)\s+is\s+(?:a|an)\b"
)
_PATTERN_THE_PLUGIN = re.compile(
    r"\bThe\s+([A-Z][a-zA-Z0-9_-]+(?:\s+[A-Z][a-zA-Z0-9_-]+)?)\s+"
    r"(?:plugin|module|extension|component|package|library)\b"
)
_PATTERN_VULN_IN = re.compile(
    r"vulnerability\s+in\s+([A-Z][a-zA-Z0-9_-]+(?:\s+[A-Z][a-zA-Z0-9_-]+)?)\s+"
    r"(?:version|before|through|v\d|[0-9])",
    re.IGNORECASE,
)
_PATTERN_IN_PRODUCT = re.compile(
    r"^In\s+([A-Z][a-zA-Z0-9_-]+(?:\s+[A-Z][a-zA-Z0-9_-]+)?)\s+"
    r"(?:version|before|through|v\d|[0-9])"
)


class NVDSource(BaseSource):
    """NVD API 2.0 source for CVE base data."""

    name = "nvd"
    supports_conditional = True

    def __init__(self, api_key: str | None = None):
        self.api_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        self.api_key = api_key
        self.timeout = 60.0
        self.max_results_per_page = 2000
        # NVD rate limits: 5 requests/30s without key, 50/30s with key
        self.request_delay = 1.0 if api_key else 6.5  # Conservative delays

    @rate_limited_retry()
    async def fetch(
        self, state: SourceState | None = None, window_hours: int | None = None
    ) -> FetchResult:
        """Fetch CVEs from NVD API with incremental sync.

        Args:
            state: Previous source state for incremental sync
            window_hours: Hours to look back for updates.
                         If None with cursor: use 2 hours (incremental).
                         If None without cursor: use 2880 hours (120 days, initial population).
        """
        state = state or SourceState(source_name=self.name)

        # Build date range (max 120 days per NVD API)
        end_date = datetime.now(UTC)
        if state.cursor:
            # Incremental sync - use cursor but ensure we don't miss recent updates
            cursor_date = datetime.fromisoformat(state.cursor)
            # Ensure cursor_date is timezone-aware
            if cursor_date.tzinfo is None:
                cursor_date = cursor_date.replace(tzinfo=UTC)
            # Use provided window_hours or default to 2 hours for incremental
            effective_window = window_hours if window_hours is not None else 2
            min_start = end_date - timedelta(hours=effective_window)
            start_date = min(cursor_date, min_start)
        else:
            # Initial sync or no cursor - use large window to populate database
            # Default to 120 days (2880 hours) for initial population (NVD max)
            effective_window = window_hours if window_hours is not None else 2880
            start_date = end_date - timedelta(hours=effective_window)

        # Limit to 120 days max
        if (end_date - start_date).days > 120:
            start_date = end_date - timedelta(days=120)

        # Log the time window being fetched
        delta = end_date - start_date
        hours = delta.total_seconds() / 3600
        logger.info(
            f"[{self.name}] Fetching CVEs modified in last {hours:.1f} hours "
            f"({start_date.strftime('%Y-%m-%d %H:%M')} to {end_date.strftime('%Y-%m-%d %H:%M')} UTC)"
        )

        headers: dict[str, str] = {}
        if self.api_key:
            headers["apiKey"] = self.api_key

        params: dict[str, Any] = {
            "lastModStartDate": start_date.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "lastModEndDate": end_date.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "resultsPerPage": self.max_results_per_page,
        }

        all_items = []
        start_index = 0
        total_results = None
        page_count = 0

        async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=True, max_redirects=3) as client:
            while True:
                params["startIndex"] = start_index
                page_count += 1

                # Rate limiting - wait between requests
                if page_count > 1:
                    await asyncio.sleep(self.request_delay)

                try:
                    response = await client.get(self.api_url, params=params, headers=headers)

                    # Handle rate limiting explicitly
                    if response.status_code == 429:
                        retry_after = response.headers.get("Retry-After", "60")
                        wait_time = int(retry_after) if retry_after.isdigit() else 60
                        logger.warning(f"[{self.name}] Rate limited, waiting {wait_time}s before retry")
                        await asyncio.sleep(wait_time)
                        raise RateLimitError(
                            "NVD rate limit hit",
                            url=self.api_url,
                            retry_after=wait_time,
                            source_name=self.name,
                        )

                    response.raise_for_status()

                except httpx.HTTPStatusError as e:
                    if e.response.status_code == 429:
                        retry_after = e.response.headers.get("Retry-After", "60")
                        wait_time = int(retry_after) if retry_after.isdigit() else 60
                        logger.warning(
                            f"[{self.name}] Rate limited at page {page_count}, waiting {wait_time}s"
                        )
                        await asyncio.sleep(wait_time)
                        raise RateLimitError(
                            "NVD rate limit hit",
                            url=self.api_url,
                            retry_after=wait_time,
                            source_name=self.name,
                        )
                    # Wrap other HTTP errors
                    raise wrap_httpx_error(e, url=self.api_url, source_name=self.name)
                except httpx.TimeoutException as e:
                    raise wrap_httpx_error(e, url=self.api_url, source_name=self.name)
                except httpx.RequestError as e:
                    raise wrap_httpx_error(e, url=self.api_url, source_name=self.name)

                data = response.json()
                total_results = data.get("totalResults", 0)
                vulnerabilities = data.get("vulnerabilities", [])

                all_items.extend(vulnerabilities)
                logger.info(
                    f"[{self.name}] Fetched {len(all_items)}/{total_results} CVEs (page {page_count})"
                )

                # Check if more pages
                if len(all_items) >= total_results:
                    break

                start_index += self.max_results_per_page

        # Update state
        new_state = SourceState(
            source_name=self.name,
            last_success_at=datetime.now(UTC),
            cursor=end_date.isoformat(),
        )

        return FetchResult(
            items=all_items,
            new_state=new_state,
            stats={"total": len(all_items), "total_available": total_results},
        )

    def normalize(self, items: list[dict]) -> list[dict]:
        """Normalize NVD CVE items to standard format."""
        normalized = []

        for item in items:
            try:
                cve_data = item.get("cve", {})
                cve_id = cve_data.get("id", "")

                if not cve_id.startswith("CVE-"):
                    continue

                # Extract descriptions
                descriptions = cve_data.get("descriptions", [])
                description = ""
                for desc in descriptions:
                    if desc.get("lang") == "en":
                        description = desc.get("value", "")
                        break

                # Extract title from description
                title = self._extract_title(description)

                # Parse timestamps
                published = cve_data.get("published")
                modified = cve_data.get("lastModified")

                # Parse CVSS
                metrics = cve_data.get("metrics", {})
                cvss_v3_score, cvss_v3_vector = self._parse_cvss_v3(metrics)
                cvss_v4_score, cvss_v4_vector = self._parse_cvss_v4(metrics)

                # Extract CWEs
                cwes = []
                weaknesses = cve_data.get("weaknesses", [])
                for weakness in weaknesses:
                    for desc in weakness.get("description", []):
                        if desc.get("lang") == "en":
                            cwe = desc.get("value", "")
                            if cwe.startswith("CWE-"):
                                cwes.append(cwe)

                # Extract CPEs, vendors, products
                vendors = set()
                products = set()
                cpes = []
                configurations = cve_data.get("configurations", [])
                for config in configurations:
                    for node in config.get("nodes", []):
                        for cpe_match in node.get("cpeMatch", []):
                            cpe = cpe_match.get("criteria", "")
                            if cpe:
                                cpes.append(cpe)
                                v, p = self._parse_cpe(cpe)
                                if v:
                                    vendors.add(v)
                                if p:
                                    products.add(p)

                # Fallback: Extract vendors from description if CPE is empty
                if not vendors and description:
                    extracted = self._extract_vendors_from_description(description)
                    vendors.update(extracted)

                # Extract references
                references = []
                for ref in cve_data.get("references", []):
                    references.append(
                        {
                            "url": ref.get("url", ""),
                            "source": ref.get("source", ""),
                            "tags": ref.get("tags", []),
                        }
                    )

                normalized.append(
                    {
                        "cve_id": cve_id,
                        "title": title,
                        "description": description,
                        "published_at": published,
                        "last_modified_at": modified,
                        "cvss_v3_score": cvss_v3_score,
                        "cvss_v3_vector": cvss_v3_vector,
                        "cvss_v4_score": cvss_v4_score,
                        "cvss_v4_vector": cvss_v4_vector,
                        "cwe": list(cwes),
                        "vendors": list(vendors),
                        "products": list(products),
                        "cpes": cpes,
                        "references": references,
                        "source": "nvd",
                    }
                )

            except (KeyError, TypeError, ValueError, AttributeError) as e:
                # Log parsing errors with CVE ID context if available
                try:
                    cve_id = item.get("cve", {}).get("id", "unknown") if item else "null_item"
                except (AttributeError, TypeError):
                    cve_id = "unknown"
                logger.warning(f"[{self.name}] Error normalizing {cve_id}: {type(e).__name__}: {e}")
                continue

        return normalized

    def _extract_title(self, description: str) -> str:
        """Extract a short title from description."""
        if not description:
            return ""
        sentences = description.split(". ")
        if sentences:
            title = sentences[0]
            if len(title) > 150:
                title = title[:147] + "..."
            return title
        return description[:150] if len(description) > 150 else description

    def _parse_cvss_v3(self, metrics: dict) -> tuple[float | None, str | None]:
        """Parse CVSS v3.x scores."""
        for key in ["cvssMetricV31", "cvssMetricV30"]:
            metric_list = metrics.get(key, [])
            for metric in metric_list:
                cvss_data = metric.get("cvssData", {})
                if cvss_data:
                    return cvss_data.get("baseScore"), cvss_data.get("vectorString")
        return None, None

    def _parse_cvss_v4(self, metrics: dict) -> tuple[float | None, str | None]:
        """Parse CVSS v4.0 scores."""
        metric_list = metrics.get("cvssMetricV40", [])
        for metric in metric_list:
            cvss_data = metric.get("cvssData", {})
            if cvss_data:
                return cvss_data.get("baseScore"), cvss_data.get("vectorString")
        return None, None

    def _parse_cpe(self, cpe: str) -> tuple[str | None, str | None]:
        """Parse vendor and product from CPE string."""
        # cpe:2.3:part:vendor:product:version:...
        parts = cpe.split(":")
        if len(parts) >= 5:
            vendor = parts[3] if parts[3] != "*" else None
            product = parts[4] if parts[4] != "*" else None
            return vendor, product
        return None, None

    def _extract_vendors_from_description(self, description: str) -> set[str]:
        """Extract vendor names from CVE description using pattern matching.

        This is a fallback when CPE data is not available.
        Uses pre-compiled patterns from module level for performance.
        """
        vendors = set()

        # Use pre-compiled vendor patterns (defined at module level)
        for pattern, vendor in _VENDOR_PATTERNS_COMPILED:
            if pattern.search(description):
                vendors.add(vendor)

        # If no vendors found, try to extract from common description patterns
        if not vendors:
            # Pattern: "ProductName is a/an..."
            match = _PATTERN_PRODUCT_IS.match(description)
            if match:
                product = match.group(1).lower().replace(" ", "_").replace("-", "_")
                if len(product) > 2 and product not in ("this", "there", "the"):
                    vendors.add(product)

            # Pattern: "The ProductName plugin/module/extension..."
            match = _PATTERN_THE_PLUGIN.search(description)
            if match:
                product = match.group(1).lower().replace(" ", "_").replace("-", "_")
                if len(product) > 2:
                    vendors.add(product)

            # Pattern: "vulnerability in ProductName version/before/through..."
            match = _PATTERN_VULN_IN.search(description)
            if match:
                product = match.group(1).lower().replace(" ", "_").replace("-", "_")
                if len(product) > 2 and product not in ("the", "a", "an"):
                    vendors.add(product)

            # Pattern: "In ProductName version/before..."
            match = _PATTERN_IN_PRODUCT.search(description)
            if match:
                product = match.group(1).lower().replace(" ", "_").replace("-", "_")
                if len(product) > 2:
                    vendors.add(product)

        return vendors
