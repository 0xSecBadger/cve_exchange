"""Nuclei templates CVE signals source adapter."""

from __future__ import annotations

import logging
from datetime import UTC, datetime

import httpx

from ..constants import CVE_PATTERN
from ..exceptions import check_github_403, wrap_httpx_error
from ..retry import standard_retry
from .base import BaseSource, FetchResult, SourceState

logger = logging.getLogger(__name__)


class NucleiSignalsSource(BaseSource):
    """Nuclei templates CVE detection signals source."""

    name = "nuclei_signals"
    supports_conditional = True

    def __init__(self, token: str | None = None):
        # Using the official projectdiscovery nuclei-templates repository
        self.api_url = (
            "https://api.github.com/repos/projectdiscovery/nuclei-templates/contents/http/cves"
        )
        self.base_url = "https://github.com/projectdiscovery/nuclei-templates/tree/main/http/cves"
        self.token = token
        self.timeout = 60.0

    def _get_github_headers(self, state: SourceState | None = None) -> dict[str, str]:
        """Get GitHub API headers with conditional request headers."""
        headers = {
            "Accept": "application/vnd.github.v3+json",
            "User-Agent": self.user_agent,
        }
        if self.token:
            headers["Authorization"] = f"token {self.token}"
        if state and state.etag:
            headers["If-None-Match"] = state.etag
        return headers

    @standard_retry()
    async def fetch(self, state: SourceState | None = None) -> FetchResult:
        """Fetch Nuclei CVE templates information."""
        state = state or SourceState(source_name=self.name)
        headers = self._get_github_headers(state)
        all_items = []

        try:
            async with self._create_http_client() as client:
                # Get list of year directories
                response = await client.get(self.api_url, headers=headers)

                # Handle 304 Not Modified
                not_modified = self._check_not_modified(response, state)
                if not_modified:
                    return not_modified

                if response.status_code == 403:
                    raise check_github_403(
                        response, url=self.api_url, source_name=self.name
                    )

                response.raise_for_status()

                # Hash check
                content_hash, unchanged = self._check_hash(response.content, state)
                if unchanged:
                    return unchanged

                data = response.json()

                # Filter year directories (2020, 2021, 2022, etc.)
                year_dirs = [
                    item
                    for item in data
                    if item.get("type") == "dir" and item.get("name", "").isdigit()
                ]

                # Focus on recent years for performance
                current_year = datetime.now(UTC).year
                recent_years = [str(y) for y in range(current_year - 3, current_year + 1)]
                year_dirs = [d for d in year_dirs if d.get("name") in recent_years]

                for year_dir in year_dirs:
                    year = year_dir.get("name")
                    try:
                        # Get template files for this year
                        year_url = f"{self.api_url}/{year}"
                        year_response = await client.get(year_url, headers=headers)

                        if year_response.status_code == 403:
                            exc = check_github_403(
                                year_response, url=year_url, source_name=self.name
                            )
                            logger.warning(f"[{self.name}] {exc.message} while fetching year {year}")
                            raise exc

                        if year_response.status_code != 200:
                            continue

                        templates = year_response.json()

                        for template in templates:
                            name = template.get("name", "")
                            if name.endswith(".yaml"):
                                # Extract CVE ID from filename (e.g., CVE-2021-44228.yaml)
                                cve_match = CVE_PATTERN.search(name.upper())
                                if cve_match:
                                    cve_id = cve_match.group(0)
                                    all_items.append(
                                        {
                                            "cve_id": cve_id,
                                            "year": year,
                                            "template_name": name,
                                            "url": template.get("html_url", ""),
                                            "download_url": template.get("download_url", ""),
                                        }
                                    )

                    except httpx.HTTPError as e:
                        logger.warning(f"[{self.name}] Error fetching year {year}: {e}")
                        continue

                logger.info(f"[{self.name}] Fetched {len(all_items)} Nuclei template signals")

                return FetchResult(
                    items=all_items,
                    new_state=self._create_success_state(response, content_hash),
                    stats={"total": len(all_items)},
                )

        except httpx.HTTPError as e:
            raise wrap_httpx_error(e, url=self.api_url, source_name=self.name) from e

    def normalize(self, items: list[dict]) -> list[dict]:
        """Normalize Nuclei template items to standard format."""
        normalized = []

        for item in items:
            try:
                cve_id = item.get("cve_id", "")
                if not cve_id.startswith("CVE-"):
                    continue

                url = item.get("url", "")
                template_name = item.get("template_name", "")

                normalized.append(
                    {
                        "cve_id": cve_id,
                        "detection_link": {
                            "url": url,
                            "source": "nuclei",
                            "title": f"Nuclei detection template: {template_name}",
                            "type": "detection",
                        },
                        # Nuclei template existence is a signal for exploitability
                        "has_nuclei_template": True,
                        "source": "nuclei_signals",
                    }
                )

            except (KeyError, TypeError, ValueError, AttributeError) as e:
                try:
                    cve_id = item.get("cve_id", "unknown") if item else "null_item"
                except (AttributeError, TypeError):
                    cve_id = "unknown"
                logger.warning(f"[{self.name}] Error normalizing {cve_id}: {type(e).__name__}: {e}")
                continue

        return normalized
