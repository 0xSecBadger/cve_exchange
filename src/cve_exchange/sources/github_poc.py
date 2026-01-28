"""GitHub PoC (Proof of Concept) source adapter."""

from __future__ import annotations

import logging

import httpx

from ..constants import CVE_PATTERN
from ..exceptions import check_github_403, wrap_httpx_error
from ..retry import standard_retry
from .base import BaseSource, FetchResult, SourceState

logger = logging.getLogger(__name__)


class GitHubPoCSource(BaseSource):
    """GitHub PoC repositories source (nomi-sec/PoC-in-GitHub)."""

    name = "github_poc"
    supports_conditional = True

    def __init__(self, token: str | None = None):
        # Using the nomi-sec PoC-in-GitHub repository
        self.base_url = "https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/master"
        self.index_url = f"{self.base_url}/README.md"
        self.api_url = "https://api.github.com/repos/nomi-sec/PoC-in-GitHub/contents"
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
        """Fetch PoC information from GitHub."""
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

                # Include all available years for maximum PoC coverage
                # No year filtering - fetch all years that have PoCs

                for year_dir in year_dirs:
                    year = year_dir.get("name")
                    try:
                        # Get CVE directories for this year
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

                        cve_dirs = year_response.json()

                        for cve_dir in cve_dirs:
                            name = cve_dir.get("name", "")
                            # Remove .json suffix if present (file vs directory)
                            cve_id = name.replace(".json", "") if name.endswith(".json") else name
                            if CVE_PATTERN.match(cve_id):
                                all_items.append(
                                    {
                                        "cve_id": cve_id,
                                        "year": year,
                                        "url": cve_dir.get("html_url", ""),
                                        "api_url": cve_dir.get("url", ""),
                                    }
                                )

                    except httpx.HTTPError as e:
                        logger.warning(f"[{self.name}] Error fetching year {year}: {e}")
                        continue

                logger.info(f"[{self.name}] Fetched {len(all_items)} GitHub PoC entries")

                return FetchResult(
                    items=all_items,
                    new_state=self._create_success_state(response, content_hash),
                    stats={"total": len(all_items)},
                )

        except httpx.HTTPError as e:
            raise wrap_httpx_error(e, url=self.api_url, source_name=self.name) from e

    def normalize(self, items: list[dict]) -> list[dict]:
        """Normalize GitHub PoC items to standard format."""
        normalized = []

        for item in items:
            try:
                cve_id = item.get("cve_id", "")
                if not cve_id.startswith("CVE-"):
                    continue

                url = item.get("url", "")
                if not url:
                    url = f"https://github.com/nomi-sec/PoC-in-GitHub/tree/master/{item.get('year')}/{cve_id}"

                normalized.append(
                    {
                        "cve_id": cve_id,
                        "exploit_link": {
                            "url": url,
                            "source": "github_poc",
                            "title": f"GitHub PoC for {cve_id}",
                            "type": "poc",
                        },
                        "exploit_maturity": "poc-public",
                        "source": "github_poc",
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
