"""Metasploit modules CVE source adapter."""

from __future__ import annotations

import hashlib
import logging
from datetime import UTC, datetime
from typing import Any

import httpx

from ..constants import CVE_PATTERN
from ..exceptions import check_github_403, wrap_httpx_error
from ..retry import standard_retry
from .base import BaseSource, FetchResult, SourceState

logger = logging.getLogger(__name__)


class MetasploitSource(BaseSource):
    """Metasploit Framework modules source."""

    name = "metasploit"
    supports_conditional = True

    def __init__(self, token: str | None = None):
        # Using the rapid7 metasploit-framework repository
        self.api_url = "https://api.github.com/repos/rapid7/metasploit-framework"
        self.modules_url = f"{self.api_url}/contents/modules/exploits"
        self.search_url = "https://api.github.com/search/code"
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
        """Fetch Metasploit module information."""
        state = state or SourceState(source_name=self.name)
        headers = self._get_github_headers(state)
        all_items = []

        try:
            async with self._create_http_client() as client:
                # Use GitHub search API to find CVE references in metasploit modules
                # This is more efficient than traversing the entire directory tree
                current_year = datetime.now(UTC).year
                recent_years = range(current_year - 2, current_year + 1)

                for year in recent_years:
                    try:
                        # Search for CVE references in the repository
                        search_query = (
                            f"CVE-{year} repo:rapid7/metasploit-framework path:modules/exploits"
                        )
                        params: dict[str, Any] = {
                            "q": search_query,
                            "per_page": 100,
                        }

                        response = await client.get(
                            self.search_url,
                            headers=headers,
                            params=params,
                        )

                        if response.status_code == 304:
                            continue

                        if response.status_code == 403:
                            raise check_github_403(
                                response, url=self.search_url, source_name=self.name
                            )

                        if response.status_code != 200:
                            logger.warning(f"[{self.name}] HTTP {response.status_code} for year {year}")
                            continue

                        data = response.json()
                        results = data.get("items", [])

                        for result in results:
                            path = result.get("path", "")
                            name = result.get("name", "")
                            url = result.get("html_url", "")

                            # Extract CVE IDs from the file name or path
                            cve_matches = CVE_PATTERN.findall(path.upper() + " " + name.upper())

                            for cve_id in set(cve_matches):
                                all_items.append(
                                    {
                                        "cve_id": cve_id,
                                        "module_path": path,
                                        "module_name": name,
                                        "url": url,
                                    }
                                )

                    except RateLimitError:
                        raise
                    except httpx.HTTPError as e:
                        logger.warning(f"[{self.name}] Error searching year {year}: {e}")
                        continue

                # Deduplicate by CVE ID
                seen_cves = set()
                unique_items = []
                for item in all_items:
                    cve_id = item.get("cve_id")
                    if cve_id and cve_id not in seen_cves:
                        seen_cves.add(cve_id)
                        unique_items.append(item)

                # Hash check
                if unique_items:
                    content_str = str(sorted(str(c) for c in seen_cves if c))
                    content_hash = hashlib.sha256(content_str.encode()).hexdigest()
                    if content_hash == state.last_hash:
                        logger.info(f"[{self.name}] Content unchanged (hash match)")
                        return FetchResult(
                            items=[],
                            new_state=state,
                            skipped=True,
                            stats={"skipped": True},
                        )
                else:
                    content_hash = None

                logger.info(f"[{self.name}] Fetched {len(unique_items)} Metasploit module entries")

                new_state = SourceState(
                    source_name=self.name,
                    last_success_at=datetime.now(UTC),
                    last_hash=content_hash,
                )

                return FetchResult(
                    items=unique_items,
                    new_state=new_state,
                    stats={"total": len(unique_items)},
                )

        except httpx.HTTPError as e:
            raise wrap_httpx_error(e, url=self.search_url, source_name=self.name) from e

    def normalize(self, items: list[dict]) -> list[dict]:
        """Normalize Metasploit items to standard format."""
        normalized = []

        for item in items:
            try:
                cve_id = item.get("cve_id", "")
                if not cve_id.startswith("CVE-"):
                    continue

                url = item.get("url", "")
                module_path = item.get("module_path", "")
                module_name = item.get("module_name", "")

                normalized.append(
                    {
                        "cve_id": cve_id,
                        "exploit_link": {
                            "url": url,
                            "source": "metasploit",
                            "title": f"Metasploit module: {module_name}",
                            "type": "metasploit",
                            "module_path": module_path,
                        },
                        # Metasploit modules are weaponized exploits
                        "exploit_maturity": "weaponized-module",
                        "has_metasploit": True,
                        "source": "metasploit",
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
