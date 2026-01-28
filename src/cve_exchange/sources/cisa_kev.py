"""CISA KEV (Known Exploited Vulnerabilities) source adapter."""

from __future__ import annotations

import logging
from datetime import datetime

import httpx

from ..exceptions import wrap_httpx_error
from ..retry import standard_retry
from .base import BaseSource, FetchResult, SourceState

logger = logging.getLogger(__name__)


class CISAKEVSource(BaseSource):
    """CISA Known Exploited Vulnerabilities catalog."""

    name = "cisa_kev"
    supports_conditional = True

    def __init__(self):
        self.url = (
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
        )
        self.timeout = 30.0

    @standard_retry()
    async def fetch(self, state: SourceState | None = None) -> FetchResult:
        """Fetch KEV catalog from CISA."""
        state = state or SourceState(source_name=self.name)
        headers = self._get_http_headers(state, accept="application/json")

        try:
            async with self._create_http_client() as client:
                response = await client.get(self.url, headers=headers)

                # Handle 304 Not Modified
                not_modified = self._check_not_modified(response, state)
                if not_modified:
                    return not_modified

                response.raise_for_status()

                # Hash check for content changes
                content_hash, unchanged = self._check_hash(response.content, state)
                if unchanged:
                    return unchanged

                data = response.json()
                vulnerabilities = data.get("vulnerabilities", [])
                logger.info(f"[{self.name}] Fetched {len(vulnerabilities)} KEV entries")

                return FetchResult(
                    items=vulnerabilities,
                    new_state=self._create_success_state(response, content_hash),
                    stats={"total": len(vulnerabilities)},
                )

        except httpx.HTTPError as e:
            raise wrap_httpx_error(e, url=self.url, source_name=self.name)

    def normalize(self, items: list[dict]) -> list[dict]:
        """Normalize KEV items to standard format."""
        normalized = []

        for item in items:
            try:
                cve_id = item.get("cveID", "")
                if not cve_id.startswith("CVE-"):
                    continue

                # Parse date
                date_added = item.get("dateAdded")
                if date_added:
                    date_added = datetime.strptime(date_added, "%Y-%m-%d")

                normalized.append(
                    {
                        "cve_id": cve_id,
                        "kev": True,
                        "kev_date_added": date_added,
                        "vendor": item.get("vendorProject"),
                        "product": item.get("product"),
                        "vulnerability_name": item.get("vulnerabilityName"),
                        "short_description": item.get("shortDescription"),
                        "required_action": item.get("requiredAction"),
                        "due_date": item.get("dueDate"),
                        "known_ransomware": item.get("knownRansomwareCampaignUse", "Unknown")
                        == "Known",
                        "notes": item.get("notes"),
                        "source": "cisa_kev",
                    }
                )

            except (KeyError, TypeError, ValueError) as e:
                cve_id = item.get("cveID", "unknown")
                logger.warning(f"[{self.name}] Error normalizing {cve_id}: {type(e).__name__}: {e}")
                continue

        return normalized
