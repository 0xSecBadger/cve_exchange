"""Vendor security feeds source adapter."""

from __future__ import annotations

import hashlib
import logging
from datetime import UTC, datetime

import feedparser
import httpx

from ..constants import CVE_PATTERN
from ..exceptions import wrap_httpx_error
from ..retry import light_retry
from .base import BaseSource, FetchResult, SourceState

logger = logging.getLogger(__name__)

# Default vendor feeds (can be extended via config)
DEFAULT_VENDOR_FEEDS = [
    {
        "name": "Microsoft Security",
        "url": "https://api.msrc.microsoft.com/update-guide/rss",
        "type": "rss",
        "vendor": "microsoft",
    },
    {
        "name": "Cisco Security",
        "url": "https://tools.cisco.com/security/center/psirtrss20/AlertRSS.xml",
        "type": "rss",
        "vendor": "cisco",
    },
    {
        "name": "Apache Security",
        "url": "https://www.apache.org/feeds/security.atom",
        "type": "atom",
        "vendor": "apache",
    },
    {
        "name": "VMware Security",
        "url": "https://www.vmware.com/security/advisories.xml",
        "type": "rss",
        "vendor": "vmware",
    },
    {
        "name": "Oracle Security",
        "url": "https://www.oracle.com/security-alerts/cpujan2024.rss",
        "type": "rss",
        "vendor": "oracle",
    },
    {
        "name": "Red Hat Security",
        "url": "https://access.redhat.com/security/data/csaf/provider-metadata.json",
        "type": "json",
        "vendor": "redhat",
    },
    {
        "name": "Ubuntu Security",
        "url": "https://ubuntu.com/security/notices/rss.xml",
        "type": "rss",
        "vendor": "canonical",
    },
    {
        "name": "Fortinet PSIRT",
        "url": "https://www.fortiguard.com/rss/ir.xml",
        "type": "rss",
        "vendor": "fortinet",
    },
    {
        "name": "Palo Alto Security",
        "url": "https://security.paloaltonetworks.com/rss.xml",
        "type": "rss",
        "vendor": "paloaltonetworks",
    },
]


class VendorFeedsSource(BaseSource):
    """Aggregated vendor security feeds source."""

    name = "vendor_feeds"
    supports_conditional = True

    def __init__(self, feeds: list[dict] | None = None):
        # Use default feeds only if feeds is None, not if it's an empty list
        self.feeds = DEFAULT_VENDOR_FEEDS if feeds is None else feeds
        self.timeout = 30.0

    @light_retry()
    async def _fetch_feed(
        self,
        client: httpx.AsyncClient,
        feed: dict,
        state: SourceState,
    ) -> tuple[str, list[dict], dict | None]:
        """Fetch a single vendor feed."""
        feed_name = feed.get("name", "unknown")
        feed_url = feed.get("url", "")
        feed_type = feed.get("type", "rss")
        vendor = feed.get("vendor", "unknown")

        try:
            headers: dict[str, str] = {
                "User-Agent": "CVE-Exchange/1.0",
            }
            # Note: could extend to per-feed etags in the future

            response = await client.get(feed_url, headers=headers, timeout=self.timeout)

            if response.status_code == 304:
                return feed_name, [], None

            if response.status_code != 200:
                logger.warning(f"[{self.name}] {feed_name} HTTP {response.status_code}")
                return feed_name, [], None

            items = []

            if feed_type in ["rss", "atom"]:
                feed_data = feedparser.parse(response.content)
                for entry in feed_data.entries:
                    items.append(
                        {
                            "title": entry.get("title", ""),
                            "description": entry.get("description", "") or entry.get("summary", ""),
                            "link": entry.get("link", ""),
                            "published": entry.get("published", ""),
                            "vendor": vendor,
                            "feed_name": feed_name,
                        }
                    )
            elif feed_type == "json":
                data = response.json()
                # Handle different JSON structures
                if isinstance(data, list):
                    items = [{"data": d, "vendor": vendor, "feed_name": feed_name} for d in data]
                elif isinstance(data, dict):
                    advisories = data.get("advisories", []) or data.get("items", []) or []
                    items = [
                        {"data": d, "vendor": vendor, "feed_name": feed_name} for d in advisories
                    ]

            return feed_name, items, {"etag": response.headers.get("ETag")}

        except httpx.HTTPError as e:
            logger.warning(f"[{self.name}] Error fetching {feed_name}: {e}")
            return feed_name, [], None

    async def fetch(self, state: SourceState | None = None) -> FetchResult:
        """Fetch from all configured vendor feeds."""
        state = state or SourceState(source_name=self.name)

        all_items = []
        feed_stats = {}

        try:
            async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=True, max_redirects=3) as client:
                for feed in self.feeds:
                    feed_name, items, meta = await self._fetch_feed(client, feed, state)
                    all_items.extend(items)
                    feed_stats[feed_name] = len(items)

        except httpx.HTTPError as e:
            raise wrap_httpx_error(e, source_name=self.name) from e

        # Hash check
        if all_items:
            content_str = str(len(all_items)) + str(
                sorted([i.get("link", "") for i in all_items[:100]])
            )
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

        logger.info(f"[{self.name}] Fetched {len(all_items)} vendor feed entries")

        new_state = SourceState(
            source_name=self.name,
            last_success_at=datetime.now(UTC),
            last_hash=content_hash,
        )

        return FetchResult(
            items=all_items,
            new_state=new_state,
            stats={"total": len(all_items), "per_feed": feed_stats},
        )

    def normalize(self, items: list[dict]) -> list[dict]:
        """Normalize vendor feed items to standard format."""
        normalized = []

        for item in items:
            try:
                title = item.get("title", "")
                description = item.get("description", "")
                link = item.get("link", "")
                vendor = item.get("vendor", "unknown")
                feed_name = item.get("feed_name", "")

                # Handle JSON data format
                data = item.get("data")
                if data and isinstance(data, dict):
                    title = data.get("title", "") or title
                    description = data.get("description", "") or description
                    link = data.get("url", "") or data.get("link", "") or link

                # Extract CVE IDs from title and description
                text = f"{title} {description}"
                cve_matches = CVE_PATTERN.findall(text)

                if not cve_matches:
                    continue

                for cve_id in set(cve_matches):
                    normalized.append(
                        {
                            "cve_id": cve_id,
                            "vendor": vendor,
                            "advisory_link": {
                                "url": link,
                                "source": f"vendor_{vendor}",
                                "title": title[:200] if title else None,
                                "type": "vendor_advisory",
                                "vendor": vendor,
                                "feed": feed_name,
                            },
                            "source": "vendor_feeds",
                        }
                    )

            except (KeyError, TypeError, ValueError, AttributeError) as e:
                try:
                    title = item.get("title", "unknown") if item else "null_item"
                except (AttributeError, TypeError):
                    title = "unknown"
                logger.warning(f"[{self.name}] Error normalizing '{title}': {type(e).__name__}: {e}")
                continue

        return normalized
