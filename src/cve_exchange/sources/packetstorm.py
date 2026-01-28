"""Packet Storm RSS source adapter.

NOTE: PacketStorm moved to packetstorm.news and removed public RSS feeds.
They now require TOS acceptance before accessing feeds. This source may not work
reliably without authentication or browser-based access.
"""

from __future__ import annotations

import hashlib
import logging
from datetime import UTC, datetime

import feedparser
import httpx

from ..constants import CVE_PATTERN
from ..exceptions import wrap_httpx_error
from ..retry import standard_retry
from .base import BaseSource, FetchResult, SourceState

logger = logging.getLogger(__name__)


class PacketStormSource(BaseSource):
    """Packet Storm security RSS feed source."""

    name = "packetstorm"
    supports_conditional = True

    def __init__(self):
        # PacketStorm RSS feeds - they moved to packetstorm.news domain
        # Old URLs redirect: packetstormsecurity.com -> packetstorm.news
        self.urls = [
            "https://packetstorm.news/files/tags/exploit/rss",
            "https://packetstormsecurity.com/files/tags/exploit/rss",  # Fallback (redirects)
        ]
        self.url = self.urls[0]
        self.timeout = 60.0

    @standard_retry()
    async def fetch(self, state: SourceState | None = None) -> FetchResult:
        """Fetch exploits from Packet Storm RSS."""
        state = state or SourceState(source_name=self.name)

        headers = {
            "User-Agent": "CVE-Exchange/1.0 (Security Intelligence Aggregator)",
            "Accept": "application/rss+xml, application/xml, text/xml, */*",
        }
        if state.etag:
            headers["If-None-Match"] = state.etag
        if state.last_modified:
            headers["If-Modified-Since"] = state.last_modified

        try:
            async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=True, max_redirects=3) as client:
                # Try each URL until one works
                response = None
                working_url = None

                for url in self.urls:
                    try:
                        response = await client.get(url, headers=headers)

                        if response.status_code == 304:
                            logger.info(f"[{self.name}] Not modified (304)")
                            return FetchResult(
                                items=[],
                                new_state=state,
                                skipped=True,
                                stats={"skipped": True},
                            )

                        # Check if we got valid RSS/XML content
                        content_type = response.headers.get("content-type", "")
                        content = response.text[:500]

                        if response.status_code == 200 and (
                            "xml" in content_type.lower()
                            or content.strip().startswith("<?xml")
                            or "<rss" in content
                            or "<feed" in content
                        ):
                            working_url = url
                            break
                        else:
                            logger.debug(f"[{self.name}] URL {url} returned non-RSS content")

                    except httpx.HTTPError as e:
                        logger.debug(f"[{self.name}] URL {url} failed: {e}")
                        continue

                if not response or not working_url:
                    logger.warning(f"[{self.name}] No working RSS URL found, source may be unavailable")
                    return FetchResult(
                        items=[],
                        new_state=state,
                        skipped=True,
                        stats={"skipped": True, "reason": "no_working_url"},
                    )

                response.raise_for_status()

                # Hash check
                content_hash = hashlib.sha256(response.content).hexdigest()
                if content_hash == state.last_hash:
                    logger.info(f"[{self.name}] Content unchanged (hash match)")
                    return FetchResult(
                        items=[],
                        new_state=state,
                        skipped=True,
                        stats={"skipped": True},
                    )

                # Parse RSS
                feed = feedparser.parse(response.content)
                items = feed.entries

                logger.info(
                    f"[{self.name}] Fetched {len(items)} Packet Storm entries from {working_url}"
                )

                new_state = SourceState(
                    source_name=self.name,
                    last_success_at=datetime.now(UTC),
                    etag=response.headers.get("ETag"),
                    last_modified=response.headers.get("Last-Modified"),
                    last_hash=content_hash,
                )

                return FetchResult(
                    items=items,
                    new_state=new_state,
                    stats={"total": len(items)},
                )

        except httpx.HTTPError as e:
            raise wrap_httpx_error(e, url=self.url, source_name=self.name) from e

    def normalize(self, items: list[dict]) -> list[dict]:
        """Normalize Packet Storm items to standard format."""
        normalized = []

        for item in items:
            try:
                title = item.get("title", "")
                description = item.get("description", "") or item.get("summary", "")
                link = item.get("link", "")

                # Extract CVE IDs from title and description
                text = f"{title} {description}"
                cve_matches = CVE_PATTERN.findall(text)

                if not cve_matches:
                    continue

                for cve_id in set(cve_matches):
                    normalized.append(
                        {
                            "cve_id": cve_id,
                            "exploit_link": {
                                "url": link,
                                "source": "packetstorm",
                                "title": title[:200] if title else None,
                                "type": "exploit",
                            },
                            "exploit_maturity": "exploit-public",
                            "source": "packetstorm",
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
