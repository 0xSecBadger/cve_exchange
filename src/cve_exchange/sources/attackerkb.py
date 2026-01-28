"""AttackerKB vulnerability assessments source adapter."""

from __future__ import annotations

import hashlib
import logging
from datetime import UTC, datetime
from typing import Any

import httpx

from ..exceptions import AuthenticationError, wrap_httpx_error
from ..retry import standard_retry
from .base import BaseSource, FetchResult, SourceState

logger = logging.getLogger(__name__)


class AttackerKBSource(BaseSource):
    """AttackerKB vulnerability assessment source."""

    name = "attackerkb"
    supports_conditional = True

    def __init__(self, api_key: str | None = None):
        self.api_url = "https://api.attackerkb.com/v1/topics"
        self.api_key = api_key
        self.timeout = 60.0

    @standard_retry()
    async def fetch(self, state: SourceState | None = None) -> FetchResult:
        """Fetch vulnerability assessments from AttackerKB."""
        state = state or SourceState(source_name=self.name)

        headers = {
            "Accept": "application/json",
            "User-Agent": "CVE-Exchange/1.0",
        }
        if self.api_key:
            headers["Authorization"] = f"basic {self.api_key}"
        if state.etag:
            headers["If-None-Match"] = state.etag

        all_items = []
        page = 1
        per_page = 100

        try:
            async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=True, max_redirects=3) as client:
                while True:
                    params: dict[str, Any] = {
                        "page": page,
                        "size": per_page,
                        "sort": "-created",  # Most recent first
                    }

                    response = await client.get(
                        self.api_url,
                        headers=headers,
                        params=params,
                    )

                    if response.status_code == 304:
                        logger.info(f"[{self.name}] Not modified (304)")
                        return FetchResult(
                            items=[],
                            new_state=state,
                            skipped=True,
                            stats={"skipped": True},
                        )

                    if response.status_code == 401:
                        raise AuthenticationError(
                            "Authentication required or invalid API key",
                            url=self.api_url,
                            source_name=self.name,
                            status_code=401,
                        )

                    if response.status_code == 403:
                        raise AuthenticationError(
                            "Access forbidden - check API key permissions",
                            url=self.api_url,
                            source_name=self.name,
                            status_code=403,
                        )

                    response.raise_for_status()

                    data = response.json()
                    topics = data.get("data", [])

                    if not topics:
                        break

                    all_items.extend(topics)

                    # Limit to recent entries for performance
                    if page >= 5:
                        break

                    page += 1

                # Hash check
                if all_items:
                    content_str = str(sorted([t.get("id", "") for t in all_items]))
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

                logger.info(f"[{self.name}] Fetched {len(all_items)} AttackerKB entries")

                new_state = SourceState(
                    source_name=self.name,
                    last_success_at=datetime.now(UTC),
                    last_hash=content_hash,
                )

                return FetchResult(
                    items=all_items,
                    new_state=new_state,
                    stats={"total": len(all_items)},
                )

        except httpx.HTTPError as e:
            raise wrap_httpx_error(e, url=self.api_url, source_name=self.name) from e

    def normalize(self, items: list[dict]) -> list[dict]:
        """Normalize AttackerKB items to standard format."""
        normalized = []

        for item in items:
            try:
                name = item.get("name", "")
                cve_id = None

                # Extract CVE ID from name or metadata
                if name.startswith("CVE-"):
                    cve_id = name.split()[0]
                else:
                    # Check in metadata
                    metadata = item.get("metadata", {}) or {}
                    cve_id = metadata.get("cve")

                if not cve_id or not cve_id.startswith("CVE-"):
                    continue

                # Extract assessment scores
                assessments = item.get("assessments", []) or []
                avg_attacker_value = None
                avg_exploitability = None

                if assessments:
                    attacker_values = [
                        a.get("attackerValue", 0)
                        for a in assessments
                        if a.get("attackerValue") is not None
                    ]
                    exploitabilities = [
                        a.get("exploitability", 0)
                        for a in assessments
                        if a.get("exploitability") is not None
                    ]

                    if attacker_values:
                        avg_attacker_value = sum(attacker_values) / len(attacker_values)
                    if exploitabilities:
                        avg_exploitability = sum(exploitabilities) / len(exploitabilities)

                # Determine exploit maturity from assessments
                exploit_maturity = "none"
                if avg_exploitability and avg_exploitability >= 4:
                    exploit_maturity = "exploit-public"
                elif avg_exploitability and avg_exploitability >= 2:
                    exploit_maturity = "poc-public"

                normalized.append(
                    {
                        "cve_id": cve_id,
                        "attackerkb_id": item.get("id"),
                        "attacker_value": avg_attacker_value,
                        "exploitability": avg_exploitability,
                        "assessment_count": len(assessments),
                        "exploit_maturity": exploit_maturity,
                        "attackerkb_link": {
                            "url": f"https://attackerkb.com/topics/{cve_id}",
                            "source": "attackerkb",
                            "title": name[:200] if name else None,
                            "type": "assessment",
                        },
                        "source": "attackerkb",
                    }
                )

            except (KeyError, TypeError, ValueError, AttributeError) as e:
                try:
                    cve_id = item.get("name", "unknown") if item else "null_item"
                except (AttributeError, TypeError):
                    cve_id = "unknown"
                logger.warning(f"[{self.name}] Error normalizing {cve_id}: {type(e).__name__}: {e}")
                continue

        return normalized
