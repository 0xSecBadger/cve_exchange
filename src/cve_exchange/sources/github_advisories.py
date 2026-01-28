"""GitHub Security Advisories source adapter."""

from __future__ import annotations

import hashlib
import logging
from datetime import UTC, datetime

import httpx

from ..exceptions import AuthenticationError, check_github_403, wrap_httpx_error
from ..retry import standard_retry
from .base import BaseSource, FetchResult, SourceState

logger = logging.getLogger(__name__)


class GitHubAdvisoriesSource(BaseSource):
    """GitHub Security Advisories Database source."""

    name = "github_advisories"
    supports_conditional = True

    def __init__(self, token: str | None = None):
        self.graphql_url = "https://api.github.com/graphql"
        self.token = token
        self.timeout = 60.0

    def _get_graphql_headers(self) -> dict[str, str]:
        """Get GitHub GraphQL API headers."""
        return {
            "Authorization": f"bearer {self.token}",
            "Content-Type": "application/json",
        }

    @standard_retry()
    async def fetch(self, state: SourceState | None = None) -> FetchResult:
        """Fetch security advisories from GitHub."""
        state = state or SourceState(source_name=self.name)

        if not self.token:
            logger.warning(f"[{self.name}] GitHub token required for GraphQL API")
            return FetchResult(
                items=[],
                new_state=state,
                skipped=True,
                stats={"skipped": True, "reason": "no_token"},
            )

        headers = self._get_graphql_headers()

        # Track current time for cursor update
        end_date = datetime.now(UTC)

        # GraphQL query for security advisories
        query = """
        query($cursor: String, $updated: SecurityAdvisoryIdentifierFilter) {
            securityAdvisories(
                first: 100,
                after: $cursor,
                identifier: $updated,
                orderBy: {field: UPDATED_AT, direction: DESC}
            ) {
                pageInfo {
                    hasNextPage
                    endCursor
                }
                nodes {
                    ghsaId
                    summary
                    description
                    severity
                    publishedAt
                    updatedAt
                    withdrawnAt
                    identifiers {
                        type
                        value
                    }
                    vulnerabilities(first: 10) {
                        nodes {
                            package {
                                ecosystem
                                name
                            }
                            vulnerableVersionRange
                            firstPatchedVersion {
                                identifier
                            }
                        }
                    }
                    references {
                        url
                    }
                    cwes(first: 5) {
                        nodes {
                            cweId
                            name
                        }
                    }
                }
            }
        }
        """

        all_items = []
        cursor = None

        try:
            async with self._create_http_client() as client:
                while True:
                    variables = {
                        "cursor": cursor,
                    }

                    response = await client.post(
                        self.graphql_url,
                        headers=headers,
                        json={"query": query, "variables": variables},
                    )

                    if response.status_code == 401:
                        raise AuthenticationError(
                            "GitHub authentication failed - invalid token",
                            url=self.graphql_url,
                            source_name=self.name,
                            status_code=401,
                        )

                    if response.status_code == 403:
                        raise check_github_403(
                            response, url=self.graphql_url, source_name=self.name
                        )

                    if response.status_code != 200:
                        logger.warning(f"[{self.name}] HTTP {response.status_code}")
                        break

                    data = response.json()

                    if "errors" in data:
                        logger.warning(f"[{self.name}] GraphQL errors: {data['errors']}")
                        break

                    advisories_data = data.get("data", {}).get("securityAdvisories", {})
                    nodes = advisories_data.get("nodes", [])
                    page_info = advisories_data.get("pageInfo", {})

                    all_items.extend(nodes)

                    # Check for next page
                    if page_info.get("hasNextPage"):
                        cursor = page_info.get("endCursor")
                    else:
                        break

                    # Limit pages for performance
                    if len(all_items) >= 500:
                        break

                # Hash check
                if all_items:
                    content_str = str(sorted([a.get("ghsaId", "") for a in all_items]))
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

                logger.info(f"[{self.name}] Fetched {len(all_items)} GitHub advisories")

                new_state = SourceState(
                    source_name=self.name,
                    last_success_at=datetime.now(UTC),
                    cursor=end_date.isoformat(),
                    last_hash=content_hash,
                )

                return FetchResult(
                    items=all_items,
                    new_state=new_state,
                    stats={"total": len(all_items)},
                )

        except httpx.HTTPError as e:
            raise wrap_httpx_error(e, url=self.graphql_url, source_name=self.name) from e

    def normalize(self, items: list[dict]) -> list[dict]:
        """Normalize GitHub advisories to standard format."""
        normalized = []

        for item in items:
            try:
                # Skip withdrawn advisories
                if item.get("withdrawnAt"):
                    continue

                # Extract CVE ID from identifiers
                cve_id = None
                ghsa_id = item.get("ghsaId", "")

                for identifier in item.get("identifiers", []):
                    if identifier.get("type") == "CVE":
                        cve_id = identifier.get("value")
                        break

                if not cve_id or not cve_id.startswith("CVE-"):
                    continue

                # Extract CWEs
                cwes = []
                for cwe_node in item.get("cwes", {}).get("nodes", []):
                    cwe_id = cwe_node.get("cweId")
                    if cwe_id:
                        cwes.append(cwe_id)

                # Extract affected packages
                affected_packages = []
                for vuln in item.get("vulnerabilities", {}).get("nodes", []):
                    package = vuln.get("package", {})
                    if package:
                        affected_packages.append(
                            {
                                "ecosystem": package.get("ecosystem"),
                                "name": package.get("name"),
                                "vulnerable_range": vuln.get("vulnerableVersionRange"),
                                "patched_version": vuln.get("firstPatchedVersion", {}).get(
                                    "identifier"
                                ),
                            }
                        )

                # Extract references
                references = []
                for ref in item.get("references", []):
                    url = ref.get("url")
                    if url:
                        references.append(url)

                # Map severity
                severity = item.get("severity", "").lower()
                severity_score = None
                if severity == "critical":
                    severity_score = 9.5
                elif severity == "high":
                    severity_score = 8.0
                elif severity == "moderate" or severity == "medium":
                    severity_score = 5.5
                elif severity == "low":
                    severity_score = 3.0

                normalized.append(
                    {
                        "cve_id": cve_id,
                        "ghsa_id": ghsa_id,
                        "title": item.get("summary", ""),
                        "description": item.get("description", ""),
                        "severity": severity,
                        "severity_score": severity_score,
                        "cwes": cwes,
                        "affected_packages": affected_packages,
                        "references": references,
                        "published_at": item.get("publishedAt"),
                        "updated_at": item.get("updatedAt"),
                        "advisory_link": {
                            "url": f"https://github.com/advisories/{ghsa_id}",
                            "source": "github_advisories",
                            "title": item.get("summary", "")[:200],
                            "type": "advisory",
                        },
                        "source": "github_advisories",
                    }
                )

            except (KeyError, TypeError, ValueError, AttributeError) as e:
                try:
                    ghsa_id = item.get("ghsaId", "unknown") if item else "null_item"
                except (AttributeError, TypeError):
                    ghsa_id = "unknown"
                logger.warning(f"[{self.name}] Error normalizing {ghsa_id}: {type(e).__name__}: {e}")
                continue

        return normalized
