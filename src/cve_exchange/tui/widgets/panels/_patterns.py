"""Panels widget module - Pattern detection"""

from __future__ import annotations

from datetime import UTC, datetime

from textual.widgets import Static

from ....schemas import (
    CVEStock,
)

# ============================================================================


class PatternAlert:
    """Represents a detected pattern in CVE data."""

    def __init__(
        self,
        pattern_type: str,
        title: str,
        description: str,
        severity: str,
        cve_ids: list[str],
        score: int = 50,
    ):
        self.pattern_type = pattern_type  # cwe_cluster, component, vendor_spike, trend, chain
        self.title = title
        self.description = description
        self.severity = severity  # high, medium, low
        self.cve_ids = cve_ids
        self.score = score

    def get_icon(self) -> str:
        """Get icon for pattern type."""
        icons = {
            "cwe_cluster": "🔗",
            "component": "📦",
            "vendor_spike": "⚠️",
            "trend": "📈",
            "chain": "⛓️",
        }
        return icons.get(self.pattern_type, "●")

    def get_severity_color(self) -> str:
        """Get color based on severity."""
        colors = {
            "high": "#e74c3c",
            "medium": "#f39c12",
            "low": "#3498db",
        }
        return colors.get(self.severity, "#95a5a6")





class PatternDetector(Static):
    """Pattern Detector Widget - Detects patterns and anomalies in CVEs.

    Detected patterns:
    1. CWE Clusters - Same CWE affecting same vendor (systemic weakness)
    2. Component Commonality - Multiple CVEs for same component
    3. Vendor Spikes - Unusual CVE volume for a vendor in 24h
    4. Attack Pattern Trends - Changes in vuln types
    5. Related CVE Chains - CVEs that can be chained
    """

    DEFAULT_CSS = """
    PatternDetector {
        height: auto;
        max-height: 10;
        padding: 0 1;
        background: #1a1a2e;
        border: tall #888;
        margin-bottom: 0;
    }
    """

    # Thresholds for pattern detection
    CWE_CLUSTER_MIN = 3  # Minimum CVEs with same CWE + vendor
    COMPONENT_CLUSTER_MIN = 2  # Minimum CVEs with same component
    VENDOR_SPIKE_THRESHOLD = 5  # CVEs in 24h to be considered a spike
    TREND_THRESHOLD = 0.25  # 25% change to be considered a trend

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._filtered_cves: list[CVEStock] = []
        self._patterns: list[PatternAlert] = []

    def update_from_filtered_cves(self, cves: list[CVEStock]) -> None:
        """Update analysis with filtered CVEs."""
        self._filtered_cves = cves
        self._detect_all_patterns()
        self.refresh()

    def _detect_all_patterns(self) -> None:
        """Detect all pattern types."""
        self._patterns = []

        if not self._filtered_cves:
            return

        # Detect each pattern type
        self._detect_cwe_clusters()
        self._detect_component_commonality()
        self._detect_vendor_spikes()
        self._detect_trends()
        self._detect_chains()

        # Sort by score (highest first)
        self._patterns.sort(key=lambda p: -p.score)

    def _detect_cwe_clusters(self) -> None:
        """Detect CWE clusters - same CWE affecting same vendor."""
        # Group by (cwe, vendor)
        clusters: dict[tuple[str, str], list[CVEStock]] = {}

        for cve in self._filtered_cves:
            cwe = cve.cwe or "Unknown"
            for vendor in cve.vendors:
                key = (cwe, vendor.lower())
                if key not in clusters:
                    clusters[key] = []
                clusters[key].append(cve)

        # Find clusters above threshold
        for (cwe, vendor), cves in clusters.items():
            if len(cves) >= self.CWE_CLUSTER_MIN and cwe != "Unknown":
                cve_ids = [c.cve_id for c in cves]
                severity = "high" if len(cves) >= 5 else "medium"
                score = min(90, 50 + len(cves) * 8)

                # Get CWE name
                cwe_name = cwe.replace("CWE-", "")

                self._patterns.append(
                    PatternAlert(
                        pattern_type="cwe_cluster",
                        title=f"CWE-{cwe_name} Cluster",
                        description=f"{len(cves)}x {vendor.title()} - Systemic weakness",
                        severity=severity,
                        cve_ids=cve_ids,
                        score=score,
                    )
                )

    def _detect_component_commonality(self) -> None:
        """Detect component commonality - multiple CVEs for same component."""
        # Extract components from products
        component_cves: dict[str, list[CVEStock]] = {}

        for cve in self._filtered_cves:
            for product in cve.products:
                prod_lower = product.lower()
                # Skip generic products
                if prod_lower in ("unknown", "n/a", "-"):
                    continue
                if prod_lower not in component_cves:
                    component_cves[prod_lower] = []
                component_cves[prod_lower].append(cve)

        # Find components above threshold
        for component, cves in component_cves.items():
            if len(cves) >= self.COMPONENT_CLUSTER_MIN:
                cve_ids = [c.cve_id for c in cves]
                severity = "high" if len(cves) >= 4 else ("medium" if len(cves) >= 3 else "low")
                score = min(85, 40 + len(cves) * 10)

                self._patterns.append(
                    PatternAlert(
                        pattern_type="component",
                        title=f"{component.title()[:20]}",
                        description=f"{len(cves)} CVEs - Same component",
                        severity=severity,
                        cve_ids=cve_ids,
                        score=score,
                    )
                )

    def _detect_vendor_spikes(self) -> None:
        """Detect vendor spikes - unusual CVE volume in 24h."""
        now = datetime.now(UTC)
        vendor_24h: dict[str, list[CVEStock]] = {}
        vendor_total: dict[str, int] = {}

        for cve in self._filtered_cves:
            for vendor in cve.vendors:
                v_lower = vendor.lower()
                vendor_total[v_lower] = vendor_total.get(v_lower, 0) + 1

                # Check if within 24h
                if cve.last_modified_at:
                    age_hours = (now - cve.last_modified_at).total_seconds() / 3600
                    if age_hours <= 24:
                        if v_lower not in vendor_24h:
                            vendor_24h[v_lower] = []
                        vendor_24h[v_lower].append(cve)

        # Find spikes
        for vendor, cves in vendor_24h.items():
            if len(cves) >= self.VENDOR_SPIKE_THRESHOLD:
                cve_ids = [c.cve_id for c in cves]
                total = vendor_total.get(vendor, len(cves))
                ratio = len(cves) / max(1, total)

                # Higher score if most CVEs are from last 24h
                severity = "high" if ratio >= 0.7 else ("medium" if ratio >= 0.4 else "low")
                score = min(95, 60 + len(cves) * 5)

                hint = "Patch Tuesday?" if vendor in ("microsoft",) else "Major disclosure"

                self._patterns.append(
                    PatternAlert(
                        pattern_type="vendor_spike",
                        title=f"{vendor.title()} Spike",
                        description=f"+{len(cves)} CVEs (24h) - {hint}",
                        severity=severity,
                        cve_ids=cve_ids,
                        score=score,
                    )
                )

    def _detect_trends(self) -> None:
        """Detect trends in vulnerability types."""
        type_counts: dict[str, int] = {}

        for cve in self._filtered_cves:
            for vtype in cve.vuln_types:
                type_counts[vtype] = type_counts.get(vtype, 0) + 1

        if not type_counts:
            return

        total = len(self._filtered_cves)

        # Find dominant types (>25% of total)
        for vtype, count in type_counts.items():
            ratio = count / total
            if ratio >= self.TREND_THRESHOLD and count >= 3:
                cve_ids = [c.cve_id for c in self._filtered_cves if vtype in c.vuln_types]
                pct = int(ratio * 100)

                severity = "high" if ratio >= 0.5 else ("medium" if ratio >= 0.35 else "low")
                score = min(80, 40 + int(ratio * 60))

                self._patterns.append(
                    PatternAlert(
                        pattern_type="trend",
                        title=f"{vtype} Trend",
                        description=f"{pct}% of filtered CVEs ({count})",
                        severity=severity,
                        cve_ids=cve_ids,
                        score=score,
                    )
                )

    def _detect_chains(self) -> None:
        """Detect potential CVE chains (info leak + priv esc, etc.)."""
        # Chain types to look for
        chain_patterns = [
            (["Info Leak", "INFO"], ["Privilege Escalation", "PRIV"], "Info→PrivEsc"),
            (["SSRF"], ["RCE"], "SSRF→RCE"),
            (["SQLi"], ["RCE", "Privilege Escalation"], "SQLi→Takeover"),
            (["Path Traversal"], ["RCE", "LFI"], "Path→Exec"),
        ]

        for type1_list, type2_list, chain_name in chain_patterns:
            cves1 = []
            cves2 = []

            for cve in self._filtered_cves:
                for vtype in cve.vuln_types:
                    if vtype in type1_list:
                        cves1.append(cve)
                        break
                for vtype in cve.vuln_types:
                    if vtype in type2_list:
                        cves2.append(cve)
                        break

            # Check if both types present for same vendor
            vendors1 = {v.lower() for c in cves1 for v in c.vendors}
            vendors2 = {v.lower() for c in cves2 for v in c.vendors}
            common_vendors = vendors1 & vendors2

            if common_vendors and len(cves1) >= 1 and len(cves2) >= 1:
                all_cve_ids = list(set([c.cve_id for c in cves1] + [c.cve_id for c in cves2]))
                vendor_str = list(common_vendors)[0].title()

                self._patterns.append(
                    PatternAlert(
                        pattern_type="chain",
                        title=f"{chain_name} Chain",
                        description=f"Potential chain in {vendor_str}",
                        severity="high",
                        cve_ids=all_cve_ids[:5],
                        score=85,
                    )
                )

    def get_patterns(self, limit: int = 5) -> list[PatternAlert]:
        """Get detected patterns."""
        return self._patterns[:limit]

    def get_pattern_count(self) -> int:
        """Get total pattern count."""
        return len(self._patterns)

    def get_high_severity_count(self) -> int:
        """Get count of high severity patterns."""
        return sum(1 for p in self._patterns if p.severity == "high")

    def render(self) -> str:
        """Render the pattern detector panel."""
        total_cves = len(self._filtered_cves)

        if total_cves == 0:
            return "[dim]No CVEs in view[/]"

        lines = ["[bold #9b59b6]═══ 🔍 PATTERNS ═══[/]", ""]

        if not self._patterns:
            lines.append("[dim]No patterns detected[/]")
            lines.append("[dim]Try broader filters[/]")
            return "\n".join(lines)

        # Show detected patterns
        for pattern in self._patterns[:4]:
            icon = pattern.get_icon()
            color = pattern.get_severity_color()
            lines.append(f"[{color}]{icon} {pattern.title}[/]")
            lines.append(f"[dim]  {pattern.description}[/]")

        # Summary
        if len(self._patterns) > 4:
            lines.append(f"[dim]+{len(self._patterns) - 4} more patterns...[/]")

        lines.append("")

        high_count = self.get_high_severity_count()
        if high_count > 0:
            lines.append(f"[red bold]⚠️ {high_count} HIGH priority[/]")
        else:
            lines.append(f"[yellow]{len(self._patterns)} pattern(s) found[/]")

        return "\n".join(lines)


# ============================================================================
# COMPETITIVE INTEL - Competitive Landscape
# ============================================================================


