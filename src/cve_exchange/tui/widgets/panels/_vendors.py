"""Panels widget module - Vendor intelligence"""

from __future__ import annotations

from textual.widgets import Static

from ....schemas import (
    CVEStock,
)


class VendorIntel:
    """Represents intelligence data for a single vendor."""

    def __init__(
        self,
        name: str,
        cve_count: int,
        critical_count: int,
        high_count: int,
        has_bounty: bool,
        bounty_range: str,
        response_speed: str,  # "fast", "medium", "slow", "unknown"
    ):
        self.name = name
        self.cve_count = cve_count
        self.critical_count = critical_count
        self.high_count = high_count
        self.has_bounty = has_bounty
        self.bounty_range = bounty_range
        self.response_speed = response_speed

    def get_speed_indicator(self) -> str:
        """Get emoji indicator for response speed."""
        if self.response_speed == "fast":
            return "⚡"
        elif self.response_speed == "medium":
            return "◆"
        elif self.response_speed == "slow":
            return "🐢"
        return "?"

    def get_bounty_indicator(self) -> str:
        """Get emoji indicator for bounty program."""
        return "💰" if self.has_bounty else "❌"





class VendorIntelligence(Static):
    """Vendor Intelligence - Dynamic analysis of vendors in current view.

    Provides actionable intelligence on vendors present in filtered CVEs:
    - CVE counts (total, critical, high)
    - Bounty program status and ranges
    - Response speed indicators
    - Severity distribution per vendor
    """

    DEFAULT_CSS = """
    VendorIntelligence {
        height: auto;
        max-height: 25;
        padding: 1;
        background: #1a1a2e;
        border: round $primary;
        margin-bottom: 1;
    }
    """

    # Comprehensive bounty program database
    BOUNTY_PROGRAMS = {
        # Tier 1 - Major tech giants
        "microsoft": {"active": True, "range": "$500-$100K", "response": "fast"},
        "google": {"active": True, "range": "$500-$31K", "response": "fast"},
        "apple": {"active": True, "range": "$5K-$1M", "response": "medium"},
        "meta": {"active": True, "range": "$500-$50K", "response": "fast"},
        "facebook": {"active": True, "range": "$500-$50K", "response": "fast"},
        "amazon": {"active": True, "range": "$100-$25K", "response": "medium"},
        "aws": {"active": True, "range": "$100-$25K", "response": "medium"},
        # Tier 2 - Enterprise giants
        "cisco": {"active": True, "range": "$100-$25K", "response": "slow"},
        "oracle": {"active": True, "range": "$100-$20K", "response": "slow"},
        "intel": {"active": True, "range": "$500-$100K", "response": "medium"},
        "adobe": {"active": True, "range": "$500-$10K", "response": "medium"},
        "salesforce": {"active": True, "range": "$250-$15K", "response": "fast"},
        "vmware": {"active": True, "range": "$500-$20K", "response": "medium"},
        "sap": {"active": True, "range": "$500-$50K", "response": "slow"},
        "ibm": {"active": True, "range": "$200-$10K", "response": "slow"},
        # Tier 3 - Developer platforms
        "github": {"active": True, "range": "$200-$30K", "response": "fast"},
        "gitlab": {"active": True, "range": "$100-$20K", "response": "fast"},
        "atlassian": {"active": True, "range": "$250-$25K", "response": "medium"},
        "cloudflare": {"active": True, "range": "$200-$15K", "response": "fast"},
        "hashicorp": {"active": True, "range": "$100-$10K", "response": "medium"},
        # Tier 4 - SaaS / Apps
        "paypal": {"active": True, "range": "$50-$15K", "response": "medium"},
        "uber": {"active": True, "range": "$500-$10K", "response": "fast"},
        "slack": {"active": True, "range": "$100-$5K", "response": "fast"},
        "zoom": {"active": True, "range": "$250-$10K", "response": "medium"},
        "dropbox": {"active": True, "range": "$216-$32K", "response": "medium"},
        "airbnb": {"active": True, "range": "$100-$15K", "response": "medium"},
        "spotify": {"active": True, "range": "$100-$10K", "response": "medium"},
        "shopify": {"active": True, "range": "$500-$50K", "response": "fast"},
        "twitter": {"active": True, "range": "$140-$15K", "response": "slow"},
        "x": {"active": True, "range": "$140-$15K", "response": "slow"},
        "linkedin": {"active": True, "range": "$100-$15K", "response": "medium"},
        "snapchat": {"active": True, "range": "$250-$10K", "response": "medium"},
        # Security / Infrastructure
        "palo alto": {"active": True, "range": "$500-$10K", "response": "medium"},
        "fortinet": {"active": True, "range": "$100-$10K", "response": "slow"},
        "crowdstrike": {"active": True, "range": "$500-$25K", "response": "fast"},
        "okta": {"active": True, "range": "$50-$10K", "response": "medium"},
        # Open Source (limited/no bounty typically)
        "apache": {"active": False, "range": "N/A", "response": "slow"},
        "linux": {"active": False, "range": "N/A", "response": "medium"},
        "openssl": {"active": False, "range": "N/A", "response": "medium"},
        "nginx": {"active": False, "range": "N/A", "response": "medium"},
        "wordpress": {"active": True, "range": "$50-$10K", "response": "medium"},
        "php": {"active": False, "range": "N/A", "response": "slow"},
        "python": {"active": False, "range": "N/A", "response": "medium"},
        "redis": {"active": False, "range": "N/A", "response": "medium"},
    }

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._filtered_cves: list[CVEStock] = []
        self._vendor_intel: list[VendorIntel] = []

    def update_from_filtered_cves(self, cves: list[CVEStock]) -> None:
        """Recalculate vendor intelligence from filtered CVEs."""
        self._filtered_cves = cves
        self._vendor_intel = self._analyze_vendors(cves)
        self.refresh()

    def _normalize_vendor(self, vendor: str) -> str:
        """Normalize vendor name for lookup."""
        if not vendor:
            return ""
        return vendor.lower().strip()

    def _check_bounty(self, vendor: str) -> bool:
        """Check if vendor has bounty program."""
        normalized = self._normalize_vendor(vendor)
        if normalized in self.BOUNTY_PROGRAMS:
            return bool(self.BOUNTY_PROGRAMS[normalized]["active"])
        # Try partial match for compound names
        for known_vendor in self.BOUNTY_PROGRAMS:
            if known_vendor in normalized or normalized in known_vendor:
                return bool(self.BOUNTY_PROGRAMS[known_vendor]["active"])
        return False

    def _get_bounty_range(self, vendor: str) -> str:
        """Get bounty range for vendor."""
        normalized = self._normalize_vendor(vendor)
        if normalized in self.BOUNTY_PROGRAMS:
            return str(self.BOUNTY_PROGRAMS[normalized]["range"])
        # Try partial match
        for known_vendor in self.BOUNTY_PROGRAMS:
            if known_vendor in normalized or normalized in known_vendor:
                return str(self.BOUNTY_PROGRAMS[known_vendor]["range"])
        return "Unknown"

    def _get_response_speed(self, vendor: str) -> str:
        """Get response speed for vendor."""
        normalized = self._normalize_vendor(vendor)
        if normalized in self.BOUNTY_PROGRAMS:
            return str(self.BOUNTY_PROGRAMS[normalized]["response"])
        # Try partial match
        for known_vendor in self.BOUNTY_PROGRAMS:
            if known_vendor in normalized or normalized in known_vendor:
                return str(self.BOUNTY_PROGRAMS[known_vendor]["response"])
        return "unknown"

    def _analyze_vendors(self, cves: list[CVEStock]) -> list[VendorIntel]:
        """Analyze vendors from CVEs and return intelligence."""
        from collections import defaultdict

        vendor_cves: dict[str, list[CVEStock]] = defaultdict(list)

        for cve in cves:
            vendors = cve.vendors if cve.vendors else []
            if not vendors:
                vendor_cves["Unknown"].append(cve)
            else:
                for vendor in vendors:
                    vendor_cves[vendor].append(cve)

        intel_list = []
        for vendor, vendor_cvelist in vendor_cves.items():
            critical_count = sum(1 for c in vendor_cvelist if c.hot_score >= 70)
            high_count = sum(1 for c in vendor_cvelist if 50 <= c.hot_score < 70)

            intel = VendorIntel(
                name=vendor,
                cve_count=len(vendor_cvelist),
                critical_count=critical_count,
                high_count=high_count,
                has_bounty=self._check_bounty(vendor),
                bounty_range=self._get_bounty_range(vendor),
                response_speed=self._get_response_speed(vendor),
            )
            intel_list.append(intel)

        # Sort by CVE count, prioritize those with bounty programs
        return sorted(
            intel_list,
            key=lambda x: (x.has_bounty, x.cve_count, x.critical_count),
            reverse=True,
        )

    def get_top_vendors(self, limit: int = 5) -> list[VendorIntel]:
        """Get top vendors by CVE count."""
        return self._vendor_intel[:limit]

    def get_bounty_vendors(self) -> list[VendorIntel]:
        """Get only vendors with bounty programs."""
        return [v for v in self._vendor_intel if v.has_bounty]

    def get_vendor_by_name(self, name: str) -> VendorIntel | None:
        """Get vendor intel by name."""
        normalized = self._normalize_vendor(name)
        for vendor in self._vendor_intel:
            if self._normalize_vendor(vendor.name) == normalized:
                return vendor
        return None

    def render(self) -> str:
        """Render the vendor intelligence panel."""
        total_cves = len(self._filtered_cves)

        if not self._vendor_intel:
            if total_cves == 0:
                return "[dim]No CVEs in view[/]"
            return "[dim]No vendor data available[/]"

        lines = [f"[bold #3498db]═══ 🏢 VENDOR INTEL ({total_cves} CVEs) ═══[/]", ""]

        # Show top 5 vendors
        for intel in self._vendor_intel[:5]:
            # Bounty indicator
            bounty_badge = intel.get_bounty_indicator()
            speed_badge = intel.get_speed_indicator()

            # Vendor name (truncated if needed)
            name_display = intel.name[:15] if len(intel.name) > 15 else intel.name

            # Color based on bounty status
            if intel.has_bounty:
                name_color = "#2ecc71"  # Green for bounty
            else:
                name_color = "#95a5a6"  # Gray for no bounty

            lines.append(f"[bold {name_color}]{name_display}[/] ({intel.cve_count}) {bounty_badge}")

            # Critical and high counts
            crit_str = f"[red]Crit:{intel.critical_count}[/]" if intel.critical_count > 0 else ""
            high_str = f"[yellow]High:{intel.high_count}[/]" if intel.high_count > 0 else ""
            counts = " ".join(filter(None, [crit_str, high_str]))
            if counts:
                lines.append(f"  ├─ {counts}")

            # Bounty range if available
            if intel.has_bounty:
                lines.append(f"  ├─ Bounty: {intel.bounty_range}")
                lines.append(f"  └─ Response: {speed_badge} {intel.response_speed.capitalize()}")
            else:
                lines.append("  └─ [dim]No bounty program[/]")

            lines.append("")

        # Summary stats
        bounty_count = len(self.get_bounty_vendors())
        total_vendors = len(self._vendor_intel)
        lines.append(f"[dim]{bounty_count}/{total_vendors} vendors have bounty 💰[/]")

        return "\n".join(lines)


