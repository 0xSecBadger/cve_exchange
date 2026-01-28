"""Panels widget module - Opportunity detection"""

from __future__ import annotations

from datetime import UTC, datetime

from textual.widgets import Static

from ....constants import BOUNTY_VENDORS
from ....schemas import (
    CVEStock,
)

# =============================================================================


class Opportunity:
    """Represents a detected opportunity with scoring."""

    def __init__(
        self,
        cve_id: str,
        opp_type: str,
        score: int,
        description: str,
        details: str,
        urgency: str = "normal",
    ):
        self.cve_id = cve_id
        self.opp_type = opp_type  # "golden", "race", "preauth_rce", "kev_fresh", "epss_spike"
        self.score = score  # 0-100
        self.description = description
        self.details = details
        self.urgency = urgency  # "critical", "high", "normal"

    @property
    def fire_rating(self) -> str:
        """Return fire emoji rating based on score."""
        if self.score >= 90:
            return "🔥🔥🔥"
        elif self.score >= 70:
            return "🔥🔥"
        elif self.score >= 50:
            return "🔥"
        return "●"





class OpportunityDetector(Static):
    """Opportunity Detector - Identifies time-sensitive high-value opportunities.

    Detects 5 types of opportunities:
    1. Golden Window: Exploit public + patch recent + bounty vendor
    2. Race Condition: Exploit just dropped (<48h), patch exists
    3. Pre-auth Network RCE: is_rce + no auth + network vector
    4. KEV Fresh: Added to KEV recently (<7 days)
    5. EPSS Spike: High probability of exploitation (>0.5)
    """

    DEFAULT_CSS = """
    OpportunityDetector {
        height: auto;
        max-height: 22;
        padding: 1;
        background: #0d1117;
        border: round #ff6b6b;
        margin-bottom: 1;
    }
    """

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._filtered_cves: list[CVEStock] = []
        self._opportunities: list[Opportunity] = []
        self._last_count: int = 0

    def update_from_filtered_cves(self, cves: list[CVEStock]) -> None:
        """Update opportunities with currently filtered CVEs."""
        self._filtered_cves = cves
        self._last_count = len(cves)
        self._opportunities = self._detect_opportunities()
        self.refresh()

    def _detect_opportunities(self) -> list[Opportunity]:
        """Detect all opportunity types from filtered CVEs."""
        opportunities = []
        now = datetime.now(UTC)

        for cve in self._filtered_cves:
            opp = self._evaluate_cve(cve, now)
            if opp:
                opportunities.append(opp)

        # Sort by score descending, take top 5
        return sorted(opportunities, key=lambda x: x.score, reverse=True)[:5]

    def _evaluate_cve(self, cve: CVEStock, now: datetime) -> Opportunity | None:
        """Evaluate a CVE for opportunity potential.

        Returns the highest-value opportunity type or None.
        """
        opportunities = []

        # Calculate time since last modification
        days_since_modified = 999
        if cve.last_modified_at:
            try:
                modified_dt = cve.last_modified_at
                if modified_dt.tzinfo is None:
                    modified_dt = modified_dt.replace(tzinfo=UTC)
                days_since_modified = (now - modified_dt).days
            except (AttributeError, TypeError):
                pass

        # Check vendor for bounty program
        # Use vendors list (first vendor) or empty string
        vendors_list = cve.vendors if cve.vendors else []
        vendor = vendors_list[0].lower() if vendors_list else ""
        has_bounty = any(bv in vendor for bv in BOUNTY_VENDORS)

        # Type 1: Golden Window
        # Exploit public + recent patch + bounty vendor
        if cve.exploit_maturity in ("poc-public", "exploit-public", "weaponized-module"):
            if days_since_modified <= 7 and has_bounty:
                score = 95 - (days_since_modified * 2)  # Decays over time
                opportunities.append(
                    Opportunity(
                        cve_id=cve.cve_id,
                        opp_type="golden",
                        score=min(95, max(70, score)),
                        description="Golden Window",
                        details=f"Exploit + {7 - days_since_modified}d window",
                        urgency="critical",
                    )
                )

        # Type 2: Race Condition
        # Exploit just dropped (<48h), patch exists but recent
        if cve.exploit_maturity in ("poc-public", "exploit-public"):
            if days_since_modified <= 2:  # Within 48h
                score = 85 - (days_since_modified * 10)
                opportunities.append(
                    Opportunity(
                        cve_id=cve.cve_id,
                        opp_type="race",
                        score=min(85, max(60, score)),
                        description="Race Condition",
                        details=f"Exploit {days_since_modified}d ago",
                        urgency="high",
                    )
                )

        # Type 3: Pre-auth Network RCE
        # is_rce + no auth + network vector - ALWAYS high value
        is_rce = cve.is_rce or (cve.vuln_types and "RCE" in cve.vuln_types)
        av = (cve.attack_vector or "").lower()
        auth = cve.requires_auth or "unknown"

        if is_rce and av == "network" and auth in ("false", "unknown"):
            base_score = 90
            # Boost for exploit availability
            if cve.exploit_maturity in ("weaponized-module",):
                base_score = 98
            elif cve.exploit_maturity in ("exploit-public",):
                base_score = 95
            elif cve.exploit_maturity in ("poc-public",):
                base_score = 92
            opportunities.append(
                Opportunity(
                    cve_id=cve.cve_id,
                    opp_type="preauth_rce",
                    score=base_score,
                    description="Pre-auth RCE",
                    details="Network + NoAuth"
                    + (" + " + cve.exploit_maturity if cve.exploit_maturity != "none" else ""),
                    urgency="critical",
                )
            )

        # Type 4: KEV Fresh
        # Added to KEV recently - government urgency
        if cve.kev:
            # KEV is always important
            score = 80
            if days_since_modified <= 7:
                score = 85
            if days_since_modified <= 3:
                score = 88
            opportunities.append(
                Opportunity(
                    cve_id=cve.cve_id,
                    opp_type="kev_fresh",
                    score=score,
                    description="KEV Listed",
                    details=f"Gov mandate{f' ({days_since_modified}d)' if days_since_modified <= 14 else ''}",
                    urgency="high" if days_since_modified <= 7 else "normal",
                )
            )

        # Type 5: EPSS Spike
        # High exploitation probability
        if cve.epss and cve.epss >= 0.5:
            score = int(50 + (cve.epss * 40))  # 50-90 range
            opportunities.append(
                Opportunity(
                    cve_id=cve.cve_id,
                    opp_type="epss_spike",
                    score=min(90, score),
                    description="High EPSS",
                    details=f"{cve.epss * 100:.0f}% exploit prob",
                    urgency="high" if cve.epss >= 0.7 else "normal",
                )
            )

        # Return the best opportunity for this CVE
        if opportunities:
            return max(opportunities, key=lambda x: x.score)
        return None

    def get_opportunities(self) -> list[Opportunity]:
        """Get detected opportunities for external use."""
        return self._opportunities.copy()

    def get_opportunity_count(self) -> int:
        """Get total opportunity count."""
        return len(self._opportunities)

    def get_best_opportunity(self) -> Opportunity | None:
        """Get the highest-scored opportunity."""
        return self._opportunities[0] if self._opportunities else None

    def render(self) -> str:
        """Render the opportunity detector panel."""
        if not self._opportunities:
            if len(self._filtered_cves) == 0:
                return "[dim]No CVEs in view[/]"
            return "[dim]No high-value opportunities detected[/]"

        lines = ["[bold #ff6b6b]═══ 🎯 OPPORTUNITIES ═══[/]\n"]

        for opp in self._opportunities[:5]:
            # Fire rating
            fire = opp.fire_rating

            # Color based on urgency
            if opp.urgency == "critical":
                color = "#ff6b6b"
            elif opp.urgency == "high":
                color = "#ffa502"
            else:
                color = "#4ecdc4"

            # CVE ID shortened
            cve_short = opp.cve_id.replace("CVE-", "")

            lines.append(f"[bold {color}]{fire} {cve_short}[/]")
            lines.append(f"  [italic]{opp.description}[/]")
            lines.append(f"  [dim]{opp.details}[/]")
            lines.append("")

        # Show count if more opportunities exist
        total_high_value = len(
            [c for c in self._filtered_cves if c.hot_score and c.hot_score >= 50]
        )
        if total_high_value > 5:
            lines.append(f"[dim]+{total_high_value - 5} more opportunities[/]")

        return "\n".join(lines)


# =============================================================================
# SMART PRIORITIZER WIDGET
# Answers: "If I have 1 hour, which 5 CVEs should I investigate?"
# Multi-factor scoring: Exploitability, Value, Timing, Effort
# =============================================================================


