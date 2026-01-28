"""Panels widget module - Smart prioritization"""

from __future__ import annotations

from datetime import UTC, datetime

from textual.widgets import Static

from ....schemas import (
    CVEStock,
)

# =============================================================================


class PriorityResult:
    """Represents a prioritized CVE with multi-factor scoring breakdown."""

    def __init__(
        self,
        cve_id: str,
        total_score: float,
        exploitability: float,
        value: float,
        timing: float,
        effort: float,
        recommendation: str,
        vendor: str = "",
        bounty_estimate: str = "",
    ):
        self.cve_id = cve_id
        self.total_score = total_score  # 0-100
        self.exploitability = exploitability  # 0-100
        self.value = value  # 0-100
        self.timing = timing  # 0-100
        self.effort = effort  # 0-100 (higher = easier)
        self.recommendation = recommendation
        self.vendor = vendor
        self.bounty_estimate = bounty_estimate

    def get_grade(self) -> str:
        """Return letter grade for total score."""
        if self.total_score >= 90:
            return "A+"
        elif self.total_score >= 80:
            return "A"
        elif self.total_score >= 70:
            return "B"
        elif self.total_score >= 60:
            return "C"
        return "D"





class SmartPrioritizer(Static):
    """Smart Prioritizer - Decision intelligence for bug bounty hunters.

    Answers: "If I have 1 hour, which 5 CVEs should I investigate?"

    Multi-factor scoring:
    - Exploitability (40%): Can I realistically exploit this?
    - Value (25%): What's the potential payoff?
    - Timing (20%): Am I racing against time?
    - Effort (15%): How much work to demonstrate?
    """

    DEFAULT_CSS = """
    SmartPrioritizer {
        height: auto;
        max-height: 30;
        padding: 1;
        background: #0d1117;
        border: round #9b59b6;
        margin-bottom: 1;
    }
    """

    # Bounty estimates by vendor tier
    BOUNTY_TIERS = {
        "tier1": {
            "vendors": {"microsoft", "google", "apple", "meta", "amazon"},
            "range": "$5K-$100K",
            "base": 100,
        },
        "tier2": {
            "vendors": {"cisco", "oracle", "intel", "adobe", "salesforce", "vmware"},
            "range": "$2K-$30K",
            "base": 75,
        },
        "tier3": {
            "vendors": {"github", "gitlab", "atlassian", "cloudflare", "paypal", "uber"},
            "range": "$1K-$15K",
            "base": 60,
        },
        "tier4": {
            "vendors": {"slack", "zoom", "dropbox", "airbnb", "spotify", "shopify"},
            "range": "$500-$10K",
            "base": 45,
        },
    }

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._filtered_cves: list[CVEStock] = []
        self._priorities: list[PriorityResult] = []
        self._show_breakdown = False

    def update_from_filtered_cves(self, cves: list[CVEStock]) -> None:
        """Update priorities from currently filtered CVEs."""
        self._filtered_cves = cves
        self._priorities = self._calculate_priorities()
        self.refresh()

    def _calculate_priorities(self) -> list[PriorityResult]:
        """Calculate multi-factor priority scores for all CVEs."""
        results = []
        now = datetime.now(UTC)

        for cve in self._filtered_cves:
            result = self._evaluate_cve(cve, now)
            if result and result.total_score >= 40:  # Minimum threshold
                results.append(result)

        # Sort by total score, take top 5
        return sorted(results, key=lambda x: x.total_score, reverse=True)[:5]

    def _evaluate_cve(self, cve: CVEStock, now: datetime) -> PriorityResult | None:
        """Evaluate a single CVE using multi-factor scoring."""
        # --- Factor 1: Exploitability (40%) ---
        exploitability = self._calc_exploitability(cve)

        # --- Factor 2: Value (25%) ---
        value, vendor, bounty_est = self._calc_value(cve)

        # --- Factor 3: Timing (20%) ---
        timing = self._calc_timing(cve, now)

        # --- Factor 4: Effort (15%) - higher = easier ---
        effort = self._calc_effort(cve)

        # Calculate total score with weights
        total = exploitability * 0.40 + value * 0.25 + timing * 0.20 + effort * 0.15

        # Generate recommendation
        rec = self._generate_recommendation(cve, exploitability, value, timing, effort)

        return PriorityResult(
            cve_id=cve.cve_id,
            total_score=total,
            exploitability=exploitability,
            value=value,
            timing=timing,
            effort=effort,
            recommendation=rec,
            vendor=vendor,
            bounty_estimate=bounty_est,
        )

    def _calc_exploitability(self, cve: CVEStock) -> float:
        """Calculate exploitability score (0-100)."""
        score = 0.0

        # Exploit maturity (35% of factor)
        maturity_scores = {
            "weaponized-module": 100,
            "exploit-public": 90,
            "poc-public": 70,
            "claimed": 40,
            "none": 10,
        }
        maturity = cve.exploit_maturity or "none"
        score += maturity_scores.get(maturity, 10) * 0.35

        # Auth requirement (25% of factor)
        auth = (cve.requires_auth or "unknown").lower()
        if auth == "false":
            score += 100 * 0.25  # No auth = best
        elif auth == "unknown":
            score += 60 * 0.25
        else:
            score += 30 * 0.25

        # Complexity (20% of factor) - infer from CVSS score and attack vector
        # Higher CVSS + Network vector = typically lower complexity
        cvss = cve.cvss_v3_score or 0
        av = (cve.attack_vector or "unknown").lower()
        if cvss >= 9.0 and av == "network":
            score += 100 * 0.20  # Critical + Network = likely low complexity
        elif cvss >= 7.0:
            score += 70 * 0.20
        elif cvss >= 4.0:
            score += 50 * 0.20
        else:
            score += 30 * 0.20

        # User interaction proxy (20% of factor) - infer from attack vector
        # Network attacks are more likely to be automated
        if av == "network":
            score += 80 * 0.20  # Network = likely no interaction
        elif av == "adjacent":
            score += 60 * 0.20
        elif av == "local":
            score += 40 * 0.20
        else:
            score += 50 * 0.20

        return min(100, score)

    def _calc_value(self, cve: CVEStock) -> tuple[float, str, str]:
        """Calculate value score (0-100), return vendor and bounty estimate."""
        score = 0.0
        vendor = ""
        bounty_est = "Unknown"

        # Get first vendor
        vendors_list = cve.vendors if cve.vendors else []
        vendor = vendors_list[0] if vendors_list else "unknown"
        vendor_lower = vendor.lower()

        # Bounty estimate (40% of factor)
        bounty_base = 20
        for _tier_name, tier_info in self.BOUNTY_TIERS.items():
            vendors_set = tier_info["vendors"]
            if isinstance(vendors_set, set) and any(v in vendor_lower for v in vendors_set):
                base_val = tier_info["base"]
                bounty_base = base_val if isinstance(base_val, int) else 20
                bounty_est = str(tier_info["range"])
                break
        score += bounty_base * 0.40

        # Severity (30% of factor)
        cvss = cve.cvss_v3_score or 0
        if cvss >= 9.0:
            score += 100 * 0.30
        elif cvss >= 7.0:
            score += 70 * 0.30
        elif cvss >= 4.0:
            score += 40 * 0.30
        else:
            score += 20 * 0.30

        # KEV bonus (20% of factor)
        if cve.kev:
            score += 100 * 0.20
        else:
            score += 10 * 0.20

        # EPSS value (10% of factor)
        epss = cve.epss or 0
        score += (epss * 100) * 0.10

        return min(100, score), vendor, bounty_est

    def _calc_timing(self, cve: CVEStock, now: datetime) -> float:
        """Calculate timing urgency score (0-100)."""
        score = 0.0

        # Calculate days since modification
        days_since = 365
        if cve.last_modified_at:
            try:
                mod_dt = cve.last_modified_at
                if mod_dt.tzinfo is None:
                    mod_dt = mod_dt.replace(tzinfo=UTC)
                days_since = (now - mod_dt).days
            except (AttributeError, TypeError):
                pass

        # Patch freshness (40% of factor) - fresher = more urgent
        if days_since <= 3:
            score += 100 * 0.40
        elif days_since <= 7:
            score += 85 * 0.40
        elif days_since <= 14:
            score += 70 * 0.40
        elif days_since <= 30:
            score += 50 * 0.40
        else:
            score += 20 * 0.40

        # Exploit freshness (40% of factor)
        has_exploit = cve.exploit_maturity in ("poc-public", "exploit-public", "weaponized-module")
        if has_exploit and days_since <= 2:
            score += 100 * 0.40  # Exploit dropped within 48h!
        elif has_exploit and days_since <= 7:
            score += 80 * 0.40
        elif has_exploit:
            score += 50 * 0.40
        else:
            score += 20 * 0.40

        # KEV urgency (20% of factor)
        if cve.kev:
            if days_since <= 7:
                score += 100 * 0.20  # Fresh KEV = very urgent
            else:
                score += 70 * 0.20
        else:
            score += 30 * 0.20

        return min(100, score)

    def _calc_effort(self, cve: CVEStock) -> float:
        """Calculate effort score (0-100). Higher = easier/less effort."""
        score = 0.0

        # Complexity inverse (50% of factor)
        # Infer from CVSS score - higher CVSS often means lower complexity
        cvss = cve.cvss_v3_score or 0
        if cvss >= 9.0:
            score += 100 * 0.50  # Critical usually = low complexity
        elif cvss >= 7.0:
            score += 70 * 0.50
        elif cvss >= 4.0:
            score += 50 * 0.50
        else:
            score += 30 * 0.50

        # Documentation quality proxy (30% of factor)
        # Use exploit_links count as proxy for available resources
        link_count = len(cve.exploit_links) if cve.exploit_links else 0
        if link_count >= 3:
            score += 100 * 0.30  # Multiple exploits = lots of resources
        elif link_count >= 2:
            score += 70 * 0.30
        elif link_count >= 1:
            score += 50 * 0.30
        else:
            score += 20 * 0.30

        # Similar exploits exist (20% of factor)
        if cve.exploit_maturity in ("weaponized-module", "exploit-public"):
            score += 100 * 0.20  # Public exploits = can learn from
        elif cve.exploit_maturity == "poc-public":
            score += 70 * 0.20
        else:
            score += 30 * 0.20

        return min(100, score)

    def _generate_recommendation(
        self, cve: CVEStock, exploitability: float, value: float, timing: float, effort: float
    ) -> str:
        """Generate actionable recommendation."""
        factors = []

        if exploitability >= 80:
            factors.append("highly exploitable")
        if value >= 70:
            factors.append("high bounty potential")
        if timing >= 80:
            factors.append("time-sensitive")
        if effort >= 70:
            factors.append("low effort")

        if not factors:
            if exploitability >= 60 and value >= 50:
                return "Worth investigating"
            return "Standard priority"

        if len(factors) >= 3:
            return f"🎯 TOP PICK: {', '.join(factors[:2])}"
        elif len(factors) >= 2:
            return f"High priority: {', '.join(factors)}"
        else:
            return factors[0].capitalize()

    def get_priorities(self) -> list[PriorityResult]:
        """Get calculated priorities for external use."""
        return self._priorities.copy()

    def get_top_priority(self) -> PriorityResult | None:
        """Get the #1 priority CVE."""
        return self._priorities[0] if self._priorities else None

    def _render_bar(self, value: float, width: int = 8) -> str:
        """Render a mini bar for factor scores."""
        filled = int((value / 100) * width)
        return "█" * filled + "░" * (width - filled)

    def render(self) -> str:
        """Render the smart prioritizer panel."""
        if not self._priorities:
            if len(self._filtered_cves) == 0:
                return "[dim]No CVEs in view[/]"
            return "[dim]No high-priority CVEs detected[/]"

        lines = [
            "[bold #9b59b6]═══ 🧠 SMART PRIORITIES ═══[/]",
            "[dim italic]If you have 1 hour...[/]\n",
        ]

        for i, p in enumerate(self._priorities[:5], 1):
            # Header with rank and score
            grade = p.get_grade()
            cve_short = p.cve_id.replace("CVE-", "")

            # Color based on total score
            if p.total_score >= 80:
                color = "#2ecc71"  # Green
            elif p.total_score >= 60:
                color = "#f1c40f"  # Yellow
            else:
                color = "#95a5a6"  # Gray

            lines.append(f"[bold {color}]#{i} {cve_short} [{grade}][/]")

            # Compact breakdown bars
            lines.append(
                f"  [cyan]EXP[/]{self._render_bar(p.exploitability, 4)} "
                f"[green]VAL[/]{self._render_bar(p.value, 4)} "
                f"[yellow]TIM[/]{self._render_bar(p.timing, 4)} "
                f"[magenta]EFF[/]{self._render_bar(p.effort, 4)}"
            )

            # Recommendation
            lines.append(f"  [italic dim]{p.recommendation}[/]")

            # Bounty estimate if available
            if p.bounty_estimate != "Unknown":
                lines.append(f"  [dim]{p.vendor}: {p.bounty_estimate}[/]")

            lines.append("")

        # Footer hint
        lines.append("[dim]EXP=Exploitability VAL=Value TIM=Timing EFF=Effort[/]")

        return "\n".join(lines)


