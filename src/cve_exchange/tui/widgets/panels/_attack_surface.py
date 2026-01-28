"""Panels widget module - Attack surface analysis"""

from __future__ import annotations

from textual.widgets import Static

from ....schemas import (
    CVEStock,
)

# =============================================================================


class DynamicAttackSurface(Static):
    """Dynamic Attack Surface Analysis - Context-aware stats from filtered CVEs.

    This widget provides ACTIONABLE intelligence by analyzing only the
    currently visible CVEs (after filters), not all data.

    Metrics calculated:
    - Attack Vector Distribution (with pre-auth percentages)
    - Auth Requirements Breakdown
    - Complexity Analysis
    - Easy Wins Counter (network + pre-auth + low complexity)
    - Generated Insights
    """

    DEFAULT_CSS = """
    DynamicAttackSurface {
        height: auto;
        max-height: 20;
        padding: 1;
        background: #0d1117;
        border: round $success;
        margin-bottom: 1;
    }
    """

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._filtered_cves: list[CVEStock] = []
        self._last_count: int = 0
        # Cached analysis results
        self._attack_vectors: dict[str, int] = {}
        self._preauth_by_vector: dict[str, int] = {}
        self._auth_breakdown: dict[str, int] = {}
        self._complexity: dict[str, int] = {}
        self._easy_wins: int = 0
        self._insights: list[str] = []

    def update_from_filtered_cves(self, cves: list[CVEStock]) -> None:
        """Update analysis with currently filtered CVEs.

        Args:
            cves: List of CVEStock objects after filtering
        """
        self._filtered_cves = cves
        self._last_count = len(cves)
        self._analyze_attack_vectors()
        self._analyze_auth_requirements()
        self._analyze_complexity()
        self._compute_easy_wins()
        self._generate_insights()
        self.refresh()

    def _analyze_attack_vectors(self) -> None:
        """Analyze attack vector distribution with pre-auth breakdown."""
        self._attack_vectors = {"Network": 0, "Local": 0, "Adjacent": 0, "Physical": 0}
        self._preauth_by_vector = {"Network": 0, "Local": 0, "Adjacent": 0, "Physical": 0}

        for cve in self._filtered_cves:
            av = (cve.attack_vector or "unknown").lower()
            if av == "network":
                self._attack_vectors["Network"] += 1
                if cve.requires_auth in ("false", "unknown"):
                    self._preauth_by_vector["Network"] += 1
            elif av == "local":
                self._attack_vectors["Local"] += 1
                if cve.requires_auth in ("false", "unknown"):
                    self._preauth_by_vector["Local"] += 1
            elif av == "adjacent":
                self._attack_vectors["Adjacent"] += 1
                if cve.requires_auth in ("false", "unknown"):
                    self._preauth_by_vector["Adjacent"] += 1
            elif av == "physical":
                self._attack_vectors["Physical"] += 1
                if cve.requires_auth in ("false", "unknown"):
                    self._preauth_by_vector["Physical"] += 1
            else:
                # Default unknown to network (most common)
                self._attack_vectors["Network"] += 1
                if cve.requires_auth in ("false", "unknown"):
                    self._preauth_by_vector["Network"] += 1

    def _analyze_auth_requirements(self) -> None:
        """Analyze authentication requirements breakdown."""
        self._auth_breakdown = {"Pre-auth (None)": 0, "Low Priv": 0, "High Priv": 0, "Unknown": 0}

        for cve in self._filtered_cves:
            auth = cve.requires_auth or "unknown"
            if auth == "false":
                self._auth_breakdown["Pre-auth (None)"] += 1
            elif auth == "true":
                # Check privilege level if available (simplified)
                self._auth_breakdown["Low Priv"] += 1
            else:
                self._auth_breakdown["Unknown"] += 1

    def _analyze_complexity(self) -> None:
        """Analyze attack complexity distribution."""
        self._complexity = {"Low": 0, "High": 0, "Unknown": 0}

        for cve in self._filtered_cves:
            # Derive complexity from CVSS vector if available
            # Low complexity = network + no auth + no user interaction
            av = (cve.attack_vector or "").lower()
            auth = cve.requires_auth or "unknown"

            # Simplified complexity heuristic
            if av == "network" and auth in ("false", "unknown"):
                self._complexity["Low"] += 1
            elif av == "local" or auth == "true":
                self._complexity["High"] += 1
            else:
                self._complexity["Unknown"] += 1

    def _compute_easy_wins(self) -> None:
        """Compute easy wins: network + pre-auth + low complexity.

        Easy wins are CVEs that are:
        - Network exploitable
        - No authentication required
        - Low attack complexity (implies no user interaction)
        """
        self._easy_wins = 0
        for cve in self._filtered_cves:
            av = (cve.attack_vector or "").lower()
            auth = cve.requires_auth or "unknown"
            # Easy win criteria
            if av == "network" and auth in ("false", "unknown"):
                self._easy_wins += 1

    def _generate_insights(self) -> None:
        """Generate actionable insights from the analysis."""
        self._insights = []
        total = len(self._filtered_cves)
        if total == 0:
            self._insights.append("No CVEs in current view")
            return

        # Network exploitable percentage
        network_count = self._attack_vectors.get("Network", 0)
        network_pct = (network_count / total * 100) if total > 0 else 0

        # Pre-auth percentage
        preauth_count = self._auth_breakdown.get("Pre-auth (None)", 0)
        preauth_pct = (preauth_count / total * 100) if total > 0 else 0

        # Generate insights
        if network_pct >= 70 and preauth_pct >= 30:
            self._insights.append(
                f"🔥 HIGH opportunity: {network_pct:.0f}% network, {preauth_pct:.0f}% pre-auth"
            )
        elif network_pct >= 50:
            self._insights.append(f"📡 {network_pct:.0f}% network-exploitable")

        if self._easy_wins >= 5:
            self._insights.append(f"💎 {self._easy_wins} easy wins detected")
        elif self._easy_wins > 0:
            self._insights.append(f"🎯 {self._easy_wins} easy win(s) available")

        # Warning for high auth requirement
        auth_required = self._auth_breakdown.get("Low Priv", 0) + self._auth_breakdown.get(
            "High Priv", 0
        )
        if auth_required > total * 0.7:
            self._insights.append(f"⚠️ {auth_required}/{total} require auth")

        # Low complexity highlight
        low_complexity = self._complexity.get("Low", 0)
        if low_complexity >= total * 0.5:
            self._insights.append(f"✅ {low_complexity} low complexity")

    def _ascii_bar(self, value: int, total: int, width: int = 10) -> str:
        """Generate ASCII progress bar."""
        if total == 0:
            return "░" * width
        pct = min(1.0, value / total)
        filled = int(pct * width)
        return "█" * filled + "░" * (width - filled)

    def get_stats_summary(self) -> dict:
        """Get stats summary for external use (e.g., testing)."""
        return {
            "total": len(self._filtered_cves),
            "attack_vectors": self._attack_vectors.copy(),
            "preauth_by_vector": self._preauth_by_vector.copy(),
            "auth_breakdown": self._auth_breakdown.copy(),
            "complexity": self._complexity.copy(),
            "easy_wins": self._easy_wins,
            "insights": self._insights.copy(),
        }

    def render(self) -> str:
        """Render the dynamic attack surface panel."""
        total = len(self._filtered_cves)

        if total == 0:
            return "[dim]No CVEs in filtered view[/]"

        lines = [f"[bold green]═══ ATTACK SURFACE ({total}) ═══[/]\n"]

        # Attack Vector Distribution with pre-auth breakdown
        lines.append("[bold cyan]📡 ATTACK VECTORS[/]")
        for vector in ["Network", "Local", "Adjacent", "Physical"]:
            count = self._attack_vectors.get(vector, 0)
            if count > 0:
                preauth = self._preauth_by_vector.get(vector, 0)
                bar = self._ascii_bar(count, total, 8)
                pct = (count / total * 100) if total > 0 else 0

                # Color based on exploitability
                if vector == "Network":
                    color = "green" if preauth > count * 0.3 else "yellow"
                else:
                    color = "dim"

                line = f"  [{color}]{vector:8}[/] {bar} {pct:3.0f}%"
                if preauth > 0 and vector == "Network":
                    preauth_pct = (preauth / count * 100) if count > 0 else 0
                    line += f" [green]({preauth_pct:.0f}% pre-auth)[/]"
                lines.append(line)
        lines.append("")

        # Auth Requirements (compact)
        preauth = self._auth_breakdown.get("Pre-auth (None)", 0)
        auth_req = self._auth_breakdown.get("Low Priv", 0) + self._auth_breakdown.get(
            "High Priv", 0
        )

        lines.append("[bold magenta]🔐 AUTH REQUIRED[/]")
        if preauth > 0:
            bar = self._ascii_bar(preauth, total, 8)
            lines.append(f"  [green]None     [/] {bar} {preauth:3}")
        if auth_req > 0:
            bar = self._ascii_bar(auth_req, total, 8)
            lines.append(f"  [yellow]Required [/] {bar} {auth_req:3}")
        lines.append("")

        # Easy Wins highlight
        if self._easy_wins > 0:
            lines.append(f"[bold yellow]🎯 EASY WINS: {self._easy_wins}[/]")
            lines.append("[dim]  (network + pre-auth + low)[/]")
            lines.append("")

        # Insights
        if self._insights:
            lines.append("[bold #4ecdc4]💡 INSIGHTS[/]")
            for insight in self._insights[:3]:  # Max 3 insights
                lines.append(f"  {insight}")

        return "\n".join(lines)


# =============================================================================
# OPPORTUNITY DETECTOR WIDGET
# Detects high-value time-sensitive opportunities for bug bounty hunters
# =============================================================================


