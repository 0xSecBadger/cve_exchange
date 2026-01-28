"""Selectors widget module - Golden opportunities"""

from __future__ import annotations

from textual.widgets import Static

from ....schemas import (
    CVEStock,
)
from ._constants import HuntingMode
from ._utils import calculate_opportunity_score


class GoldenOpportunity:
    """Represents a scored hunting opportunity.

    This class wraps a CVE with its opportunity score and classification,
    making it easy to rank and display time-sensitive hunting targets.
    """

    def __init__(self, cve: CVEStock, score: float, opp_type: str, reason: str) -> None:
        self.cve = cve
        self.score = score
        self.opp_type = opp_type
        self.reason = reason

    @property
    def fire_rating(self) -> str:
        """Get fire emoji rating based on score."""
        if self.score >= 80:
            return "🔥🔥🔥"
        elif self.score >= 60:
            return "🔥🔥"
        elif self.score >= 40:
            return "🔥"
        return "◆"

    def __repr__(self) -> str:
        return f"GoldenOpportunity({self.cve.cve_id}, score={self.score:.0f}, type={self.opp_type})"





class GoldenOpportunities(Static):
    """Dynamic carousel of top opportunities with auto-rotation.

    Features:
    - Auto-rotating carousel showing one opportunity at a time in detail
    - Progress bar showing time until next rotation
    - Position indicators (dots) showing current position
    - Manual navigation with [ and ] keys
    - Compact design optimized for sidebar
    """

    DEFAULT_CSS = """
    GoldenOpportunities {
        height: auto;
        min-height: 11;
        max-height: 14;
        padding: 0 1;
        background: #1a1a2e;
        border: tall #ffd700;
        margin-bottom: 0;
    }
    """

    ROTATION_INTERVAL = 4.0  # Seconds between rotations

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self._opportunities: list[GoldenOpportunity] = []
        self._hunting_mode: str = HuntingMode.SNIPER
        self._current_index: int = 0
        self._progress: float = 0.0  # 0.0 to 1.0
        self._rotation_timer: float = 0.0
        self._paused: bool = False

    def on_mount(self) -> None:
        """Start the rotation timer when mounted."""
        self.set_interval(0.1, self._tick)

    def _tick(self) -> None:
        """Called every 100ms to update progress and rotation."""
        if self._paused or len(self._opportunities) <= 1:
            return

        self._rotation_timer += 0.1
        self._progress = min(1.0, self._rotation_timer / self.ROTATION_INTERVAL)

        if self._rotation_timer >= self.ROTATION_INTERVAL:
            self._rotate_next()

        self.refresh()

    def _rotate_next(self) -> None:
        """Rotate to the next opportunity."""
        if self._opportunities:
            self._current_index = (self._current_index + 1) % len(self._opportunities)
            self._rotation_timer = 0.0
            self._progress = 0.0

    def _rotate_prev(self) -> None:
        """Rotate to the previous opportunity."""
        if self._opportunities:
            self._current_index = (self._current_index - 1) % len(self._opportunities)
            self._rotation_timer = 0.0
            self._progress = 0.0
            self.refresh()

    def next_opportunity(self) -> None:
        """Manually go to next opportunity (for keybinding)."""
        self._rotate_next()
        self.refresh()

    def prev_opportunity(self) -> None:
        """Manually go to previous opportunity (for keybinding)."""
        self._rotate_prev()

    def toggle_pause(self) -> None:
        """Pause/resume auto-rotation."""
        self._paused = not self._paused
        self.refresh()

    def update_from_filtered_cves(
        self, cves: list[CVEStock], mode: str = HuntingMode.SNIPER
    ) -> None:
        """Recalculate opportunities from filtered CVEs."""
        self._hunting_mode = mode
        old_count = len(self._opportunities)
        self._opportunities = self._find_opportunities(cves)

        # Reset index if opportunities changed significantly
        if len(self._opportunities) != old_count:
            self._current_index = 0
            self._rotation_timer = 0.0
            self._progress = 0.0

        self.refresh()

    def _find_opportunities(self, cves: list[CVEStock]) -> list[GoldenOpportunity]:
        """Find and rank top opportunities."""
        opportunities: list[GoldenOpportunity] = []

        for cve in cves:
            score, opp_type, reason = calculate_opportunity_score(cve)
            if score >= 15:
                opportunities.append(GoldenOpportunity(cve, score, opp_type, reason))

        opportunities.sort(key=lambda x: x.score, reverse=True)
        return opportunities[:5]

    def get_opportunities(self) -> list[GoldenOpportunity]:
        """Get current opportunities for external use."""
        return self._opportunities.copy()

    def get_top_cve_id(self) -> str | None:
        """Get the CVE ID of the top opportunity."""
        if self._opportunities:
            return self._opportunities[0].cve.cve_id
        return None

    def get_current_cve_id(self) -> str | None:
        """Get the CVE ID of the currently displayed opportunity."""
        if self._opportunities and 0 <= self._current_index < len(self._opportunities):
            return self._opportunities[self._current_index].cve.cve_id
        return None

    def _render_progress_bar(self, width: int = 28) -> str:
        """Render animated progress bar."""
        if len(self._opportunities) <= 1:
            return ""

        filled = int(self._progress * width)
        empty = width - filled

        # Gradient colors for progress bar
        if self._progress < 0.5:
            bar_color = "#ffd700"
        elif self._progress < 0.8:
            bar_color = "#ff8800"
        else:
            bar_color = "#ff4444"

        bar = f"[{bar_color}]{'━' * filled}[/][dim]{'─' * empty}[/]"
        return bar

    def _render_position_dots(self) -> str:
        """Render position indicator dots."""
        if len(self._opportunities) <= 1:
            return ""

        dots = []
        for i in range(len(self._opportunities)):
            if i == self._current_index:
                dots.append("[bold #ffd700]●[/]")
            else:
                dots.append("[dim]○[/]")

        return " ".join(dots)

    def render(self) -> str:
        """Render the dynamic carousel panel."""
        total = len(self._opportunities)

        # Header with count
        if total > 0:
            header = (
                f"[bold #ffd700]🎯 OPPORTUNITIES[/] [dim]({self._current_index + 1}/{total})[/]"
            )
        else:
            header = "[bold #ffd700]🎯 OPPORTUNITIES[/]"

        lines = [header]

        if not self._opportunities:
            lines.append("")
            lines.append("[dim]No opportunities in view[/]")
            lines.append("[dim]Try RESEARCHER mode[/]")
            return "\n".join(lines)

        # Get current opportunity
        opp = self._opportunities[self._current_index]
        cve = opp.cve
        ticker = cve.cve_id.replace("CVE-", "")

        # Type colors
        type_colors = {
            "golden_window": "#ffd700",
            "preauth_rce": "#ff4444",
            "kev_fresh": "#ff8800",
            "race": "#ff00ff",
            "high_epss": "#00ffff",
            "standard": "white",
        }
        color = type_colors.get(opp.opp_type, "white")

        # Main opportunity display
        lines.append("")
        lines.append(f"[bold {color}]{opp.fire_rating} {ticker}[/] [bold white]{opp.score:.0f}[/]")

        # Reason (truncated if needed)
        reason = opp.reason[:35] + "..." if len(opp.reason) > 38 else opp.reason
        lines.append(f"[dim]{reason}[/]")

        # Vendor + type badge
        vendor_str = ""
        if cve.vendors:
            vendor_str = cve.vendors[0][:12]
        type_badge = opp.opp_type.replace("_", " ").title()[:10]
        lines.append(f"[cyan]{vendor_str}[/] [dim]│[/] [yellow]{type_badge}[/]")

        # Progress bar
        lines.append("")
        lines.append(self._render_progress_bar())

        # Position dots + controls
        dots = self._render_position_dots()
        pause_indicator = "[dim]⏸[/]" if self._paused else ""
        lines.append(f"{dots} {pause_indicator} [dim]◀ [ ] ▶[/]")

        return "\n".join(lines)


# =============================================================================
# FRESH DROPS - 
# =============================================================================


