"""Selectors widget module - CVE comparison"""

from __future__ import annotations

from textual.widgets import Static

from ....schemas import (
    CVEStock,
)


class ComparisonModal(Static):
    """Modal for comparing two CVEs side-by-side."""

    DEFAULT_CSS = """
    ComparisonModal {
        width: 100%;
        height: 100%;
        background: $background;
        padding: 1 2;
        border: heavy $accent;
    }
    """

    def __init__(self, cve1: CVEStock, cve2: CVEStock, **kwargs):
        super().__init__(**kwargs)
        self.cve1 = cve1
        self.cve2 = cve2

    def render(self) -> str:
        cve1, cve2 = self.cve1, self.cve2

        def compare_value(v1, v2, higher_is_worse: bool = True) -> tuple[str, str]:
            """Return color indicators for comparison."""
            if v1 is None or v2 is None:
                return "dim", "dim"
            if v1 == v2:
                return "yellow", "yellow"
            if higher_is_worse:
                return ("red", "green") if v1 > v2 else ("green", "red")
            return ("green", "red") if v1 > v2 else ("red", "green")

        # Compare scores
        score1, score2 = cve1.hot_score, cve2.hot_score
        sc1, sc2 = compare_value(score1, score2)

        cvss1 = cve1.cvss_v4_score or cve1.cvss_v3_score or 0
        cvss2 = cve2.cvss_v4_score or cve2.cvss_v3_score or 0
        cv1, cv2 = compare_value(cvss1, cvss2)

        epss1, epss2 = (cve1.epss or 0) * 100, (cve2.epss or 0) * 100
        ep1, ep2 = compare_value(epss1, epss2)

        # Build flags
        def flag_str(cve: CVEStock) -> str:
            flags = []
            if cve.kev:
                flags.append("[red]KEV[/]")
            if cve.is_rce:
                flags.append("[magenta]RCE[/]")
            if cve.inthewild_reported:
                flags.append("[yellow]ITW[/]")
            return " ".join(flags) if flags else "[dim]None[/]"

        # Winner determination
        winner = ""
        if score1 > score2 + 10:
            winner = f"[bold red]>>> {cve1.cve_id} is significantly more critical <<<[/]"
        elif score2 > score1 + 10:
            winner = f"[bold red]>>> {cve2.cve_id} is significantly more critical <<<[/]"
        elif score1 > score2:
            winner = f"[yellow]{cve1.cve_id} is slightly more critical[/]"
        elif score2 > score1:
            winner = f"[yellow]{cve2.cve_id} is slightly more critical[/]"
        else:
            winner = "[green]Both CVEs have similar criticality[/]"

        lines = [
            "[bold cyan]═══════════════════════════════════════════════════════════════════════════════[/]",
            "[bold cyan]                           CVE COMPARISON ANALYSIS                              [/]",
            "[bold cyan]═══════════════════════════════════════════════════════════════════════════════[/]",
            "",
            f"{'':20} [bold]{cve1.cve_id:^25}[/] │ [bold]{cve2.cve_id:^25}[/]",
            f"{'─' * 72}",
            f"{'HOT SCORE':20} [{sc1}]{score1:^25.1f}[/] │ [{sc2}]{score2:^25.1f}[/]",
            f"{'CVSS':20} [{cv1}]{cvss1:^25.1f}[/] │ [{cv2}]{cvss2:^25.1f}[/]",
            f"{'EPSS %':20} [{ep1}]{epss1:^25.1f}[/] │ [{ep2}]{epss2:^25.1f}[/]",
            f"{'':20} {'─' * 25} │ {'─' * 25}",
            f"{'FLAGS':20} {flag_str(cve1):^25} │ {flag_str(cve2):^25}",
            f"{'EXPLOIT':20} {cve1.exploit_maturity.value:^25} │ {cve2.exploit_maturity.value:^25}",
            f"{'SECTOR':20} {cve1.sector[:20]:^25} │ {cve2.sector[:20]:^25}",
            "",
            f"{'─' * 72}",
            f"[bold]VERDICT:[/] {winner}",
            "",
            "[dim]Press Escape or 'x' to close comparison[/]",
        ]

        return "\n".join(lines)


