"""Exploitation signals panel."""

from __future__ import annotations

import json

from textual.widgets import Static

from ....schemas import CVEStock


class ExploitationSignals(Static):
    """Exploitation signals panel - PoCs, maturity, EPSS.

    

    Design:
    ═══ 🎯 EXPLOITATION SIGNALS ═══

    POC AVAILABILITY
    ├─ GitHub PoCs: 12 repositories
    ├─ Exploit-DB: 3 entries
    ├─ Nuclei: Template exists
    └─ Metasploit: Module available

    MATURITY: ████████░░ Weaponized

    EPSS: 0.89 (Top 2%)  ↗ +0.12 (7d)
    """

    DEFAULT_CSS = """
    ExploitationSignals {
        height: auto;
        padding: 0 1;
        background: $surface-darken-1;
        border: round $error;
    }
    """

    def __init__(self, **kwargs):
        super().__init__("", **kwargs)
        self.cve: CVEStock | None = None

    def update_cve(self, cve: CVEStock | None) -> None:
        """Update displayed CVE."""
        self.cve = cve
        content = self._build_content()
        self.update(content)

    def _build_content(self) -> str:
        """Build the widget content."""
        if not self.cve:
            return "[dim]═══ 🎯 EXPLOITATION SIGNALS ═══\n\n  No CVE selected[/]"

        cve = self.cve
        header = "[bold red]═══ 🎯 EXPLOITATION SIGNALS ═══[/]"
        poc_lines = self._get_poc_availability()
        poc_section = "\n".join(poc_lines) if poc_lines else "[dim]No data[/]"
        maturity = cve.exploit_maturity or "none"
        maturity_bar = self._get_maturity_bar(maturity)
        epss_display = self._get_epss_display()
        akb = self._get_attackerkb_score()
        akb_line = f"\n{akb}" if akb else ""

        return (
            f"{header}\n\n"
            f"[bold]POC AVAILABILITY[/]\n"
            f"{poc_section}\n\n"
            f"[bold]MATURITY:[/] {maturity_bar}\n\n"
            f"[bold]EPSS:[/] {epss_display}"
            f"{akb_line}"
        )

    def _get_maturity_bar(self, maturity: str) -> str:
        """Create visual maturity bar with label."""
        maturity_levels = {
            "weaponized-module": (10, "bold white on magenta", "Weaponized"),
            "exploit-public": (8, "bold magenta", "Exploit"),
            "poc-public": (6, "bold cyan", "PoC"),
            "claimed": (3, "bold yellow", "Claimed"),
            "none": (0, "dim", "None"),
        }

        level, color, label = maturity_levels.get(maturity, (0, "dim", "Unknown"))
        width = 10
        filled = level
        empty = width - filled

        bar = "█" * filled + "░" * empty
        return f"[{color}]{bar}[/] [{color}]{label}[/]"

    def _get_epss_display(self) -> str:
        """Get EPSS display with percentile and trend."""
        if not self.cve or self.cve.epss is None:
            return "[dim]N/A[/]"

        epss = self.cve.epss
        pct = epss * 100

        # Determine color based on value
        if pct >= 50:
            color = "bold red"
            percentile = "Top 1%"
        elif pct >= 20:
            color = "bold yellow"
            percentile = "Top 5%"
        elif pct >= 10:
            color = "yellow"
            percentile = "Top 10%"
        elif pct >= 5:
            color = "cyan"
            percentile = "Top 20%"
        else:
            color = "dim"
            percentile = ""

        display = f"[{color}]{pct:.1f}%[/]"
        if percentile:
            display += f" [dim]({percentile})[/]"

        # Add trend if score history available
        history = self.cve.score_history or []
        if len(history) >= 2:
            trend = history[-1] - history[-2]
            if trend > 0:
                display += f" [green]↗ +{trend:.1f}[/]"
            elif trend < 0:
                display += f" [red]↘ {trend:.1f}[/]"

        return display

    def _get_poc_availability(self) -> list[str]:
        """Get list of PoC availability indicators."""
        if not self.cve:
            return []

        lines = []
        exploit_links_raw = self.cve.exploit_links or []

        # Parse JSON if stored as string
        if isinstance(exploit_links_raw, str):
            try:
                exploit_links = json.loads(exploit_links_raw)
            except (json.JSONDecodeError, TypeError):
                exploit_links = []
        else:
            exploit_links = exploit_links_raw

        # Count by source from exploit_links
        def get_source(link) -> str:
            if isinstance(link, dict):
                return link.get("source", "").lower()
            return getattr(link, "source", "").lower()

        def get_url(link) -> str:
            if isinstance(link, dict):
                return link.get("url", "").lower()
            return getattr(link, "url", "").lower()

        github_count = sum(
            1 for link in exploit_links if "github" in get_source(link) or "github" in get_url(link)
        )
        exploitdb_count = sum(
            1
            for link in exploit_links
            if "exploit-db" in get_source(link)
            or "exploitdb" in get_source(link)
            or "exploit-db.com" in get_url(link)
        )

        # GitHub PoCs
        if github_count > 0:
            lines.append(f"├─ [green]GitHub PoCs: {github_count} repos[/]")
        else:
            lines.append("├─ [dim]GitHub PoCs: None[/]")

        # Exploit-DB
        if exploitdb_count > 0:
            lines.append(f"├─ [green]Exploit-DB: {exploitdb_count} entries[/]")
        else:
            lines.append("├─ [dim]Exploit-DB: None[/]")

        # Nuclei template
        if self.cve.has_nuclei_template:
            lines.append("├─ [cyan]Nuclei: Template exists[/]")
        else:
            lines.append("├─ [dim]Nuclei: No template[/]")

        # Metasploit module (check maturity)
        maturity = self.cve.exploit_maturity or "none"
        if maturity == "weaponized-module":
            lines.append("└─ [magenta]Metasploit: Module available[/]")
        else:
            lines.append("└─ [dim]Metasploit: No module[/]")

        return lines

    def _get_attackerkb_score(self) -> str:
        """Get AttackerKB score if available."""
        if not self.cve:
            return ""

        akb_score = getattr(self.cve, "attackerkb_score", None)
        if akb_score is not None:
            if akb_score >= 4:
                color = "bold red"
            elif akb_score >= 3:
                color = "yellow"
            else:
                color = "dim"
            return f"[dim]AttackerKB:[/] [{color}]{akb_score:.1f}/5[/]"
        return ""
