"""CVE detail panel widget."""

from __future__ import annotations

from datetime import UTC, datetime

from rich.markup import escape as rich_escape
from textual.widgets import Static

from ....schemas import CVEStock
from ...type_detection import get_vuln_type_display
from ._utils import ascii_sparkline, get_rating_badge, get_score_color, get_trend_arrow


class CVEDetailPanel(Static):
    """Detailed view of selected CVE - like stock detail view."""

    DEFAULT_CSS = """
    CVEDetailPanel {
        height: 100%;
        padding: 1;
        background: $surface-darken-1;
        border: heavy $warning;
    }
    """

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.cve: CVEStock | None = None

    def update_cve(self, cve: CVEStock | None) -> None:
        """Update displayed CVE."""
        self.cve = cve
        self.refresh()

    def render(self) -> str:
        if not self.cve:
            return "[dim]Select a CVE to view details[/]"

        cve = self.cve
        arrow, color = get_trend_arrow(cve.trend, cve.score_change)

        # Vulnerability type - MOST IMPORTANT
        type_markup, type_label = get_vuln_type_display(cve)

        # Build score display
        score_display = f"[{get_score_color(cve.hot_score)}]{cve.hot_score:.1f}[/]"
        if cve.score_change != 0:
            change_color = "red" if cve.score_change > 0 else "green"
            score_display += f" [{color}]{arrow}[/][{change_color}]{cve.score_change:+.1f}[/]"

        # Rating badge
        rating = get_rating_badge(cve.exploit_maturity)

        # Intel signals - show ALL available signals
        intel = []
        if cve.kev:
            intel.append("[bold white on red] KEV [/]")
        if cve.inthewild_reported:
            intel.append("[bold black on yellow] ITW [/]")
        if cve.ransomware_use:
            intel.append("[bold white on dark_red] RANSOM [/]")
        if cve.has_nuclei_template:
            intel.append("[bold cyan] NUCLEI [/]")
        if cve.is_rce:
            intel.append("[bold white on magenta] RCE [/]")
        # Show EPSS percentile as intel signal
        epss_val = cve.epss or 0
        if epss_val > 0.5:  # High exploitation probability
            intel.append(f"[bold red] EPSS:{epss_val * 100:.0f}% [/]")
        elif epss_val > 0.1:
            intel.append(f"[yellow] EPSS:{epss_val * 100:.0f}% [/]")
        # Show exploit maturity
        if cve.exploit_maturity.value in ("weaponized-module", "exploit-public"):
            intel.append("[bold green] EXPLOIT [/]")
        elif cve.exploit_maturity.value == "poc-public":
            intel.append("[green] PoC [/]")

        intel_str = " ".join(intel) if intel else "[dim]No special signals[/]"

        # Fundamentals
        cvss = cve.cvss_v4_score or cve.cvss_v3_score or 0
        epss_pct = (cve.epss or 0) * 100

        # Attack details - try to infer from CVSS or other sources
        if cve.requires_auth == "false":
            auth_str = "[green]No Auth[/]"
        elif cve.requires_auth == "true":
            auth_str = "[yellow]Auth Required[/]"
        else:
            # Try to infer from description
            desc_lower = (cve.description or "").lower()
            if (
                "unauthenticated" in desc_lower
                or "pre-auth" in desc_lower
                or "without authentication" in desc_lower
            ):
                auth_str = "[green]No Auth (inferred)[/]"
            elif "authenticated" in desc_lower or "requires authentication" in desc_lower:
                auth_str = "[yellow]Auth (inferred)[/]"
            else:
                auth_str = "[dim]Auth: N/A[/]"

        if cve.attack_vector != "unknown":
            vector_str = f"[cyan]{cve.attack_vector.upper()}[/]"
        else:
            # Try to infer from description or CVSS score
            desc_lower = (cve.description or "").lower()
            cvss_score = cve.cvss_v4_score or cve.cvss_v3_score or 0
            if "remote" in desc_lower or "network" in desc_lower:
                vector_str = "[cyan]NETWORK (inferred)[/]"
            elif "local" in desc_lower or "privilege escalation" in desc_lower:
                vector_str = "[yellow]LOCAL (inferred)[/]"
            elif cvss_score >= 9.0:
                vector_str = "[cyan]NETWORK (likely)[/]"  # High CVSS usually network
            else:
                vector_str = "[dim]Vector: N/A[/]"

        # Sector
        sector = cve.sector
        products = ", ".join(cve.products[:3]) if cve.products else "N/A"

        # Description (full, no truncation)
        desc = rich_escape(cve.description or cve.title or "No description")

        # All vulnerability types if multiple
        all_types = ", ".join(cve.vuln_types) if cve.vuln_types else type_label

        # CWE information
        cwe_str = f"[cyan]{cve.cwe}[/]" if cve.cwe else "[dim]Unknown[/]"

        # Timestamps with recency
        now = datetime.now(UTC)
        pub_str = "[dim]N/A[/]"
        mod_str = "[dim]N/A[/]"

        if cve.published_at:
            try:
                pub_dt = (
                    cve.published_at
                    if cve.published_at.tzinfo
                    else cve.published_at.replace(tzinfo=UTC)
                )
                pub_age = (now - pub_dt).total_seconds() / 3600
                pub_date = pub_dt.strftime("%Y-%m-%d %H:%M")
                if pub_age < 1:
                    pub_str = f"[bold green]{pub_date}[/] [green](< 1h)[/]"
                elif pub_age < 24:
                    pub_str = f"[green]{pub_date}[/] ({pub_age:.0f}h ago)"
                elif pub_age < 168:  # 7 days
                    pub_str = f"[yellow]{pub_date}[/] ({pub_age / 24:.0f}d ago)"
                else:
                    pub_str = f"[dim]{pub_date}[/]"
            except (TypeError, AttributeError):
                pass

        if cve.last_modified_at:
            try:
                mod_dt = (
                    cve.last_modified_at
                    if cve.last_modified_at.tzinfo
                    else cve.last_modified_at.replace(tzinfo=UTC)
                )
                mod_age = (now - mod_dt).total_seconds() / 3600
                mod_date = mod_dt.strftime("%Y-%m-%d %H:%M")
                if mod_age < 1:
                    mod_str = f"[bold green]{mod_date}[/] [green](< 1h)[/]"
                elif mod_age < 24:
                    mod_str = f"[green]{mod_date}[/] ({mod_age:.0f}h ago)"
                elif mod_age < 168:  # 7 days
                    mod_str = f"[yellow]{mod_date}[/] ({mod_age / 24:.0f}d ago)"
                else:
                    mod_str = f"[dim]{mod_date}[/]"
            except (TypeError, AttributeError):
                pass

        # Score breakdown
        breakdown_lines = []
        for factor, weight in sorted(cve.score_breakdown.items(), key=lambda x: -x[1])[:5]:
            breakdown_lines.append(f"    {factor}: +{weight:.0f}")
        breakdown_str = "\n".join(breakdown_lines) if breakdown_lines else "    [dim]N/A[/]"

        # Score history sparkline
        sparkline_str = ascii_sparkline(cve.score_history, width=20)

        # Exploit links
        exploit_str = ""
        if cve.exploit_links:
            exploit_lines = []
            for link in cve.exploit_links[:3]:  # Show max 3 links
                source = link.source if hasattr(link, "source") else "Unknown"
                exploit_lines.append(f"    [yellow]• {source}[/]")
            exploit_str = "\n".join(exploit_lines) if exploit_lines else ""

        return (
            f"[bold cyan]═══ {cve.cve_id} ═══[/]\n\n"
            f"[bold]TYPE:[/] {type_markup}  [dim]({all_types})[/]\n"
            f"[bold]CWE:[/] {cwe_str}\n\n"
            f"[bold]SCORE:[/] {score_display}  {rating}\n"
            f"[bold]TREND:[/] {sparkline_str}\n\n"
            f"[bold]INTEL:[/] {intel_str}\n\n"
            f"[bold]ATTACK:[/] {vector_str} | {auth_str}\n\n"
            f"[bold]FUNDAMENTALS:[/]\n"
            f"  CVSS: [{get_score_color(cvss * 10)}]{cvss:.1f}[/]  "
            f"EPSS: [{'red' if epss_pct > 50 else 'yellow' if epss_pct > 10 else 'dim'}]{epss_pct:.1f}%[/]\n\n"
            f"[bold]TIMESTAMPS:[/]\n"
            f"  Published:  {pub_str}\n"
            f"  Modified:   {mod_str}\n\n"
            f"[bold]SECTOR:[/] [yellow]{sector}[/]\n"
            f"[bold]PRODUCTS:[/] [cyan]{products}[/]\n\n"
            f"[bold]DESCRIPTION:[/]\n[dim]{desc[:500]}{'...' if len(desc) > 500 else ''}[/]\n\n"
            f"[bold]SCORE BREAKDOWN:[/]\n{breakdown_str}"
            + (f"\n\n[bold]EXPLOIT REFS:[/]\n{exploit_str}" if exploit_str else "")
        )
