"""Selectors widget module - Threat landscape"""

from __future__ import annotations

import json

from textual.widgets import Static

from ....schemas import (
    CVEStock,
)
from ...type_detection import get_vuln_type_display

# =============================================================================
# ThreatLandscape - Overview of threat landscape in current view
# =============================================================================


class ThreatLandscape(Static):
    """Overview of the threat landscape in the current filtered view.

    Provides:
    - Type distribution (RCE, AUTH, SQLI, etc.)
    - Severity breakdown (Critical/High/Medium/Low based on CVSS)
    - Top CWEs present
    - Quick landscape summary
    """

    DEFAULT_CSS = """
    ThreatLandscape {
        height: auto;
        max-height: 12;
        padding: 0 1;
        background: #1a1a2e;
        border: tall #444;
        margin-bottom: 0;
    }
    """

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self._type_dist: dict[str, int] = {}
        self._severity_dist: dict[str, int] = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
        }
        self._top_cwes: list[tuple[str, int]] = []
        self._total: int = 0

    def update_from_filtered_cves(self, cves: list[CVEStock]) -> None:
        """Analyze threat landscape from filtered CVEs."""
        self._total = len(cves)
        self._analyze_types(cves)
        self._analyze_severity(cves)
        self._analyze_cwes(cves)
        self.refresh()

    def _analyze_types(self, cves: list[CVEStock]) -> None:
        """Analyze vulnerability type distribution."""
        self._type_dist.clear()
        for cve in cves:
            # Use index [1] to get the raw label without markup formatting
            vuln_type = get_vuln_type_display(cve)[1] if cve else "VULN"
            self._type_dist[vuln_type] = self._type_dist.get(vuln_type, 0) + 1
        # Sort by count descending
        self._type_dist = dict(sorted(self._type_dist.items(), key=lambda x: -x[1]))

    def _analyze_severity(self, cves: list[CVEStock]) -> None:
        """Analyze severity distribution based on CVSS."""
        self._severity_dist = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for cve in cves:
            cvss = cve.cvss_v4_score or cve.cvss_v3_score
            if cvss is None:
                self._severity_dist["medium"] += 1  # Default to medium if no CVSS
            elif cvss >= 9.0:
                self._severity_dist["critical"] += 1
            elif cvss >= 7.0:
                self._severity_dist["high"] += 1
            elif cvss >= 4.0:
                self._severity_dist["medium"] += 1
            else:
                self._severity_dist["low"] += 1

    def _analyze_cwes(self, cves: list[CVEStock]) -> None:
        """Find top CWEs present in the data."""
        cwe_counts: dict[str, int] = {}
        for cve in cves:
            if not cve.cwe:
                continue
            # Parse CWE - could be "CWE-79", '["CWE-79", "CWE-89"]', or "CWE-79, CWE-89"
            cwes_raw = cve.cwe
            cwe_list: list[str] = []
            if cwes_raw.startswith("["):
                try:
                    cwe_list = json.loads(cwes_raw)
                except (json.JSONDecodeError, ValueError):
                    cwe_list = [cwes_raw]
            elif "," in cwes_raw:
                cwe_list = [c.strip() for c in cwes_raw.split(",")]
            else:
                cwe_list = [cwes_raw]

            for cwe in cwe_list:
                cwe_clean = cwe.strip().upper().replace('"', "").replace("'", "")
                if cwe_clean.startswith("CWE-"):
                    cwe_counts[cwe_clean] = cwe_counts.get(cwe_clean, 0) + 1

        # Sort by count and take top 5
        self._top_cwes = sorted(cwe_counts.items(), key=lambda x: -x[1])[:5]

    def get_type_distribution(self) -> dict[str, int]:
        """Get type distribution for external use."""
        return self._type_dist.copy()

    def get_severity_distribution(self) -> dict[str, int]:
        """Get severity distribution for external use."""
        return self._severity_dist.copy()

    def get_top_cwes(self) -> list[tuple[str, int]]:
        """Get top CWEs for external use."""
        return self._top_cwes.copy()

    def get_total(self) -> int:
        """Get total CVE count."""
        return self._total

    def get_dominant_type(self) -> str | None:
        """Get the most common vulnerability type."""
        if not self._type_dist:
            return None
        return next(iter(self._type_dist.keys()))

    def get_critical_ratio(self) -> float:
        """Get ratio of critical+high severity CVEs."""
        if self._total == 0:
            return 0.0
        critical_high = self._severity_dist["critical"] + self._severity_dist["high"]
        return critical_high / self._total

    def render(self) -> str:
        """Render threat landscape overview."""
        lines = []
        lines.append("[bold #9b59b6]═══ THREAT LANDSCAPE ═══[/]")

        if self._total == 0:
            lines.append("")
            lines.append("[dim]No CVEs in current view[/]")
            return "\n".join(lines)

        lines.append(f"[dim]Analyzing {self._total} CVEs[/]")
        lines.append("")

        # Severity bar
        crit = self._severity_dist["critical"]
        high = self._severity_dist["high"]
        med = self._severity_dist["medium"]
        low = self._severity_dist["low"]

        lines.append("[bold #ff6b6b]SEVERITY[/]")
        # Create mini severity bar
        total = crit + high + med + low
        if total > 0:
            bar_width = 16
            crit_w = max(1, int(crit / total * bar_width)) if crit else 0
            high_w = max(1, int(high / total * bar_width)) if high else 0
            med_w = max(1, int(med / total * bar_width)) if med else 0
            low_w = bar_width - crit_w - high_w - med_w

            bar = (
                f"[on #ff0000]{'█' * crit_w}[/]"
                f"[on #ff8c00]{'█' * high_w}[/]"
                f"[on #ffd700]{'█' * med_w}[/]"
                f"[on #2ecc71]{'█' * low_w}[/]"
            )
            lines.append(f"  {bar}")
            lines.append(
                f"  [#ff0000]C:{crit}[/] [#ff8c00]H:{high}[/] "
                f"[#ffd700]M:{med}[/] [#2ecc71]L:{low}[/]"
            )
        lines.append("")

        # Type distribution (top 4)
        lines.append("[bold #3498db]TOP TYPES[/]")
        type_colors = {
            "RCE": "#ff0000",
            "AUTH": "#ff6b6b",
            "SQLI": "#e74c3c",
            "CMDI": "#c0392b",
            "SSRF": "#d35400",
            "PATH": "#e67e22",
            "XSS": "#f39c12",
            "PRIV": "#e74c3c",
            "MEM": "#9b59b6",
            "DESR": "#8e44ad",
            "INFO": "#3498db",
            "DOS": "#95a5a6",
            "VULN": "#7f8c8d",
        }
        top_types = list(self._type_dist.items())[:4]
        for vtype, count in top_types:
            color = type_colors.get(vtype, "#95a5a6")
            pct = count / self._total * 100 if self._total > 0 else 0
            lines.append(f"  [{color}]{vtype}[/] {count} [dim]({pct:.0f}%)[/]")

        lines.append("")

        # Top CWEs (top 3)
        if self._top_cwes:
            lines.append("[bold #1abc9c]TOP CWEs[/]")
            for cwe_id, count in self._top_cwes[:3]:
                # Get short CWE number
                cwe_num = cwe_id.replace("CWE-", "")
                lines.append(f"  [cyan]{cwe_num}[/] → {count}")

        # Landscape insight
        critical_ratio = self.get_critical_ratio()
        if critical_ratio >= 0.5:
            lines.append("")
            lines.append("[bold red]⚠ HIGH-RISK LANDSCAPE[/]")
            lines.append(f"[dim]{critical_ratio * 100:.0f}% critical/high[/]")
        elif self._severity_dist["critical"] >= 3:
            lines.append("")
            lines.append(f"[yellow]⚡ {crit} CRITICAL CVEs[/]")

        return "\n".join(lines)


# =============================================================================
# QuickCommands - Quick actions panel always visible
# =============================================================================


