"""Quick intel panel with compact CVE information."""

from __future__ import annotations

from rich.markup import escape as rich_escape
from textual.widgets import Static

from ....schemas import CVEStock


class QuickIntel(Static):
    """Quick intel panel - compact description, CVSS, CWE, references.

    

    Design:
    ═══ 📋 QUICK INTEL ═══

    DESCRIPTION
    A out-of-bounds write in FortiOS...
    [truncated - 150 chars max]

    CVSS v3.1: 9.8 CRITICAL
    ├─ AV:Network AC:Low PR:None
    ├─ UI:None S:Unchanged
    └─ C:High I:High A:High

    CWE-787: Out-of-bounds Write
    └─ Memory corruption → RCE

    REFERENCES: 4 advisories, 3 patches
    """

    DEFAULT_CSS = """
    QuickIntel {
        height: auto;
        min-height: 6;
        max-height: 12;
        padding: 0 1;
        background: $surface-darken-1;
        border: round $primary;
    }
    """

    # CWE descriptions for common CWEs
    CWE_DESCRIPTIONS: dict[str, tuple[str, str]] = {
        "CWE-78": ("OS Command Injection", "Command execution via user input"),
        "CWE-79": ("Cross-site Scripting (XSS)", "Script injection in web pages"),
        "CWE-89": ("SQL Injection", "Database query manipulation"),
        "CWE-94": ("Code Injection", "Arbitrary code execution"),
        "CWE-119": ("Buffer Errors", "Memory bounds violations"),
        "CWE-125": ("Out-of-bounds Read", "Information disclosure"),
        "CWE-190": ("Integer Overflow", "Arithmetic overflow"),
        "CWE-200": ("Information Exposure", "Sensitive data leak"),
        "CWE-269": ("Improper Privilege Mgmt", "Privilege escalation"),
        "CWE-284": ("Improper Access Control", "Authorization bypass"),
        "CWE-287": ("Improper Authentication", "Auth bypass"),
        "CWE-306": ("Missing Authentication", "No auth required"),
        "CWE-352": ("CSRF", "Cross-site request forgery"),
        "CWE-416": ("Use After Free", "Memory reuse vulnerability"),
        "CWE-434": ("Unrestricted Upload", "Malicious file upload"),
        "CWE-476": ("NULL Pointer Deref", "Application crash/DoS"),
        "CWE-502": ("Deserialization", "Object injection"),
        "CWE-787": ("Out-of-bounds Write", "Memory corruption → RCE"),
        "CWE-798": ("Hard-coded Credentials", "Default passwords"),
        "CWE-862": ("Missing Authorization", "Access control bypass"),
        "CWE-863": ("Incorrect Authorization", "Permission check flaw"),
        "CWE-918": ("SSRF", "Server-side request forgery"),
    }

    # CVSS v3 metric explanations
    CVSS_METRICS: dict[str, dict[str, str]] = {
        "AV": {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"},
        "AC": {"L": "Low", "H": "High"},
        "PR": {"N": "None", "L": "Low", "H": "High"},
        "UI": {"N": "None", "R": "Required"},
        "S": {"U": "Unchanged", "C": "Changed"},
        "C": {"N": "None", "L": "Low", "H": "High"},
        "I": {"N": "None", "L": "Low", "H": "High"},
        "A": {"N": "None", "L": "Low", "H": "High"},
    }

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.cve: CVEStock | None = None

    def update_cve(self, cve: CVEStock | None) -> None:
        """Update displayed CVE."""
        self.cve = cve
        self.refresh()

    def _get_truncated_description(self, max_len: int = 120) -> str:
        """Get truncated description for compact display."""
        if not self.cve:
            return "[dim]No description[/]"

        desc = self.cve.description or self.cve.title or "No description"
        # Escape Rich markup characters
        desc = rich_escape(desc)

        if len(desc) > max_len:
            return desc[:max_len] + "..."
        return desc

    def _get_cvss_severity(self, score: float) -> tuple[str, str]:
        """Get CVSS severity label and color."""
        if score >= 9.0:
            return "CRITICAL", "red bold"
        elif score >= 7.0:
            return "HIGH", "orange1"
        elif score >= 4.0:
            return "MEDIUM", "yellow"
        elif score > 0:
            return "LOW", "green"
        return "N/A", "dim"

    def _parse_cvss_vector(self) -> list[tuple[str, str]]:
        """Parse CVSS v3 vector string into human-readable components."""
        if not self.cve:
            return []

        # Try v3 vector first, then v4
        vector = getattr(self.cve, "cvss_v3_vector", None)
        if not vector:
            return []

        # Parse CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H format
        parts = []
        for segment in vector.split("/"):
            if ":" in segment:
                key, val = segment.split(":", 1)
                if key in self.CVSS_METRICS and val in self.CVSS_METRICS.get(key, {}):
                    metric_name = key
                    metric_value = self.CVSS_METRICS[key][val]
                    parts.append((metric_name, metric_value))

        return parts[:6]  # Limit to 6 key metrics

    def _get_cvss_breakdown(self) -> str:
        """Get CVSS breakdown display."""
        if not self.cve:
            return "[dim]No CVSS data[/]"

        score = self.cve.cvss_v3_score or 0
        if score == 0:
            return "[dim]No CVSS data[/]"

        severity, color = self._get_cvss_severity(score)

        # Parse vector
        metrics = self._parse_cvss_vector()
        if not metrics:
            return f"[{color}]CVSS v3: {score:.1f} {severity}[/]"

        # Format metrics in pairs
        metric_strs = [f"{k}:{v}" for k, v in metrics]
        line1 = " ".join(metric_strs[:3]) if len(metric_strs) >= 3 else " ".join(metric_strs)
        line2 = " ".join(metric_strs[3:6]) if len(metric_strs) > 3 else ""

        lines = [f"[{color}]CVSS v3: {score:.1f} {severity}[/]"]
        if line1:
            lines.append(f"├─ {line1}")
        if line2:
            lines.append(f"└─ {line2}")

        return "\n".join(lines)

    def _get_cwe_explanation(self) -> str:
        """Get CWE with human-readable explanation."""
        if not self.cve or not self.cve.cwe:
            return "[dim]CWE: Unknown[/]"

        cwe = self.cve.cwe.upper()
        if cwe in self.CWE_DESCRIPTIONS:
            name, impact = self.CWE_DESCRIPTIONS[cwe]
            return f"[cyan]{cwe}[/]: {name}\n└─ [dim]{impact}[/]"

        return f"[cyan]{cwe}[/]: [dim]Unknown vulnerability type[/]"

    def _get_references_summary(self) -> str:
        """Get references count summary."""
        if not self.cve:
            return "[dim]No references[/]"

        # CVEStock doesn't have references list, so we show exploit_links count
        links = self.cve.exploit_links or []
        exploit_count = len(links)

        if exploit_count == 0:
            return "[dim]No exploit references[/]"

        # Count by source
        sources: dict[str, int] = {}
        for link in links:
            source = link.source.lower() if hasattr(link, "source") else "other"
            sources[source] = sources.get(source, 0) + 1

        parts = []
        for source, count in sorted(sources.items(), key=lambda x: -x[1])[:3]:
            parts.append(f"{source}: {count}")

        return " │ ".join(parts) if parts else f"[cyan]{exploit_count}[/] exploit refs"

    def render(self) -> str:
        if not self.cve:
            return "[dim]═══ 📋 QUICK INTEL ═══\n\n  No CVE selected[/]"

        # Header
        header = "[bold blue]═══ 📋 QUICK INTEL ═══[/]"

        # Description
        desc = self._get_truncated_description()

        # CVSS breakdown
        cvss = self._get_cvss_breakdown()

        # CWE explanation
        cwe = self._get_cwe_explanation()

        # References
        refs = self._get_references_summary()

        return (
            f"{header}\n\n"
            f"[bold]DESCRIPTION[/]\n"
            f"{desc}\n\n"
            f"[bold]CVSS[/]\n"
            f"{cvss}\n\n"
            f"[bold]CWE[/]\n"
            f"{cwe}\n\n"
            f"[bold]REFERENCES[/]\n"
            f"{refs}"
        )
