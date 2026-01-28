"""Chain opportunities panel for related CVEs and attack patterns."""

from __future__ import annotations

from textual.widgets import Static

from ....schemas import CVEStock
from ._utils import get_score_color


class ChainOpportunities(Static):
    """Chain opportunities panel - related CVEs, chain patterns.

    

    Design:
    ═══ 🔗 CHAIN OPPORTUNITIES ═══

    SAME VENDOR (FortiNet) - 23 CVEs
    ├─ CVE-2024-23113 (Format String) 🔥92
    ├─ CVE-2024-21893 (Auth Bypass) 🔥88
    └─ CVE-2024-27997 (Heap Overflow) 🔥85

    POTENTIAL CHAINS
    1. Auth Bypass → This RCE → Persist
    2. SSRF → This → Lateral Movement

    RELATED CWEs
    └─ CWE-787 often chains with CWE-416
    """

    DEFAULT_CSS = """
    ChainOpportunities {
        height: auto;
        padding: 0 1;
        background: $surface-darken-1;
        border: solid $warning;
    }
    """

    # Common CWE chain patterns (vuln types that often chain together)
    CWE_CHAIN_PATTERNS: dict[str, list[str]] = {
        "CWE-78": ["CWE-284", "CWE-287"],  # Cmd injection chains with auth issues
        "CWE-79": ["CWE-352"],  # XSS chains with CSRF
        "CWE-89": ["CWE-200", "CWE-284"],  # SQLi chains with info leak/auth
        "CWE-119": ["CWE-416", "CWE-787"],  # Memory corruption chains
        "CWE-125": ["CWE-787"],  # OOB read chains with OOB write
        "CWE-200": ["CWE-287", "CWE-284"],  # Info leak chains with auth bypass
        "CWE-269": ["CWE-284"],  # Priv esc chains with access control
        "CWE-284": ["CWE-78", "CWE-89"],  # Access control chains with injection
        "CWE-287": ["CWE-269", "CWE-78"],  # Auth bypass chains with priv esc/cmd inj
        "CWE-306": ["CWE-287"],  # Missing auth chains with improper auth
        "CWE-416": ["CWE-787", "CWE-119"],  # UAF chains with memory corruption
        "CWE-434": ["CWE-78"],  # File upload chains with cmd injection
        "CWE-502": ["CWE-78"],  # Deserialization chains with cmd injection
        "CWE-787": ["CWE-416", "CWE-119"],  # OOB write chains with memory bugs
        "CWE-918": ["CWE-200", "CWE-284"],  # SSRF chains with info leak/auth
    }

    # Vuln type chain patterns
    VULN_CHAIN_PATTERNS: dict[str, list[str]] = {
        "RCE": ["Privilege Escalation", "Persistence"],
        "Auth Bypass": ["RCE", "Privilege Escalation", "Data Access"],
        "SSRF": ["RCE", "Data Access", "Cloud Metadata"],
        "SQL Injection": ["Data Access", "Auth Bypass", "RCE"],
        "Path Traversal": ["RCE", "Data Access", "Config Leak"],
        "File Upload": ["RCE", "Web Shell"],
        "Deserialization": ["RCE", "Data Access"],
        "Privilege Escalation": ["Persistence", "Lateral Movement"],
        "XXE": ["Data Access", "SSRF"],
        "XSS": ["Session Hijack", "Phishing"],
    }

    def __init__(self, **kwargs):
        super().__init__("", **kwargs)
        self.cve: CVEStock | None = None
        # Will hold reference to app's CVE list for chain discovery
        self._all_cves: list[CVEStock] = []

    def update_cve(self, cve: CVEStock | None) -> None:
        """Update displayed CVE."""
        self.cve = cve
        content = self._build_content()
        self.update(content)

    def set_cve_list(self, cves: list[CVEStock]) -> None:
        """Set the list of all CVEs for chain discovery."""
        self._all_cves = cves
        content = self._build_content()
        self.update(content)

    def _build_content(self) -> str:
        """Build the widget content."""
        lines = ["[bold yellow]═══ 🔗 CHAIN OPPORTUNITIES ═══[/]"]

        if not self.cve:
            lines.append("[dim]Select a CVE[/]")
            return "\n".join(lines)

        cve = self.cve

        # Same vendor CVEs
        vendor = cve.vendors[0] if cve.vendors else None
        if vendor:
            vendor_count = self._get_vendor_cve_count()
            same_vendor_cves = self._get_same_vendor_cves()

            lines.append(f"[bold]SAME VENDOR:[/] {vendor.upper()} ({vendor_count} CVEs)")

            if same_vendor_cves:
                for i, related in enumerate(same_vendor_cves):
                    prefix = "└─" if i == len(same_vendor_cves) - 1 else "├─"
                    vuln_type = related.vuln_types[0] if related.vuln_types else "Unknown"
                    score_color = get_score_color(related.hot_score)
                    lines.append(f"{prefix} [cyan]{related.cve_id}[/]")
                    lines.append(f"   {vuln_type} [{score_color}]🔥{related.hot_score:.0f}[/]")
            else:
                lines.append("└─ [dim]No related CVEs in current view[/]")
        else:
            lines.append("[dim]No vendor info[/]")

        # Chain patterns
        patterns = self._get_chain_patterns()
        if patterns:
            lines.append("")
            lines.append("[bold]POTENTIAL CHAINS:[/]")
            for i, pattern in enumerate(patterns[:2], 1):
                lines.append(f"  {i}. [yellow]{pattern}[/]")

        # Related CWEs
        related_cwes = self._get_related_cwes()
        if related_cwes and cve.cwe:
            lines.append("")
            cwe_str = ", ".join(related_cwes[:3])
            lines.append(f"[bold]CWE CHAINS:[/] {cve.cwe} → [cyan]{cwe_str}[/]")

        return "\n".join(lines)

    def _get_same_vendor_cves(self) -> list[CVEStock]:
        """Find other CVEs from the same vendor."""
        if not self.cve or not self._all_cves:
            return []

        current_vendors = {v.lower() for v in (self.cve.vendors or [])}
        if not current_vendors:
            return []

        related = []
        for cve in self._all_cves:
            if cve.cve_id == self.cve.cve_id:
                continue
            cve_vendors = {v.lower() for v in (cve.vendors or [])}
            if current_vendors & cve_vendors:
                related.append(cve)

        # Sort by hot score descending
        related.sort(key=lambda c: -c.hot_score)
        return related[:3]  # Top 3

    def _get_chain_patterns(self) -> list[str]:
        """Get potential chain patterns based on vuln type."""
        if not self.cve:
            return []

        patterns = []
        vuln_types = self.cve.vuln_types or []

        for vuln_type in vuln_types:
            if vuln_type in self.VULN_CHAIN_PATTERNS:
                chains = self.VULN_CHAIN_PATTERNS[vuln_type]
                pattern = f"{vuln_type} → " + " → ".join(chains[:2])
                patterns.append(pattern)

        return patterns[:2]  # Max 2 patterns

    def _get_related_cwes(self) -> list[str]:
        """Get CWEs that commonly chain with this CVE's CWE."""
        if not self.cve or not self.cve.cwe:
            return []

        cwe = self.cve.cwe.upper()
        if cwe in self.CWE_CHAIN_PATTERNS:
            return self.CWE_CHAIN_PATTERNS[cwe][:3]
        return []

    def _get_vendor_cve_count(self) -> int:
        """Count total CVEs for same vendor."""
        if not self.cve or not self._all_cves:
            return 0

        current_vendors = {v.lower() for v in (self.cve.vendors or [])}
        if not current_vendors:
            return 0

        count = 0
        for cve in self._all_cves:
            if cve.cve_id == self.cve.cve_id:
                continue
            cve_vendors = {v.lower() for v in (cve.vendors or [])}
            if current_vendors & cve_vendors:
                count += 1
        return count
