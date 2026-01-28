"""Threat context panel with ATT&CK mappings."""

from __future__ import annotations

from textual.widgets import Static

from ....schemas import CVEStock


class ThreatContext(Static):
    """Threat context panel - ATT&CK, threat actors, malware.

    

    Design:
    ═══ 🎭 THREAT CONTEXT ═══

    ATT&CK MAPPING
    ├─ T1190: Exploit Public-Facing App
    ├─ T1059: Command Execution
    └─ TA0001: Initial Access

    KNOWN THREAT ACTORS
    ├─ Volt Typhoon (Nation-state)
    └─ BlackCat/ALPHV (Ransomware)

    MALWARE FAMILIES
    └─ Observed in: COATHANGER, BOLDMOVE
    """

    DEFAULT_CSS = """
    ThreatContext {
        height: auto;
        padding: 0 1;
        background: $surface-darken-1;
        border: round $primary;
    }
    """

    # Static mapping of CWE to ATT&CK techniques (common patterns)
    CWE_TO_ATTACK: dict[str, list[tuple[str, str]]] = {
        "CWE-78": [("T1059", "Command and Scripting Interpreter")],
        "CWE-79": [("T1059.007", "JavaScript")],
        "CWE-89": [("T1190", "Exploit Public-Facing Application")],
        "CWE-94": [("T1059", "Command and Scripting Interpreter")],
        "CWE-119": [("T1068", "Exploitation for Privilege Escalation")],
        "CWE-125": [("T1068", "Exploitation for Privilege Escalation")],
        "CWE-190": [("T1068", "Exploitation for Privilege Escalation")],
        "CWE-200": [("T1005", "Data from Local System")],
        "CWE-269": [("T1068", "Exploitation for Privilege Escalation")],
        "CWE-284": [("T1078", "Valid Accounts")],
        "CWE-287": [("T1078", "Valid Accounts")],
        "CWE-306": [("T1190", "Exploit Public-Facing Application")],
        "CWE-352": [("T1550", "Use Alternate Authentication Material")],
        "CWE-434": [("T1105", "Ingress Tool Transfer")],
        "CWE-502": [("T1059", "Command and Scripting Interpreter")],
        "CWE-611": [("T1059", "Command and Scripting Interpreter")],
        "CWE-787": [("T1068", "Exploitation for Privilege Escalation")],
        "CWE-918": [("T1090", "Proxy"), ("T1071", "Application Layer Protocol")],
    }

    # Vuln type to ATT&CK mapping
    VULN_TO_ATTACK: dict[str, list[tuple[str, str]]] = {
        "RCE": [
            ("T1059", "Command and Scripting Interpreter"),
            ("T1203", "Exploitation for Client Execution"),
        ],
        "Auth Bypass": [
            ("T1078", "Valid Accounts"),
            ("T1190", "Exploit Public-Facing Application"),
        ],
        "Privilege Escalation": [("T1068", "Exploitation for Privilege Escalation")],
        "Command Injection": [("T1059", "Command and Scripting Interpreter")],
        "SQL Injection": [
            ("T1190", "Exploit Public-Facing Application"),
            ("T1213", "Data from Information Repositories"),
        ],
        "SSRF": [("T1090", "Proxy"), ("T1071", "Application Layer Protocol")],
        "Path Traversal": [("T1083", "File and Directory Discovery")],
        "Deserialization": [("T1059", "Command and Scripting Interpreter")],
        "XXE": [
            ("T1059", "Command and Scripting Interpreter"),
            ("T1005", "Data from Local System"),
        ],
    }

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
            return "[dim]═══ 🎭 THREAT CONTEXT ═══\n\n  No CVE selected[/]"

        header = "[bold magenta]═══ 🎭 THREAT CONTEXT ═══[/]"

        techniques = self._get_attack_techniques()
        if techniques:
            tech_lines = []
            for i, (tech_id, tech_name) in enumerate(techniques):
                prefix = "└─" if i == len(techniques) - 1 else "├─"
                tech_lines.append(f"{prefix} [cyan]{tech_id}[/]: {tech_name}")
            attack_section = "\n".join(tech_lines)
        else:
            attack_section = "└─ [dim]No ATT&CK mapping[/]"

        return f"{header}\n\n[bold]ATT&CK MAPPING[/]\n{attack_section}"

    def _get_attack_techniques(self) -> list[tuple[str, str]]:
        """Derive ATT&CK techniques from CWE and vuln types."""
        if not self.cve:
            return []

        techniques: dict[str, str] = {}  # Use dict to dedupe

        # Check CWE mapping
        if self.cve.cwe:
            cwe_id = self.cve.cwe.upper()
            if cwe_id in self.CWE_TO_ATTACK:
                for tech_id, tech_name in self.CWE_TO_ATTACK[cwe_id]:
                    techniques[tech_id] = tech_name

        # Check vuln type mappings
        for vuln_type in self.cve.vuln_types or []:
            if vuln_type in self.VULN_TO_ATTACK:
                for tech_id, tech_name in self.VULN_TO_ATTACK[vuln_type]:
                    techniques[tech_id] = tech_name

        # Convert to list of tuples
        return list(techniques.items())[:4]  # Max 4
