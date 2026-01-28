"""Export mixin for export and clipboard actions."""

from __future__ import annotations

import csv
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from ...config import settings
from ...schemas import ExploitMaturity
from ..type_detection import _compute_vuln_type

if TYPE_CHECKING:
    pass


class ExportMixin:
    """Mixin for export and clipboard actions in the TUI.

    Provides methods for exporting data to JSON/CSV and copying to clipboard.
    """

    # Maximum clipboard text size (1MB) to prevent DoS
    MAX_CLIPBOARD_SIZE = 1024 * 1024

    def _get_safe_export_path(self, filename: str) -> Path | None:
        """Get a safe export path, validating against path traversal.

        Security:
        - Strips any path components from filename
        - Validates final path is under data_dir
        - Creates directory with restricted permissions
        """
        # Security: Strip any path separators from filename
        safe_filename = Path(filename).name
        # Additional validation: only allow alphanumeric, underscore, dash, dot
        if not re.match(r"^[\w\-\.]+$", safe_filename):
            return None

        # Ensure data directory exists with proper permissions
        data_dir = settings.data_dir.resolve()
        data_dir.mkdir(parents=True, exist_ok=True, mode=0o700)

        # Build and validate final path
        export_path = (data_dir / safe_filename).resolve()

        # Security: Ensure path is actually under data_dir (prevent symlink attacks)
        try:
            export_path.relative_to(data_dir)
        except ValueError:
            return None

        return export_path

    def _copy_to_clipboard(self, text: str, description: str = "Text") -> bool:
        """Copy text to clipboard with fallback methods.

        Security:
        - Validates text size to prevent clipboard overflow
        - Uses subprocess with shell=False and stdin input (no injection risk)
        """
        # Security: Validate input size
        if len(text) > self.MAX_CLIPBOARD_SIZE:
            self.notify("Text too large for clipboard", severity="warning", timeout=2)
            return False

        try:
            import pyperclip

            pyperclip.copy(text)
            return True
        except ImportError:
            import subprocess

            try:
                # Security: shell=False (default), input via stdin pipe
                subprocess.run(
                    ["xclip", "-selection", "clipboard"],
                    input=text.encode("utf-8", errors="replace"),
                    check=True,
                    timeout=2,
                    capture_output=True,  # Suppress error output
                )
                return True
            except Exception:
                self.notify("Install pyperclip or xclip for copy", severity="warning", timeout=2)
                return False

    def action_copy_cve_id(self) -> None:
        """Copy selected CVE ID to clipboard."""
        if self.selected_cve:
            try:
                import pyperclip

                pyperclip.copy(self.selected_cve.cve_id)
                self.notify(f"Copied {self.selected_cve.cve_id}", timeout=2)
            except ImportError:
                import subprocess

                try:
                    subprocess.run(
                        ["xclip", "-selection", "clipboard"],
                        input=self.selected_cve.cve_id.encode(),
                        check=True,
                        timeout=2,
                    )
                    self.notify(f"Copied {self.selected_cve.cve_id}", timeout=2)
                except Exception:
                    self.notify(
                        "Install pyperclip or xclip for copy", severity="warning", timeout=2
                    )
        else:
            self.notify("Select a CVE first", severity="warning", timeout=2)

    def action_copy_full_info(self) -> None:
        """Copy full CVE info as JSON to clipboard (C)."""
        if self.selected_cve:
            cve = self.selected_cve
            info = {
                "cve_id": cve.cve_id,
                "title": cve.title,
                "description": cve.description,
                "hot_score": cve.hot_score,
                "cvss_v3": cve.cvss_v3_score,
                "epss": cve.epss,
                "vendors": cve.vendors,
                "products": cve.products,
                "vuln_types": cve.vuln_types,
                "kev": cve.kev,
                "is_rce": cve.is_rce,
                "exploit_maturity": cve.exploit_maturity.value if cve.exploit_maturity else None,
                "attack_vector": cve.attack_vector,
                "requires_auth": cve.requires_auth,
            }
            json_text = json.dumps(info, indent=2)
            if self._copy_to_clipboard(json_text, "Full CVE info"):
                self.notify(f"📋 Copied full info for {cve.cve_id}", timeout=2)
        else:
            self.notify("Select a CVE first", severity="warning", timeout=2)

    def action_copy_nvd_url(self) -> None:
        """Copy NVD URL to clipboard (y)."""
        if self.selected_cve:
            url = f"https://nvd.nist.gov/vuln/detail/{self.selected_cve.cve_id}"
            if self._copy_to_clipboard(url, "NVD URL"):
                self.notify(f"📋 Copied NVD URL for {self.selected_cve.cve_id}", timeout=2)
        else:
            self.notify("Select a CVE first", severity="warning", timeout=2)

    def action_copy_exploit_urls(self) -> None:
        """Copy exploit URLs to clipboard (Y)."""
        if self.selected_cve:
            cve = self.selected_cve
            urls = []
            for link in cve.exploit_links or []:
                urls.append(f"{link.source}: {link.url}")
            if urls:
                text = "\n".join(urls)
                if self._copy_to_clipboard(text, "Exploit URLs"):
                    self.notify(f"📋 Copied {len(urls)} exploit URL(s)", timeout=2)
            else:
                self.notify("No exploit URLs available", severity="warning", timeout=2)
        else:
            self.notify("Select a CVE first", severity="warning", timeout=2)

    def action_export_view(self) -> None:
        """Export current view to JSON file."""
        filtered_cves = self._get_filtered_cves_for_export()

        if not filtered_cves:
            self.notify("No CVEs to export", severity="warning", timeout=2)
            return

        timestamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
        export_path = self._get_safe_export_path(f"export_{timestamp}.json")
        if not export_path:
            self.notify("Export failed: invalid path", severity="error", timeout=3)
            return

        export_data = {
            "exported_at": datetime.now(UTC).isoformat(),
            "filters": {
                "search": self.search_query,
                "kev": self.filter_kev,
                "rce": self.filter_rce,
                "exploit": self.filter_exploit,
                "auth": self.filter_auth,
                "mem": self.filter_mem,
                "sqli": self.filter_sqli,
                "ssrf": self.filter_ssrf,
                "priv": self.filter_priv,
                "deser": self.filter_deser,
                "sort": self.current_sort,
            },
            "count": len(filtered_cves),
            "cves": [
                {
                    "cve_id": cve.cve_id,
                    "hot_score": cve.hot_score,
                    "cvss": cve.cvss_v4_score or cve.cvss_v3_score,
                    "epss": cve.epss,
                    "kev": cve.kev,
                    "is_rce": cve.is_rce,
                    "exploit_maturity": cve.exploit_maturity.value,
                    "sector": cve.sector,
                    "products": cve.products[:5],
                    "description": cve.description[:500] if cve.description else None,
                }
                for cve in filtered_cves
            ],
        }

        try:
            with open(export_path, "w") as f:
                json.dump(export_data, f, indent=2, default=str)
            self.notify(f"Exported {len(filtered_cves)} CVEs to {export_path.name}", timeout=3)
        except Exception as e:
            self.notify(f"Export failed: {e}", severity="error", timeout=3)

    def action_export_csv(self) -> None:
        """Export current view to CSV file."""
        filtered_cves = self._get_filtered_cves_for_export()

        if not filtered_cves:
            self.notify("No CVEs to export", severity="warning", timeout=2)
            return

        timestamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
        export_path = self._get_safe_export_path(f"export_{timestamp}.csv")
        if not export_path:
            self.notify("CSV export failed: invalid path", severity="error", timeout=3)
            return

        try:
            with open(export_path, "w", newline="") as f:
                writer = csv.writer(f)
                writer.writerow(
                    [
                        "CVE_ID",
                        "Hot_Score",
                        "CVSS",
                        "EPSS",
                        "KEV",
                        "RCE",
                        "Exploit_Maturity",
                        "Type",
                        "Sector",
                        "Products",
                        "CWE",
                        "Description",
                    ]
                )
                for cve in filtered_cves:
                    vuln_type = _compute_vuln_type(cve)
                    writer.writerow(
                        [
                            cve.cve_id,
                            f"{cve.hot_score:.0f}",
                            f"{cve.cvss_v4_score or cve.cvss_v3_score or 0:.1f}",
                            f"{cve.epss or 0:.4f}",
                            "Yes" if cve.kev else "No",
                            "Yes" if cve.is_rce else "No",
                            cve.exploit_maturity.value,
                            vuln_type,
                            cve.sector,
                            "; ".join(cve.products[:3]) if cve.products else "",
                            cve.cwe or "",
                            (cve.description[:200] + "...")
                            if cve.description and len(cve.description) > 200
                            else (cve.description or ""),
                        ]
                    )
            self.notify(f"Exported {len(filtered_cves)} CVEs to {export_path.name}", timeout=3)
        except Exception as e:
            self.notify(f"CSV export failed: {e}", severity="error", timeout=3)

    def _get_filtered_cves_for_export(self) -> list:
        """Get filtered CVEs for export based on current filters."""
        filtered_cves = list(self._cves)

        query = self.search_query.lower().strip()
        if query:
            filtered_cves = [
                cve
                for cve in filtered_cves
                if query in cve.cve_id.lower()
                or query in cve.sector.lower()
                or any(query in p.lower() for p in cve.products)
                or any(query in v.lower() for v in cve.vendors)
                or (cve.description and query in cve.description.lower())
            ]

        if self.filter_kev:
            filtered_cves = [cve for cve in filtered_cves if cve.kev]
        if self.filter_rce:
            filtered_cves = [cve for cve in filtered_cves if cve.is_rce]
        if self.filter_exploit:
            filtered_cves = [
                cve
                for cve in filtered_cves
                if cve.exploit_maturity not in (ExploitMaturity.NONE, ExploitMaturity.CLAIMED)
            ]
        if self.filter_auth:
            filtered_cves = [
                cve
                for cve in filtered_cves
                if "Auth Bypass" in (cve.vuln_types or []) or _compute_vuln_type(cve) == "AUTH"
            ]
        if self.filter_mem:
            filtered_cves = [
                cve
                for cve in filtered_cves
                if "Memory Corruption" in (cve.vuln_types or []) or _compute_vuln_type(cve) == "MEM"
            ]
        if self.filter_sqli:
            filtered_cves = [
                cve
                for cve in filtered_cves
                if "SQL Injection" in (cve.vuln_types or []) or _compute_vuln_type(cve) == "SQLI"
            ]
        if self.filter_ssrf:
            filtered_cves = [
                cve
                for cve in filtered_cves
                if "SSRF" in (cve.vuln_types or []) or _compute_vuln_type(cve) == "SSRF"
            ]
        if self.filter_priv:
            filtered_cves = [
                cve
                for cve in filtered_cves
                if "Privilege Escalation" in (cve.vuln_types or [])
                or _compute_vuln_type(cve) == "PRIV"
            ]
        if self.filter_deser:
            filtered_cves = [
                cve
                for cve in filtered_cves
                if "Deserialization" in (cve.vuln_types or []) or _compute_vuln_type(cve) == "DESER"
            ]

        return filtered_cves
