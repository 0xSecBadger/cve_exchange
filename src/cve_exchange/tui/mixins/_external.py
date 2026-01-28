"""External links mixin for opening external URLs and research links."""

from __future__ import annotations

import urllib.parse
import webbrowser
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    pass


class ExternalLinksMixin:
    """Mixin for external link actions in the TUI.

    Provides methods for opening external URLs like NVD, GitHub, and ExploitDB.
    """

    def action_open_nvd(self) -> None:
        """Open selected CVE in NVD website."""
        if self.selected_cve:
            url = f"https://nvd.nist.gov/vuln/detail/{self.selected_cve.cve_id}"
            webbrowser.open(url)
            self.notify(f"Opening {self.selected_cve.cve_id} in browser", timeout=2)
        else:
            self.notify("Select a CVE first", severity="warning", timeout=2)

    def action_open_github_search(self) -> None:
        """Open GitHub search for CVE (g)."""
        if self.selected_cve:
            query = urllib.parse.quote(f"{self.selected_cve.cve_id} exploit poc")
            url = f"https://github.com/search?q={query}&type=repositories"
            webbrowser.open(url)
            self.notify(f"🔍 GitHub search for {self.selected_cve.cve_id}", timeout=2)
        else:
            self.notify("Select a CVE first", severity="warning", timeout=2)

    def action_open_exploitdb_search(self) -> None:
        """Open Exploit-DB search for CVE (d)."""
        if self.selected_cve:
            query = urllib.parse.quote(self.selected_cve.cve_id)
            url = f"https://www.exploit-db.com/search?cve={query}"
            webbrowser.open(url)
            self.notify(f"🔍 ExploitDB search for {self.selected_cve.cve_id}", timeout=2)
        else:
            self.notify("Select a CVE first", severity="warning", timeout=2)
