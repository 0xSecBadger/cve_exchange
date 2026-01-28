"""Exposure intel and PoC links panel."""

from __future__ import annotations

from textual.widgets import Static

from ....schemas import CVEStock


class ExposureIntel(Static):
    """PoC Links panel - shows exploit/PoC URLs when available.

    Only displays if CVE has exploit_links, otherwise hidden.
    """

    DEFAULT_CSS = """
    ExposureIntel {
        height: auto;
        padding: 0 1;
        background: $surface;
        border: solid $success;
        color: $text;
    }
    """

    def __init__(self, **kwargs):
        super().__init__("", **kwargs)  # Pass kwargs (including id) to parent
        self.cve: CVEStock | None = None

    def update_cve(self, cve: CVEStock | None) -> None:
        """Update displayed CVE."""
        self.cve = cve
        # Build content and update
        content = self._build_content()
        self.update(content)

    def _build_content(self) -> str:
        """Build the widget content."""
        links = self._get_links()

        if not links:
            return "[dim]No PoC available[/]"

        # Header
        lines = ["[bold green]═══ 🔗 POC LINKS ═══[/]"]

        for _source, _title, url in links[:4]:  # Max 4 links
            # Show the actual URL (shortened to fit)
            lines.append(f"[cyan]{url}[/]")

        if len(links) > 4:
            lines.append(f"[dim]+{len(links) - 4} more...[/]")

        return "\n".join(lines)

    def _get_links(self) -> list[tuple[str, str, str]]:
        """Get PoC links as list of (source, title, url)."""
        if not self.cve or not self.cve.exploit_links:
            return []

        links = []
        for link in self.cve.exploit_links:
            # Handle both dict and object
            if isinstance(link, dict):
                source = link.get("source", "unknown")
                title = link.get("title", "")
                url = link.get("url", "")
            else:
                source = getattr(link, "source", "unknown")
                title = getattr(link, "title", "")
                url = getattr(link, "url", "")

            if url:
                links.append((source, title, url))

        return links
