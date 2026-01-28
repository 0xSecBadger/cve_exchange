"""Selectors widget module - Search and filter"""

from __future__ import annotations

from textual.widgets import Static

from ....schemas import (
    CVEStock,
    ExploitMaturity,
)


class SearchSyntaxParser:
    """Parse advanced search syntax for bug bounty workflows.

    Supported syntax:
    - vendor:microsoft  → Filter by vendor
    - product:exchange  → Filter by product
    - year:2024         → Filter by CVE year
    - exploit:public    → Filter by exploit status (public, poc, weaponized)
    - auth:none         → Filter unauthenticated CVEs
    - score:>70         → Filter by minimum score
    - type:rce          → Filter by vulnerability type
    """

    @staticmethod
    def parse(query: str) -> tuple[str, dict[str, str]]:
        """Parse query into text search and filters.

        Returns:
            tuple: (text_query, filters_dict)
        """
        filters: dict[str, str] = {}
        text_parts: list[str] = []

        # Split by whitespace but respect quotes
        parts = query.split()

        for part in parts:
            if ":" in part:
                key, value = part.split(":", 1)
                key = key.lower().strip()
                value = value.strip()
                if key in ("vendor", "product", "year", "exploit", "auth", "score", "type", "cwe"):
                    filters[key] = value
                else:
                    text_parts.append(part)
            else:
                text_parts.append(part)

        return " ".join(text_parts), filters

    @staticmethod
    def apply_filters(cves: list[CVEStock], filters: dict[str, str]) -> list[CVEStock]:
        """Apply parsed filters to CVE list."""
        result = cves

        for key, value in filters.items():
            if key == "vendor":
                result = [c for c in result if any(value.lower() in v.lower() for v in c.vendors)]
            elif key == "product":
                result = [c for c in result if any(value.lower() in p.lower() for p in c.products)]
            elif key == "year":
                result = [c for c in result if value in c.cve_id]
            elif key == "exploit":
                if value == "public":
                    result = [
                        c
                        for c in result
                        if c.exploit_maturity
                        in (ExploitMaturity.EXPLOIT_PUBLIC, ExploitMaturity.WEAPONIZED)
                    ]
                elif value == "poc":
                    result = [c for c in result if c.exploit_maturity == ExploitMaturity.POC_PUBLIC]
                elif value == "weaponized":
                    result = [c for c in result if c.exploit_maturity == ExploitMaturity.WEAPONIZED]
            elif key == "auth":
                if value.lower() in ("none", "false"):
                    result = [c for c in result if c.requires_auth == "false"]
            elif key == "score":
                try:
                    if value.startswith(">"):
                        min_score = float(value[1:])
                        result = [c for c in result if c.hot_score >= min_score]
                    elif value.startswith("<"):
                        max_score = float(value[1:])
                        result = [c for c in result if c.hot_score <= max_score]
                    else:
                        exact_score = float(value)
                        result = [c for c in result if c.hot_score == exact_score]
                except ValueError:
                    pass
            elif key == "type":
                value_lower = value.lower()
                result = [c for c in result if any(value_lower in t.lower() for t in c.vuln_types)]
            elif key == "cwe":
                result = [c for c in result if c.cwe and value in c.cwe]

        return result





class FilterBar(Static):
    """Visual filter bar showing all active filters."""

    DEFAULT_CSS = """
    FilterBar {
        height: 2;
        background: #1a1a0d;
        padding: 0 1;
        border-bottom: solid #74651e;
    }
    """

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._filters: list[tuple[str, str, str]] = []  # (label, color, key)

    def update_filters(
        self,
        critical_only: bool = False,
        kev: bool = False,
        rce: bool = False,
        exploit: bool = False,
        auth: bool = False,
        bounty_ready: bool = False,
        fresh: bool = False,
        quick_wins: bool = False,
        low_complexity: bool = False,
        vendor: str = "",
        search_text: str = "",
    ) -> None:
        """Update displayed filters."""
        self._filters = []

        if critical_only:
            self._filters.append(("CRIT", "bold red", "c"))
        if kev:
            self._filters.append(("KEV", "white on red", "k"))
        if rce:
            self._filters.append(("RCE", "magenta", "r"))
        if exploit:
            self._filters.append(("EXPLOIT", "yellow", "x"))
        if auth:
            self._filters.append(("AUTH", "cyan", "a"))
        if bounty_ready:
            self._filters.append(("BOUNTY", "bold green", "b"))
        if fresh:
            self._filters.append(("FRESH 10m", "bold cyan", "F"))
        if quick_wins:
            self._filters.append(("QUICK", "bold green blink", "Q"))
        if low_complexity:
            self._filters.append(("LOW-AC", "blue", "A"))
        if vendor:
            self._filters.append((f"vendor:{vendor}", "dim", "v"))
        if search_text:
            display = search_text[:15] + "..." if len(search_text) > 15 else search_text
            self._filters.append((f'"{display}"', "dim italic", "/"))

        self.refresh()

    def render(self) -> str:
        """Render the filter bar."""
        if not self._filters:
            return "[dim]No active filters — Press [bold]?[/] for help[/]"

        filter_parts = []
        for label, color, key in self._filters:
            filter_parts.append(f"[{color}]{label}[/][dim]({key})[/]")

        return "[bold yellow]Filters:[/] " + " + ".join(filter_parts)

