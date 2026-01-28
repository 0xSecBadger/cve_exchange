"""Protocol for mixin type hints.

This module defines the Protocol that mixins use for type checking.
It prevents mypy attr-defined errors by declaring the interface
that CVEExchangeApp provides.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from ...db import Database
    from ...schemas import CVEStock


class CVEExchangeAppProtocol(Protocol):
    """Protocol defining the interface that mixins expect from CVEExchangeApp.

    This allows mixins to properly type-hint self while avoiding circular imports.
    Add attributes/methods here as mixins need them.
    """

    # Database
    _db: "Database"

    # CVE data
    _cves: list["CVEStock"]
    selected_cve: "CVEStock | None"
    search_query: str
    current_sort: str

    # Filter flags
    filter_kev: bool
    filter_rce: bool
    filter_exploit: bool
    filter_critical_only: bool
    filter_auth: bool
    filter_mem: bool
    filter_sqli: bool
    filter_ssrf: bool
    filter_priv: bool
    filter_deser: bool

    # Time window
    window_hours: float

    # View state
    _dark: bool
    _compare_mode: bool
    _compare_cves: list["CVEStock"]

    # Methods that mixins call
    def notify(
        self,
        message: str,
        *,
        title: str = "",
        severity: str = "information",
        timeout: float = 5.0,
    ) -> None:
        """Display a notification."""
        ...

    def query_one(self, selector: str, expect_type: type | None = None) -> object:
        """Query for a single widget."""
        ...

    def _populate_table(self) -> None:
        """Refresh the CVE table."""
        ...

    def load_data(self) -> None:
        """Reload data from database."""
        ...

    def refresh(self) -> None:
        """Refresh the display."""
        ...

    def exit(self, result: object = None) -> None:
        """Exit the app."""
        ...

    def push_screen(self, screen: object) -> None:
        """Push a screen onto the stack."""
        ...

    def call_later(self, callback: object, *args: object) -> None:
        """Schedule a callback."""
        ...

    @property
    def dark(self) -> bool:
        """Whether dark mode is enabled."""
        ...

    @dark.setter
    def dark(self, value: bool) -> None:
        ...
