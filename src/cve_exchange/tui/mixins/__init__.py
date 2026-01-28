"""Mixins package for CVE Exchange TUI app.

This package contains mixins that extract functionality from the main CVEExchangeApp
class to improve maintainability and reduce the god class anti-pattern.
"""

from ._carousel import CarouselMixin
from ._compare import CompareMixin
from ._export import ExportMixin
from ._external import ExternalLinksMixin
from ._filters import FiltersMixin
from ._help import HelpMixin
from ._navigation import NavigationMixin
from ._portfolio import PortfolioMixin
from ._search import SearchMixin
from ._session import SessionMixin
from ._sync import SyncMixin
from ._time_window import TimeWindowMixin
from ._view_mode import ViewModeMixin

__all__ = [
    "NavigationMixin",
    "FiltersMixin",
    "SyncMixin",
    "ExportMixin",
    "SessionMixin",
    "CarouselMixin",
    "TimeWindowMixin",
    "ExternalLinksMixin",
    "HelpMixin",
    "SearchMixin",
    "ViewModeMixin",
    "CompareMixin",
    "PortfolioMixin",
]
