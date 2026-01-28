"""Intel widgets package.

This package contains intelligence and detail panel widgets for the CVE Exchange TUI.
All classes are re-exported here for backward compatibility.
"""

from ._bounty import BugBountyIntelPanel
from ._chains import ChainOpportunities
from ._detail import CVEDetailPanel
from ._exposure import ExposureIntel
from ._header import CVEHeader
from ._mixins import AsyncLoadingMixin
from ._panels import (
    _EMPTY_CELL,
    _INTEL_HIGH_EPSS,
    _INTEL_ITW,
    _INTEL_KEV,
    _INTEL_NUCLEI,
    _INTEL_POC,
    _INTEL_RANSOMWARE,
    _INTEL_RCE,
    _SEVERITY_COLORS,
    _SORT_KEY_MAP,
    AlertsPanel,
    BreakingNewsPanel,
    NewListingsPanel,
    TopMoversPanel,
    _sort_by_change,
    _sort_by_cvss,
    _sort_by_epss,
    _sort_by_hot_score,
    _sort_by_recent,
)
from ._quick import QuickIntel
from ._session import QueuedCVE, SessionIntelligence, TaggedCVE, ViewedCVE
from ._signals import ExploitationSignals
from ._threat import ThreatContext
from ._utils import ascii_sparkline, get_rating_badge, get_score_color, get_trend_arrow

__all__ = [
    # Utilities
    "get_score_color",
    "get_trend_arrow",
    "ascii_sparkline",
    "get_rating_badge",
    # Session
    "ViewedCVE",
    "TaggedCVE",
    "QueuedCVE",
    "SessionIntelligence",
    # Bounty
    "BugBountyIntelPanel",
    # Header
    "CVEHeader",
    # Mixins
    "AsyncLoadingMixin",
    # Signals
    "ExploitationSignals",
    # Exposure
    "ExposureIntel",
    # Threat
    "ThreatContext",
    # Chains
    "ChainOpportunities",
    # Quick
    "QuickIntel",
    # Detail
    "CVEDetailPanel",
    # Panels
    "AlertsPanel",
    "BreakingNewsPanel",
    "TopMoversPanel",
    "NewListingsPanel",
    # Performance constants
    "_SEVERITY_COLORS",
    "_INTEL_KEV",
    "_INTEL_RCE",
    "_INTEL_ITW",
    "_INTEL_NUCLEI",
    "_INTEL_RANSOMWARE",
    "_INTEL_HIGH_EPSS",
    "_INTEL_POC",
    "_EMPTY_CELL",
    "_SORT_KEY_MAP",
    # Sort functions
    "_sort_by_hot_score",
    "_sort_by_cvss",
    "_sort_by_epss",
    "_sort_by_recent",
    "_sort_by_change",
]
