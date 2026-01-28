"""Selector widgets package.

This package contains selector and control widgets for the CVE Exchange TUI.
All classes are re-exported here for backward compatibility.
"""

from ._bounty import BountyRadar, VendorBountyInfo
from ._commands import QuickCommands
from ._comparison import ComparisonModal
from ._constants import BOUNTY_PROGRAMS, HUNTING_MODE_CONFIG, HuntingMode
from ._exploitability import ExploitabilitySnapshot
from ._fresh_drops import FreshDrop, FreshDrops
from ._hunting_mode import HuntingModeSelector
from ._landscape import ThreatLandscape
from ._opportunities import GoldenOpportunities, GoldenOpportunity
from ._queue import HuntingQueue, HuntingQueueItem
from ._search import FilterBar, SearchSyntaxParser
from ._stats import StatsBar
from ._time_window import TimeWindowSelector
from ._utils import calculate_opportunity_score

__all__ = [
    # Constants
    "HUNTING_MODE_CONFIG",
    "BOUNTY_PROGRAMS",
    # Utilities
    "calculate_opportunity_score",
    # Hunting Mode
    "HuntingMode",
    "HuntingModeSelector",
    # Opportunities
    "GoldenOpportunity",
    "GoldenOpportunities",
    # Fresh Drops
    "FreshDrop",
    "FreshDrops",
    # Bounty
    "VendorBountyInfo",
    "BountyRadar",
    # Exploitability
    "ExploitabilitySnapshot",
    # Queue
    "HuntingQueueItem",
    "HuntingQueue",
    # Landscape
    "ThreatLandscape",
    # Commands
    "QuickCommands",
    # Comparison
    "ComparisonModal",
    # Time Window
    "TimeWindowSelector",
    # Stats
    "StatsBar",
    # Search
    "SearchSyntaxParser",
    "FilterBar",
]
