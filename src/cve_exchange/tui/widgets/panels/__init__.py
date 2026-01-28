"""Panel widgets package.

This package contains all panel widgets for the CVE Exchange TUI.
All classes are re-exported here for backward compatibility.
"""

from ._alerts import ALERT_TYPE_CONFIG, AlertManager, AlertType
from ._attack_surface import DynamicAttackSurface
from ._charts import MiniChart
from ._competitive import CompetitiveIntel, VulnTypeMarket
from ._constants import BOUNTY_VENDORS
from ._market import MarketIndexPanel
from ._opportunities import Opportunity, OpportunityDetector
from ._patterns import PatternAlert, PatternDetector
from ._prioritization import PriorityResult, SmartPrioritizer
from ._timing import FreshnessTier, GoldenWindow, TimingAnalysis
from ._utils import ascii_sparkline, get_score_color, get_trend_arrow
from ._vendors import VendorIntel, VendorIntelligence

__all__ = [
    # Utilities
    "get_score_color",
    "get_trend_arrow",
    "ascii_sparkline",
    "BOUNTY_VENDORS",
    # Market
    "MarketIndexPanel",
    # Alerts
    "AlertType",
    "ALERT_TYPE_CONFIG",
    "AlertManager",
    # Charts
    "MiniChart",
    # Attack Surface
    "DynamicAttackSurface",
    # Opportunities
    "Opportunity",
    "OpportunityDetector",
    # Prioritization
    "PriorityResult",
    "SmartPrioritizer",
    # Vendors
    "VendorIntel",
    "VendorIntelligence",
    # Timing
    "FreshnessTier",
    "GoldenWindow",
    "TimingAnalysis",
    # Patterns
    "PatternAlert",
    "PatternDetector",
    # Competitive
    "VulnTypeMarket",
    "CompetitiveIntel",
]
