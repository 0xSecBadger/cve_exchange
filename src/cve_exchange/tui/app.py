"""CVE Exchange TUI - Stock Market Style Dashboard.

PERFORMANCE OPTIMIZATIONS:
- Module-level constants (CWE_TYPE_MAP, TYPE_STYLES, KEYWORD_PATTERNS) are created once
- Type detection uses fast dictionary lookups instead of recreating data structures
- Type results cached per CVE ID to avoid recalculation
- DateTime caching in _populate_table to reduce system calls
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta
from pathlib import Path

logger = logging.getLogger(__name__)

from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, ScrollableContainer, Vertical
from textual.reactive import reactive
from textual.timer import Timer
from textual.widgets import (
    DataTable,
    Footer,
    Header,
    Input,
    Static,
)

from ..config import settings
from ..db import Database, init_database
from ..schemas import (
    CVEStock,
    ExploitMaturity,
    MarketIndex,
    MarketIntelItem,
    MarketStats,
    TickerItem,
)

# Mixins for action methods (extracted for maintainability)
from .mixins import (
    CarouselMixin,
    CompareMixin,
    ExportMixin,
    ExternalLinksMixin,
    FiltersMixin,
    HelpMixin,
    NavigationMixin,
    PortfolioMixin,
    SearchMixin,
    SessionMixin,
    SyncMixin,
    TimeWindowMixin,
    ViewModeMixin,
)
from .services import TUIServices

# Type detection module (extracted for maintainability)
from .type_detection import (
    _compute_vuln_type,
    clear_type_cache,
    get_vuln_type_display,
)

# Centralized utility functions (avoid code duplication)
from .utils import get_rating_badge, get_score_color, get_trend_arrow

# Widget components (extracted for maintainability)
from .widgets import (
    # Constants for table rendering
    BOUNTY_VENDORS,
    _EMPTY_CELL,
    _INTEL_HIGH_EPSS,
    _INTEL_ITW,
    _INTEL_KEV,
    _INTEL_NUCLEI,
    _INTEL_POC,
    _INTEL_RANSOMWARE,
    _INTEL_RCE,
    _SORT_KEY_MAP,
    # Regular exports
    AlertManager,
    AlertsPanel,
    BottomTicker,
    BountyRadar,
    BreakingNewsPanel,
    ChainOpportunities,
    CVEDetailPanel,
    CVEHeader,
    ExploitabilitySnapshot,
    ExploitationSignals,
    ExposureIntel,
    FreshDrops,
    GoldenOpportunities,
    HuntingMode,
    HuntingModeSelector,
    HuntingQueue,
    MarketIndexPanel,
    NewListingsPanel,
    PatternDetector,
    SessionIntelligence,
    StatsBar,
    ThreatContext,
    ThreatLandscape,
    TimeWindowSelector,
    TopMoversPanel,
    TopTicker,
    _sort_by_hot_score,
)


class CVEExchangeApp(
    NavigationMixin,
    FiltersMixin,
    SyncMixin,
    ExportMixin,
    SessionMixin,
    CarouselMixin,
    TimeWindowMixin,
    ExternalLinksMixin,
    HelpMixin,
    SearchMixin,
    ViewModeMixin,
    CompareMixin,
    PortfolioMixin,
    App,
):
    """CVE Exchange - Stock Market Style Critical Vulnerability Dashboard.

    This class uses mixins to organize action methods:
    - NavigationMixin: cursor and page navigation
    - FiltersMixin: toggle filters (KEV, RCE, Auth, etc.)
    - SyncMixin: data sync and update operations
    - ExportMixin: export to JSON/CSV and clipboard
    - SessionMixin: session history and intelligence
    - CarouselMixin: Golden Opportunities carousel
    - TimeWindowMixin: time window cycling
    - ExternalLinksMixin: open external URLs
    - HelpMixin: contextual help display
    - SearchMixin: search and selection management
    - ViewModeMixin: view/theme/hunting mode cycling
    - CompareMixin: CVE comparison
    - PortfolioMixin: watchlist and portfolio management
    """

    TITLE = "CVE EXCHANGE"
    SUB_TITLE = "Critical Vulnerability Trading Floor"

    CSS = """
    /* ═══════════════════════════════════════════════════════ */
    /*              CVE EXCHANGE - TRADING FLOOR THEME          */
    /* ═══════════════════════════════════════════════════════ */

    Screen {
        background: #0a0a12;
    }

    /* ═══════════════════════════════════════════════════════ */
    /*            DUAL TICKER SYSTEM - STOCK EXCHANGE STYLE    */
    /* ═══════════════════════════════════════════════════════ */

    /* Top Ticker: CVE-focused, Left-to-Right scroll (like stock prices) */
    #top-ticker-container {
        height: 1;
        background: #0d1117;
    }

    #top-ticker-label {
        width: 6;
        height: 1;
        background: #238636;
        color: #ffffff;
        text-style: bold;
    }

    #top-ticker {
        width: 1fr;
        height: 1;
        background: #0d1117;
    }

    /* Bottom Ticker: Market Intel, Right-to-Left scroll (like news feed) */
    #bottom-ticker-container {
        height: 1;
        background: #161b22;
    }

    #bottom-ticker-label {
        width: 6;
        height: 1;
        background: #8957e5;
        color: #ffffff;
        text-style: bold;
    }

    #bottom-ticker {
        width: 1fr;
        height: 1;
        background: #161b22;
    }

    /* Main Layout */
    #main-container {
        layout: horizontal;
        height: 1fr;
    }

    /* Left Panel - Market Overview */
    #left-panel {
        width: 38;
        height: 100%;
        border-right: heavy $primary;
        padding: 0;
    }

    #left-panel-scroll {
        height: 1fr;
        scrollbar-gutter: stable;
    }

    /* Center Panel - Trading Floor (main table) */
    #center-panel {
        width: 1fr;
        padding: 0 1;
    }

    #floor-title {
        height: 3;
        background: $primary-darken-2;
        text-align: center;
        content-align: center middle;
        text-style: bold;
        color: $primary-lighten-2;
        border: round $primary;
        margin-bottom: 1;
    }

    #search-input {
        height: 3;
        margin-bottom: 1;
        background: $surface;
        border: tall $primary;
    }

    #search-input:focus {
        border: tall $accent;
    }

    #cve-table {
        height: 1fr;
    }

    DataTable {
        background: #0d0d1a;
    }

    DataTable > .datatable--cursor {
        background: $primary-darken-1;
    }

    DataTable > .datatable--header {
        background: $primary-darken-2;
        text-style: bold;
        color: $primary-lighten-2;
    }

    /* Right Panel - Bug Bounty Intel + CVE Detail */
    #right-panel {
        width: 55;
        border-left: heavy $warning;
        padding: 0;
    }

    /* Bug Bounty Panel */
    #bounty-panel {
        height: auto;
        max-height: 38;
        margin: 0;
        padding: 1;
        background: #0d0d1a;
        border-bottom: dashed $primary;
    }

    /* Time Window Selector - Cyberpunk Style (5 lines + border) */
    #time-window-selector {
        height: 8;
        min-height: 8;
        max-height: 8;
        background: #0a0a0f;
        border: solid #1e3a5f;
        margin-bottom: 0;
    }

    /* Stats Bar */
    #stats-bar {
        height: 2;
        background: $primary-darken-3;
        border-top: heavy $primary;
        color: $text;
        padding: 0 2;
        content-align: center middle;
    }

    /* Time display */
    #clock {
        text-style: bold;
        color: $primary-lighten-2;
    }

    /* Animations and dynamic elements */
    .flash-red {
        background: $error;
    }

    .flash-green {
        background: $success;
    }

    .pulse {
        text-style: bold blink;
    }
    """

    BINDINGS = [
        Binding("q", "quit", "Quit"),
        Binding("r", "refresh", "Refresh"),
        Binding("u", "update", "Quick Update"),  # NVD only (fast)
        Binding("/", "search", "Search"),
        Binding("escape", "clear_selection", "Clear"),
        Binding("f", "toggle_fullscreen", "Fullscreen"),
        Binding("w", "add_to_watchlist", "Add Watchlist"),
        Binding("p", "add_to_portfolio", "Add Portfolio"),
        Binding("v", "cycle_view_mode", "View Mode", show=False),
        Binding("?", "help", "Help"),
        # Vim-style navigation + Arrow keys
        Binding("j", "cursor_down", "Down", show=False),
        Binding("k", "cursor_up", "Up", show=False),
        Binding("down", "cursor_down", "Down", show=False),
        Binding("up", "cursor_up", "Up", show=False),
        Binding("g", "cursor_top", "Top", show=False),
        Binding("G", "cursor_bottom", "Bottom", show=False),
        Binding("home", "cursor_top", "Top", show=False),
        Binding("end", "cursor_bottom", "Bottom", show=False),
        Binding("enter", "show_details", "Details", show=False),
        Binding("o", "open_nvd", "Open NVD", show=False),
        Binding("c", "copy_cve_id", "Copy ID", show=False),
        Binding("tab", "focus_next", "Next pane", show=False),
        # Comparison feature
        Binding("m", "mark_for_compare", "Mark", show=False),
        Binding("x", "show_comparison", "Compare", show=False),
        # Sort and filter
        Binding("s", "cycle_sort", "Sort", show=False),
        Binding("1", "toggle_kev", "KEV Filter", show=False),
        Binding("2", "toggle_rce", "RCE Filter", show=False),
        Binding("3", "toggle_exploit", "Exploit Filter", show=False),
        Binding("4", "toggle_critical_only", "Critical Only", show=False),
        Binding("5", "toggle_auth", "Auth Bypass Filter", show=False),
        Binding("6", "toggle_mem", "Memory Corruption Filter", show=False),
        Binding("7", "toggle_sqli", "SQL Injection Filter", show=False),
        Binding("8", "toggle_ssrf", "SSRF Filter", show=False),
        Binding("9", "toggle_priv", "Privilege Escalation Filter", show=False),
        Binding("0", "toggle_deser", "Deserialization Filter", show=False),
        Binding("t", "cycle_time_window", "Time →", show=True),
        Binding("T", "cycle_time_window_reverse", "Time ←", show=False),
        Binding("a", "toggle_auto_refresh", "Auto-refresh", show=False),
        Binding("U", "toggle_network_update", "Net Update", show=True),
        Binding("S", "full_sync", "Full Sync", show=True),  # Sync ALL sources
        # Advanced Bug Bounty Filters
        Binding("b", "toggle_bounty_ready", "Bounty Ready", show=False),
        Binding("F", "toggle_fresh", "Fresh (10m)", show=False),
        Binding("Q", "toggle_quick_wins", "Quick Wins", show=False),
        Binding("L", "toggle_low_complexity", "Low Complexity", show=False),
        # Export
        Binding("e", "export_view", "Export JSON", show=False),
        Binding("E", "export_csv", "Export CSV", show=False),
        # Quick Copy Actions
        Binding("C", "copy_full_info", "Copy Full Info", show=False),
        Binding("y", "copy_nvd_url", "Copy NVD URL", show=False),
        Binding("Y", "copy_exploit_urls", "Copy Exploit URLs", show=False),
        # Quick Research Links
        Binding("R", "open_github_search", "GitHub Search", show=False),
        Binding("d", "open_exploitdb_search", "ExploitDB Search", show=False),
        # Session History
        Binding("H", "show_session_history", "Session History", show=False),
        # Session Intelligence
        Binding("*", "tag_interesting", "Tag Interesting", show=False),
        Binding("A", "add_to_queue", "Add to Queue", show=False),
        Binding("n", "add_note", "Add Note", show=False),
        Binding("S", "export_session", "Export Session", show=False),
        # Enhanced Navigation
        Binding("pageup", "page_up", "Page Up", show=False),
        Binding("pagedown", "page_down", "Page Down", show=False),
        Binding("home", "jump_to_top", "Jump to Top", show=False),
        Binding("end", "jump_to_bottom", "Jump to Bottom", show=False),
        Binding("ctrl+g", "goto_cve", "Go to CVE", show=False),
        # Theme Cycling
        Binding("T", "cycle_theme", "Cycle Theme", show=False),
        # Hunting Mode
        Binding("M", "cycle_hunting_mode", "Mode", show=True),
        # Carousel Navigation (Golden Opportunities)
        Binding("[", "carousel_prev", "Prev Opp", show=False),
        Binding("]", "carousel_next", "Next Opp", show=False),
        Binding("\\", "carousel_pause", "Pause Carousel", show=False),
    ]

    # Available themes
    THEMES = ["dark", "light", "high_contrast", "hacker"]
    THEME_CSS = {
        "dark": {
            "Screen": "background: #0a0a12;",
            "DataTable": "background: #0d0d1a;",
            "#top-ticker-container": "background: #0d1a2d; border-bottom: solid #1e5f74;",
            "#bottom-ticker-container": "background: #1a1a0d; border-bottom: solid #74651e;",
        },
        "light": {
            "Screen": "background: #f5f5f5;",
            "DataTable": "background: #ffffff;",
            "#top-ticker-container": "background: #e0e8f0; border-bottom: solid #4a90a4;",
            "#bottom-ticker-container": "background: #f0f0e0; border-bottom: solid #a4904a;",
        },
        "high_contrast": {
            "Screen": "background: #000000;",
            "DataTable": "background: #000000;",
            "#top-ticker-container": "background: #000080; border-bottom: solid #00ffff;",
            "#bottom-ticker-container": "background: #808000; border-bottom: solid #ffff00;",
        },
        "hacker": {
            "Screen": "background: #0d0d0d;",
            "DataTable": "background: #001a00;",
            "#top-ticker-container": "background: #001a00; border-bottom: solid #00ff00;",
            "#bottom-ticker-container": "background: #0d1a0d; border-bottom: solid #33ff33;",
        },
    }

    # Sort options
    SORT_OPTIONS = ["hot_score", "cvss", "epss", "recent", "change"]
    SORT_LABELS = {
        "hot_score": "Hot Score",
        "cvss": "CVSS",
        "epss": "EPSS",
        "recent": "Recently Modified",
        "change": "Biggest Change",
    }

    # Time windows (hours) - including very short for real-time monitoring
    # 0.017=1min, 0.083=5min, 0.167=10min for ultra-recent CVE tracking
    # Time windows ordered ascending to match TimeWindowSelector visual display
    # Pressing 't' cycles left-to-right through the time bar
    # Practical time windows for CVE hunting (matching TimeWindowSelector)
    TIME_WINDOWS = [1, 6, 12, 24, 48, 72, 168, 336, 720, 2160]
    TIME_LABELS = {
        1: "1H",  # Last hour - live monitoring
        6: "6H",  # Quarter day
        12: "12H",  # Half day
        24: "24H",  # Today
        48: "48H",  # 2 days
        72: "72H",  # 3 days
        168: "7D",  # Week
        336: "14D",  # 2 weeks
        720: "30D",  # Month
        2160: "90D",  # Quarter
    }

    # Reactive properties
    selected_cve: reactive[CVEStock | None] = reactive(None)
    market_time: reactive[str] = reactive("")
    search_query: reactive[str] = reactive("")
    marked_cves: list[CVEStock] = []  # CVEs marked for comparison
    current_sort: reactive[str] = reactive("hot_score")
    current_time_window: reactive[int] = reactive(24)  # hours - default 24h
    filter_kev: reactive[bool] = reactive(False)
    filter_rce: reactive[bool] = reactive(False)
    filter_exploit: reactive[bool] = reactive(False)
    filter_critical_only: reactive[bool] = reactive(True)  # CRITICAL only by default
    filter_auth: reactive[bool] = reactive(False)  # Auth Bypass filter
    filter_mem: reactive[bool] = reactive(False)  # Memory Corruption filter
    filter_sqli: reactive[bool] = reactive(False)  # SQL Injection filter
    filter_ssrf: reactive[bool] = reactive(False)  # SSRF filter
    filter_priv: reactive[bool] = reactive(False)  # Privilege Escalation filter
    filter_deser: reactive[bool] = reactive(False)  # Deserialization filter
    # Advanced Bug Bounty Filters
    filter_bounty_ready: reactive[bool] = reactive(False)  # Exploit + Network + NoAuth + Score>=60
    filter_fresh: reactive[bool] = reactive(False)  # Modified in last 10 minutes
    filter_quick_wins: reactive[bool] = reactive(False)  # Score>=70 + Exploit + NoAuth + LowAC
    filter_low_complexity: reactive[bool] = reactive(False)  # Low attack complexity only
    filter_vendor: reactive[str] = reactive("")  # Filter by specific vendor
    view_mode: reactive[str] = reactive("all")  # all, watchlist, portfolio
    app_color_theme: reactive[str] = reactive(
        "dark"
    )  # Color theme (dark, light, high_contrast, hacker)

    VIEW_MODES = ["all", "watchlist", "portfolio"]
    VIEW_LABELS = {"all": "All CVEs", "watchlist": "Watchlist", "portfolio": "Portfolio"}

    def __init__(self, db: Database):
        super().__init__()
        # Use services layer for decoupled data access
        self.services = TUIServices(db)
        # Keep db reference for backward compatibility with mixins during transition
        self.db = self.services.db
        self._cves: list[CVEStock] = []
        self._ticker_items: list[TickerItem] = []
        self._market_intel_items: list[MarketIntelItem] = []
        self._market_stats: MarketStats | None = None
        self._market_index: MarketIndex | None = None
        self._gainers: list[CVEStock] = []
        self._losers: list[CVEStock] = []
        self._new_listings: list[CVEStock] = []
        self._alerts: list = []
        self._alert_manager = AlertManager()  # Real-time alert generation
        self._ticker_timer: Timer | None = None
        self._refresh_timer: Timer | None = None
        self._clock_timer: Timer | None = None
        self._network_timer: Timer | None = None
        # Session history for tracking viewed CVEs
        self._session_history: list[str] = []  # List of CVE IDs viewed in this session
        self._session_history_max = 50  # Maximum CVEs to track in history
        # Track auto-refresh state to avoid notification spam and preserve cursor
        self._is_auto_refresh: bool = False
        self._selected_cve_id: str | None = None  # Preserve selection across refreshes
        # TimeWindowSelector CVE count cache
        self._window_cve_counts: dict[int, int] = {}
        self._window_cve_counts_stale: bool = True

    def compose(self) -> ComposeResult:
        """Compose the trading floor layout."""
        yield Header()

        # Dual Ticker System - Stock Exchange Style
        # Top Ticker: Left-to-Right, CVE-focused (like stock prices)
        with Horizontal(id="top-ticker-container"):
            yield Static("[bold cyan]◆ CVE[/]", id="top-ticker-label")
            yield TopTicker(id="top-ticker")

        # Bottom Ticker: Right-to-Left, Market Intelligence (like news feed)
        with Horizontal(id="bottom-ticker-container"):
            yield Static("[bold yellow]◆ INTEL[/]", id="bottom-ticker-label")
            yield BottomTicker(id="bottom-ticker")

        # Main content
        with Horizontal(id="main-container"):
            # Left panel - Hunting Command Center
            # Widgets organized by priority: Command → Intel → Workflow → Market
            with Vertical(id="left-panel"):
                # === COMMAND CENTER (FIXED AT TOP) ===
                yield HuntingModeSelector(id="hunting-mode")

                # === SCROLLABLE CONTENT (compact layout) ===
                with ScrollableContainer(id="left-panel-scroll"):
                    # === INTEL WIDGETS (Most important for hunters) ===
                    yield GoldenOpportunities(id="golden-opportunities")
                    yield FreshDrops(id="fresh-drops")
                    yield ExploitabilitySnapshot(id="exploitability-snapshot")

                    # === BOUNTY & THREAT CONTEXT ===
                    yield BountyRadar(id="bounty-radar")
                    yield ThreatLandscape(id="threat-landscape")

                    # === WORKFLOW TRACKING ===
                    yield SessionIntelligence(id="session-tracker")
                    yield HuntingQueue(id="hunting-queue")

                    # === MARKET OVERVIEW (Less critical, at bottom) ===
                    yield AlertsPanel(id="alerts-panel")
                    yield MarketIndexPanel(id="market-index")
                    yield TopMoversPanel(id="top-movers")
                    yield NewListingsPanel(id="new-listings")
                    yield PatternDetector(id="pattern-radar")
                    yield BreakingNewsPanel(id="breaking-news")

            # Center panel - Trading floor
            with Vertical(id="center-panel"):
                yield Static(
                    "[bold red]═══ CRITICAL CVE EXCHANGE ═══[/]  [dim]KEV/RCE/High-CVSS/Weaponized Only[/]",
                    id="floor-title",
                )
                yield TimeWindowSelector(current_window=24, id="time-window-selector")
                yield Input(
                    placeholder="🔍 Search CVE, vendor, cwe-89, type:rce...", id="search-input"
                )
                yield DataTable(id="cve-table", cursor_type="row", zebra_stripes=True)

            # Right panel - CVE Intelligence Hub
            # Cleanup - Only CVEDetailPanel kept as base
            # New widgets will be added in iterations 2-8:
            # - CVEHeader (iter 2)
            # - ExploitationSignals (iter 3)
            # - ExposureIntel (iter 4-5)
            # - ThreatContext (iter 6)
            # - ChainOpportunities (iter 7)
            with ScrollableContainer(id="right-panel"):
                yield CVEHeader(id="cve-header")  # Compact header with score
                yield ExploitationSignals(id="exploit-signals")  # Exploit maturity
                yield ExposureIntel(id="exposure-intel")  # POC Links
                yield ChainOpportunities(id="chain-opportunities")  # Chain opportunities (moved up)
                yield ThreatContext(id="threat-context")  # ATT&CK mapping
                yield CVEDetailPanel(id="cve-detail")  # Full details

        # Stats bar showing real-time counts
        yield StatsBar(id="stats-bar")
        yield Footer()

    def on_mount(self) -> None:
        """Initialize the trading floor."""
        # Setup table columns - reorganized for clarity
        # TYPE column shows what the vuln does (RCE, SQLI, AUTH, etc.)
        table = self.query_one("#cve-table", DataTable)
        table.add_column("", width=2, key="trend")  # Trend arrow
        table.add_column("TICKER", width=14, key="ticker")
        table.add_column("TYPE", width=5, key="type")  # Vulnerability type - MOST IMPORTANT
        table.add_column("SCORE", width=6, key="score")
        table.add_column("CVSS", width=5, key="cvss")
        table.add_column("RATING", width=8, key="rating")  # Exploit maturity
        table.add_column("INTEL", width=12, key="intel")  # KEV/RCE/ITW/NUCLEI signals
        table.add_column("SECTOR", width=12, key="sector")
        table.add_column("PUB", width=10, key="published")  # Publication date

        # Start timers for dynamic updates
        self._ticker_timer = self.set_interval(0.15, self._scroll_ticker)
        self._refresh_timer = self.set_interval(30.0, self._refresh_data)
        self._clock_timer = self.set_interval(1.0, self._update_clock)

        # Check terminal size for responsive layout hints
        terminal_width = self.size.width
        if terminal_width < 100:
            self.notify("⚠️ Terminal narrow - some columns hidden", severity="warning", timeout=3)
        elif terminal_width > 180:
            self.notify("📺 Wide terminal detected - full layout enabled", timeout=2)

        # Show startup notification with theme info
        theme_names = {"dark": "🌙", "light": "☀️", "high_contrast": "⚡", "hacker": "💀"}
        theme_icon = theme_names.get(self.app_color_theme, "")
        self.notify(f"{theme_icon} CVE Exchange ready │ Press ? for help", timeout=3)

        # Apply initial hunting mode settings (SNIPER by default)
        # This ensures time window and filters are properly set at startup
        self._on_hunting_mode_changed(HuntingMode.SNIPER)

        # Initial data load
        self.load_data()

    def on_unmount(self) -> None:
        """Clean up resources when app closes to prevent memory leaks."""
        # Stop all timers
        if self._ticker_timer:
            self._ticker_timer.stop()
            self._ticker_timer = None
        if self._refresh_timer:
            self._refresh_timer.stop()
            self._refresh_timer = None
        if self._clock_timer:
            self._clock_timer.stop()
            self._clock_timer = None
        if self._network_timer:
            self._network_timer.stop()
            self._network_timer = None

    def _scroll_ticker(self) -> None:
        """Scroll both tickers simultaneously."""
        from .error_handling import safe_query_one

        # Top Ticker: CVE-focused, scrolls left-to-right
        top_ticker = safe_query_one(self, "#top-ticker", TopTicker)
        if top_ticker:
            top_ticker.scroll_tick()

        # Bottom Ticker: Market intel, scrolls right-to-left
        bottom_ticker = safe_query_one(self, "#bottom-ticker", BottomTicker)
        if bottom_ticker:
            bottom_ticker.scroll_tick()

    def _update_clock(self) -> None:
        """Update the market time display."""
        from .error_handling import safe_query_one, safe_widget_update

        now = datetime.now(UTC)
        self.market_time = now.strftime("%H:%M:%S UTC")

        status = safe_query_one(self, "#status-bar", Static)
        if status:
            search_info = ""
            if self.search_query:
                search_info = f'[dim]│[/]  [bold yellow]🔍 "{self.search_query}"[/]  '
            safe_widget_update(
                status,
                lambda w: w.update(
                    f"[bold cyan]◆ MARKET TIME:[/] {self.market_time}  "
                    f"[dim]│[/]  [bold]CVEs:[/] {len(self._cves)}  "
                    f"{search_info}"
                    f"[dim]│[/]  Press [bold]?[/] for help"
                ),
                "clock update",
            )

    def _generate_market_intel_items(self) -> list[MarketIntelItem]:
        """Generate market intelligence items for the bottom ticker.

        This creates rich market context including:
        - Real-time market statistics
        - Top affected vendors
        - Trending vulnerability types
        - Recent critical alerts
        """
        items: list[MarketIntelItem] = []

        # Market Stats Segment
        if self._market_index:
            mi = self._market_index
            stats_content = (
                f"MARKET: {mi.total_cves:,} CVEs | "
                f"CRIT: {mi.total_critical:,} | "
                f"KEV: {mi.total_kev:,} | "
                f"RCE: {mi.total_rce:,} | "
                f"24h: +{mi.new_listings_24h:,}"
            )
            items.append(
                MarketIntelItem(
                    segment_type="market_stats",
                    content=stats_content,
                    priority=100,
                    style="bold cyan",
                )
            )

        # Top Vendors Segment
        if self._market_index and self._market_index.top_sectors:
            vendors = self._market_index.top_sectors[:5]
            vendor_parts = [f"{v[0].upper()[:8]}:{v[1]}" for v in vendors]
            vendor_content = "TOP VENDORS: " + " │ ".join(vendor_parts)
            items.append(
                MarketIntelItem(
                    segment_type="top_vendors",
                    content=vendor_content,
                    priority=80,
                    style="bold yellow",
                )
            )

        # Type Distribution from current CVEs
        if self._cves:
            type_counts: dict[str, int] = {}
            for cve in self._cves:
                for vt in cve.vuln_types[:1]:  # Primary type only
                    type_counts[vt] = type_counts.get(vt, 0) + 1
            if type_counts:
                sorted_types = sorted(type_counts.items(), key=lambda x: -x[1])[:5]
                type_parts = [f"{t[0]}:{t[1]}" for t in sorted_types]
                type_content = "VULN TYPES: " + " │ ".join(type_parts)
                items.append(
                    MarketIntelItem(
                        segment_type="trending_types",
                        content=type_content,
                        priority=70,
                        style="bold magenta",
                    )
                )

        # Critical Alerts
        if self._alerts:
            for alert in self._alerts[:3]:  # Top 3 alerts
                cve_id = alert.cve_id if hasattr(alert, "cve_id") else alert.get("cve_id", "")
                msg = alert.message if hasattr(alert, "message") else alert.get("message", "")
                severity = (
                    alert.severity if hasattr(alert, "severity") else alert.get("severity", "")
                )
                if severity == "critical":
                    style = "bold red"
                    priority = 95
                elif severity == "high":
                    style = "bold #ff8800"
                    priority = 85
                else:
                    style = "white"
                    priority = 60
                alert_content = f"⚠ {cve_id}: {msg[:50]}"
                items.append(
                    MarketIntelItem(
                        segment_type="alert", content=alert_content, priority=priority, style=style
                    )
                )

        # Score Statistics
        if self._cves:
            scores = [c.hot_score for c in self._cves if c.hot_score > 0]
            if scores:
                avg_score = sum(scores) / len(scores)
                max_score = max(scores)
                high_count = sum(1 for s in scores if s >= 30)
                score_content = (
                    f"SCORES: AVG={avg_score:.1f} | MAX={max_score:.1f} | HIGH(30+): {high_count}"
                )
                items.append(
                    MarketIntelItem(
                        segment_type="score_stats",
                        content=score_content,
                        priority=65,
                        style="bold green",
                    )
                )

        # Sort by priority (highest first)
        items.sort(key=lambda x: -x.priority)
        return items

    def _refresh_data(self) -> None:
        """Periodic data refresh (auto-refresh)."""
        self._is_auto_refresh = True
        self.load_data()

    @work(thread=True)
    def load_data(self) -> None:
        """Load data from database based on current view mode."""
        # PERF: Clear type cache when reloading data
        clear_type_cache()
        # Mark window counts cache as stale for refresh
        self._window_cve_counts_stale = True

        try:
            # Get CVEs based on view mode (using services layer)
            if self.view_mode == "watchlist":
                self._cves = self.services.cve.get_watchlist()
            elif self.view_mode == "portfolio":
                self._cves = self.services.cve.get_portfolio()
            else:
                # Determine limit based on hunting mode
                # SCOUT mode: show maximum CVEs for full reconnaissance
                # Other modes: limited for performance
                cve_limit = 1000 if self._current_hunting_mode == HuntingMode.SCOUT else 200

                # Show CVEs within current time window, filtered by criticality
                self._cves = self.services.cve.get_cves(
                    limit=cve_limit,
                    min_score=0.0,
                    hours=self.current_time_window,
                    sort_by="score",
                    critical_only=self.filter_critical_only,
                )

            # Get ticker items for Top Ticker (CVE-focused)
            self._ticker_items = self.services.cve.get_ticker_items(limit=20)

            # Get market index
            self._market_index = self.services.cve.get_market_index()

            # Generate market intel items for Bottom Ticker
            self._market_intel_items = self._generate_market_intel_items()

            # Get top movers
            self._gainers = self.services.cve.get_biggest_gainers(limit=5)
            self._losers = self.services.cve.get_biggest_losers(limit=5)

            # Get new listings (use current time window)
            self._new_listings = self.services.cve.get_new_listings(hours=self.current_time_window, limit=10)

            # Process CVEs through AlertManager to generate real-time alerts
            self._alert_manager.process_cves(self._cves)

            # Get alerts - merge AlertManager alerts with database alerts
            db_alerts = self.services.cve.get_recent_alerts(limit=5)
            manager_alerts = self._alert_manager.get_alerts(limit=10)
            self._alerts = manager_alerts + db_alerts

            # Update UI from thread
            self.call_from_thread(self._update_display)

        except Exception as e:
            error_msg = f"{type(e).__name__}: {e}"
            self.call_from_thread(
                lambda: self.notify(f"Error loading data: {error_msg}", severity="error")
            )

    def _update_display(self) -> None:
        """Update all display elements."""
        # Update table
        self._populate_table()

        # Update Top Ticker (CVE-focused, left-to-right)
        try:
            top_ticker = self.query_one("#top-ticker", TopTicker)
            top_ticker.update_items(self._ticker_items)
        except Exception as e:
            logger.debug(f"Top ticker update failed: {e}")

        # Update Bottom Ticker (Market Intel, right-to-left)
        try:
            bottom_ticker = self.query_one("#bottom-ticker", BottomTicker)
            bottom_ticker.update_items(self._market_intel_items)
        except Exception as e:
            logger.debug(f"Bottom ticker update failed: {e}")

        # Update market index
        if self._market_index:
            index_panel = self.query_one("#market-index", MarketIndexPanel)
            index_panel.update_index(self._market_index)

        # Update top movers
        try:
            movers_panel = self.query_one("#top-movers", TopMoversPanel)
            movers_panel.update_movers(self._gainers, self._losers)
        except Exception as e:
            logger.debug(f"Top movers update failed: {e}")

        # Update new listings
        try:
            listings_panel = self.query_one("#new-listings", NewListingsPanel)
            listings_panel.update_listings(self._new_listings)
        except Exception as e:
            logger.debug(f"New listings update failed: {e}")

        # Update alerts
        try:
            alerts_panel = self.query_one("#alerts-panel", AlertsPanel)
            alerts_panel.update_alerts(self._alerts)
        except Exception as e:
            logger.debug(f"Alerts panel update failed: {e}")

        # Update breaking news (show most critical alert)
        try:
            breaking_panel = self.query_one("#breaking-news", BreakingNewsPanel)
            critical_alert = None
            for alert in self._alerts:
                severity = (
                    alert.severity if hasattr(alert, "severity") else alert.get("severity", "")
                )
                if severity == "critical":
                    cve_id = alert.cve_id if hasattr(alert, "cve_id") else alert.get("cve_id", "")
                    msg = alert.message if hasattr(alert, "message") else alert.get("message", "")
                    critical_alert = f"{cve_id}: {msg}"
                    break
            breaking_panel.update_news(critical_alert)
        except Exception as e:
            logger.debug(f"Breaking news update failed: {e}")

        # Update stats bar with real-time counts including type distribution
        try:
            stats_bar = self.query_one("#stats-bar", StatsBar)
            # Compute stats from current CVE list and market index
            total = len(self._cves)
            critical = sum(1 for cve in self._cves if cve.hot_score >= 50)
            kev = sum(1 for cve in self._cves if cve.kev)
            rce = sum(1 for cve in self._cves if cve.is_rce)
            weaponized = sum(
                1
                for cve in self._cves
                if cve.exploit_maturity not in (ExploitMaturity.NONE, ExploitMaturity.CLAIMED)
            )
            # Get from market index if available
            last_1h = 0
            last_24h = 0
            if self._market_index:
                last_24h = self._market_index.new_listings_24h
                # Estimate 1h from new_listings if available
                last_1h = (
                    len(
                        [
                            cve
                            for cve in self._new_listings
                            if cve.published_at
                            and (
                                datetime.now(UTC) - cve.published_at.replace(tzinfo=UTC)
                            ).total_seconds()
                            < 3600
                        ]
                    )
                    if self._new_listings
                    else 0
                )

            # Compute type counts using _compute_vuln_type for accurate detection
            auth_count = sum(
                1
                for cve in self._cves
                if "Auth Bypass" in (cve.vuln_types or []) or _compute_vuln_type(cve) == "AUTH"
            )
            sqli_count = sum(
                1
                for cve in self._cves
                if "SQL Injection" in (cve.vuln_types or []) or _compute_vuln_type(cve) == "SQLI"
            )
            ssrf_count = sum(
                1
                for cve in self._cves
                if "SSRF" in (cve.vuln_types or []) or _compute_vuln_type(cve) == "SSRF"
            )
            priv_count = sum(
                1
                for cve in self._cves
                if "Privilege Escalation" in (cve.vuln_types or [])
                or _compute_vuln_type(cve) == "PRIV"
            )
            mem_count = sum(
                1
                for cve in self._cves
                if "Memory Corruption" in (cve.vuln_types or []) or _compute_vuln_type(cve) == "MEM"
            )
            deser_count = sum(
                1
                for cve in self._cves
                if "Deserialization" in (cve.vuln_types or []) or _compute_vuln_type(cve) == "DESER"
            )

            stats_bar.update_stats(
                total=total,
                critical=critical,
                kev=kev,
                rce=rce,
                weaponized=weaponized,
                last_1h=last_1h,
                last_24h=last_24h,
                auth=auth_count,
                sqli=sqli_count,
                ssrf=ssrf_count,
                priv=priv_count,
                mem=mem_count,
                deser=deser_count,
            )
        except Exception as e:
            logger.debug(f"Stats bar update failed: {e}")

        # Update TimeWindowSelector with CVE counts per window
        try:
            time_selector = self.query_one("#time-window-selector", TimeWindowSelector)
            # Get counts for all windows - use cached counts if available
            # Pass critical_only filter to match what's shown in table
            if not hasattr(self, "_window_cve_counts") or self._window_cve_counts_stale:
                window_hours = [w[0] for w in TimeWindowSelector.WINDOWS]
                self._window_cve_counts = self.services.cve.count_cves_by_windows(
                    window_hours,
                    filters={"critical_only": self.filter_critical_only},
                )
                self._window_cve_counts_stale = False
            time_selector.update_cve_counts(self._window_cve_counts)
        except Exception as e:
            logger.debug(f"Time window selector update failed: {e}")

        # Notify only on manual refresh, not auto-refresh
        if len(self._cves) > 0 and not self._is_auto_refresh:
            self.notify(f"Loaded {len(self._cves)} critical CVEs", timeout=2)
        # Reset auto-refresh flag
        self._is_auto_refresh = False

    def _update_floor_title(self, count: int) -> None:
        """Update the floor title with current filters and sort."""
        try:
            title = self.query_one("#floor-title", Static)
            sort_label = self.SORT_LABELS.get(self.current_sort, "Hot Score")
            view_label = self.VIEW_LABELS.get(self.view_mode, "All")
            time_label = self.TIME_LABELS.get(
                self.current_time_window, f"{self.current_time_window}h"
            )

            # Build filter indicators
            filters = []
            if self.filter_critical_only:
                filters.append("[bold red]CRIT[/]")
            if self.filter_kev:
                filters.append("[red]KEV[/]")
            if self.filter_rce:
                filters.append("[magenta]RCE[/]")
            if self.filter_exploit:
                filters.append("[yellow]EXP[/]")
            if self.filter_auth:
                filters.append("[cyan]AUTH[/]")
            if self.filter_mem:
                filters.append("[blue]MEM[/]")
            if self.filter_sqli:
                filters.append("[green]SQLI[/]")
            if self.filter_ssrf:
                filters.append("[yellow]SSRF[/]")
            if self.filter_priv:
                filters.append("[red]PRIV[/]")
            if self.filter_deser:
                filters.append("[magenta]DESER[/]")
            # Advanced Bug Bounty Filters
            if self.filter_bounty_ready:
                filters.append("[bold yellow]🎯BOUNTY[/]")
            if self.filter_fresh:
                filters.append("[bold green]⚡FRESH[/]")
            if self.filter_quick_wins:
                filters.append("[bold cyan]💎QUICK[/]")
            if self.filter_low_complexity:
                filters.append("[green]🔓LOW-AC[/]")
            if self.filter_vendor:
                filters.append(f"[blue]VENDOR:{self.filter_vendor[:10]}[/]")

            filter_str = " ".join(filters) if filters else ""

            # Auto-refresh indicator
            if self._refresh_timer:
                refresh_interval = self._get_refresh_interval()
                auto_refresh = f"[green]⟳{refresh_interval}s[/]"
            else:
                auto_refresh = "[yellow]⟳OFF[/]"

            # Build title based on view mode
            if self.view_mode != "all":
                view_color = "yellow" if self.view_mode == "watchlist" else "cyan"
                title_prefix = f"[bold {view_color}]═══ {view_label.upper()} ═══[/]"
            else:
                title_prefix = (
                    "[bold red]═══ CRITICAL CVE EXCHANGE ═══[/]"
                    if self.filter_critical_only
                    else "[bold]═══ TRADING FLOOR ═══[/]"
                )

            title.update(
                f"{title_prefix}  "
                f"[dim]Window:[/] [cyan]{time_label}[/]  "
                f"{auto_refresh}  "
                f"[dim]Sort:[/] [magenta]{sort_label}[/]  "
                f"{filter_str + '  ' if filter_str else ''}"
                f"[dim]Showing:[/] [green]{count}[/] CVEs"
            )
        except Exception as e:
            logger.debug(f"Trading floor title update failed: {e}")

    def _apply_search_filter(self, cves: list[CVEStock]) -> list[CVEStock]:
        """Apply search query filter to CVE list.

        Supports special prefixes:
        - 'cwe-89' or 'cwe:89' for CWE search
        - 'type:rce' for vulnerability type search
        """
        query = self.search_query.lower().strip()
        if not query:
            return cves

        cwe_match = query.startswith("cwe-") or query.startswith("cwe:")
        type_match = query.startswith("type:")

        if cwe_match:
            cwe_search = query.replace("cwe:", "cwe-").upper()
            return [cve for cve in cves if cve.cwe and cwe_search in cve.cwe.upper()]
        elif type_match:
            type_search = query[5:].upper()
            return [
                cve
                for cve in cves
                if any(type_search in t.upper() for t in (cve.vuln_types or []))
                or (cve.is_rce and type_search in "RCE")
                or type_search in _compute_vuln_type(cve)
            ]
        else:
            # General search across all fields
            return [
                cve
                for cve in cves
                if query in cve.cve_id.lower()
                or query in cve.sector.lower()
                or any(query in p.lower() for p in cve.products)
                or any(query in v.lower() for v in cve.vendors)
                or (cve.cwe and query in cve.cwe.lower())
                or any(query in t.lower() for t in (cve.vuln_types or []))
                or (cve.description and query in cve.description.lower())
            ]

    def _apply_vuln_type_filters(self, cves: list[CVEStock]) -> list[CVEStock]:
        """Apply vulnerability type toggle filters (KEV, RCE, exploit, etc.)."""
        result = cves

        if self.filter_kev:
            result = [cve for cve in result if cve.kev]
        if self.filter_rce:
            result = [cve for cve in result if cve.is_rce]
        if self.filter_exploit:
            result = [
                cve
                for cve in result
                if cve.exploit_maturity not in (ExploitMaturity.NONE, ExploitMaturity.CLAIMED)
            ]
        if self.filter_auth:
            result = [
                cve
                for cve in result
                if "Auth Bypass" in (cve.vuln_types or []) or _compute_vuln_type(cve) == "AUTH"
            ]
        if self.filter_mem:
            result = [
                cve
                for cve in result
                if "Memory Corruption" in (cve.vuln_types or []) or _compute_vuln_type(cve) == "MEM"
            ]
        if self.filter_sqli:
            result = [
                cve
                for cve in result
                if "SQL Injection" in (cve.vuln_types or []) or _compute_vuln_type(cve) == "SQLI"
            ]
        if self.filter_ssrf:
            result = [
                cve
                for cve in result
                if "SSRF" in (cve.vuln_types or []) or _compute_vuln_type(cve) == "SSRF"
            ]
        if self.filter_priv:
            result = [
                cve
                for cve in result
                if "Privilege Escalation" in (cve.vuln_types or [])
                or _compute_vuln_type(cve) == "PRIV"
            ]
        if self.filter_deser:
            result = [
                cve
                for cve in result
                if "Deserialization" in (cve.vuln_types or []) or _compute_vuln_type(cve) == "DESER"
            ]

        return result

    def _apply_bounty_filters(self, cves: list[CVEStock]) -> list[CVEStock]:
        """Apply advanced bug bounty filters."""
        result = cves

        if self.filter_bounty_ready:
            result = [
                cve
                for cve in result
                if cve.hot_score >= 60.0
                and cve.exploit_maturity not in (ExploitMaturity.NONE, ExploitMaturity.CLAIMED)
                and cve.attack_vector == "network"
                and cve.requires_auth in ("false", "unknown")
            ]

        if self.filter_fresh:
            fresh_cutoff = datetime.now(UTC) - timedelta(minutes=10)
            result = [
                cve
                for cve in result
                if cve.last_modified_at and cve.last_modified_at >= fresh_cutoff
            ]

        if self.filter_quick_wins:
            result = [
                cve
                for cve in result
                if cve.hot_score >= 70.0
                and cve.exploit_maturity not in (ExploitMaturity.NONE, ExploitMaturity.CLAIMED)
                and cve.requires_auth in ("false", "unknown")
                and cve.attack_vector == "network"
            ]

        if self.filter_low_complexity:
            result = [
                cve
                for cve in result
                if cve.attack_vector == "network" and cve.requires_auth in ("false", "unknown")
            ]

        if self.filter_vendor:
            vendor_search = self.filter_vendor.lower()
            result = [
                cve for cve in result if any(vendor_search in v.lower() for v in cve.vendors)
            ]

        return result

    def _build_table_row(
        self, cve: CVEStock, now: datetime
    ) -> tuple[Text, str, Text, Text, str, Text, Text, str, Text]:
        """Build a single table row for a CVE.

        Returns tuple of cells: (trend, ticker, type, score, cvss, rating, intel, sector, pub_date)
        """
        # Trend arrow
        arrow, arrow_color = get_trend_arrow(cve.trend, cve.score_change)
        trend_cell = Text.from_markup(f"[{arrow_color}]{arrow}[/]")

        # Ticker
        ticker = cve.cve_id.replace("CVE-", "")

        # Type
        type_markup, _ = get_vuln_type_display(cve)
        type_cell = Text.from_markup(type_markup)

        # Score
        score_color = get_score_color(cve.hot_score)
        score_cell = Text.from_markup(f"[{score_color}]{cve.hot_score:.0f}[/]")

        # CVSS
        cvss = cve.cvss_v4_score or cve.cvss_v3_score or 0
        cvss_cell = f"{cvss:.1f}" if cvss else "-"

        # Rating
        rating_cell = Text.from_markup(get_rating_badge(cve.exploit_maturity))

        # Intel signals
        intel = []
        if cve.kev:
            intel.append(_INTEL_KEV)
        if cve.is_rce:
            intel.append(_INTEL_RCE)
        if cve.ransomware_use:
            intel.append(_INTEL_RANSOMWARE)
        if cve.inthewild_reported:
            intel.append(_INTEL_ITW)
        if cve.epss_percentile and cve.epss_percentile >= 0.95:
            intel.append(_INTEL_HIGH_EPSS)
        if cve.exploit_links and cve.exploit_maturity in (
            ExploitMaturity.POC_PUBLIC,
            ExploitMaturity.EXPLOIT_PUBLIC,
        ):
            intel.append(_INTEL_POC)
        if cve.has_nuclei_template:
            intel.append(_INTEL_NUCLEI)
        intel_cell = Text.from_markup(" ".join(intel) if intel else _EMPTY_CELL)

        # Sector
        sector = cve.sector[:10] if cve.sector else "-"

        # Publication date
        if cve.published_at:
            pub_date = cve.published_at.strftime("%y-%m-%d")
            try:
                pub_dt = (
                    cve.published_at
                    if cve.published_at.tzinfo
                    else cve.published_at.replace(tzinfo=UTC)
                )
                age_hours = (now - pub_dt).total_seconds() / 3600
            except (TypeError, AttributeError):
                age_hours = 720
            if age_hours < 24:
                pub_cell = Text.from_markup(f"[bold green]{pub_date}[/]")
            elif age_hours < 72:
                pub_cell = Text.from_markup(f"[green]{pub_date}[/]")
            elif age_hours < 168:
                pub_cell = Text.from_markup(f"[yellow]{pub_date}[/]")
            else:
                pub_cell = Text.from_markup(f"[dim]{pub_date}[/]")
        else:
            pub_cell = Text.from_markup(_EMPTY_CELL)

        return (trend_cell, ticker, type_cell, score_cell, cvss_cell, rating_cell, intel_cell, sector, pub_cell)

    def _update_sidebar_widgets(self, filtered_cves: list[CVEStock]) -> None:
        """Update all sidebar intelligence widgets with filtered CVE data."""
        # Golden Opportunities
        try:
            golden_opps = self.query_one("#golden-opportunities", GoldenOpportunities)
            try:
                mode_selector = self.query_one("#hunting-mode", HuntingModeSelector)
                current_mode = mode_selector.get_current_mode()
            except Exception as e:
                logger.debug(f"Hunting mode selector not available, using SNIPER: {e}")
                current_mode = HuntingMode.SNIPER
            golden_opps.update_from_filtered_cves(filtered_cves, current_mode)
        except Exception as e:
            logger.debug(f"Golden opportunities update failed: {e}")

        # Fresh Drops
        try:
            fresh_drops = self.query_one("#fresh-drops", FreshDrops)
            fresh_drops.update_from_filtered_cves(filtered_cves)
        except Exception as e:
            logger.debug(f"Fresh drops update failed: {e}")

        # Bounty Radar
        try:
            bounty_radar = self.query_one("#bounty-radar", BountyRadar)
            bounty_radar.update_from_filtered_cves(filtered_cves)
        except Exception as e:
            logger.debug(f"Bounty radar update failed: {e}")

        # Exploitability Snapshot
        try:
            exploit_snapshot = self.query_one("#exploitability-snapshot", ExploitabilitySnapshot)
            exploit_snapshot.update_from_filtered_cves(filtered_cves)
        except Exception as e:
            logger.debug(f"Exploitability snapshot update failed: {e}")

        # Threat Landscape
        try:
            threat_landscape = self.query_one("#threat-landscape", ThreatLandscape)
            threat_landscape.update_from_filtered_cves(filtered_cves)
        except Exception as e:
            logger.debug(f"Threat landscape update failed: {e}")

        # Pattern Radar
        try:
            pattern_radar = self.query_one("#pattern-radar", PatternDetector)
            pattern_radar.update_from_filtered_cves(filtered_cves)
        except Exception as e:
            logger.debug(f"Pattern radar update failed: {e}")

    def _populate_table(self) -> None:
        """Populate the trading floor table with search, filter, and sort."""
        table = self.query_one("#cve-table", DataTable)

        # Save current selection before clearing
        saved_cve_id = self._selected_cve_id
        if table.cursor_coordinate and table.row_count > 0:
            try:
                row_key = table.coordinate_to_cell_key(table.cursor_coordinate).row_key
                if row_key and row_key.value:
                    saved_cve_id = str(row_key.value)
            except Exception as e:
                logger.debug(f"Failed to get cursor row key: {e}")

        table.clear()

        # Apply filters using helper methods (reduces cyclomatic complexity)
        filtered_cves = list(self._cves)
        filtered_cves = self._apply_search_filter(filtered_cves)
        filtered_cves = self._apply_vuln_type_filters(filtered_cves)
        filtered_cves = self._apply_bounty_filters(filtered_cves)

        # Apply sorting
        sort_fn = _SORT_KEY_MAP.get(self.current_sort, _sort_by_hot_score)
        filtered_cves.sort(key=sort_fn)

        # Update UI components
        self._update_floor_title(len(filtered_cves))
        self._update_sidebar_widgets(filtered_cves)

        # PERF: Cache current time outside loop (used for age calculations)
        now = datetime.now(UTC)

        # Build and add rows using helper method
        for cve in filtered_cves:
            row = self._build_table_row(cve, now)
            table.add_row(*row, key=cve.cve_id)

        # Restore cursor position if we had a saved selection
        if saved_cve_id and table.row_count > 0:
            try:
                # Find the row index for the saved CVE ID
                for idx, cve in enumerate(filtered_cves):
                    if cve.cve_id == saved_cve_id:
                        table.move_cursor(row=idx)
                        self._selected_cve_id = saved_cve_id
                        break
            except Exception as e:
                logger.debug(f"Failed to restore cursor position: {e}")

        # Update ChainOpportunities with full CVE list for related CVE discovery
        try:
            chain = self.query_one("#chain-opportunities", ChainOpportunities)
            chain.set_cve_list(self._cves)
        except Exception as e:
            logger.debug(f"Chain opportunities update failed: {e}")

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        """Update detail panel when row is highlighted."""
        if event.row_key and event.row_key.value:
            cve_id = str(event.row_key.value)
            # Save selection for cursor restoration across refreshes
            self._selected_cve_id = cve_id
            for cve in self._cves:
                if cve.cve_id == cve_id:
                    self.selected_cve = cve
                    # Track in session history
                    self._add_to_session_history(cve_id)
                    # Update all widgets
                    header = self.query_one("#cve-header", CVEHeader)
                    header.update_cve(cve)
                    signals = self.query_one("#exploit-signals", ExploitationSignals)
                    signals.update_cve(cve)
                    exposure = self.query_one("#exposure-intel", ExposureIntel)
                    exposure.update_cve(cve)
                    threat = self.query_one("#threat-context", ThreatContext)
                    threat.update_cve(cve)
                    chain = self.query_one("#chain-opportunities", ChainOpportunities)
                    chain.update_cve(cve)
                    detail = self.query_one("#cve-detail", CVEDetailPanel)
                    detail.update_cve(cve)
                    break

    # Sync methods (action_refresh, action_update, _run_quick_update,
    # action_full_sync, _run_full_sync) moved to SyncMixin

    # action_search moved to SearchMixin

    def on_input_changed(self, event: Input.Changed) -> None:
        """Handle search input changes."""
        if event.input.id == "search-input":
            self.search_query = event.value
            self._populate_table()

    # action_clear_selection moved to SearchMixin

    # action_toggle_fullscreen moved to ViewModeMixin

    # action_help and _show_help_part_2 moved to HelpMixin

    # action_add_to_watchlist and action_add_to_portfolio moved to PortfolioMixin

    # action_cycle_view_mode, action_cycle_theme, action_cycle_hunting_mode,
    # _on_hunting_mode_changed, action_toggle_fullscreen moved to ViewModeMixin

    def action_show_details(self) -> None:
        """Show full details of selected CVE."""
        if self.selected_cve:
            # Scroll detail panel into view and notify
            detail = self.query_one("#cve-detail", CVEDetailPanel)
            detail.scroll_visible()
            self.notify(f"Viewing {self.selected_cve.cve_id}", timeout=1)

    # action_open_nvd moved to ExternalLinksMixin

    # Clipboard methods (action_copy_cve_id, _copy_to_clipboard, action_copy_full_info,
    # action_copy_nvd_url, action_copy_exploit_urls) moved to ExportMixin

    # action_open_github_search, action_open_exploitdb_search moved to ExternalLinksMixin

    # _add_to_session_history moved to SessionMixin

    # action_show_session_history moved to SessionMixin

    # Filter methods (action_focus_next, action_cycle_sort, action_toggle_*)
    # moved to FiltersMixin and NavigationMixin

    # Time window methods (action_cycle_time_window, action_cycle_time_window_reverse)
    # moved to TimeWindowMixin

    # _get_refresh_interval and _adjust_refresh_interval moved to TimeWindowMixin

    # action_toggle_auto_refresh, action_toggle_network_update, _periodic_network_update
    # moved to SyncMixin

    # Export methods (action_export_view, action_export_csv) moved to ExportMixin

    # action_mark_for_compare, action_show_comparison moved to CompareMixin

    # ===== Session Intelligence Actions =====
    # Session methods (action_tag_interesting, action_add_to_queue,
    # action_add_note, action_export_session) moved to SessionMixin


def run_app(db_path: Path | None = None) -> None:
    """Run the CVE Exchange TUI."""
    if db_path is None:
        db_path = settings.db_path

    settings.ensure_dirs()
    db = init_database(db_path)

    app = CVEExchangeApp(db)
    app.run()
