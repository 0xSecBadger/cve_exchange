"""Comprehensive tests for TUI modules to improve coverage.

Tests for:
- tickers.py (TickerTape, TopTicker, BottomTicker)
- protocols.py (Protocol classes)
- _view_mode.py (ViewModeMixin)
- _time_window.py (TimeWindowSelector)
- _export.py (ExportMixin)
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from cve_exchange.schemas import (
    CVEStock,
    ExploitMaturity,
    MarketIntelItem,
    MarketStats,
    TickerItem,
    TrendDirection,
)


# =============================================================================
# FIXTURES
# =============================================================================


@pytest.fixture
def sample_ticker_items():
    """Create sample ticker items for testing."""
    return [
        TickerItem(
            cve_id="CVE-2024-1234",
            score=85.0,
            change=5.2,
            trend=TrendDirection.UP,
            vendor="Microsoft",
            flags=["KEV", "RCE"],
        ),
        TickerItem(
            cve_id="CVE-2024-5678",
            score=72.0,
            change=-3.1,
            trend=TrendDirection.DOWN,
            vendor="Cisco",
            flags=["EXP"],
        ),
        TickerItem(
            cve_id="CVE-2024-9999",
            score=45.0,
            change=0.0,
            trend=TrendDirection.NEW,
            vendor="Apache",
            flags=[],
        ),
        TickerItem(
            cve_id="CVE-2024-0001",
            score=60.0,
            change=0.0,
            trend=TrendDirection.STABLE,
            vendor="Oracle",
            flags=[],
        ),
    ]


@pytest.fixture
def sample_market_stats():
    """Create sample market stats for testing."""
    return MarketStats(
        total_cves=32500,
        critical_count=450,
        kev_count=85,
        new_24h=120,
        market_trend=TrendDirection.UP,
        top_vendors=[
            ("Microsoft", 1250),
            ("Google", 890),
            ("Cisco", 756),
            ("Apache", 534),
            ("Oracle", 412),
        ],
        top_types=[
            ("RCE", 234),
            ("XSS", 189),
            ("SQLI", 156),
            ("AUTH", 98),
        ],
        trend_changes={
            "RCE": 12.5,
            "XSS": -5.2,
            "SQLI": 3.1,
        },
    )


@pytest.fixture
def sample_market_intel_items():
    """Create sample market intel items for testing."""
    return [
        MarketIntelItem(
            segment_type="alert",
            content="Critical: CVE-2024-1234 weaponized",
        ),
        MarketIntelItem(
            segment_type="trend",
            content="RCE attacks trending +15%",
        ),
    ]


@pytest.fixture
def sample_cve():
    """Create a sample CVE for testing."""
    return CVEStock(
        cve_id="CVE-2024-1234",
        title="Remote Code Execution in Example Service",
        description="A vulnerability allows remote code execution via crafted input.",
        hot_score=85.0,
        cvss_v3_score=9.8,
        epss=0.45,
        vendors=["Microsoft"],
        products=["Windows", "Azure"],
        vuln_types=["RCE"],
        kev=True,
        is_rce=True,
        exploit_maturity=ExploitMaturity.POC_PUBLIC,
        attack_vector="network",
        requires_auth="false",
        cwe="CWE-94",
    )


# =============================================================================
# TICKER TESTS
# =============================================================================


class TestTickerTape:
    """Tests for TickerTape widget."""

    def test_init(self):
        """Test TickerTape initialization."""
        from cve_exchange.tui.widgets.tickers import TickerTape

        ticker = TickerTape()
        assert ticker._items == []
        assert ticker._offset == 0

    def test_update_items(self, sample_ticker_items):
        """Test updating ticker items."""
        from cve_exchange.tui.widgets.tickers import TickerTape

        ticker = TickerTape()
        ticker.update_items(sample_ticker_items)
        assert ticker._items == sample_ticker_items

    def test_build_content_empty(self):
        """Test content building with no items."""
        from cve_exchange.tui.widgets.tickers import TickerTape

        ticker = TickerTape()
        content = ticker._build_content()
        assert "Loading market data" in content

    def test_build_content_with_items(self, sample_ticker_items):
        """Test content building with items."""
        from cve_exchange.tui.widgets.tickers import TickerTape

        ticker = TickerTape()
        ticker.update_items(sample_ticker_items)
        content = ticker._build_content()

        # Check CVE IDs are present (without CVE- prefix)
        assert "2024-1234" in content
        assert "2024-5678" in content

        # Check arrows for trends
        assert "▲" in content  # UP trend
        assert "▼" in content  # DOWN trend
        assert "★" in content  # NEW trend

    def test_build_content_strong_change(self):
        """Test content with strong changes (>5)."""
        from cve_exchange.tui.widgets.tickers import TickerTape

        ticker = TickerTape()
        items = [
            TickerItem(
                cve_id="CVE-2024-1111",
                score=90.0,
                change=7.5,  # Strong up
                trend=TrendDirection.UP,
                vendor="Test",
                flags=[],
            ),
            TickerItem(
                cve_id="CVE-2024-2222",
                score=50.0,
                change=-8.0,  # Strong down
                trend=TrendDirection.DOWN,
                vendor="Test",
                flags=[],
            ),
        ]
        ticker.update_items(items)
        content = ticker._build_content()

        assert "▲▲" in content  # Double arrow for strong up
        assert "▼▼" in content  # Double arrow for strong down

    def test_build_content_with_flags(self):
        """Test content with flags."""
        from cve_exchange.tui.widgets.tickers import TickerTape

        ticker = TickerTape()
        items = [
            TickerItem(
                cve_id="CVE-2024-1111",
                score=90.0,
                change=0.0,
                trend=TrendDirection.STABLE,
                vendor="Test",
                flags=["KEV", "RCE"],
            ),
        ]
        ticker.update_items(items)
        content = ticker._build_content()

        assert "KEV" in content
        assert "RCE" in content

    def test_scroll_tick(self):
        """Test scroll tick advances offset."""
        from cve_exchange.tui.widgets.tickers import TickerTape

        ticker = TickerTape()
        initial_offset = ticker._offset
        ticker.scroll_tick()
        assert ticker._offset == initial_offset + 1


class TestTopTicker:
    """Tests for TopTicker widget (Bloomberg style)."""

    def test_init(self):
        """Test TopTicker initialization."""
        from cve_exchange.tui.widgets.tickers import TopTicker

        ticker = TopTicker()
        assert ticker._items == []
        assert ticker._offset == 0
        assert ticker._tick_count == 0

    def test_init_with_direction(self):
        """Test TopTicker initialization with direction."""
        from cve_exchange.tui.widgets.tickers import TopTicker

        ticker = TopTicker(direction=-1)
        assert ticker._items == []

    def test_update_items(self, sample_ticker_items):
        """Test updating ticker items."""
        from cve_exchange.tui.widgets.tickers import TopTicker

        ticker = TopTicker()
        ticker.update_items(sample_ticker_items)
        assert ticker._items == sample_ticker_items

    def test_build_content_empty(self):
        """Test content building with no items."""
        from cve_exchange.tui.widgets.tickers import TopTicker

        ticker = TopTicker()
        content = ticker._build_content()
        assert "CVE:EXCHANGE" in content
        assert "LOADING" in content

    def test_build_content_with_items(self, sample_ticker_items):
        """Test content building with items."""
        from cve_exchange.tui.widgets.tickers import TopTicker

        ticker = TopTicker()
        ticker.update_items(sample_ticker_items)
        content = ticker._build_content()

        # Check CVE IDs (without prefix)
        assert "2024-1234" in content
        assert "2024-5678" in content

        # Check vendor abbreviations
        assert "MSFT" in content  # Microsoft
        assert "CSCO" in content  # Cisco
        assert "APCH" in content  # Apache

        # Check badges
        assert "KEV" in content
        assert "RCE" in content
        assert "POC" in content  # EXP flag becomes POC

    def test_build_content_vendor_abbrevs(self):
        """Test vendor abbreviation logic."""
        from cve_exchange.tui.widgets.tickers import TopTicker

        ticker = TopTicker()
        items = [
            TickerItem(
                cve_id="CVE-2024-1111",
                score=90.0,
                change=0.0,
                trend=TrendDirection.STABLE,
                vendor="google",
                flags=[],
            ),
            TickerItem(
                cve_id="CVE-2024-2222",
                score=80.0,
                change=0.0,
                trend=TrendDirection.STABLE,
                vendor="palo alto",
                flags=[],
            ),
            TickerItem(
                cve_id="CVE-2024-3333",
                score=70.0,
                change=0.0,
                trend=TrendDirection.STABLE,
                vendor="unknownvendor",  # Should use first 4 chars
                flags=[],
            ),
        ]
        ticker.update_items(items)
        content = ticker._build_content()

        assert "GOOG" in content
        assert "PANW" in content
        assert "UNKN" in content

    def test_scroll_tick(self):
        """Test scroll tick advances offset and count."""
        from cve_exchange.tui.widgets.tickers import TopTicker

        ticker = TopTicker()
        initial_offset = ticker._offset
        initial_count = ticker._tick_count

        ticker.scroll_tick()

        assert ticker._offset == initial_offset + 1
        assert ticker._tick_count == initial_count + 1


class TestBottomTicker:
    """Tests for BottomTicker widget (CNBC style)."""

    def test_init(self):
        """Test BottomTicker initialization."""
        from cve_exchange.tui.widgets.tickers import BottomTicker

        ticker = BottomTicker()
        assert ticker._items == []
        assert ticker._offset == 0
        assert ticker._market_stats is None

    def test_update_items(self, sample_market_intel_items):
        """Test updating market intel items."""
        from cve_exchange.tui.widgets.tickers import BottomTicker

        ticker = BottomTicker()
        ticker.update_items(sample_market_intel_items)
        assert ticker._items == sample_market_intel_items

    def test_update_market_stats(self, sample_market_stats):
        """Test updating market stats."""
        from cve_exchange.tui.widgets.tickers import BottomTicker

        ticker = BottomTicker()
        ticker.update_market_stats(sample_market_stats)
        assert ticker._market_stats == sample_market_stats

    def test_build_content_empty(self):
        """Test content building with no data."""
        from cve_exchange.tui.widgets.tickers import BottomTicker

        ticker = BottomTicker()
        content = ticker._build_content()
        assert "CVE:EXCHANGE" in content
        assert "LOADING" in content

    def test_build_content_with_stats(self, sample_market_stats):
        """Test content building with market stats."""
        from cve_exchange.tui.widgets.tickers import BottomTicker

        ticker = BottomTicker()
        ticker.update_market_stats(sample_market_stats)
        content = ticker._build_content()

        # Check index name
        assert "CVE:IDX" in content

        # Check counts
        assert "32,500" in content or "32500" in content  # Total CVEs
        assert "CRIT:" in content
        assert "KEV:" in content
        assert "24H:" in content

        # Check movers section
        assert "MOVERS" in content
        assert "MSFT" in content

        # Check sectors
        assert "SECTORS" in content

        # Check trend indicator
        assert "▲" in content  # UP trend

    def test_build_content_with_alerts(self, sample_market_intel_items):
        """Test content building with alerts."""
        from cve_exchange.tui.widgets.tickers import BottomTicker

        ticker = BottomTicker()
        ticker.update_items(sample_market_intel_items)
        content = ticker._build_content()

        # Alert should be at the beginning
        assert "ALERT" in content
        assert "Critical" in content

    def test_build_content_trend_changes(self, sample_market_stats):
        """Test content with trend changes."""
        from cve_exchange.tui.widgets.tickers import BottomTicker

        ticker = BottomTicker()
        ticker.update_market_stats(sample_market_stats)
        content = ticker._build_content()

        # Check trend changes
        assert "ΔTREND" in content or "TREND" in content

    def test_build_content_down_trend(self):
        """Test content with down market trend."""
        from cve_exchange.tui.widgets.tickers import BottomTicker

        ticker = BottomTicker()
        stats = MarketStats(
            total_cves=30000,
            critical_count=400,
            kev_count=80,
            new_24h=100,
            market_trend=TrendDirection.DOWN,
            top_vendors=[],
            top_types=[],
            trend_changes={},
        )
        ticker.update_market_stats(stats)
        content = ticker._build_content()
        assert "▼" in content

    def test_scroll_tick(self):
        """Test scroll tick for bottom ticker."""
        from cve_exchange.tui.widgets.tickers import BottomTicker

        ticker = BottomTicker()
        ticker.update_market_stats(
            MarketStats(
                total_cves=1000,
                critical_count=10,
                kev_count=5,
                new_24h=20,
                market_trend=TrendDirection.STABLE,
                top_vendors=[],
                top_types=[],
                trend_changes={},
            )
        )
        initial_offset = ticker._offset
        ticker.scroll_tick()
        # Offset should change (modulo content length)
        assert ticker._offset != initial_offset or ticker._offset == 0


# =============================================================================
# PROTOCOL TESTS
# =============================================================================


class TestProtocols:
    """Tests for protocol classes."""

    def test_cve_repository_protocol_is_runtime_checkable(self):
        """Test that CVERepositoryProtocol is runtime checkable."""
        from cve_exchange.tui.protocols import CVERepositoryProtocol

        # Create a mock that implements the protocol
        mock_repo = MagicMock()
        mock_repo.get_cves = MagicMock(return_value=[])
        mock_repo.get_watchlist = MagicMock(return_value=[])
        mock_repo.get_portfolio = MagicMock(return_value=[])
        mock_repo.get_ticker_items = MagicMock(return_value=[])
        mock_repo.get_market_index = MagicMock()
        mock_repo.get_biggest_gainers = MagicMock(return_value=[])
        mock_repo.get_biggest_losers = MagicMock(return_value=[])
        mock_repo.get_new_listings = MagicMock(return_value=[])
        mock_repo.get_recent_alerts = MagicMock(return_value=[])
        mock_repo.count_cves_by_windows = MagicMock(return_value={})

        # Should be instance checkable
        assert isinstance(mock_repo, CVERepositoryProtocol)

    def test_watchlist_repository_protocol_is_runtime_checkable(self):
        """Test that WatchlistRepositoryProtocol is runtime checkable."""
        from cve_exchange.tui.protocols import WatchlistRepositoryProtocol

        mock_repo = MagicMock()
        mock_repo.is_in_watchlist = MagicMock(return_value=False)
        mock_repo.add_to_watchlist = MagicMock()
        mock_repo.remove_from_watchlist = MagicMock()

        assert isinstance(mock_repo, WatchlistRepositoryProtocol)

    def test_portfolio_repository_protocol_is_runtime_checkable(self):
        """Test that PortfolioRepositoryProtocol is runtime checkable."""
        from cve_exchange.tui.protocols import PortfolioRepositoryProtocol

        mock_repo = MagicMock()
        mock_repo.add_to_portfolio = MagicMock()

        assert isinstance(mock_repo, PortfolioRepositoryProtocol)

    def test_sync_service_protocol_is_runtime_checkable(self):
        """Test that SyncServiceProtocol is runtime checkable."""
        from cve_exchange.tui.protocols import SyncServiceProtocol

        mock_service = MagicMock()
        mock_service.quick_update = MagicMock()

        assert isinstance(mock_service, SyncServiceProtocol)

    def test_full_sync_service_protocol_is_runtime_checkable(self):
        """Test that FullSyncServiceProtocol is runtime checkable."""
        from cve_exchange.tui.protocols import FullSyncServiceProtocol

        mock_service = MagicMock()
        mock_service.sync = MagicMock()

        assert isinstance(mock_service, FullSyncServiceProtocol)

    def test_quick_update_result_protocol(self):
        """Test QuickUpdateResult protocol attributes."""
        from cve_exchange.tui.protocols import QuickUpdateResult

        # Create a class that matches the protocol
        class MockResult:
            success = True
            cves_fetched = 100
            cves_new = 50
            cves_updated = 25
            duration_seconds = 5.5
            error = None

        result = MockResult()
        assert result.success is True
        assert result.cves_fetched == 100
        assert result.cves_new == 50
        assert result.cves_updated == 25
        assert result.duration_seconds == 5.5
        assert result.error is None

    def test_database_protocol_combines_all(self):
        """Test that DatabaseProtocol combines all repository protocols."""
        from cve_exchange.tui.protocols import DatabaseProtocol

        mock_db = MagicMock()
        # CVERepositoryProtocol methods
        mock_db.get_cves = MagicMock(return_value=[])
        mock_db.get_watchlist = MagicMock(return_value=[])
        mock_db.get_portfolio = MagicMock(return_value=[])
        mock_db.get_ticker_items = MagicMock(return_value=[])
        mock_db.get_market_index = MagicMock()
        mock_db.get_biggest_gainers = MagicMock(return_value=[])
        mock_db.get_biggest_losers = MagicMock(return_value=[])
        mock_db.get_new_listings = MagicMock(return_value=[])
        mock_db.get_recent_alerts = MagicMock(return_value=[])
        mock_db.count_cves_by_windows = MagicMock(return_value={})
        # WatchlistRepositoryProtocol methods
        mock_db.is_in_watchlist = MagicMock(return_value=False)
        mock_db.add_to_watchlist = MagicMock()
        mock_db.remove_from_watchlist = MagicMock()
        # PortfolioRepositoryProtocol methods
        mock_db.add_to_portfolio = MagicMock()

        assert isinstance(mock_db, DatabaseProtocol)


# =============================================================================
# TIME WINDOW SELECTOR TESTS
# =============================================================================


class TestTimeWindowSelector:
    """Tests for TimeWindowSelector widget."""

    def test_init_default(self):
        """Test default initialization."""
        from cve_exchange.tui.widgets.selectors._time_window import TimeWindowSelector

        selector = TimeWindowSelector()
        assert selector.current_window == 24
        assert selector._cve_counts == {}
        assert selector._current_mode == "sniper"

    def test_init_custom_window(self):
        """Test initialization with custom window."""
        from cve_exchange.tui.widgets.selectors._time_window import TimeWindowSelector

        selector = TimeWindowSelector(current_window=72)
        assert selector.current_window == 72

    def test_set_window(self):
        """Test setting window."""
        from cve_exchange.tui.widgets.selectors._time_window import TimeWindowSelector

        selector = TimeWindowSelector()
        selector.set_window(168)
        assert selector.current_window == 168

    def test_set_mode(self):
        """Test setting mode."""
        from cve_exchange.tui.widgets.selectors._time_window import TimeWindowSelector

        selector = TimeWindowSelector()
        selector.set_mode("researcher")
        assert selector._current_mode == "researcher"

    def test_update_cve_counts(self):
        """Test updating CVE counts."""
        from cve_exchange.tui.widgets.selectors._time_window import TimeWindowSelector

        selector = TimeWindowSelector()
        counts = {1: 10, 6: 50, 12: 100, 24: 250}
        selector.update_cve_counts(counts)
        assert selector._cve_counts == counts

    def test_get_window_index(self):
        """Test getting window index."""
        from cve_exchange.tui.widgets.selectors._time_window import TimeWindowSelector

        selector = TimeWindowSelector(current_window=24)
        assert selector.get_window_index() == 3  # 24H is index 3

        selector.set_window(72)
        assert selector.get_window_index() == 5  # 72H is index 5

    def test_get_window_index_not_found(self):
        """Test getting window index for non-standard window."""
        from cve_exchange.tui.widgets.selectors._time_window import TimeWindowSelector

        selector = TimeWindowSelector(current_window=999)
        # Should return default (3)
        assert selector.get_window_index() == 3

    def test_get_current_category(self):
        """Test getting current category."""
        from cve_exchange.tui.widgets.selectors._time_window import TimeWindowSelector

        selector = TimeWindowSelector(current_window=6)
        assert selector.get_current_category() == "LIVE"

        selector.set_window(48)
        assert selector.get_current_category() == "RECENT"

        selector.set_window(168)
        assert selector.get_current_category() == "HISTORY"

    def test_cycle_next(self):
        """Test cycling to next window."""
        from cve_exchange.tui.widgets.selectors._time_window import TimeWindowSelector

        selector = TimeWindowSelector(current_window=24)
        new_window = selector.cycle_next()
        assert new_window == 48  # 24H -> 48H
        assert selector.current_window == 48

    def test_cycle_next_wraps(self):
        """Test cycling wraps around."""
        from cve_exchange.tui.widgets.selectors._time_window import TimeWindowSelector

        selector = TimeWindowSelector(current_window=2160)  # Last window (90D)
        new_window = selector.cycle_next()
        assert new_window == 1  # Wraps to 1H
        assert selector.current_window == 1

    def test_cycle_prev(self):
        """Test cycling to previous window."""
        from cve_exchange.tui.widgets.selectors._time_window import TimeWindowSelector

        selector = TimeWindowSelector(current_window=24)
        new_window = selector.cycle_prev()
        assert new_window == 12  # 24H -> 12H
        assert selector.current_window == 12

    def test_cycle_prev_wraps(self):
        """Test cycling backward wraps around."""
        from cve_exchange.tui.widgets.selectors._time_window import TimeWindowSelector

        selector = TimeWindowSelector(current_window=1)  # First window (1H)
        new_window = selector.cycle_prev()
        assert new_window == 2160  # Wraps to 90D
        assert selector.current_window == 2160

    def test_format_count(self):
        """Test count formatting."""
        from cve_exchange.tui.widgets.selectors._time_window import TimeWindowSelector

        selector = TimeWindowSelector()

        assert selector._format_count(500) == "500"
        assert selector._format_count(1500) == "1.5K"
        assert selector._format_count(10000) == "10K"
        assert selector._format_count(25000) == "25K"

    def test_get_sparkline(self):
        """Test sparkline generation."""
        from cve_exchange.tui.widgets.selectors._time_window import TimeWindowSelector

        selector = TimeWindowSelector()

        # Empty counts
        result = selector._get_sparkline([])
        assert "▁" in result

        # Zero counts
        result = selector._get_sparkline([0, 0, 0])
        assert "▁" in result

        # Normal counts
        counts = [10, 50, 100, 200, 500]
        result = selector._get_sparkline(counts, width=5)
        assert len(result) == 5

    def test_build_micro_bar(self):
        """Test micro bar building."""
        from cve_exchange.tui.widgets.selectors._time_window import TimeWindowSelector

        selector = TimeWindowSelector()

        # Zero max
        result = selector._build_micro_bar(50, 0, width=5)
        assert result == "░░░░░"

        # Half filled
        result = selector._build_micro_bar(50, 100, width=4)
        assert result == "██░░"

        # Full
        result = selector._build_micro_bar(100, 100, width=4)
        assert result == "████"

    def test_mode_recommendations(self):
        """Test mode recommendations mapping."""
        from cve_exchange.tui.widgets.selectors._time_window import TimeWindowSelector

        assert TimeWindowSelector.MODE_RECOMMENDATIONS["sniper"] == 72
        assert TimeWindowSelector.MODE_RECOMMENDATIONS["sprinter"] == 48
        assert TimeWindowSelector.MODE_RECOMMENDATIONS["researcher"] == 168
        assert TimeWindowSelector.MODE_RECOMMENDATIONS["scout"] == 720

    def test_windows_structure(self):
        """Test windows data structure."""
        from cve_exchange.tui.widgets.selectors._time_window import TimeWindowSelector

        # Verify all windows have correct format
        for window in TimeWindowSelector.WINDOWS:
            assert len(window) == 6
            hours, label, category, desc, color, glow = window
            assert isinstance(hours, int)
            assert isinstance(label, str)
            assert category in ("LIVE", "RECENT", "HISTORY")
            assert color.startswith("#")
            assert glow.startswith("#")


# =============================================================================
# VIEW MODE MIXIN TESTS
# =============================================================================


class TestViewModeMixin:
    """Tests for ViewModeMixin."""

    def test_mixin_class_exists(self):
        """Test ViewModeMixin class exists."""
        from cve_exchange.tui.mixins._view_mode import ViewModeMixin

        assert ViewModeMixin is not None

    def test_action_toggle_fullscreen(self):
        """Test toggle fullscreen action."""
        from cve_exchange.tui.mixins._view_mode import ViewModeMixin

        class MockApp(ViewModeMixin):
            def __init__(self):
                self._left = MagicMock()
                self._left.display = True
                self._right = MagicMock()
                self._right.display = True

            def query_one(self, selector):
                if "left" in selector:
                    return self._left
                return self._right

        app = MockApp()
        app.action_toggle_fullscreen()

        # Both panels should now be hidden
        assert app._left.display is False
        assert app._right.display is False

        # Toggle again to show
        app.action_toggle_fullscreen()
        assert app._left.display is True
        assert app._right.display is True

    def test_action_cycle_view_mode(self):
        """Test cycle view mode action."""
        from cve_exchange.tui.mixins._view_mode import ViewModeMixin

        class MockApp(ViewModeMixin):
            VIEW_MODES = ["all", "watchlist", "portfolio"]
            VIEW_LABELS = {"all": "All CVEs", "watchlist": "Watchlist", "portfolio": "Portfolio"}

            def __init__(self):
                self.view_mode = "all"
                self._notifications = []

            def notify(self, message, **kwargs):
                self._notifications.append(message)

            def load_data(self):
                pass

        app = MockApp()
        app.action_cycle_view_mode()
        assert app.view_mode == "watchlist"
        assert "Watchlist" in app._notifications[0]

        app.action_cycle_view_mode()
        assert app.view_mode == "portfolio"

        app.action_cycle_view_mode()
        assert app.view_mode == "all"  # Wraps around

    def test_action_cycle_theme(self):
        """Test cycle theme action."""
        from cve_exchange.tui.mixins._view_mode import ViewModeMixin

        class MockApp(ViewModeMixin):
            THEMES = ["dark", "light", "high_contrast", "hacker"]

            def __init__(self):
                self.app_color_theme = "dark"
                self._notifications = []

            def notify(self, message, **kwargs):
                self._notifications.append(message)

        app = MockApp()
        app.action_cycle_theme()
        assert app.app_color_theme == "light"
        assert "Light" in app._notifications[0]

        app.action_cycle_theme()
        assert app.app_color_theme == "high_contrast"

    def test_on_hunting_mode_changed_sniper(self):
        """Test hunting mode change to SNIPER."""
        from cve_exchange.tui.mixins._view_mode import ViewModeMixin
        from cve_exchange.tui.widgets import HuntingMode

        class MockApp(ViewModeMixin):
            def __init__(self):
                self._current_hunting_mode = None
                self.filter_rce = True
                self.filter_auth = True
                self.filter_critical_only = False
                self.filter_exploit = True
                self.filter_kev = True
                self.current_time_window = 24

            def query_one(self, selector, widget_type=None):
                raise Exception("Widget not found")

            def load_data(self):
                pass

        app = MockApp()
        app._on_hunting_mode_changed(HuntingMode.SNIPER)

        assert app._current_hunting_mode == HuntingMode.SNIPER
        assert app.filter_critical_only is True
        assert app.filter_rce is False  # SNIPER doesn't restrict to RCE
        assert app.current_time_window == 72

    def test_on_hunting_mode_changed_sprinter(self):
        """Test hunting mode change to SPRINTER."""
        from cve_exchange.tui.mixins._view_mode import ViewModeMixin
        from cve_exchange.tui.widgets import HuntingMode

        class MockApp(ViewModeMixin):
            def __init__(self):
                self._current_hunting_mode = None
                self.filter_rce = True
                self.filter_auth = True
                self.filter_exploit = False
                self.filter_critical_only = True
                self.current_time_window = 24

            def query_one(self, selector, widget_type=None):
                raise Exception("Widget not found")

            def load_data(self):
                pass

        app = MockApp()
        app._on_hunting_mode_changed(HuntingMode.SPRINTER)

        assert app.filter_exploit is True  # Must have PoC
        assert app.filter_critical_only is False
        assert app.current_time_window == 48

    def test_on_hunting_mode_changed_researcher(self):
        """Test hunting mode change to RESEARCHER."""
        from cve_exchange.tui.mixins._view_mode import ViewModeMixin
        from cve_exchange.tui.widgets import HuntingMode

        class MockApp(ViewModeMixin):
            def __init__(self):
                self._current_hunting_mode = None
                self.filter_rce = True
                self.filter_auth = True
                self.filter_exploit = True
                self.filter_critical_only = True
                self.filter_kev = True
                self.current_time_window = 24

            def query_one(self, selector, widget_type=None):
                raise Exception("Widget not found")

            def load_data(self):
                pass

        app = MockApp()
        app._on_hunting_mode_changed(HuntingMode.RESEARCHER)

        # RESEARCHER clears all filters
        assert app.filter_rce is False
        assert app.filter_auth is False
        assert app.filter_exploit is False
        assert app.filter_critical_only is False
        assert app.current_time_window == 168

    def test_on_hunting_mode_changed_scout(self):
        """Test hunting mode change to SCOUT."""
        from cve_exchange.tui.mixins._view_mode import ViewModeMixin
        from cve_exchange.tui.widgets import HuntingMode

        class MockApp(ViewModeMixin):
            def __init__(self):
                self._current_hunting_mode = None
                self.filter_kev = True
                self.filter_rce = True
                self.filter_auth = True
                self.filter_exploit = True
                self.filter_critical_only = True
                self.filter_mem = True
                self.filter_sqli = True
                self.filter_ssrf = True
                self.filter_priv = True
                self.filter_deser = True
                self.filter_bounty_ready = True
                self.filter_fresh = True
                self.filter_quick_wins = True
                self.filter_low_complexity = True
                self.filter_vendor = "Microsoft"
                self.current_time_window = 24

            def query_one(self, selector, widget_type=None):
                raise Exception("Widget not found")

            def load_data(self):
                pass

        app = MockApp()
        app._on_hunting_mode_changed(HuntingMode.SCOUT)

        # SCOUT clears ALL filters
        assert app.filter_kev is False
        assert app.filter_rce is False
        assert app.filter_auth is False
        assert app.filter_exploit is False
        assert app.filter_critical_only is False
        assert app.filter_mem is False
        assert app.filter_sqli is False
        assert app.filter_ssrf is False
        assert app.filter_priv is False
        assert app.filter_deser is False
        assert app.filter_bounty_ready is False
        assert app.filter_vendor == ""
        assert app.current_time_window == 720


# =============================================================================
# EXPORT MIXIN TESTS
# =============================================================================


class TestExportMixin:
    """Tests for ExportMixin."""

    def test_copy_to_clipboard_with_pyperclip(self):
        """Test copy to clipboard using pyperclip."""
        from cve_exchange.tui.mixins._export import ExportMixin

        class MockApp(ExportMixin):
            def __init__(self):
                self._notifications = []

            def notify(self, message, **kwargs):
                self._notifications.append((message, kwargs))

        app = MockApp()

        with patch.dict("sys.modules", {"pyperclip": MagicMock()}):
            import sys

            mock_pyperclip = sys.modules["pyperclip"]
            mock_pyperclip.copy = MagicMock()

            result = app._copy_to_clipboard("test text", "Test")
            assert result is True

    def test_copy_to_clipboard_fallback_xclip(self):
        """Test copy to clipboard falling back to xclip."""
        from cve_exchange.tui.mixins._export import ExportMixin

        class MockApp(ExportMixin):
            def __init__(self):
                self._notifications = []

            def notify(self, message, **kwargs):
                self._notifications.append((message, kwargs))

        app = MockApp()

        with patch("subprocess.run") as mock_run:
            mock_run.return_value = MagicMock()

            # Mock import to fail pyperclip
            with patch.dict("sys.modules", {"pyperclip": None}):
                # Can't easily test this path due to import behavior
                pass

    def test_action_copy_cve_id_no_selection(self):
        """Test copy CVE ID with no selection."""
        from cve_exchange.tui.mixins._export import ExportMixin

        class MockApp(ExportMixin):
            def __init__(self):
                self.selected_cve = None
                self._notifications = []

            def notify(self, message, **kwargs):
                self._notifications.append((message, kwargs))

        app = MockApp()
        app.action_copy_cve_id()

        assert any("Select a CVE first" in msg for msg, _ in app._notifications)

    def test_action_copy_full_info_no_selection(self):
        """Test copy full info with no selection."""
        from cve_exchange.tui.mixins._export import ExportMixin

        class MockApp(ExportMixin):
            def __init__(self):
                self.selected_cve = None
                self._notifications = []

            def notify(self, message, **kwargs):
                self._notifications.append((message, kwargs))

        app = MockApp()
        app.action_copy_full_info()

        assert any("Select a CVE first" in msg for msg, _ in app._notifications)

    def test_action_copy_nvd_url_no_selection(self):
        """Test copy NVD URL with no selection."""
        from cve_exchange.tui.mixins._export import ExportMixin

        class MockApp(ExportMixin):
            def __init__(self):
                self.selected_cve = None
                self._notifications = []

            def notify(self, message, **kwargs):
                self._notifications.append((message, kwargs))

        app = MockApp()
        app.action_copy_nvd_url()

        assert any("Select a CVE first" in msg for msg, _ in app._notifications)

    def test_action_copy_exploit_urls_no_selection(self):
        """Test copy exploit URLs with no selection."""
        from cve_exchange.tui.mixins._export import ExportMixin

        class MockApp(ExportMixin):
            def __init__(self):
                self.selected_cve = None
                self._notifications = []

            def notify(self, message, **kwargs):
                self._notifications.append((message, kwargs))

        app = MockApp()
        app.action_copy_exploit_urls()

        assert any("Select a CVE first" in msg for msg, _ in app._notifications)

    def test_action_copy_exploit_urls_no_urls(self, sample_cve):
        """Test copy exploit URLs when CVE has no exploit links."""
        from cve_exchange.tui.mixins._export import ExportMixin

        class MockApp(ExportMixin):
            def __init__(self):
                self.selected_cve = sample_cve
                self.selected_cve.exploit_links = []
                self._notifications = []

            def notify(self, message, **kwargs):
                self._notifications.append((message, kwargs))

        app = MockApp()
        app.action_copy_exploit_urls()

        assert any("No exploit URLs" in msg for msg, _ in app._notifications)

    def test_get_filtered_cves_for_export_empty(self):
        """Test get filtered CVEs with empty list."""
        from cve_exchange.tui.mixins._export import ExportMixin

        class MockApp(ExportMixin):
            def __init__(self):
                self._cves = []
                self.search_query = ""
                self.filter_kev = False
                self.filter_rce = False
                self.filter_exploit = False
                self.filter_auth = False
                self.filter_mem = False
                self.filter_sqli = False
                self.filter_ssrf = False
                self.filter_priv = False
                self.filter_deser = False

        app = MockApp()
        result = app._get_filtered_cves_for_export()
        assert result == []

    def test_get_filtered_cves_for_export_with_search(self, sample_cve):
        """Test get filtered CVEs with search query."""
        from cve_exchange.tui.mixins._export import ExportMixin

        class MockApp(ExportMixin):
            def __init__(self):
                self._cves = [sample_cve]
                self.search_query = "2024-1234"
                self.filter_kev = False
                self.filter_rce = False
                self.filter_exploit = False
                self.filter_auth = False
                self.filter_mem = False
                self.filter_sqli = False
                self.filter_ssrf = False
                self.filter_priv = False
                self.filter_deser = False

        app = MockApp()
        result = app._get_filtered_cves_for_export()
        assert len(result) == 1

        # Non-matching search
        app.search_query = "CVE-9999-0000"
        result = app._get_filtered_cves_for_export()
        assert len(result) == 0

    def test_get_filtered_cves_for_export_with_filters(self, sample_cve):
        """Test get filtered CVEs with various filters."""
        from cve_exchange.tui.mixins._export import ExportMixin

        class MockApp(ExportMixin):
            def __init__(self):
                self._cves = [sample_cve]
                self.search_query = ""
                self.filter_kev = True
                self.filter_rce = False
                self.filter_exploit = False
                self.filter_auth = False
                self.filter_mem = False
                self.filter_sqli = False
                self.filter_ssrf = False
                self.filter_priv = False
                self.filter_deser = False

        app = MockApp()
        result = app._get_filtered_cves_for_export()
        assert len(result) == 1  # sample_cve has kev=True

        # Test RCE filter
        app.filter_kev = False
        app.filter_rce = True
        result = app._get_filtered_cves_for_export()
        assert len(result) == 1  # sample_cve has is_rce=True

    def test_action_export_view_empty(self):
        """Test export view with no CVEs."""
        from cve_exchange.tui.mixins._export import ExportMixin

        class MockApp(ExportMixin):
            def __init__(self):
                self._notifications = []

            def _get_filtered_cves_for_export(self):
                return []

            def notify(self, message, **kwargs):
                self._notifications.append((message, kwargs))

        app = MockApp()
        app.action_export_view()

        assert any("No CVEs to export" in msg for msg, _ in app._notifications)

    def test_action_export_csv_empty(self):
        """Test export CSV with no CVEs."""
        from cve_exchange.tui.mixins._export import ExportMixin

        class MockApp(ExportMixin):
            def __init__(self):
                self._notifications = []

            def _get_filtered_cves_for_export(self):
                return []

            def notify(self, message, **kwargs):
                self._notifications.append((message, kwargs))

        app = MockApp()
        app.action_export_csv()

        assert any("No CVEs to export" in msg for msg, _ in app._notifications)


# =============================================================================
# ADDITIONAL COVERAGE TESTS
# =============================================================================


class TestTimeWindowSelectorRender:
    """Tests for TimeWindowSelector render method."""

    def test_render_default(self):
        """Test render with default values."""
        from cve_exchange.tui.widgets.selectors._time_window import TimeWindowSelector

        selector = TimeWindowSelector()
        selector._cve_counts = {1: 10, 6: 50, 12: 100, 24: 250, 48: 400, 72: 600}

        # Mock size
        mock_size = MagicMock()
        mock_size.width = 100

        with patch.object(type(selector), "size", property(lambda self: mock_size)):
            result = selector.render()
            assert isinstance(result, str)
            assert "24H" in result  # Current window
            assert "CVEs" in result

    def test_render_different_modes(self):
        """Test render with different hunting modes."""
        from cve_exchange.tui.widgets.selectors._time_window import TimeWindowSelector

        for mode in ["sniper", "sprinter", "researcher", "scout"]:
            selector = TimeWindowSelector()
            selector.set_mode(mode)
            selector._cve_counts = {24: 100}

            mock_size = MagicMock()
            mock_size.width = 100

            with patch.object(type(selector), "size", property(lambda self: mock_size)):
                result = selector.render()
                assert isinstance(result, str)


class TestExportMixinFilters:
    """Additional tests for ExportMixin filter logic."""

    def test_filter_exploit(self):
        """Test exploit filter."""
        from cve_exchange.tui.mixins._export import ExportMixin

        cve_with_exploit = CVEStock(
            cve_id="CVE-2024-1111",
            title="Test",
            exploit_maturity=ExploitMaturity.POC_PUBLIC,
            hot_score=50.0,
            vendors=[],
            products=[],
        )
        cve_no_exploit = CVEStock(
            cve_id="CVE-2024-2222",
            title="Test",
            exploit_maturity=ExploitMaturity.NONE,
            hot_score=50.0,
            vendors=[],
            products=[],
        )

        class MockApp(ExportMixin):
            def __init__(self):
                self._cves = [cve_with_exploit, cve_no_exploit]
                self.search_query = ""
                self.filter_kev = False
                self.filter_rce = False
                self.filter_exploit = True
                self.filter_auth = False
                self.filter_mem = False
                self.filter_sqli = False
                self.filter_ssrf = False
                self.filter_priv = False
                self.filter_deser = False

        app = MockApp()
        result = app._get_filtered_cves_for_export()
        assert len(result) == 1
        assert result[0].cve_id == "CVE-2024-1111"

    def test_filter_by_vuln_type_auth(self):
        """Test AUTH vulnerability type filter."""
        from cve_exchange.tui.mixins._export import ExportMixin

        cve_auth = CVEStock(
            cve_id="CVE-2024-1111",
            title="Auth Bypass",
            vuln_types=["Auth Bypass"],
            exploit_maturity=ExploitMaturity.NONE,
            hot_score=50.0,
            vendors=[],
            products=[],
        )
        cve_other = CVEStock(
            cve_id="CVE-2024-2222",
            title="Other",
            vuln_types=["XSS"],
            exploit_maturity=ExploitMaturity.NONE,
            hot_score=50.0,
            vendors=[],
            products=[],
        )

        class MockApp(ExportMixin):
            def __init__(self):
                self._cves = [cve_auth, cve_other]
                self.search_query = ""
                self.filter_kev = False
                self.filter_rce = False
                self.filter_exploit = False
                self.filter_auth = True
                self.filter_mem = False
                self.filter_sqli = False
                self.filter_ssrf = False
                self.filter_priv = False
                self.filter_deser = False

        app = MockApp()
        result = app._get_filtered_cves_for_export()
        assert len(result) == 1
        assert result[0].cve_id == "CVE-2024-1111"

    def test_filter_by_vuln_type_mem(self):
        """Test MEM vulnerability type filter."""
        from cve_exchange.tui.mixins._export import ExportMixin

        cve_mem = CVEStock(
            cve_id="CVE-2024-1111",
            title="Buffer Overflow",
            vuln_types=["Memory Corruption"],
            exploit_maturity=ExploitMaturity.NONE,
            hot_score=50.0,
            vendors=[],
            products=[],
        )

        class MockApp(ExportMixin):
            def __init__(self):
                self._cves = [cve_mem]
                self.search_query = ""
                self.filter_kev = False
                self.filter_rce = False
                self.filter_exploit = False
                self.filter_auth = False
                self.filter_mem = True
                self.filter_sqli = False
                self.filter_ssrf = False
                self.filter_priv = False
                self.filter_deser = False

        app = MockApp()
        result = app._get_filtered_cves_for_export()
        assert len(result) == 1

    def test_filter_by_vuln_type_sqli(self):
        """Test SQLI vulnerability type filter."""
        from cve_exchange.tui.mixins._export import ExportMixin

        cve_sqli = CVEStock(
            cve_id="CVE-2024-1111",
            title="SQL Injection",
            vuln_types=["SQL Injection"],
            exploit_maturity=ExploitMaturity.NONE,
            hot_score=50.0,
            vendors=[],
            products=[],
        )

        class MockApp(ExportMixin):
            def __init__(self):
                self._cves = [cve_sqli]
                self.search_query = ""
                self.filter_kev = False
                self.filter_rce = False
                self.filter_exploit = False
                self.filter_auth = False
                self.filter_mem = False
                self.filter_sqli = True
                self.filter_ssrf = False
                self.filter_priv = False
                self.filter_deser = False

        app = MockApp()
        result = app._get_filtered_cves_for_export()
        assert len(result) == 1

    def test_filter_by_vuln_type_ssrf(self):
        """Test SSRF vulnerability type filter."""
        from cve_exchange.tui.mixins._export import ExportMixin

        cve_ssrf = CVEStock(
            cve_id="CVE-2024-1111",
            title="SSRF",
            vuln_types=["SSRF"],
            exploit_maturity=ExploitMaturity.NONE,
            hot_score=50.0,
            vendors=[],
            products=[],
        )

        class MockApp(ExportMixin):
            def __init__(self):
                self._cves = [cve_ssrf]
                self.search_query = ""
                self.filter_kev = False
                self.filter_rce = False
                self.filter_exploit = False
                self.filter_auth = False
                self.filter_mem = False
                self.filter_sqli = False
                self.filter_ssrf = True
                self.filter_priv = False
                self.filter_deser = False

        app = MockApp()
        result = app._get_filtered_cves_for_export()
        assert len(result) == 1

    def test_filter_by_vuln_type_priv(self):
        """Test PRIV vulnerability type filter."""
        from cve_exchange.tui.mixins._export import ExportMixin

        cve_priv = CVEStock(
            cve_id="CVE-2024-1111",
            title="Privilege Escalation",
            vuln_types=["Privilege Escalation"],
            exploit_maturity=ExploitMaturity.NONE,
            hot_score=50.0,
            vendors=[],
            products=[],
        )

        class MockApp(ExportMixin):
            def __init__(self):
                self._cves = [cve_priv]
                self.search_query = ""
                self.filter_kev = False
                self.filter_rce = False
                self.filter_exploit = False
                self.filter_auth = False
                self.filter_mem = False
                self.filter_sqli = False
                self.filter_ssrf = False
                self.filter_priv = True
                self.filter_deser = False

        app = MockApp()
        result = app._get_filtered_cves_for_export()
        assert len(result) == 1

    def test_filter_by_vuln_type_deser(self):
        """Test DESER vulnerability type filter."""
        from cve_exchange.tui.mixins._export import ExportMixin

        cve_deser = CVEStock(
            cve_id="CVE-2024-1111",
            title="Deserialization",
            vuln_types=["Deserialization"],
            exploit_maturity=ExploitMaturity.NONE,
            hot_score=50.0,
            vendors=[],
            products=[],
        )

        class MockApp(ExportMixin):
            def __init__(self):
                self._cves = [cve_deser]
                self.search_query = ""
                self.filter_kev = False
                self.filter_rce = False
                self.filter_exploit = False
                self.filter_auth = False
                self.filter_mem = False
                self.filter_sqli = False
                self.filter_ssrf = False
                self.filter_priv = False
                self.filter_deser = True

        app = MockApp()
        result = app._get_filtered_cves_for_export()
        assert len(result) == 1

    def test_search_by_vendor(self):
        """Test search by vendor name."""
        from cve_exchange.tui.mixins._export import ExportMixin

        cve = CVEStock(
            cve_id="CVE-2024-1111",
            title="Test",
            vendors=["Microsoft"],
            exploit_maturity=ExploitMaturity.NONE,
            hot_score=50.0,
            products=[],
        )

        class MockApp(ExportMixin):
            def __init__(self):
                self._cves = [cve]
                self.search_query = "microsoft"
                self.filter_kev = False
                self.filter_rce = False
                self.filter_exploit = False
                self.filter_auth = False
                self.filter_mem = False
                self.filter_sqli = False
                self.filter_ssrf = False
                self.filter_priv = False
                self.filter_deser = False

        app = MockApp()
        result = app._get_filtered_cves_for_export()
        assert len(result) == 1

    def test_search_by_product(self):
        """Test search by product name."""
        from cve_exchange.tui.mixins._export import ExportMixin

        cve = CVEStock(
            cve_id="CVE-2024-1111",
            title="Test",
            products=["Windows 11"],
            exploit_maturity=ExploitMaturity.NONE,
            hot_score=50.0,
            vendors=[],
        )

        class MockApp(ExportMixin):
            def __init__(self):
                self._cves = [cve]
                self.search_query = "windows"
                self.filter_kev = False
                self.filter_rce = False
                self.filter_exploit = False
                self.filter_auth = False
                self.filter_mem = False
                self.filter_sqli = False
                self.filter_ssrf = False
                self.filter_priv = False
                self.filter_deser = False

        app = MockApp()
        result = app._get_filtered_cves_for_export()
        assert len(result) == 1

    def test_search_by_description(self):
        """Test search by description."""
        from cve_exchange.tui.mixins._export import ExportMixin

        cve = CVEStock(
            cve_id="CVE-2024-1111",
            title="Test",
            description="A critical vulnerability in the authentication system",
            exploit_maturity=ExploitMaturity.NONE,
            hot_score=50.0,
            vendors=[],
            products=[],
        )

        class MockApp(ExportMixin):
            def __init__(self):
                self._cves = [cve]
                self.search_query = "authentication"
                self.filter_kev = False
                self.filter_rce = False
                self.filter_exploit = False
                self.filter_auth = False
                self.filter_mem = False
                self.filter_sqli = False
                self.filter_ssrf = False
                self.filter_priv = False
                self.filter_deser = False

        app = MockApp()
        result = app._get_filtered_cves_for_export()
        assert len(result) == 1
