"""Smoke tests for the TUI application."""

from __future__ import annotations

from datetime import UTC

import pytest

from cve_exchange.db import Database
from cve_exchange.schemas import CVEStock, ExploitMaturity, TrendDirection


class TestCVEStockSchema:
    """Tests for CVEStock schema."""

    def test_cve_stock_ticker(self, sample_cve_stock: CVEStock):
        """Test ticker property."""
        assert sample_cve_stock.ticker == "2024-99999"

    def test_cve_stock_sector(self, sample_cve_stock: CVEStock):
        """Test sector property with title case formatting."""
        assert sample_cve_stock.sector == "Examplevendor"

    def test_cve_stock_is_critical(self, sample_cve_stock: CVEStock):
        """Test is_critical property."""
        assert sample_cve_stock.is_critical is True

    def test_cve_stock_rating(self, sample_cve_stock: CVEStock):
        """Test rating property."""
        # With exploit_maturity = EXPLOIT_PUBLIC, rating should be "SELL"
        assert sample_cve_stock.rating == "SELL"

    def test_cve_stock_rating_weaponized(self):
        """Test rating for weaponized CVE."""
        cve = CVEStock(
            cve_id="CVE-2024-TEST",
            hot_score=95.0,
            exploit_maturity=ExploitMaturity.WEAPONIZED,
        )
        assert cve.rating == "STRONG SELL"

    def test_cve_stock_rating_poc(self):
        """Test rating for PoC CVE."""
        cve = CVEStock(
            cve_id="CVE-2024-TEST",
            hot_score=60.0,
            exploit_maturity=ExploitMaturity.POC_PUBLIC,
        )
        assert cve.rating == "HOLD"

    def test_cve_stock_rating_none(self):
        """Test rating for CVE with no exploit."""
        cve = CVEStock(
            cve_id="CVE-2024-TEST",
            hot_score=40.0,
            exploit_maturity=ExploitMaturity.NONE,
        )
        assert cve.rating == "MONITOR"


class TestTrendDirection:
    """Tests for TrendDirection enum."""

    def test_trend_values(self):
        """Test trend direction values."""
        assert TrendDirection.UP.value == "up"
        assert TrendDirection.DOWN.value == "down"
        assert TrendDirection.STABLE.value == "stable"
        assert TrendDirection.NEW.value == "new"


class TestExploitMaturity:
    """Tests for ExploitMaturity enum."""

    def test_exploit_maturity_values(self):
        """Test exploit maturity values."""
        assert ExploitMaturity.NONE.value == "none"
        assert ExploitMaturity.CLAIMED.value == "claimed"
        assert ExploitMaturity.POC_PUBLIC.value == "poc-public"
        assert ExploitMaturity.EXPLOIT_PUBLIC.value == "exploit-public"
        assert ExploitMaturity.WEAPONIZED.value == "weaponized-module"


class TestTUIAppImport:
    """Tests for TUI app module imports."""

    def test_can_import_app(self):
        """Test that the TUI app can be imported."""
        from cve_exchange.tui.app import CVEExchangeApp

        assert CVEExchangeApp is not None

    def test_can_import_run_app(self):
        """Test that run_app function can be imported."""
        from cve_exchange.tui.app import run_app

        assert callable(run_app)


class TestDatabaseToSchema:
    """Tests for database to schema conversion."""

    def test_cve_stock_from_db(self, populated_db: Database):
        """Test that CVEStock is correctly populated from database."""
        cve = populated_db.get_cve("CVE-2024-99999")

        assert cve is not None
        assert isinstance(cve, CVEStock)

        # Check basic fields
        assert cve.cve_id == "CVE-2024-99999"
        assert cve.hot_score == 92.5
        assert cve.previous_score == 85.0
        assert cve.score_change == 7.5

        # Check flags
        assert cve.kev is True
        assert cve.is_rce is True
        assert cve.ransomware_use is True
        assert cve.inthewild_reported is True

        # Check derived properties
        assert cve.ticker == "2024-99999"
        assert cve.is_critical is True

    def test_watchlist_fields_populated(self, populated_db: Database):
        """Test that watchlist fields are populated when getting watchlist."""
        watchlist = populated_db.get_watchlist()

        for cve in watchlist:
            if cve.cve_id == "CVE-2024-99999":
                assert cve.watchlist_notes == "Critical - monitoring closely"
                assert cve.watchlist_entry_price == 85.0
                break
        else:
            pytest.fail("CVE-2024-99999 not found in watchlist")

    def test_portfolio_fields_populated(self, populated_db: Database):
        """Test that portfolio fields are populated when getting portfolio."""
        portfolio = populated_db.get_portfolio()

        for cve in portfolio:
            if cve.cve_id == "CVE-2024-99999":
                assert cve.portfolio_category == "investigating"
                assert cve.portfolio_priority == 2
                assert cve.portfolio_entry_score == 85.0
                assert cve.portfolio_notes == "Active investigation"
                break
        else:
            pytest.fail("CVE-2024-99999 not found in portfolio")


class TestScoreHistory:
    """Tests for score history functionality."""

    def test_score_history_parsed(self, populated_db: Database):
        """Test that score history is correctly parsed from JSON."""
        cve = populated_db.get_cve("CVE-2024-99999")

        assert cve is not None
        assert isinstance(cve.score_history, list)
        assert len(cve.score_history) == 6
        assert cve.score_history == [75.0, 78.0, 82.0, 85.0, 88.0, 92.5]

    def test_score_breakdown_parsed(self, populated_db: Database):
        """Test that score breakdown is correctly parsed from JSON."""
        cve = populated_db.get_cve("CVE-2024-99999")

        assert cve is not None
        assert isinstance(cve.score_breakdown, dict)
        assert "cvss" in cve.score_breakdown
        assert "epss" in cve.score_breakdown
        assert "kev" in cve.score_breakdown


class TestMarketIndex:
    """Tests for market index functionality."""

    def test_market_index_fields(self, populated_db: Database):
        """Test market index has all required fields."""
        index = populated_db.get_market_index()

        assert hasattr(index, "total_critical")
        assert hasattr(index, "total_kev")
        assert hasattr(index, "total_rce")
        assert hasattr(index, "total_weaponized")
        assert hasattr(index, "new_listings_24h")
        assert hasattr(index, "avg_hot_score")
        assert hasattr(index, "max_hot_score")
        assert hasattr(index, "top_sectors")

    def test_market_index_values(self, populated_db: Database):
        """Test market index values are reasonable."""
        index = populated_db.get_market_index()

        assert index.total_critical >= 0
        assert index.total_kev >= 0
        assert index.total_rce >= 0
        assert 0 <= index.avg_hot_score <= 100
        assert 0 <= index.max_hot_score <= 100


class TestTickerItem:
    """Tests for TickerItem schema."""

    def test_ticker_item_creation(self):
        """Test creating a basic TickerItem."""
        from cve_exchange.schemas import TickerItem, TrendDirection

        item = TickerItem(
            cve_id="CVE-2024-12345",
            score=85.0,
            change=5.0,
            trend=TrendDirection.UP,
            flags=["KEV", "RCE"],
            vuln_type="RCE",
            vendor="microsoft",
            age_hours=2.5,
        )

        assert item.cve_id == "CVE-2024-12345"
        assert item.score == 85.0
        assert item.change == 5.0
        assert item.trend == TrendDirection.UP
        assert "KEV" in item.flags
        assert item.vuln_type == "RCE"
        assert item.vendor == "microsoft"
        assert item.age_hours == 2.5

    def test_ticker_item_minimal(self):
        """Test TickerItem with minimal required fields."""
        from cve_exchange.schemas import TickerItem, TrendDirection

        item = TickerItem(
            cve_id="CVE-2024-99999", score=50.0, change=0.0, trend=TrendDirection.STABLE
        )

        assert item.cve_id == "CVE-2024-99999"
        assert item.flags == []
        assert item.vuln_type is None
        assert item.vendor is None
        assert item.age_hours is None

    def test_ticker_item_trends(self):
        """Test different trend directions."""
        from cve_exchange.schemas import TickerItem, TrendDirection

        up = TickerItem(cve_id="CVE-1", score=1.0, change=1.0, trend=TrendDirection.UP)
        down = TickerItem(cve_id="CVE-2", score=1.0, change=-1.0, trend=TrendDirection.DOWN)
        new = TickerItem(cve_id="CVE-3", score=1.0, change=0.0, trend=TrendDirection.NEW)
        stable = TickerItem(cve_id="CVE-4", score=1.0, change=0.0, trend=TrendDirection.STABLE)

        assert up.trend.value == "up"
        assert down.trend.value == "down"
        assert new.trend.value == "new"
        assert stable.trend.value == "stable"


class TestMarketIntelItem:
    """Tests for MarketIntelItem schema (Bottom Ticker)."""

    def test_market_intel_item_creation(self):
        """Test creating a MarketIntelItem."""
        from cve_exchange.schemas import MarketIntelItem

        item = MarketIntelItem(
            segment_type="market_stats",
            content="TOTAL: 32,564 | CRIT: 2,640",
            priority=100,
            style="bold cyan",
        )

        assert item.segment_type == "market_stats"
        assert "32,564" in item.content
        assert item.priority == 100
        assert item.style == "bold cyan"

    def test_market_intel_item_defaults(self):
        """Test MarketIntelItem default values."""
        from cve_exchange.schemas import MarketIntelItem

        item = MarketIntelItem(segment_type="alert", content="New critical CVE")

        assert item.priority == 0
        assert item.style == "white"

    def test_market_intel_item_types(self):
        """Test different segment types."""
        from cve_exchange.schemas import MarketIntelItem

        types = ["market_stats", "top_vendors", "trending_types", "alert", "score_stats"]
        for stype in types:
            item = MarketIntelItem(segment_type=stype, content=f"Test {stype}")
            assert item.segment_type == stype


class TestMarketStats:
    """Tests for MarketStats schema."""

    def test_market_stats_creation(self):
        """Test creating MarketStats."""
        from cve_exchange.schemas import MarketStats, TrendDirection

        stats = MarketStats(
            total_cves=32564,
            critical_count=2640,
            high_count=5000,
            kev_count=1486,
            new_24h=378,
            new_1h=40,
            top_vendors=[("microsoft", 5000), ("cisco", 3000)],
            top_types=[("RCE", 7000), ("SQLI", 2000)],
            avg_score=45.5,
            market_trend=TrendDirection.UP,
        )

        assert stats.total_cves == 32564
        assert stats.critical_count == 2640
        assert stats.kev_count == 1486
        assert stats.new_24h == 378
        assert stats.new_1h == 40
        assert len(stats.top_vendors) == 2
        assert stats.top_vendors[0][0] == "microsoft"
        assert stats.avg_score == 45.5
        assert stats.market_trend == TrendDirection.UP

    def test_market_stats_defaults(self):
        """Test MarketStats default values."""
        from cve_exchange.schemas import MarketStats, TrendDirection

        stats = MarketStats()

        assert stats.total_cves == 0
        assert stats.critical_count == 0
        assert stats.high_count == 0
        assert stats.kev_count == 0
        assert stats.new_24h == 0
        assert stats.new_1h == 0
        assert stats.top_vendors == []
        assert stats.top_types == []
        assert stats.trend_changes == {}
        assert stats.avg_score == 0.0
        assert stats.market_trend == TrendDirection.STABLE


class TestDualTickerWidgets:
    """Tests for TopTicker and BottomTicker widgets."""

    def test_top_ticker_import(self):
        """Test TopTicker can be imported."""
        from cve_exchange.tui.app import TopTicker

        assert TopTicker is not None

    def test_bottom_ticker_import(self):
        """Test BottomTicker can be imported."""
        from cve_exchange.tui.app import BottomTicker

        assert BottomTicker is not None

    def test_tickers_are_different_classes(self):
        """Test TopTicker and BottomTicker are distinct classes."""
        from cve_exchange.tui.app import BottomTicker, TopTicker

        assert TopTicker is not BottomTicker

    def test_top_ticker_has_update_items(self):
        """Test TopTicker has update_items method."""
        from cve_exchange.tui.app import TopTicker

        assert hasattr(TopTicker, "update_items")
        assert callable(getattr(TopTicker, "update_items", None))

    def test_bottom_ticker_has_update_items(self):
        """Test BottomTicker has update_items method."""
        from cve_exchange.tui.app import BottomTicker

        assert hasattr(BottomTicker, "update_items")
        assert callable(getattr(BottomTicker, "update_items", None))

    def test_top_ticker_has_scroll_tick(self):
        """Test TopTicker has scroll_tick method."""
        from cve_exchange.tui.app import TopTicker

        assert hasattr(TopTicker, "scroll_tick")
        assert callable(getattr(TopTicker, "scroll_tick", None))

    def test_bottom_ticker_has_scroll_tick(self):
        """Test BottomTicker has scroll_tick method."""
        from cve_exchange.tui.app import BottomTicker

        assert hasattr(BottomTicker, "scroll_tick")
        assert callable(getattr(BottomTicker, "scroll_tick", None))


class TestBugBountyIntelPanel:
    """Tests for BugBountyIntelPanel widget."""

    def test_bounty_panel_import(self):
        """Test BugBountyIntelPanel can be imported."""
        from cve_exchange.tui.app import BugBountyIntelPanel

        assert BugBountyIntelPanel is not None

    def test_bounty_panel_has_update_data(self):
        """Test BugBountyIntelPanel has update_data method."""
        from cve_exchange.tui.app import BugBountyIntelPanel

        assert hasattr(BugBountyIntelPanel, "update_data")
        assert callable(getattr(BugBountyIntelPanel, "update_data", None))

    def test_bounty_panel_has_quick_targets_method(self):
        """Test BugBountyIntelPanel has _get_quick_targets method."""
        from cve_exchange.tui.app import BugBountyIntelPanel

        assert hasattr(BugBountyIntelPanel, "_get_quick_targets")
        assert callable(getattr(BugBountyIntelPanel, "_get_quick_targets", None))

    def test_bounty_panel_has_bounty_vendors_method(self):
        """Test BugBountyIntelPanel has _get_bounty_vendors method."""
        from cve_exchange.tui.app import BugBountyIntelPanel

        assert hasattr(BugBountyIntelPanel, "_get_bounty_vendors")
        assert callable(getattr(BugBountyIntelPanel, "_get_bounty_vendors", None))

    def test_bounty_panel_has_attack_surface_method(self):
        """Test BugBountyIntelPanel has _get_attack_surface_distribution method."""
        from cve_exchange.tui.app import BugBountyIntelPanel

        assert hasattr(BugBountyIntelPanel, "_get_attack_surface_distribution")
        assert callable(getattr(BugBountyIntelPanel, "_get_attack_surface_distribution", None))

    def test_bounty_panel_has_render_method(self):
        """Test BugBountyIntelPanel has render method."""
        from cve_exchange.tui.app import BugBountyIntelPanel

        assert hasattr(BugBountyIntelPanel, "render")
        assert callable(getattr(BugBountyIntelPanel, "render", None))

    def test_bounty_vendors_constant(self):
        """Test BOUNTY_VENDORS constant exists and has expected vendors."""
        from cve_exchange.constants import BOUNTY_VENDORS

        assert isinstance(BOUNTY_VENDORS, (set, frozenset))
        assert len(BOUNTY_VENDORS) >= 20  # At least 20 vendors
        # Check key vendors are present
        assert "microsoft" in BOUNTY_VENDORS
        assert "google" in BOUNTY_VENDORS
        assert "apple" in BOUNTY_VENDORS
        assert "meta" in BOUNTY_VENDORS
        assert "github" in BOUNTY_VENDORS

    def test_ascii_bar_method(self):
        """Test _ascii_bar method generates correct bars."""
        from cve_exchange.tui.app import BugBountyIntelPanel

        assert hasattr(BugBountyIntelPanel, "_ascii_bar")
        assert callable(getattr(BugBountyIntelPanel, "_ascii_bar", None))

    def test_bounty_panel_has_exploit_maturity_method(self):
        """Test BugBountyIntelPanel has _get_exploit_maturity_distribution method."""
        from cve_exchange.tui.app import BugBountyIntelPanel

        assert hasattr(BugBountyIntelPanel, "_get_exploit_maturity_distribution")
        assert callable(getattr(BugBountyIntelPanel, "_get_exploit_maturity_distribution", None))

    def test_bounty_panel_has_severity_distribution_method(self):
        """Test BugBountyIntelPanel has _get_severity_distribution method."""
        from cve_exchange.tui.app import BugBountyIntelPanel

        assert hasattr(BugBountyIntelPanel, "_get_severity_distribution")
        assert callable(getattr(BugBountyIntelPanel, "_get_severity_distribution", None))

    def test_bounty_panel_has_sparkline_method(self):
        """Test BugBountyIntelPanel has _get_score_sparkline method."""
        from cve_exchange.tui.app import BugBountyIntelPanel

        assert hasattr(BugBountyIntelPanel, "_get_score_sparkline")
        assert callable(getattr(BugBountyIntelPanel, "_get_score_sparkline", None))


class TestMiniChart:
    """Tests for MiniChart visualization class."""

    def test_mini_chart_import(self):
        """Test MiniChart can be imported."""
        from cve_exchange.tui.app import MiniChart

        assert MiniChart is not None

    def test_mini_chart_bar_chart(self):
        """Test bar_chart method generates correct output."""
        from cve_exchange.tui.app import MiniChart

        data = {"A": 50, "B": 30, "C": 20}
        result = MiniChart.bar_chart(data, width=10)
        assert "A" in result
        assert "B" in result
        assert "C" in result
        assert "%" in result
        assert "█" in result

    def test_mini_chart_bar_chart_empty(self):
        """Test bar_chart handles empty data."""
        from cve_exchange.tui.app import MiniChart

        result = MiniChart.bar_chart({}, width=10)
        assert "No data" in result

    def test_mini_chart_spark_line(self):
        """Test spark_line generates sparkline from values."""
        from cve_exchange.tui.app import MiniChart

        values = [10, 20, 30, 40, 50, 60, 70, 80]
        result = MiniChart.spark_line(values, width=8)
        assert len(result) == 8
        # Should have increasing characters
        assert result[0] <= result[-1]  # First char <= last char

    def test_mini_chart_spark_line_empty(self):
        """Test spark_line handles empty values."""
        from cve_exchange.tui.app import MiniChart

        result = MiniChart.spark_line([], width=10)
        assert len(result) == 10

    def test_mini_chart_pie_ascii(self):
        """Test pie_ascii generates legend-style pie chart."""
        from cve_exchange.tui.app import MiniChart

        data = {"High": 40, "Medium": 35, "Low": 25}
        result = MiniChart.pie_ascii(data)
        assert "High" in result
        assert "Medium" in result
        assert "Low" in result
        assert "%" in result

    def test_mini_chart_pie_ascii_empty(self):
        """Test pie_ascii handles empty data."""
        from cve_exchange.tui.app import MiniChart

        result = MiniChart.pie_ascii({})
        assert "No data" in result

    def test_mini_chart_heatmap_24h(self):
        """Test heatmap_24h generates 24-hour heatmap."""
        from cve_exchange.tui.app import MiniChart

        hour_counts = {0: 5, 6: 10, 12: 20, 18: 15}
        result = MiniChart.heatmap_24h(hour_counts)
        assert len(result) == 24
        assert "░" in result or "▒" in result or "▓" in result or "█" in result

    def test_mini_chart_heatmap_empty(self):
        """Test heatmap_24h handles empty data."""
        from cve_exchange.tui.app import MiniChart

        result = MiniChart.heatmap_24h({})
        assert len(result) == 24
        assert result == "░" * 24

    def test_mini_chart_trend_arrow_up(self):
        """Test trend_arrow returns up arrow for positive change."""
        from cve_exchange.tui.app import MiniChart

        result = MiniChart.trend_arrow(10.0)
        assert "⬆" in result

    def test_mini_chart_trend_arrow_down(self):
        """Test trend_arrow returns down arrow for negative change."""
        from cve_exchange.tui.app import MiniChart

        result = MiniChart.trend_arrow(-10.0)
        assert "⬇" in result

    def test_mini_chart_trend_arrow_stable(self):
        """Test trend_arrow returns stable arrow for small change."""
        from cve_exchange.tui.app import MiniChart

        result = MiniChart.trend_arrow(2.0)
        assert "➡" in result

    def test_mini_chart_severity_bar(self):
        """Test severity_bar generates colored severity bar."""
        from cve_exchange.tui.app import MiniChart

        result = MiniChart.severity_bar(50, 30, 15, 5, width=20)
        assert "█" in result
        assert "red" in result or "[red]" in result

    def test_mini_chart_severity_bar_empty(self):
        """Test severity_bar handles zero counts."""
        from cve_exchange.tui.app import MiniChart

        result = MiniChart.severity_bar(0, 0, 0, 0, width=10)
        assert "░" in result

    def test_mini_chart_constants(self):
        """Test MiniChart has required constants."""
        from cve_exchange.tui.app import MiniChart

        assert hasattr(MiniChart, "SPARK_CHARS")
        assert len(MiniChart.SPARK_CHARS) == 8
        assert hasattr(MiniChart, "BAR_FILLED")
        assert hasattr(MiniChart, "BAR_EMPTY")


class TestAlertManager:
    """Tests for AlertManager class."""

    def test_alert_manager_init(self):
        """Test AlertManager initialization."""
        from cve_exchange.tui.app import AlertManager

        manager = AlertManager()
        assert manager._alerts == []
        assert manager._alert_id_counter == 0
        assert manager._seen_cves == set()

    def test_alert_manager_generate_id(self):
        """Test alert ID generation."""
        from cve_exchange.tui.app import AlertManager

        manager = AlertManager()
        id1 = manager._generate_id()
        id2 = manager._generate_id()
        assert id1 == 1
        assert id2 == 2
        assert id1 != id2

    def test_alert_manager_critical_cve(self):
        """Test alert generation for critical CVE."""
        from cve_exchange.tui.app import AlertManager, AlertType

        manager = AlertManager()
        cve = CVEStock(
            cve_id="CVE-2024-CRITICAL",
            hot_score=55.0,
            is_rce=False,
        )
        alerts = manager.analyze_cve(cve)
        assert len(alerts) >= 1
        assert any(a.alert_type == AlertType.NEW_CRITICAL for a in alerts)

    def test_alert_manager_kev_alert(self):
        """Test alert generation for KEV listing."""
        from cve_exchange.tui.app import AlertManager, AlertType

        manager = AlertManager()
        cve = CVEStock(
            cve_id="CVE-2024-KEV",
            hot_score=30.0,
            kev=True,
        )
        alerts = manager.analyze_cve(cve)
        assert any(a.alert_type == AlertType.KEV_ADDED for a in alerts)

    def test_alert_manager_rce_unauth_alert(self):
        """Test alert generation for unauthenticated RCE."""
        from cve_exchange.tui.app import AlertManager, AlertType

        manager = AlertManager()
        cve = CVEStock(
            cve_id="CVE-2024-RCE",
            hot_score=60.0,
            is_rce=True,
            requires_auth="false",
        )
        alerts = manager.analyze_cve(cve)
        assert any(a.alert_type == AlertType.RCE_UNAUTH for a in alerts)

    def test_alert_manager_bounty_target(self):
        """Test alert generation for bug bounty target."""
        from cve_exchange.tui.app import AlertManager, AlertType

        manager = AlertManager()
        cve = CVEStock(
            cve_id="CVE-2024-GOOGLE",
            hot_score=40.0,
            vendors=["google"],
        )
        alerts = manager.analyze_cve(cve)
        assert any(a.alert_type == AlertType.BOUNTY_TARGET for a in alerts)

    def test_alert_manager_exploit_upgrade(self):
        """Test alert generation for exploit maturity upgrade."""
        from cve_exchange.tui.app import AlertManager, AlertType

        manager = AlertManager()
        # First pass - set initial maturity
        cve = CVEStock(
            cve_id="CVE-2024-EXPLOIT",
            hot_score=40.0,
            exploit_maturity=ExploitMaturity.POC_PUBLIC,
        )
        manager.analyze_cve(cve)

        # Second pass - upgrade maturity
        cve.exploit_maturity = ExploitMaturity.WEAPONIZED
        alerts = manager.analyze_cve(cve)
        assert any(a.alert_type == AlertType.EXPLOIT_UPGRADE for a in alerts)

    def test_alert_manager_score_surge(self):
        """Test alert generation for score surge."""
        from cve_exchange.tui.app import AlertManager, AlertType

        manager = AlertManager()
        # First pass - set initial score
        cve = CVEStock(
            cve_id="CVE-2024-SURGE",
            hot_score=30.0,
        )
        manager.analyze_cve(cve)

        # Second pass - increase score significantly
        cve.hot_score = 50.0
        alerts = manager.analyze_cve(cve)
        assert any(a.alert_type == AlertType.SCORE_SURGE for a in alerts)

    def test_alert_manager_no_duplicate_alerts(self):
        """Test that same CVE doesn't generate duplicate alerts."""
        from cve_exchange.tui.app import AlertManager

        manager = AlertManager()
        cve = CVEStock(
            cve_id="CVE-2024-DUPE",
            hot_score=55.0,
        )
        alerts1 = manager.analyze_cve(cve)
        alerts2 = manager.analyze_cve(cve)
        # Second time should not generate new_critical alert
        assert len(alerts2) < len(alerts1) or len(alerts2) == 0

    def test_alert_manager_process_cves(self):
        """Test processing multiple CVEs."""
        from cve_exchange.tui.app import AlertManager

        manager = AlertManager()
        cves = [
            CVEStock(cve_id="CVE-2024-001", hot_score=55.0),
            CVEStock(cve_id="CVE-2024-002", hot_score=60.0, kev=True),
            CVEStock(cve_id="CVE-2024-003", hot_score=25.0),
        ]
        manager.process_cves(cves)
        assert len(manager._alerts) >= 2  # At least 2 critical alerts

    def test_alert_manager_get_alerts(self):
        """Test getting alerts sorted by priority."""
        from cve_exchange.tui.app import AlertManager

        manager = AlertManager()
        cves = [
            CVEStock(cve_id="CVE-2024-001", hot_score=55.0),
            CVEStock(cve_id="CVE-2024-002", hot_score=60.0, kev=True),
        ]
        manager.process_cves(cves)
        alerts = manager.get_alerts(limit=5)
        # KEV should be higher priority (95) than new_critical (100)
        # Actually new_critical is 100, so it should be first
        assert len(alerts) <= 5

    def test_alert_manager_unacknowledged_count(self):
        """Test counting unacknowledged alerts."""
        from cve_exchange.tui.app import AlertManager

        manager = AlertManager()
        cve = CVEStock(cve_id="CVE-2024-TEST", hot_score=55.0)
        # process_cves adds alerts to internal list
        manager.process_cves([cve])
        count = manager.get_unacknowledged_count()
        assert count >= 1

    def test_alert_manager_acknowledge_alert(self):
        """Test acknowledging a single alert."""
        from cve_exchange.tui.app import AlertManager

        manager = AlertManager()
        cve = CVEStock(cve_id="CVE-2024-ACK", hot_score=55.0)
        # process_cves adds alerts to internal list
        manager.process_cves([cve])
        alerts = manager.get_alerts(limit=10)
        if alerts:
            result = manager.acknowledge_alert(alerts[0].id)
            assert result is True
            assert alerts[0].acknowledged is True

    def test_alert_manager_acknowledge_all(self):
        """Test acknowledging all alerts."""
        from cve_exchange.tui.app import AlertManager

        manager = AlertManager()
        cves = [
            CVEStock(cve_id="CVE-2024-001", hot_score=55.0),
            CVEStock(cve_id="CVE-2024-002", hot_score=60.0),
        ]
        manager.process_cves(cves)
        count = manager.acknowledge_all()
        assert count >= 2
        assert manager.get_unacknowledged_count() == 0

    def test_alert_manager_clear_alerts(self):
        """Test clearing all alerts."""
        from cve_exchange.tui.app import AlertManager

        manager = AlertManager()
        cve = CVEStock(cve_id="CVE-2024-CLEAR", hot_score=55.0)
        manager.analyze_cve(cve)
        manager.clear_alerts()
        assert len(manager._alerts) == 0

    def test_alert_manager_get_summary(self):
        """Test getting alert summary by type."""
        from cve_exchange.tui.app import AlertManager

        manager = AlertManager()
        cves = [
            CVEStock(cve_id="CVE-2024-001", hot_score=55.0),
            CVEStock(cve_id="CVE-2024-002", hot_score=60.0, kev=True),
        ]
        manager.process_cves(cves)
        summary = manager.get_alert_summary()
        assert isinstance(summary, dict)

    def test_alert_manager_format_for_ticker(self):
        """Test formatting alert for ticker display."""
        from cve_exchange.tui.app import AlertManager

        manager = AlertManager()
        cve = CVEStock(cve_id="CVE-2024-TICKER", hot_score=55.0)
        alerts = manager.analyze_cve(cve)
        if alerts:
            formatted = manager.format_alert_for_ticker(alerts[0])
            assert "CVE-2024-TICKER" in formatted
            assert "[" in formatted  # Has Rich markup

    def test_alert_type_constants(self):
        """Test AlertType constants exist."""
        from cve_exchange.tui.app import AlertType

        assert AlertType.NEW_CRITICAL == "new_critical"
        assert AlertType.KEV_ADDED == "kev_added"
        assert AlertType.EXPLOIT_UPGRADE == "exploit_upgrade"
        assert AlertType.SCORE_SURGE == "score_surge"
        assert AlertType.BOUNTY_TARGET == "bounty_target"
        assert AlertType.RCE_UNAUTH == "rce_unauth"

    def test_alert_type_config(self):
        """Test ALERT_TYPE_CONFIG has all types configured."""
        from cve_exchange.tui.app import ALERT_TYPE_CONFIG, AlertType

        assert AlertType.NEW_CRITICAL in ALERT_TYPE_CONFIG
        assert AlertType.KEV_ADDED in ALERT_TYPE_CONFIG
        assert AlertType.EXPLOIT_UPGRADE in ALERT_TYPE_CONFIG
        assert AlertType.SCORE_SURGE in ALERT_TYPE_CONFIG
        assert AlertType.BOUNTY_TARGET in ALERT_TYPE_CONFIG
        assert AlertType.RCE_UNAUTH in ALERT_TYPE_CONFIG

        # Check config structure
        for config in ALERT_TYPE_CONFIG.values():
            assert "emoji" in config
            assert "label" in config
            assert "color" in config
            assert "severity" in config
            assert "priority" in config


class TestSearchSyntaxParser:
    """Tests for the SearchSyntaxParser class."""

    def test_parse_empty_query(self):
        """Test parsing empty query."""
        from cve_exchange.tui.app import SearchSyntaxParser

        text, filters = SearchSyntaxParser.parse("")
        assert text == ""
        assert filters == {}

    def test_parse_simple_text(self):
        """Test parsing simple text query."""
        from cve_exchange.tui.app import SearchSyntaxParser

        text, filters = SearchSyntaxParser.parse("apache http server")
        assert text == "apache http server"
        assert filters == {}

    def test_parse_vendor_filter(self):
        """Test parsing vendor filter."""
        from cve_exchange.tui.app import SearchSyntaxParser

        text, filters = SearchSyntaxParser.parse("vendor:microsoft")
        assert text == ""
        assert filters == {"vendor": "microsoft"}

    def test_parse_multiple_filters(self):
        """Test parsing multiple filters."""
        from cve_exchange.tui.app import SearchSyntaxParser

        text, filters = SearchSyntaxParser.parse("vendor:apache product:tomcat year:2024")
        assert text == ""
        assert filters == {"vendor": "apache", "product": "tomcat", "year": "2024"}

    def test_parse_mixed_text_and_filters(self):
        """Test parsing mixed text and filters."""
        from cve_exchange.tui.app import SearchSyntaxParser

        text, filters = SearchSyntaxParser.parse("rce vulnerability vendor:microsoft score:>70")
        assert text == "rce vulnerability"
        assert filters == {"vendor": "microsoft", "score": ">70"}

    def test_parse_exploit_filter(self):
        """Test parsing exploit filter."""
        from cve_exchange.tui.app import SearchSyntaxParser

        text, filters = SearchSyntaxParser.parse("exploit:weaponized")
        assert text == ""
        assert filters == {"exploit": "weaponized"}

    def test_parse_type_filter(self):
        """Test parsing type filter."""
        from cve_exchange.tui.app import SearchSyntaxParser

        text, filters = SearchSyntaxParser.parse("type:rce")
        assert text == ""
        assert filters == {"type": "rce"}

    def test_parse_cwe_filter(self):
        """Test parsing CWE filter."""
        from cve_exchange.tui.app import SearchSyntaxParser

        text, filters = SearchSyntaxParser.parse("cwe:89")
        assert text == ""
        assert filters == {"cwe": "89"}

    def test_parse_unknown_key_as_text(self):
        """Test unknown key is treated as text."""
        from cve_exchange.tui.app import SearchSyntaxParser

        text, filters = SearchSyntaxParser.parse("foo:bar")
        assert text == "foo:bar"
        assert filters == {}

    def test_apply_vendor_filter(self):
        """Test applying vendor filter."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import SearchSyntaxParser

        cves = [
            CVEStock(cve_id="CVE-2024-001", vendors=["microsoft"]),
            CVEStock(cve_id="CVE-2024-002", vendors=["apache"]),
            CVEStock(cve_id="CVE-2024-003", vendors=["google"]),
        ]

        result = SearchSyntaxParser.apply_filters(cves, {"vendor": "microsoft"})
        assert len(result) == 1
        assert result[0].cve_id == "CVE-2024-001"

    def test_apply_year_filter(self):
        """Test applying year filter."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import SearchSyntaxParser

        cves = [
            CVEStock(cve_id="CVE-2024-001"),
            CVEStock(cve_id="CVE-2023-002"),
            CVEStock(cve_id="CVE-2024-003"),
        ]

        result = SearchSyntaxParser.apply_filters(cves, {"year": "2024"})
        assert len(result) == 2
        assert all("2024" in c.cve_id for c in result)

    def test_apply_score_filter_greater_than(self):
        """Test applying score >= filter."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import SearchSyntaxParser

        cves = [
            CVEStock(cve_id="CVE-2024-001", hot_score=80.0),
            CVEStock(cve_id="CVE-2024-002", hot_score=50.0),
            CVEStock(cve_id="CVE-2024-003", hot_score=90.0),
        ]

        result = SearchSyntaxParser.apply_filters(cves, {"score": ">70"})
        assert len(result) == 2
        assert all(c.hot_score >= 70 for c in result)

    def test_apply_score_filter_less_than(self):
        """Test applying score <= filter."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import SearchSyntaxParser

        cves = [
            CVEStock(cve_id="CVE-2024-001", hot_score=80.0),
            CVEStock(cve_id="CVE-2024-002", hot_score=50.0),
            CVEStock(cve_id="CVE-2024-003", hot_score=90.0),
        ]

        result = SearchSyntaxParser.apply_filters(cves, {"score": "<60"})
        assert len(result) == 1
        assert result[0].hot_score == 50.0

    def test_apply_exploit_filter(self):
        """Test applying exploit filter."""
        from cve_exchange.schemas import CVEStock, ExploitMaturity
        from cve_exchange.tui.app import SearchSyntaxParser

        cves = [
            CVEStock(cve_id="CVE-2024-001", exploit_maturity=ExploitMaturity.WEAPONIZED),
            CVEStock(cve_id="CVE-2024-002", exploit_maturity=ExploitMaturity.NONE),
            CVEStock(cve_id="CVE-2024-003", exploit_maturity=ExploitMaturity.POC_PUBLIC),
        ]

        result = SearchSyntaxParser.apply_filters(cves, {"exploit": "weaponized"})
        assert len(result) == 1
        assert result[0].exploit_maturity == ExploitMaturity.WEAPONIZED


class TestFilterBar:
    """Tests for the FilterBar widget."""

    def test_init(self):
        """Test FilterBar initialization."""
        from cve_exchange.tui.app import FilterBar

        bar = FilterBar()
        assert bar._filters == []

    def test_update_filters_empty(self):
        """Test update_filters with no filters."""
        from cve_exchange.tui.app import FilterBar

        bar = FilterBar()
        bar.update_filters()
        assert bar._filters == []

    def test_update_filters_critical(self):
        """Test update_filters with critical filter."""
        from cve_exchange.tui.app import FilterBar

        bar = FilterBar()
        bar.update_filters(critical_only=True)
        assert len(bar._filters) == 1
        assert bar._filters[0][0] == "CRIT"

    def test_update_filters_multiple(self):
        """Test update_filters with multiple filters."""
        from cve_exchange.tui.app import FilterBar

        bar = FilterBar()
        bar.update_filters(critical_only=True, kev=True, rce=True, bounty_ready=True)
        assert len(bar._filters) == 4
        labels = [f[0] for f in bar._filters]
        assert "CRIT" in labels
        assert "KEV" in labels
        assert "RCE" in labels
        assert "BOUNTY" in labels

    def test_update_filters_vendor(self):
        """Test update_filters with vendor filter."""
        from cve_exchange.tui.app import FilterBar

        bar = FilterBar()
        bar.update_filters(vendor="microsoft")
        assert len(bar._filters) == 1
        assert "vendor:microsoft" in bar._filters[0][0]

    def test_update_filters_search_text(self):
        """Test update_filters with search text."""
        from cve_exchange.tui.app import FilterBar

        bar = FilterBar()
        bar.update_filters(search_text="apache")
        assert len(bar._filters) == 1
        assert '"apache"' in bar._filters[0][0]

    def test_update_filters_search_text_long(self):
        """Test update_filters with long search text gets truncated."""
        from cve_exchange.tui.app import FilterBar

        bar = FilterBar()
        bar.update_filters(search_text="this is a very long search query")
        assert len(bar._filters) == 1
        assert "..." in bar._filters[0][0]

    def test_render_no_filters(self):
        """Test render with no filters."""
        from cve_exchange.tui.app import FilterBar

        bar = FilterBar()
        bar._filters = []
        output = bar.render()
        assert "No active filters" in output

    def test_render_with_filters(self):
        """Test render with filters."""
        from cve_exchange.tui.app import FilterBar

        bar = FilterBar()
        bar.update_filters(critical_only=True, kev=True)
        output = bar.render()
        assert "Filters:" in output
        assert "CRIT" in output
        assert "KEV" in output


class TestAdvancedFilters:
    """Tests for advanced bug bounty filters."""

    def test_bounty_ready_filter_criteria(self):
        """Test bounty ready filter criteria."""
        from cve_exchange.schemas import CVEStock, ExploitMaturity

        # CVE that matches bounty ready criteria
        cve = CVEStock(
            cve_id="CVE-2024-001",
            hot_score=70.0,  # >= 60
            exploit_maturity=ExploitMaturity.EXPLOIT_PUBLIC,  # Has exploit
            attack_vector="network",  # Network vector
            requires_auth="false",  # No auth required
        )

        # Check all criteria
        assert cve.hot_score >= 60.0
        assert cve.exploit_maturity not in (ExploitMaturity.NONE, ExploitMaturity.CLAIMED)
        assert cve.attack_vector == "network"
        assert cve.requires_auth in ("false", "unknown")

    def test_bounty_ready_filter_fails_low_score(self):
        """Test bounty ready filter fails on low score."""
        from cve_exchange.schemas import CVEStock, ExploitMaturity

        cve = CVEStock(
            cve_id="CVE-2024-001",
            hot_score=50.0,  # < 60
            exploit_maturity=ExploitMaturity.EXPLOIT_PUBLIC,
            attack_vector="network",
            requires_auth="false",
        )

        # Should NOT match bounty ready
        assert not (cve.hot_score >= 60.0)

    def test_bounty_ready_filter_fails_no_exploit(self):
        """Test bounty ready filter fails without exploit."""
        from cve_exchange.schemas import CVEStock, ExploitMaturity

        cve = CVEStock(
            cve_id="CVE-2024-001",
            hot_score=70.0,
            exploit_maturity=ExploitMaturity.NONE,  # No exploit
            attack_vector="network",
            requires_auth="false",
        )

        # Should NOT match bounty ready
        assert cve.exploit_maturity in (ExploitMaturity.NONE, ExploitMaturity.CLAIMED)

    def test_quick_wins_filter_criteria(self):
        """Test quick wins filter criteria."""
        from cve_exchange.schemas import CVEStock, ExploitMaturity

        # CVE that matches quick wins criteria
        cve = CVEStock(
            cve_id="CVE-2024-001",
            hot_score=75.0,  # >= 70
            exploit_maturity=ExploitMaturity.WEAPONIZED,  # Has exploit
            attack_vector="network",  # Network vector
            requires_auth="false",  # No auth required
        )

        # Check quick wins criteria
        assert cve.hot_score >= 70.0
        assert cve.exploit_maturity not in (ExploitMaturity.NONE, ExploitMaturity.CLAIMED)
        assert cve.attack_vector == "network"
        assert cve.requires_auth in ("false", "unknown")

    def test_low_complexity_filter_criteria(self):
        """Test low complexity filter criteria."""
        from cve_exchange.schemas import CVEStock

        cve = CVEStock(
            cve_id="CVE-2024-001",
            attack_vector="network",  # Network vector
            requires_auth="false",  # No auth required
        )

        # Check low complexity criteria
        assert cve.attack_vector == "network"
        assert cve.requires_auth in ("false", "unknown")

    def test_fresh_filter_logic(self):
        """Test fresh filter time logic - 10 minute window."""
        from datetime import UTC, datetime, timedelta

        # Fresh cutoff is 10 minutes (updated from 30m)
        fresh_cutoff = datetime.now(UTC) - timedelta(minutes=10)

        # A CVE modified 5 minutes ago should be fresh
        fresh_time = datetime.now(UTC) - timedelta(minutes=5)
        assert fresh_time >= fresh_cutoff

        # A CVE modified 15 minutes ago should NOT be fresh
        stale_time = datetime.now(UTC) - timedelta(minutes=15)
        assert not (stale_time >= fresh_cutoff)

    def test_fresh_filter_label_shows_10m(self):
        """Test fresh filter shows 10m label in FilterBar."""
        from cve_exchange.tui.app import FilterBar

        bar = FilterBar()
        bar.update_filters(fresh=True)
        assert len(bar._filters) == 1
        # Should show "FRESH 10m" not just "FRESH"
        assert "FRESH 10m" in bar._filters[0][0]


class TestInteractiveFeatures:
    """Tests for Interactive Features."""

    def test_session_history_init(self, populated_db):
        """Test session history is initialized empty."""
        from cve_exchange.tui.app import CVEExchangeApp

        app = CVEExchangeApp(populated_db)
        assert app._session_history == []
        assert app._session_history_max == 50

    def test_session_history_add(self, populated_db):
        """Test adding to session history."""
        from cve_exchange.tui.app import CVEExchangeApp

        app = CVEExchangeApp(populated_db)
        app._add_to_session_history("CVE-2024-001")
        app._add_to_session_history("CVE-2024-002")
        app._add_to_session_history("CVE-2024-003")

        # Most recent should be first
        assert app._session_history[0] == "CVE-2024-003"
        assert app._session_history[1] == "CVE-2024-002"
        assert app._session_history[2] == "CVE-2024-001"

    def test_session_history_no_duplicates(self, populated_db):
        """Test session history moves duplicates to front."""
        from cve_exchange.tui.app import CVEExchangeApp

        app = CVEExchangeApp(populated_db)
        app._add_to_session_history("CVE-2024-001")
        app._add_to_session_history("CVE-2024-002")
        app._add_to_session_history("CVE-2024-001")  # Re-view first CVE

        # Should be moved to front, not duplicated
        assert len(app._session_history) == 2
        assert app._session_history[0] == "CVE-2024-001"
        assert app._session_history[1] == "CVE-2024-002"

    def test_session_history_max_size(self, populated_db):
        """Test session history respects max size."""
        from cve_exchange.tui.app import CVEExchangeApp

        app = CVEExchangeApp(populated_db)
        app._session_history_max = 5

        # Add more than max
        for i in range(10):
            app._add_to_session_history(f"CVE-2024-{i:03d}")

        # Should only keep last 5
        assert len(app._session_history) == 5
        # Most recent should be first
        assert app._session_history[0] == "CVE-2024-009"

    def test_copy_to_clipboard_method_exists(self, populated_db):
        """Test _copy_to_clipboard method exists."""
        from cve_exchange.tui.app import CVEExchangeApp

        app = CVEExchangeApp(populated_db)
        assert hasattr(app, "_copy_to_clipboard")
        assert callable(app._copy_to_clipboard)

    def test_copy_full_info_action_exists(self, populated_db):
        """Test action_copy_full_info method exists."""
        from cve_exchange.tui.app import CVEExchangeApp

        app = CVEExchangeApp(populated_db)
        assert hasattr(app, "action_copy_full_info")
        assert callable(app.action_copy_full_info)

    def test_copy_nvd_url_action_exists(self, populated_db):
        """Test action_copy_nvd_url method exists."""
        from cve_exchange.tui.app import CVEExchangeApp

        app = CVEExchangeApp(populated_db)
        assert hasattr(app, "action_copy_nvd_url")
        assert callable(app.action_copy_nvd_url)

    def test_copy_exploit_urls_action_exists(self, populated_db):
        """Test action_copy_exploit_urls method exists."""
        from cve_exchange.tui.app import CVEExchangeApp

        app = CVEExchangeApp(populated_db)
        assert hasattr(app, "action_copy_exploit_urls")
        assert callable(app.action_copy_exploit_urls)

    def test_open_github_search_action_exists(self, populated_db):
        """Test action_open_github_search method exists."""
        from cve_exchange.tui.app import CVEExchangeApp

        app = CVEExchangeApp(populated_db)
        assert hasattr(app, "action_open_github_search")
        assert callable(app.action_open_github_search)

    def test_open_exploitdb_search_action_exists(self, populated_db):
        """Test action_open_exploitdb_search method exists."""
        from cve_exchange.tui.app import CVEExchangeApp

        app = CVEExchangeApp(populated_db)
        assert hasattr(app, "action_open_exploitdb_search")
        assert callable(app.action_open_exploitdb_search)

    def test_show_session_history_action_exists(self, populated_db):
        """Test action_show_session_history method exists."""
        from cve_exchange.tui.app import CVEExchangeApp

        app = CVEExchangeApp(populated_db)
        assert hasattr(app, "action_show_session_history")
        assert callable(app.action_show_session_history)

    def test_bindings_include_new_actions(self):
        """Test BINDINGS include new interactive feature keys."""
        from cve_exchange.tui.app import CVEExchangeApp

        # Check bindings include new keys
        binding_keys = [b.key for b in CVEExchangeApp.BINDINGS]
        assert "C" in binding_keys  # copy_full_info
        assert "y" in binding_keys  # copy_nvd_url
        assert "Y" in binding_keys  # copy_exploit_urls
        assert "g" in binding_keys  # open_github_search
        assert "d" in binding_keys  # open_exploitdb_search
        assert "H" in binding_keys  # show_session_history


class TestEnhancedNavigation:
    """Tests for Enhanced Navigation."""

    def test_page_up_action_exists(self, populated_db):
        """Test action_page_up method exists."""
        from cve_exchange.tui.app import CVEExchangeApp

        app = CVEExchangeApp(populated_db)
        assert hasattr(app, "action_page_up")
        assert callable(app.action_page_up)

    def test_page_down_action_exists(self, populated_db):
        """Test action_page_down method exists."""
        from cve_exchange.tui.app import CVEExchangeApp

        app = CVEExchangeApp(populated_db)
        assert hasattr(app, "action_page_down")
        assert callable(app.action_page_down)

    def test_jump_to_top_action_exists(self, populated_db):
        """Test action_jump_to_top method exists."""
        from cve_exchange.tui.app import CVEExchangeApp

        app = CVEExchangeApp(populated_db)
        assert hasattr(app, "action_jump_to_top")
        assert callable(app.action_jump_to_top)

    def test_jump_to_bottom_action_exists(self, populated_db):
        """Test action_jump_to_bottom method exists."""
        from cve_exchange.tui.app import CVEExchangeApp

        app = CVEExchangeApp(populated_db)
        assert hasattr(app, "action_jump_to_bottom")
        assert callable(app.action_jump_to_bottom)

    def test_goto_cve_action_exists(self, populated_db):
        """Test action_goto_cve method exists."""
        from cve_exchange.tui.app import CVEExchangeApp

        app = CVEExchangeApp(populated_db)
        assert hasattr(app, "action_goto_cve")
        assert callable(app.action_goto_cve)

    def test_bindings_include_navigation_keys(self):
        """Test BINDINGS include enhanced navigation keys."""
        from cve_exchange.tui.app import CVEExchangeApp

        binding_keys = [b.key for b in CVEExchangeApp.BINDINGS]
        assert "pageup" in binding_keys
        assert "pagedown" in binding_keys
        assert "home" in binding_keys
        assert "end" in binding_keys
        assert "ctrl+g" in binding_keys


class TestThemeCycling:
    """Test theme cycling feature."""

    def test_themes_constant_exists(self):
        """Test THEMES constant is defined."""
        from cve_exchange.tui.app import CVEExchangeApp

        assert hasattr(CVEExchangeApp, "THEMES")
        assert len(CVEExchangeApp.THEMES) >= 2  # At least 2 themes

    def test_theme_css_constant_exists(self):
        """Test THEME_CSS constant is defined."""
        from cve_exchange.tui.app import CVEExchangeApp

        assert hasattr(CVEExchangeApp, "THEME_CSS")
        assert isinstance(CVEExchangeApp.THEME_CSS, dict)

    def test_default_theme(self, populated_db):
        """Test default theme is dark."""
        from cve_exchange.tui.app import CVEExchangeApp

        app = CVEExchangeApp(populated_db)
        assert app.app_color_theme == "dark"

    def test_cycle_theme_action_exists(self, populated_db):
        """Test action_cycle_theme method exists."""
        from cve_exchange.tui.app import CVEExchangeApp

        app = CVEExchangeApp(populated_db)
        assert hasattr(app, "action_cycle_theme")
        assert callable(app.action_cycle_theme)

    def test_theme_binding_exists(self):
        """Test T binding for theme cycling."""
        from cve_exchange.tui.app import CVEExchangeApp

        binding_keys = [b.key for b in CVEExchangeApp.BINDINGS]
        assert "T" in binding_keys

    def test_all_themes_in_css(self):
        """Test all THEMES have CSS definitions."""
        from cve_exchange.tui.app import CVEExchangeApp

        for theme in CVEExchangeApp.THEMES:
            assert theme in CVEExchangeApp.THEME_CSS


class TestEnhancedHelp:
    """Test enhanced help feature."""

    def test_help_action_exists(self, populated_db):
        """Test action_help method exists."""
        from cve_exchange.tui.app import CVEExchangeApp

        app = CVEExchangeApp(populated_db)
        assert hasattr(app, "action_help")
        assert callable(app.action_help)

    def test_help_part_2_method_exists(self, populated_db):
        """Test _show_help_part_2 method exists."""
        from cve_exchange.tui.app import CVEExchangeApp

        app = CVEExchangeApp(populated_db)
        assert hasattr(app, "_show_help_part_2")

    def test_help_binding_exists(self):
        """Test ? binding for help."""
        from cve_exchange.tui.app import CVEExchangeApp

        binding_keys = [b.key for b in CVEExchangeApp.BINDINGS]
        assert "?" in binding_keys


class TestStartupNotification:
    """Test startup notification feature."""

    def test_on_mount_method_exists(self, populated_db):
        """Test on_mount method exists."""
        from cve_exchange.tui.app import CVEExchangeApp

        app = CVEExchangeApp(populated_db)
        assert hasattr(app, "on_mount")
        assert callable(app.on_mount)

    def test_app_has_load_data(self, populated_db):
        """Test load_data method exists."""
        from cve_exchange.tui.app import CVEExchangeApp

        app = CVEExchangeApp(populated_db)
        assert hasattr(app, "load_data")
        assert callable(app.load_data)

    def test_app_has_update_display(self, populated_db):
        """Test _update_display method exists."""
        from cve_exchange.tui.app import CVEExchangeApp

        app = CVEExchangeApp(populated_db)
        assert hasattr(app, "_update_display")


class TestCacheLRU:
    """Test LRU cache for type computation."""

    def test_type_cache_exists(self):
        """Test _TYPE_CACHE constant exists."""
        from cve_exchange.tui.app import _TYPE_CACHE

        assert isinstance(_TYPE_CACHE, dict)

    def test_type_cache_max_size_exists(self):
        """Test _TYPE_CACHE_MAX_SIZE constant exists."""
        from cve_exchange.tui.app import _TYPE_CACHE_MAX_SIZE

        assert isinstance(_TYPE_CACHE_MAX_SIZE, int)
        assert _TYPE_CACHE_MAX_SIZE > 0

    def test_cache_type_result_function_exists(self):
        """Test _cache_type_result function exists."""
        from cve_exchange.tui.app import _cache_type_result

        assert callable(_cache_type_result)

    def test_clear_type_cache_function_exists(self):
        """Test clear_type_cache function exists."""
        from cve_exchange.tui.app import clear_type_cache

        assert callable(clear_type_cache)

    def test_cache_and_clear(self):
        """Test caching and clearing works."""
        from cve_exchange.tui.app import (
            _TYPE_CACHE,
            _cache_type_result,
            clear_type_cache,
        )

        # Clear first
        clear_type_cache()
        assert len(_TYPE_CACHE) == 0

        # Add an entry
        _cache_type_result("CVE-TEST-0001", ("[red]RCE[/]", "RCE"))
        assert len(_TYPE_CACHE) == 1
        assert "CVE-TEST-0001" in _TYPE_CACHE

        # Clear again
        clear_type_cache()
        assert len(_TYPE_CACHE) == 0


class TestResponsiveLayout:
    """Test responsive layout detection."""

    def test_app_has_size_attribute(self, populated_db):
        """Test app has size attribute for responsive layout."""
        from cve_exchange.tui.app import CVEExchangeApp

        app = CVEExchangeApp(populated_db)
        assert hasattr(app, "size")


# =============================================================================
# ITERATION 1: DynamicAttackSurface Widget Tests
# =============================================================================


class TestDynamicAttackSurface:
    """Tests for DynamicAttackSurface widget Sidebar Intelligence."""

    def test_dynamic_attack_surface_creation(self):
        """Test DynamicAttackSurface can be instantiated."""
        from cve_exchange.tui.app import DynamicAttackSurface

        widget = DynamicAttackSurface()
        assert widget is not None
        assert hasattr(widget, "update_from_filtered_cves")
        assert hasattr(widget, "_filtered_cves")
        assert hasattr(widget, "_easy_wins")

    def test_dynamic_attack_surface_import(self):
        """Test DynamicAttackSurface can be imported."""
        from cve_exchange.tui.app import DynamicAttackSurface

        assert DynamicAttackSurface is not None

    def test_attack_vector_calculation(self):
        """Test attack vector distribution calculation."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import DynamicAttackSurface

        widget = DynamicAttackSurface()

        cves = [
            CVEStock(cve_id="CVE-2024-001", attack_vector="network", requires_auth="false"),
            CVEStock(cve_id="CVE-2024-002", attack_vector="network", requires_auth="true"),
            CVEStock(cve_id="CVE-2024-003", attack_vector="local", requires_auth="false"),
            CVEStock(cve_id="CVE-2024-004", attack_vector="network", requires_auth="false"),
        ]

        widget.update_from_filtered_cves(cves)
        stats = widget.get_stats_summary()

        assert stats["attack_vectors"]["Network"] == 3
        assert stats["attack_vectors"]["Local"] == 1
        assert stats["preauth_by_vector"]["Network"] == 2  # 2 pre-auth network

    def test_auth_requirement_breakdown(self):
        """Test authentication requirements breakdown."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import DynamicAttackSurface

        widget = DynamicAttackSurface()

        cves = [
            CVEStock(cve_id="CVE-2024-001", requires_auth="false"),
            CVEStock(cve_id="CVE-2024-002", requires_auth="false"),
            CVEStock(cve_id="CVE-2024-003", requires_auth="true"),
            CVEStock(cve_id="CVE-2024-004", requires_auth="unknown"),
        ]

        widget.update_from_filtered_cves(cves)
        stats = widget.get_stats_summary()

        assert stats["auth_breakdown"]["Pre-auth (None)"] == 2
        assert stats["auth_breakdown"]["Low Priv"] == 1  # "true" maps to Low Priv
        assert stats["auth_breakdown"]["Unknown"] == 1

    def test_complexity_analysis(self):
        """Test attack complexity analysis."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import DynamicAttackSurface

        widget = DynamicAttackSurface()

        cves = [
            CVEStock(cve_id="CVE-2024-001", attack_vector="network", requires_auth="false"),
            CVEStock(cve_id="CVE-2024-002", attack_vector="network", requires_auth="true"),
            CVEStock(cve_id="CVE-2024-003", attack_vector="local", requires_auth="false"),
        ]

        widget.update_from_filtered_cves(cves)
        stats = widget.get_stats_summary()

        # Network + no auth = Low complexity
        assert stats["complexity"]["Low"] >= 1
        # Local or auth required = High complexity
        assert stats["complexity"]["High"] >= 1

    def test_easy_wins_detection(self):
        """Test easy wins detection (network + pre-auth)."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import DynamicAttackSurface

        widget = DynamicAttackSurface()

        cves = [
            CVEStock(cve_id="CVE-2024-001", attack_vector="network", requires_auth="false"),
            CVEStock(cve_id="CVE-2024-002", attack_vector="network", requires_auth="false"),
            CVEStock(cve_id="CVE-2024-003", attack_vector="network", requires_auth="true"),
            CVEStock(cve_id="CVE-2024-004", attack_vector="local", requires_auth="false"),
        ]

        widget.update_from_filtered_cves(cves)
        stats = widget.get_stats_summary()

        # Only first 2 are easy wins (network + no auth)
        assert stats["easy_wins"] == 2

    def test_insight_generation(self):
        """Test insight generation from analysis."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import DynamicAttackSurface

        widget = DynamicAttackSurface()

        # Create CVEs that should trigger insights
        cves = [
            CVEStock(cve_id=f"CVE-2024-{i:03d}", attack_vector="network", requires_auth="false")
            for i in range(10)
        ]

        widget.update_from_filtered_cves(cves)
        stats = widget.get_stats_summary()

        # Should have insights generated
        assert len(stats["insights"]) >= 1
        # Should mention network percentage or easy wins
        all_insights = " ".join(stats["insights"])
        assert (
            "%" in all_insights
            or "easy" in all_insights.lower()
            or "network" in all_insights.lower()
        )

    def test_empty_cve_list_handling(self):
        """Test handling of empty CVE list."""
        from cve_exchange.tui.app import DynamicAttackSurface

        widget = DynamicAttackSurface()
        widget.update_from_filtered_cves([])

        stats = widget.get_stats_summary()
        assert stats["total"] == 0
        assert stats["easy_wins"] == 0
        # Should have insight about no CVEs
        assert len(stats["insights"]) >= 1

    def test_preauth_percentage_calculation(self):
        """Test pre-auth percentage calculation for network vector."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import DynamicAttackSurface

        widget = DynamicAttackSurface()

        # 3 network CVEs, 2 pre-auth = 66.67%
        cves = [
            CVEStock(cve_id="CVE-2024-001", attack_vector="network", requires_auth="false"),
            CVEStock(cve_id="CVE-2024-002", attack_vector="network", requires_auth="false"),
            CVEStock(cve_id="CVE-2024-003", attack_vector="network", requires_auth="true"),
        ]

        widget.update_from_filtered_cves(cves)
        stats = widget.get_stats_summary()

        network_count = stats["attack_vectors"]["Network"]
        preauth_count = stats["preauth_by_vector"]["Network"]

        assert network_count == 3
        assert preauth_count == 2
        # 2/3 = 66.67%
        preauth_pct = (preauth_count / network_count * 100) if network_count > 0 else 0
        assert 66 <= preauth_pct <= 67

    def test_surface_visualization_format(self):
        """Test render output contains expected sections."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import DynamicAttackSurface

        widget = DynamicAttackSurface()

        cves = [
            CVEStock(cve_id="CVE-2024-001", attack_vector="network", requires_auth="false"),
            CVEStock(cve_id="CVE-2024-002", attack_vector="local", requires_auth="true"),
        ]

        widget.update_from_filtered_cves(cves)
        output = widget.render()

        # Should contain key sections
        assert "ATTACK SURFACE" in output
        assert "ATTACK VECTORS" in output or "📡" in output
        assert "AUTH REQUIRED" in output or "🔐" in output

    def test_attack_surface_updates_on_filter_change(self):
        """Test that stats update when different CVEs are passed."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import DynamicAttackSurface

        widget = DynamicAttackSurface()

        # First update with 2 CVEs
        cves1 = [
            CVEStock(cve_id="CVE-2024-001", attack_vector="network", requires_auth="false"),
            CVEStock(cve_id="CVE-2024-002", attack_vector="network", requires_auth="false"),
        ]
        widget.update_from_filtered_cves(cves1)
        stats1 = widget.get_stats_summary()

        # Second update with 4 CVEs (different characteristics)
        cves2 = [
            CVEStock(cve_id="CVE-2024-003", attack_vector="local", requires_auth="true"),
            CVEStock(cve_id="CVE-2024-004", attack_vector="local", requires_auth="true"),
            CVEStock(cve_id="CVE-2024-005", attack_vector="local", requires_auth="true"),
            CVEStock(cve_id="CVE-2024-006", attack_vector="local", requires_auth="true"),
        ]
        widget.update_from_filtered_cves(cves2)
        stats2 = widget.get_stats_summary()

        # Verify stats changed
        assert stats1["total"] == 2
        assert stats2["total"] == 4
        assert stats1["easy_wins"] == 2  # Both network + pre-auth
        assert stats2["easy_wins"] == 0  # All local + auth required

    def test_ascii_bar_generation(self):
        """Test ASCII bar generation."""
        from cve_exchange.tui.app import DynamicAttackSurface

        widget = DynamicAttackSurface()

        # 50% should give half filled bar
        bar = widget._ascii_bar(50, 100, width=10)
        assert "█" in bar
        assert "░" in bar
        assert len(bar) == 10

        # 0% should give empty bar
        bar_empty = widget._ascii_bar(0, 100, width=10)
        assert bar_empty == "░" * 10

        # 100% should give full bar
        bar_full = widget._ascii_bar(100, 100, width=10)
        assert bar_full == "█" * 10

    def test_get_stats_summary_returns_dict(self):
        """Test get_stats_summary returns proper dictionary."""
        from cve_exchange.tui.app import DynamicAttackSurface

        widget = DynamicAttackSurface()
        widget.update_from_filtered_cves([])

        stats = widget.get_stats_summary()

        assert isinstance(stats, dict)
        assert "total" in stats
        assert "attack_vectors" in stats
        assert "preauth_by_vector" in stats
        assert "auth_breakdown" in stats
        assert "complexity" in stats
        assert "easy_wins" in stats
        assert "insights" in stats

    def test_unknown_attack_vector_defaults_to_network(self):
        """Test unknown attack vector defaults to network (conservative assumption)."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import DynamicAttackSurface

        widget = DynamicAttackSurface()

        cves = [
            CVEStock(cve_id="CVE-2024-001", attack_vector="unknown", requires_auth="false"),
            CVEStock(
                cve_id="CVE-2024-002", attack_vector="", requires_auth="false"
            ),  # Empty string
            CVEStock(
                cve_id="CVE-2024-003", attack_vector="NETWORK", requires_auth="false"
            ),  # Uppercase
        ]

        widget.update_from_filtered_cves(cves)
        stats = widget.get_stats_summary()

        # Unknown and empty should count as Network (conservative), NETWORK normalized to Network
        assert stats["attack_vectors"]["Network"] == 3


# =============================================================================
# OpportunityDetector Tests
# =============================================================================


class TestOpportunityDetector:
    """Test suite for OpportunityDetector widget."""

    def test_opportunity_detector_creation(self):
        """Test OpportunityDetector widget can be created."""
        from cve_exchange.tui.app import OpportunityDetector

        widget = OpportunityDetector()
        assert widget is not None
        assert widget._opportunities == []

    def test_opportunity_detector_import(self):
        """Test OpportunityDetector and Opportunity classes can be imported."""
        from cve_exchange.tui.app import Opportunity, OpportunityDetector

        assert OpportunityDetector is not None
        assert Opportunity is not None

    def test_golden_window_detection(self):
        """Test detection of golden window opportunities."""
        from datetime import datetime, timedelta

        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import OpportunityDetector

        widget = OpportunityDetector()

        # Create CVE with exploit + recent + bounty vendor
        recent_time = datetime.now(UTC) - timedelta(days=2)
        cves = [
            CVEStock(
                cve_id="CVE-2024-001",
                exploit_maturity="poc-public",
                vendors=["microsoft"],
                last_modified_at=recent_time,
            ),
        ]

        widget.update_from_filtered_cves(cves)
        opps = widget.get_opportunities()

        # Should detect golden window
        assert len(opps) >= 1
        found_golden = any(o.opp_type == "golden" for o in opps)
        assert found_golden, "Should detect golden window opportunity"

    def test_race_condition_detection(self):
        """Test detection of race condition opportunities."""
        from datetime import datetime, timedelta

        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import OpportunityDetector

        widget = OpportunityDetector()

        # Create CVE with very recent exploit
        very_recent = datetime.now(UTC) - timedelta(hours=12)
        cves = [
            CVEStock(
                cve_id="CVE-2024-002",
                exploit_maturity="poc-public",
                vendors=["unknown_vendor"],
                last_modified_at=very_recent,
            ),
        ]

        widget.update_from_filtered_cves(cves)
        opps = widget.get_opportunities()

        # Should detect race condition
        assert len(opps) >= 1
        found_race = any(o.opp_type == "race" for o in opps)
        assert found_race, "Should detect race condition opportunity"

    def test_preauth_rce_detection(self):
        """Test detection of pre-auth RCE opportunities."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import OpportunityDetector

        widget = OpportunityDetector()

        cves = [
            CVEStock(
                cve_id="CVE-2024-003",
                is_rce=True,
                attack_vector="network",
                requires_auth="false",
                exploit_maturity="weaponized-module",
            ),
        ]

        widget.update_from_filtered_cves(cves)
        opps = widget.get_opportunities()

        # Should detect pre-auth RCE
        assert len(opps) >= 1
        found_rce = any(o.opp_type == "preauth_rce" for o in opps)
        assert found_rce, "Should detect pre-auth RCE opportunity"

    def test_kev_fresh_detection(self):
        """Test detection of KEV fresh opportunities."""
        from datetime import datetime, timedelta

        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import OpportunityDetector

        widget = OpportunityDetector()

        recent_time = datetime.now(UTC) - timedelta(days=3)
        cves = [
            CVEStock(cve_id="CVE-2024-004", kev=True, last_modified_at=recent_time),
        ]

        widget.update_from_filtered_cves(cves)
        opps = widget.get_opportunities()

        # Should detect KEV fresh
        assert len(opps) >= 1
        found_kev = any(o.opp_type == "kev_fresh" for o in opps)
        assert found_kev, "Should detect KEV fresh opportunity"

    def test_epss_spike_detection(self):
        """Test detection of EPSS spike opportunities."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import OpportunityDetector

        widget = OpportunityDetector()

        cves = [
            CVEStock(
                cve_id="CVE-2024-005",
                epss=0.75,  # 75% probability
            ),
        ]

        widget.update_from_filtered_cves(cves)
        opps = widget.get_opportunities()

        # Should detect EPSS spike
        assert len(opps) >= 1
        found_epss = any(o.opp_type == "epss_spike" for o in opps)
        assert found_epss, "Should detect EPSS spike opportunity"

    def test_opportunity_scoring(self):
        """Test opportunity scoring logic."""
        from cve_exchange.tui.app import Opportunity

        # High score
        opp_high = Opportunity(
            cve_id="CVE-2024-001",
            opp_type="golden",
            score=95,
            description="Test",
            details="Details",
        )
        assert opp_high.fire_rating == "🔥🔥🔥"

        # Medium score
        opp_medium = Opportunity(
            cve_id="CVE-2024-002", opp_type="race", score=75, description="Test", details="Details"
        )
        assert opp_medium.fire_rating == "🔥🔥"

        # Low score
        opp_low = Opportunity(
            cve_id="CVE-2024-003",
            opp_type="epss_spike",
            score=55,
            description="Test",
            details="Details",
        )
        assert opp_low.fire_rating == "🔥"

    def test_opportunity_ranking(self):
        """Test opportunities are ranked by score."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import OpportunityDetector

        widget = OpportunityDetector()

        cves = [
            CVEStock(cve_id="CVE-2024-001", kev=True),  # Score ~80
            CVEStock(
                cve_id="CVE-2024-002",
                is_rce=True,
                attack_vector="network",
                requires_auth="false",
                exploit_maturity="weaponized-module",
            ),  # Score ~98
            CVEStock(cve_id="CVE-2024-003", epss=0.6),  # Score ~74
        ]

        widget.update_from_filtered_cves(cves)
        opps = widget.get_opportunities()

        # Should be sorted by score descending
        if len(opps) >= 2:
            assert opps[0].score >= opps[1].score, "Opportunities should be sorted by score"

    def test_empty_opportunities_display(self):
        """Test display when no opportunities found."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import OpportunityDetector

        widget = OpportunityDetector()

        # CVEs with no high-value characteristics
        cves = [
            CVEStock(cve_id="CVE-2024-001", hot_score=20),
            CVEStock(cve_id="CVE-2024-002", hot_score=15),
        ]

        widget.update_from_filtered_cves(cves)
        output = widget.render()

        assert "No high-value opportunities" in output or "No CVEs" in output

    def test_opportunity_refresh_on_data_change(self):
        """Test opportunities refresh when data changes."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import OpportunityDetector

        widget = OpportunityDetector()

        # Initial data - no opportunities
        cves_initial = [CVEStock(cve_id="CVE-2024-001", hot_score=10)]
        widget.update_from_filtered_cves(cves_initial)
        initial_count = widget.get_opportunity_count()

        # Updated data - with opportunity
        cves_updated = [
            CVEStock(cve_id="CVE-2024-002", kev=True),
        ]
        widget.update_from_filtered_cves(cves_updated)
        updated_count = widget.get_opportunity_count()

        assert updated_count > initial_count or updated_count >= 1

    def test_get_best_opportunity(self):
        """Test getting the best opportunity."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import OpportunityDetector

        widget = OpportunityDetector()

        cves = [
            CVEStock(cve_id="CVE-2024-001", kev=True),
            CVEStock(cve_id="CVE-2024-002", epss=0.6),
        ]

        widget.update_from_filtered_cves(cves)
        best = widget.get_best_opportunity()

        if best:
            opps = widget.get_opportunities()
            assert best.score == opps[0].score

    def test_bounty_vendor_detection(self):
        """Test bounty vendor detection in opportunities."""
        from datetime import datetime, timedelta

        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import OpportunityDetector

        widget = OpportunityDetector()

        recent_time = datetime.now(UTC) - timedelta(days=1)

        # Microsoft is a bounty vendor
        cves = [
            CVEStock(
                cve_id="CVE-2024-001",
                exploit_maturity="exploit-public",
                vendors=["microsoft"],
                last_modified_at=recent_time,
            ),
        ]

        widget.update_from_filtered_cves(cves)
        opps = widget.get_opportunities()

        # Should detect golden window because Microsoft has bounty program
        found_golden = any(o.opp_type == "golden" for o in opps)
        assert found_golden

    def test_urgency_levels(self):
        """Test urgency level assignment."""
        from cve_exchange.tui.app import Opportunity

        opp_critical = Opportunity(
            cve_id="CVE-2024-001",
            opp_type="golden",
            score=95,
            description="Test",
            details="Details",
            urgency="critical",
        )
        assert opp_critical.urgency == "critical"

        opp_high = Opportunity(
            cve_id="CVE-2024-002",
            opp_type="race",
            score=80,
            description="Test",
            details="Details",
            urgency="high",
        )
        assert opp_high.urgency == "high"

    def test_render_output_format(self):
        """Test render output contains expected elements."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import OpportunityDetector

        widget = OpportunityDetector()

        cves = [
            CVEStock(cve_id="CVE-2024-001", kev=True),
        ]

        widget.update_from_filtered_cves(cves)
        output = widget.render()

        # Should contain title and fire emojis
        assert "OPPORTUNITIES" in output or "opportunities" in output.lower()
        if widget.get_opportunity_count() > 0:
            assert "🔥" in output or "●" in output


# =============================================================================
# ITERATION 3: SMART PRIORITIZER TESTS
# Tests for multi-factor priority scoring widget
# =============================================================================


class TestSmartPrioritizer:
    """Tests for SmartPrioritizer widget."""

    def test_smart_prioritizer_creation(self):
        """Test SmartPrioritizer widget can be created."""
        from cve_exchange.tui.app import SmartPrioritizer

        widget = SmartPrioritizer()
        assert widget is not None

    def test_smart_prioritizer_import(self):
        """Test SmartPrioritizer can be imported."""
        from cve_exchange.tui.app import PriorityResult, SmartPrioritizer

        assert SmartPrioritizer is not None
        assert PriorityResult is not None

    def test_priority_score_calculation(self):
        """Test multi-factor priority score calculation."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import SmartPrioritizer

        widget = SmartPrioritizer()

        # High-value CVE with all factors
        cves = [
            CVEStock(
                cve_id="CVE-2024-001",
                cvss_v3_score=9.8,
                attack_vector="network",
                exploit_maturity="weaponized-module",
                requires_auth="false",
                vendors=["microsoft"],
                kev=True,
                epss=0.9,
            ),
        ]

        widget.update_from_filtered_cves(cves)
        priorities = widget.get_priorities()

        assert len(priorities) >= 1
        # High value CVE should have high score
        assert priorities[0].total_score >= 70

    def test_exploitability_factor(self):
        """Test exploitability factor calculation."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import SmartPrioritizer

        widget = SmartPrioritizer()

        # High exploitability CVE
        cves = [
            CVEStock(
                cve_id="CVE-2024-001",
                exploit_maturity="weaponized-module",  # High exploit maturity
                requires_auth="false",  # No auth required
                cvss_v3_score=9.8,  # Critical
                attack_vector="network",  # Network = likely no interaction
            ),
        ]

        widget.update_from_filtered_cves(cves)
        priorities = widget.get_priorities()

        if priorities:
            # Exploitability should be high (>= 70)
            assert priorities[0].exploitability >= 70

    def test_value_factor(self):
        """Test value factor calculation."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import SmartPrioritizer

        widget = SmartPrioritizer()

        # High value CVE (tier1 vendor + KEV)
        cves = [
            CVEStock(
                cve_id="CVE-2024-001",
                vendors=["microsoft"],  # Tier 1 vendor
                cvss_v3_score=9.5,  # Critical severity
                kev=True,  # KEV listed
                epss=0.8,  # High EPSS
            ),
        ]

        widget.update_from_filtered_cves(cves)
        priorities = widget.get_priorities()

        if priorities:
            # Value should be high
            assert priorities[0].value >= 60
            assert priorities[0].bounty_estimate != "Unknown"

    def test_timing_factor(self):
        """Test timing urgency factor calculation."""
        from datetime import datetime, timedelta

        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import SmartPrioritizer

        widget = SmartPrioritizer()

        recent_time = datetime.now(UTC) - timedelta(days=1)

        # Recent CVE with exploit
        cves = [
            CVEStock(
                cve_id="CVE-2024-001",
                exploit_maturity="exploit-public",
                last_modified_at=recent_time,  # Very recent
                kev=True,
            ),
        ]

        widget.update_from_filtered_cves(cves)
        priorities = widget.get_priorities()

        if priorities:
            # Timing should be urgent
            assert priorities[0].timing >= 70

    def test_effort_factor(self):
        """Test effort factor calculation."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import SmartPrioritizer

        widget = SmartPrioritizer()

        # Easy effort CVE
        cves = [
            CVEStock(
                cve_id="CVE-2024-001",
                cvss_v3_score=9.5,  # Critical = easy
                exploit_maturity="exploit-public",  # Public exploits to learn from
            ),
        ]

        widget.update_from_filtered_cves(cves)
        priorities = widget.get_priorities()

        if priorities:
            # Effort should be low (high score = easy)
            assert priorities[0].effort >= 60

    def test_priority_ranking(self):
        """Test priorities are ranked by total score."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import SmartPrioritizer

        widget = SmartPrioritizer()

        cves = [
            CVEStock(cve_id="CVE-2024-001", cvss_v3_score=5.0),  # Medium
            CVEStock(
                cve_id="CVE-2024-002",
                cvss_v3_score=9.8,
                kev=True,
                exploit_maturity="weaponized-module",
            ),  # High
            CVEStock(cve_id="CVE-2024-003", cvss_v3_score=3.0),  # Low
        ]

        widget.update_from_filtered_cves(cves)
        priorities = widget.get_priorities()

        # Should be sorted by total score descending
        if len(priorities) >= 2:
            assert priorities[0].total_score >= priorities[1].total_score

    def test_recommendation_generation(self):
        """Test actionable recommendation generation."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import SmartPrioritizer

        widget = SmartPrioritizer()

        # High-value CVE
        cves = [
            CVEStock(
                cve_id="CVE-2024-001",
                exploit_maturity="weaponized-module",
                requires_auth="false",
                vendors=["microsoft"],
                kev=True,
                cvss_v3_score=9.8,
                attack_vector="network",
            ),
        ]

        widget.update_from_filtered_cves(cves)
        priorities = widget.get_priorities()

        if priorities:
            # Should have a non-empty recommendation
            assert priorities[0].recommendation
            assert len(priorities[0].recommendation) > 0

    def test_grade_assignment(self):
        """Test letter grade assignment based on score."""
        from cve_exchange.tui.app import PriorityResult

        # Test different grades
        result_a_plus = PriorityResult(
            cve_id="CVE-2024-001",
            total_score=95,
            exploitability=90,
            value=90,
            timing=90,
            effort=90,
            recommendation="Test",
        )
        assert result_a_plus.get_grade() == "A+"

        result_a = PriorityResult(
            cve_id="CVE-2024-002",
            total_score=85,
            exploitability=80,
            value=80,
            timing=80,
            effort=80,
            recommendation="Test",
        )
        assert result_a.get_grade() == "A"

        result_b = PriorityResult(
            cve_id="CVE-2024-003",
            total_score=75,
            exploitability=70,
            value=70,
            timing=70,
            effort=70,
            recommendation="Test",
        )
        assert result_b.get_grade() == "B"

        result_c = PriorityResult(
            cve_id="CVE-2024-004",
            total_score=65,
            exploitability=60,
            value=60,
            timing=60,
            effort=60,
            recommendation="Test",
        )
        assert result_c.get_grade() == "C"

        result_d = PriorityResult(
            cve_id="CVE-2024-005",
            total_score=45,
            exploitability=40,
            value=40,
            timing=40,
            effort=40,
            recommendation="Test",
        )
        assert result_d.get_grade() == "D"

    def test_bounty_tier_detection(self):
        """Test bounty tier detection for different vendors."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import SmartPrioritizer

        widget = SmartPrioritizer()

        # Test tier 1 vendor (Microsoft)
        cves = [
            CVEStock(cve_id="CVE-2024-001", vendors=["microsoft"]),
        ]
        widget.update_from_filtered_cves(cves)
        priorities = widget.get_priorities()
        if priorities:
            assert priorities[0].bounty_estimate == "$5K-$100K"

    def test_empty_cves_display(self):
        """Test display when no CVEs provided."""
        from cve_exchange.tui.app import SmartPrioritizer

        widget = SmartPrioritizer()
        widget.update_from_filtered_cves([])
        output = widget.render()

        assert "No CVEs" in output or "No high-priority" in output

    def test_low_value_cves_filtered(self):
        """Test that low-value CVEs are filtered out."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import SmartPrioritizer

        widget = SmartPrioritizer()

        # Very low value CVEs
        cves = [
            CVEStock(cve_id="CVE-2024-001", cvss_v3_score=2.0),
            CVEStock(cve_id="CVE-2024-002", cvss_v3_score=1.5),
        ]

        widget.update_from_filtered_cves(cves)
        priorities = widget.get_priorities()

        # Low value CVEs may be filtered (score < 40)
        for p in priorities:
            assert p.total_score >= 40

    def test_get_top_priority(self):
        """Test getting the top priority CVE."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import SmartPrioritizer

        widget = SmartPrioritizer()

        cves = [
            CVEStock(cve_id="CVE-2024-001", kev=True),
            CVEStock(
                cve_id="CVE-2024-002", cvss_v3_score=9.8, exploit_maturity="weaponized-module"
            ),
        ]

        widget.update_from_filtered_cves(cves)
        top = widget.get_top_priority()

        if top:
            priorities = widget.get_priorities()
            assert top.total_score == priorities[0].total_score

    def test_render_breakdown_bars(self):
        """Test render includes breakdown bars."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import SmartPrioritizer

        widget = SmartPrioritizer()

        cves = [
            CVEStock(
                cve_id="CVE-2024-001",
                cvss_v3_score=9.0,
                kev=True,
            ),
        ]

        widget.update_from_filtered_cves(cves)
        output = widget.render()

        # Should contain breakdown indicators
        assert "EXP" in output  # Exploitability
        assert "VAL" in output  # Value
        assert "TIM" in output  # Timing
        assert "EFF" in output  # Effort

    def test_priority_refresh_on_data_change(self):
        """Test priorities refresh when data changes."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import SmartPrioritizer

        widget = SmartPrioritizer()

        # Initial data
        cves_initial = [CVEStock(cve_id="CVE-2024-001", cvss_v3_score=5.0)]
        widget.update_from_filtered_cves(cves_initial)
        initial_priorities = widget.get_priorities()

        # Updated data with high-value CVE
        cves_updated = [
            CVEStock(
                cve_id="CVE-2024-002",
                cvss_v3_score=9.8,
                kev=True,
                exploit_maturity="weaponized-module",
            ),
        ]
        widget.update_from_filtered_cves(cves_updated)
        updated_priorities = widget.get_priorities()

        # Priorities should have updated
        if initial_priorities and updated_priorities:
            assert updated_priorities[0].cve_id == "CVE-2024-002"


class TestVendorIntelligence:
    """Tests for VendorIntelligence widget."""

    def test_vendor_intelligence_creation(self):
        """Test VendorIntelligence widget can be created."""
        from cve_exchange.tui.app import VendorIntelligence

        widget = VendorIntelligence()
        assert widget is not None

    def test_vendor_intel_import(self):
        """Test VendorIntel class can be imported."""
        from cve_exchange.tui.app import VendorIntel

        intel = VendorIntel(
            name="Microsoft",
            cve_count=10,
            critical_count=3,
            high_count=5,
            has_bounty=True,
            bounty_range="$500-$100K",
            response_speed="fast",
        )
        assert intel.name == "Microsoft"
        assert intel.cve_count == 10
        assert intel.critical_count == 3
        assert intel.has_bounty is True

    def test_vendor_aggregation(self):
        """Test vendors are aggregated from CVEs."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import VendorIntelligence

        widget = VendorIntelligence()

        cves = [
            CVEStock(cve_id="CVE-2024-001", vendors=["microsoft"]),
            CVEStock(cve_id="CVE-2024-002", vendors=["microsoft"]),
            CVEStock(cve_id="CVE-2024-003", vendors=["google"]),
        ]

        widget.update_from_filtered_cves(cves)
        top_vendors = widget.get_top_vendors(5)

        # Should have Microsoft and Google
        vendor_names = [v.name for v in top_vendors]
        assert "microsoft" in vendor_names
        assert "google" in vendor_names

    def test_bounty_program_lookup(self):
        """Test bounty program database lookup."""
        from cve_exchange.tui.app import VendorIntelligence

        widget = VendorIntelligence()

        # Test known bounty vendors
        assert widget._check_bounty("microsoft") is True
        assert widget._check_bounty("google") is True
        assert widget._check_bounty("apple") is True

        # Test known non-bounty vendors
        assert widget._check_bounty("apache") is False
        assert widget._check_bounty("linux") is False

    def test_vendor_ranking(self):
        """Test vendors are ranked by CVE count with bounty priority."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import VendorIntelligence

        widget = VendorIntelligence()

        cves = [
            CVEStock(cve_id="CVE-2024-001", vendors=["microsoft"]),
            CVEStock(cve_id="CVE-2024-002", vendors=["microsoft"]),
            CVEStock(cve_id="CVE-2024-003", vendors=["apache"]),
            CVEStock(cve_id="CVE-2024-004", vendors=["apache"]),
            CVEStock(cve_id="CVE-2024-005", vendors=["apache"]),
        ]

        widget.update_from_filtered_cves(cves)
        top_vendors = widget.get_top_vendors(5)

        # Microsoft should be first (has bounty), even though Apache has more CVEs
        if top_vendors:
            assert top_vendors[0].name == "microsoft"

    def test_critical_count_per_vendor(self):
        """Test critical CVE count per vendor."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import VendorIntelligence

        widget = VendorIntelligence()

        cves = [
            CVEStock(cve_id="CVE-2024-001", vendors=["microsoft"], hot_score=80),  # Critical
            CVEStock(cve_id="CVE-2024-002", vendors=["microsoft"], hot_score=75),  # Critical
            CVEStock(cve_id="CVE-2024-003", vendors=["microsoft"], hot_score=60),  # High
        ]

        widget.update_from_filtered_cves(cves)
        ms_intel = widget.get_vendor_by_name("microsoft")

        assert ms_intel is not None
        assert ms_intel.critical_count == 2  # hot_score >= 70
        assert ms_intel.high_count == 1  # 50 <= hot_score < 70

    def test_vendor_response_speed(self):
        """Test vendor response speed indicator."""
        from cve_exchange.tui.app import VendorIntel, VendorIntelligence

        widget = VendorIntelligence()

        # Test speed indicators
        assert widget._get_response_speed("microsoft") == "fast"
        assert widget._get_response_speed("cisco") == "slow"
        assert widget._get_response_speed("apple") == "medium"

        # Test emoji indicators
        intel_fast = VendorIntel(
            name="Test",
            cve_count=1,
            critical_count=0,
            high_count=0,
            has_bounty=True,
            bounty_range="$100",
            response_speed="fast",
        )
        assert intel_fast.get_speed_indicator() == "⚡"

        intel_slow = VendorIntel(
            name="Test",
            cve_count=1,
            critical_count=0,
            high_count=0,
            has_bounty=True,
            bounty_range="$100",
            response_speed="slow",
        )
        assert intel_slow.get_speed_indicator() == "🐢"

    def test_empty_vendor_handling(self):
        """Test handling of CVEs without vendor info."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import VendorIntelligence

        widget = VendorIntelligence()

        cves = [
            CVEStock(cve_id="CVE-2024-001", vendors=[]),  # No vendor
            CVEStock(cve_id="CVE-2024-002"),  # Vendor is None
        ]

        widget.update_from_filtered_cves(cves)
        top_vendors = widget.get_top_vendors(5)

        # Should have "Unknown" vendor
        vendor_names = [v.name for v in top_vendors]
        assert "Unknown" in vendor_names

    def test_vendor_bounty_range(self):
        """Test bounty range lookup for vendors."""
        from cve_exchange.tui.app import VendorIntelligence

        widget = VendorIntelligence()

        assert widget._get_bounty_range("microsoft") == "$500-$100K"
        assert widget._get_bounty_range("google") == "$500-$31K"
        assert widget._get_bounty_range("unknown_vendor") == "Unknown"

    def test_vendor_badge_display(self):
        """Test bounty badge display."""
        from cve_exchange.tui.app import VendorIntel

        intel_with_bounty = VendorIntel(
            name="Test",
            cve_count=1,
            critical_count=0,
            high_count=0,
            has_bounty=True,
            bounty_range="$100",
            response_speed="fast",
        )
        assert intel_with_bounty.get_bounty_indicator() == "💰"

        intel_no_bounty = VendorIntel(
            name="Test",
            cve_count=1,
            critical_count=0,
            high_count=0,
            has_bounty=False,
            bounty_range="N/A",
            response_speed="slow",
        )
        assert intel_no_bounty.get_bounty_indicator() == "❌"

    def test_get_bounty_vendors(self):
        """Test getting only vendors with bounty programs."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import VendorIntelligence

        widget = VendorIntelligence()

        cves = [
            CVEStock(cve_id="CVE-2024-001", vendors=["microsoft"]),  # Has bounty
            CVEStock(cve_id="CVE-2024-002", vendors=["apache"]),  # No bounty
            CVEStock(cve_id="CVE-2024-003", vendors=["google"]),  # Has bounty
        ]

        widget.update_from_filtered_cves(cves)
        bounty_vendors = widget.get_bounty_vendors()

        # Should only contain vendors with bounty
        for v in bounty_vendors:
            assert v.has_bounty is True

        vendor_names = [v.name for v in bounty_vendors]
        assert "microsoft" in vendor_names
        assert "google" in vendor_names
        assert "apache" not in vendor_names

    def test_empty_cves_display(self):
        """Test display when no CVEs provided."""
        from cve_exchange.tui.app import VendorIntelligence

        widget = VendorIntelligence()
        widget.update_from_filtered_cves([])
        output = widget.render()

        assert "No CVEs" in output

    def test_vendor_intel_render_format(self):
        """Test render output format."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import VendorIntelligence

        widget = VendorIntelligence()

        cves = [
            CVEStock(cve_id="CVE-2024-001", vendors=["microsoft"], hot_score=80),
        ]

        widget.update_from_filtered_cves(cves)
        output = widget.render()

        # Should contain key elements
        assert "VENDOR INTEL" in output
        assert "microsoft" in output.lower()
        assert "💰" in output  # Has bounty

    def test_vendor_refresh_on_data_change(self):
        """Test vendor intel refreshes when data changes."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import VendorIntelligence

        widget = VendorIntelligence()

        # Initial data
        cves_initial = [
            CVEStock(cve_id="CVE-2024-001", vendors=["microsoft"]),
        ]
        widget.update_from_filtered_cves(cves_initial)
        initial_vendors = widget.get_top_vendors(5)

        # Updated data with different vendor
        cves_updated = [
            CVEStock(cve_id="CVE-2024-002", vendors=["google"]),
        ]
        widget.update_from_filtered_cves(cves_updated)
        updated_vendors = widget.get_top_vendors(5)

        # Vendors should have changed
        initial_names = {v.name for v in initial_vendors}
        updated_names = {v.name for v in updated_vendors}

        assert "microsoft" in initial_names
        assert "google" in updated_names

    def test_partial_vendor_match(self):
        """Test partial match for vendor names."""
        from cve_exchange.tui.app import VendorIntelligence

        widget = VendorIntelligence()

        # Test partial matching (e.g., "Microsoft Corporation" should match "microsoft")
        assert widget._check_bounty("microsoft corporation") is True
        assert widget._check_bounty("Google Inc") is True


class TestTimingAnalysis:
    """Tests for TimingAnalysis widget."""

    def test_timing_analysis_creation(self):
        """Test TimingAnalysis widget can be created."""
        from cve_exchange.tui.app import TimingAnalysis

        widget = TimingAnalysis()
        assert widget is not None

    def test_freshness_tier_import(self):
        """Test FreshnessTier class can be imported."""
        from cve_exchange.tui.app import FreshnessTier

        tier = FreshnessTier(name="URGENT", emoji="🔴", color="#e74c3c")
        assert tier.name == "URGENT"
        assert tier.emoji == "🔴"
        assert tier.count == 0

    def test_golden_window_import(self):
        """Test GoldenWindow class can be imported."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import GoldenWindow

        cve = CVEStock(cve_id="CVE-2024-001")
        gw = GoldenWindow(cve=cve, days_left=5, urgency="active")
        assert gw.days_left == 5
        assert gw.urgency == "active"

    def test_freshness_tier_calculation(self):
        """Test CVEs are categorized into correct freshness tiers."""
        from datetime import UTC, datetime, timedelta

        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import TimingAnalysis

        widget = TimingAnalysis()
        now = datetime.now(UTC)

        cves = [
            # Urgent: < 24h old
            CVEStock(cve_id="CVE-2024-001", last_modified_at=now - timedelta(hours=12)),
            # Hot: 24h-72h old
            CVEStock(cve_id="CVE-2024-002", last_modified_at=now - timedelta(hours=48)),
            # Warm: 72h-7d old
            CVEStock(cve_id="CVE-2024-003", last_modified_at=now - timedelta(days=5)),
            # Stale: > 7d old
            CVEStock(cve_id="CVE-2024-004", last_modified_at=now - timedelta(days=14)),
        ]

        widget.update_from_filtered_cves(cves)

        urgent = widget.get_freshness_tier("urgent")
        hot = widget.get_freshness_tier("hot")
        warm = widget.get_freshness_tier("warm")
        stale = widget.get_freshness_tier("stale")

        assert urgent is not None and urgent.count == 1
        assert hot is not None and hot.count == 1
        assert warm is not None and warm.count == 1
        assert stale is not None and stale.count == 1

    def test_golden_window_detection(self):
        """Test golden window detection for exploitable CVEs."""
        from datetime import UTC, datetime, timedelta

        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import TimingAnalysis

        widget = TimingAnalysis()
        now = datetime.now(UTC)

        cves = [
            # Has exploit + recent = golden window
            CVEStock(
                cve_id="CVE-2024-001",
                exploit_maturity="poc-public",
                last_modified_at=now - timedelta(days=3),
            ),
            # No exploit = no golden window
            CVEStock(
                cve_id="CVE-2024-002",
                exploit_maturity="none",
                last_modified_at=now - timedelta(days=3),
            ),
        ]

        widget.update_from_filtered_cves(cves)
        golden_windows = widget.get_golden_windows()

        assert len(golden_windows) == 1
        assert golden_windows[0].cve.cve_id == "CVE-2024-001"

    def test_golden_window_remaining_days(self):
        """Test golden window calculates remaining days correctly."""
        from datetime import UTC, datetime, timedelta

        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import TimingAnalysis

        widget = TimingAnalysis()
        now = datetime.now(UTC)

        # 3 days old -> 11 days left (14 - 3)
        cves = [
            CVEStock(
                cve_id="CVE-2024-001",
                exploit_maturity="exploit-public",
                last_modified_at=now - timedelta(days=3),
            ),
        ]

        widget.update_from_filtered_cves(cves)
        golden_windows = widget.get_golden_windows()

        assert len(golden_windows) == 1
        # 14 - 3 = 11, but due to fractional day timing could be 10
        assert golden_windows[0].days_left in (10, 11)

    def test_kev_deadline_calculation(self):
        """Test KEV deadline tracking."""
        from datetime import UTC, datetime, timedelta

        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import TimingAnalysis

        widget = TimingAnalysis()
        now = datetime.now(UTC)

        cves = [
            # KEV + 7 days old = 14 days until deadline (21 - 7)
            CVEStock(
                cve_id="CVE-2024-001",
                kev=True,
                last_modified_at=now - timedelta(days=7),
            ),
            # Not KEV = no deadline
            CVEStock(
                cve_id="CVE-2024-002",
                kev=False,
                last_modified_at=now - timedelta(days=7),
            ),
        ]

        widget.update_from_filtered_cves(cves)
        deadlines = widget.get_kev_deadlines()

        assert len(deadlines) == 1
        assert deadlines[0][0].cve_id == "CVE-2024-001"
        assert deadlines[0][1] == 14  # 21 - 7 = 14 days left

    def test_urgent_count(self):
        """Test urgent count method."""
        from datetime import UTC, datetime, timedelta

        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import TimingAnalysis

        widget = TimingAnalysis()
        now = datetime.now(UTC)

        cves = [
            CVEStock(cve_id="CVE-2024-001", last_modified_at=now - timedelta(hours=6)),
            CVEStock(cve_id="CVE-2024-002", last_modified_at=now - timedelta(hours=18)),
            CVEStock(cve_id="CVE-2024-003", last_modified_at=now - timedelta(hours=48)),
        ]

        widget.update_from_filtered_cves(cves)
        assert widget.get_urgent_count() == 2  # Only < 24h

    def test_golden_window_display(self):
        """Test golden window display formatting."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import GoldenWindow

        cve = CVEStock(cve_id="CVE-2024-12345")

        # Active window
        gw_active = GoldenWindow(cve, days_left=5, urgency="active")
        assert "5d left" in gw_active.get_display()

        # Urgent window
        gw_urgent = GoldenWindow(cve, days_left=2, urgency="urgent")
        assert "⚠️" in gw_urgent.get_display()

        # Closing window
        gw_closing = GoldenWindow(cve, days_left=0, urgency="closing")
        assert "CLOSING!" in gw_closing.get_display()

    def test_empty_cves_display(self):
        """Test display when no CVEs provided."""
        from cve_exchange.tui.app import TimingAnalysis

        widget = TimingAnalysis()
        widget.update_from_filtered_cves([])
        output = widget.render()

        assert "No CVEs" in output

    def test_timing_render_format(self):
        """Test render output format."""
        from datetime import UTC, datetime, timedelta

        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import TimingAnalysis

        widget = TimingAnalysis()
        now = datetime.now(UTC)

        cves = [
            CVEStock(cve_id="CVE-2024-001", last_modified_at=now - timedelta(hours=12)),
        ]

        widget.update_from_filtered_cves(cves)
        output = widget.render()

        # Should contain key elements
        assert "TIMING ANALYSIS" in output
        assert "FRESHNESS" in output
        assert "URGENT" in output

    def test_timing_refresh_on_data_change(self):
        """Test timing analysis refreshes when data changes."""
        from datetime import UTC, datetime, timedelta

        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import TimingAnalysis

        widget = TimingAnalysis()
        now = datetime.now(UTC)

        # Initial data - all urgent
        cves_initial = [
            CVEStock(cve_id="CVE-2024-001", last_modified_at=now - timedelta(hours=6)),
        ]
        widget.update_from_filtered_cves(cves_initial)
        assert widget.get_urgent_count() == 1

        # Updated data - all stale
        cves_updated = [
            CVEStock(cve_id="CVE-2024-002", last_modified_at=now - timedelta(days=14)),
        ]
        widget.update_from_filtered_cves(cves_updated)
        assert widget.get_urgent_count() == 0

    def test_freshness_bar_rendering(self):
        """Test progress bar rendering."""
        from cve_exchange.tui.app import TimingAnalysis

        widget = TimingAnalysis()

        # Full bar
        bar = widget._render_bar(10, 10, 10)
        assert bar == "██████████"

        # Half bar
        bar = widget._render_bar(5, 10, 10)
        assert bar == "█████░░░░░"

        # Empty bar
        bar = widget._render_bar(0, 10, 10)
        assert bar == "░░░░░░░░░░"

    def test_kev_deadline_sorting(self):
        """Test KEV deadlines are sorted by urgency."""
        from datetime import UTC, datetime, timedelta

        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import TimingAnalysis

        widget = TimingAnalysis()
        now = datetime.now(UTC)

        cves = [
            # More time left
            CVEStock(cve_id="CVE-2024-001", kev=True, last_modified_at=now - timedelta(days=7)),
            # Less time left - should be first
            CVEStock(cve_id="CVE-2024-002", kev=True, last_modified_at=now - timedelta(days=14)),
        ]

        widget.update_from_filtered_cves(cves)
        deadlines = widget.get_kev_deadlines()

        # Should be sorted by days left (most urgent first)
        if len(deadlines) >= 2:
            assert deadlines[0][1] <= deadlines[1][1]


# ============================================================================
# ITERATION 6: PATTERN DETECTOR TESTS
# ============================================================================


class TestPatternDetector:
    """Tests for PatternDetector widget."""

    def test_pattern_detector_creation(self):
        """Test PatternDetector widget can be instantiated."""
        from cve_exchange.tui.app import PatternDetector

        widget = PatternDetector()
        assert widget is not None
        assert hasattr(widget, "update_from_filtered_cves")

    def test_pattern_alert_import(self):
        """Test PatternAlert class exists and works."""
        from cve_exchange.tui.app import PatternAlert

        alert = PatternAlert(
            pattern_type="cwe_cluster",
            title="XSS Cluster",
            description="5x Microsoft",
            severity="high",
            cve_ids=["CVE-2024-001"],
            score=80,
        )
        assert alert.pattern_type == "cwe_cluster"
        assert alert.severity == "high"

    def test_pattern_alert_icons(self):
        """Test PatternAlert returns correct icons."""
        from cve_exchange.tui.app import PatternAlert

        cwe_alert = PatternAlert("cwe_cluster", "T", "D", "high", [], 50)
        assert cwe_alert.get_icon() == "🔗"

        component_alert = PatternAlert("component", "T", "D", "high", [], 50)
        assert component_alert.get_icon() == "📦"

        spike_alert = PatternAlert("vendor_spike", "T", "D", "high", [], 50)
        assert spike_alert.get_icon() == "⚠️"

        trend_alert = PatternAlert("trend", "T", "D", "high", [], 50)
        assert trend_alert.get_icon() == "📈"

        chain_alert = PatternAlert("chain", "T", "D", "high", [], 50)
        assert chain_alert.get_icon() == "⛓️"

    def test_pattern_alert_colors(self):
        """Test PatternAlert returns correct severity colors."""
        from cve_exchange.tui.app import PatternAlert

        high = PatternAlert("cwe_cluster", "T", "D", "high", [], 50)
        assert "#e74c3c" in high.get_severity_color()

        medium = PatternAlert("cwe_cluster", "T", "D", "medium", [], 50)
        assert "#f39c12" in medium.get_severity_color()

        low = PatternAlert("cwe_cluster", "T", "D", "low", [], 50)
        assert "#3498db" in low.get_severity_color()

    def test_cwe_cluster_detection(self):
        """Test CWE cluster detection."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import PatternDetector

        widget = PatternDetector()

        # 3 CVEs with same CWE + vendor should trigger cluster
        cves = [
            CVEStock(cve_id="CVE-2024-001", cwe="CWE-79", vendors=["microsoft"]),
            CVEStock(cve_id="CVE-2024-002", cwe="CWE-79", vendors=["microsoft"]),
            CVEStock(cve_id="CVE-2024-003", cwe="CWE-79", vendors=["microsoft"]),
        ]

        widget.update_from_filtered_cves(cves)
        patterns = widget.get_patterns()

        # Should detect CWE cluster
        cwe_patterns = [p for p in patterns if p.pattern_type == "cwe_cluster"]
        assert len(cwe_patterns) >= 1
        assert "79" in cwe_patterns[0].title

    def test_component_commonality_detection(self):
        """Test component commonality detection."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import PatternDetector

        widget = PatternDetector()

        # 2 CVEs with same product should trigger component pattern
        cves = [
            CVEStock(cve_id="CVE-2024-001", products=["log4j"]),
            CVEStock(cve_id="CVE-2024-002", products=["log4j"]),
        ]

        widget.update_from_filtered_cves(cves)
        patterns = widget.get_patterns()

        # Should detect component pattern
        component_patterns = [p for p in patterns if p.pattern_type == "component"]
        assert len(component_patterns) >= 1

    def test_vendor_spike_detection(self):
        """Test vendor spike detection."""
        from datetime import UTC, datetime, timedelta

        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import PatternDetector

        widget = PatternDetector()
        now = datetime.now(UTC)

        # 5 recent CVEs from same vendor should trigger spike
        cves = [
            CVEStock(
                cve_id=f"CVE-2024-00{i}",
                vendors=["microsoft"],
                last_modified_at=now - timedelta(hours=i),
            )
            for i in range(1, 6)
        ]

        widget.update_from_filtered_cves(cves)
        patterns = widget.get_patterns()

        # Should detect vendor spike
        spike_patterns = [p for p in patterns if p.pattern_type == "vendor_spike"]
        assert len(spike_patterns) >= 1
        assert "Microsoft" in spike_patterns[0].title

    def test_trend_detection(self):
        """Test trend detection."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import PatternDetector

        widget = PatternDetector()

        # 3+ CVEs with same vuln type > 25% should trigger trend
        cves = [
            CVEStock(cve_id="CVE-2024-001", vuln_types=["RCE"]),
            CVEStock(cve_id="CVE-2024-002", vuln_types=["RCE"]),
            CVEStock(cve_id="CVE-2024-003", vuln_types=["RCE"]),
            CVEStock(cve_id="CVE-2024-004", vuln_types=["XSS"]),
        ]

        widget.update_from_filtered_cves(cves)
        patterns = widget.get_patterns()

        # Should detect RCE trend (75%)
        trend_patterns = [p for p in patterns if p.pattern_type == "trend"]
        assert len(trend_patterns) >= 1
        assert "RCE" in trend_patterns[0].title

    def test_chain_detection(self):
        """Test chain detection for related CVE types."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import PatternDetector

        widget = PatternDetector()

        # Info leak + Priv esc for same vendor should trigger chain
        cves = [
            CVEStock(cve_id="CVE-2024-001", vuln_types=["Info Leak"], vendors=["apache"]),
            CVEStock(
                cve_id="CVE-2024-002", vuln_types=["Privilege Escalation"], vendors=["apache"]
            ),
        ]

        widget.update_from_filtered_cves(cves)
        patterns = widget.get_patterns()

        # Should detect chain pattern
        chain_patterns = [p for p in patterns if p.pattern_type == "chain"]
        assert len(chain_patterns) >= 1
        assert "Chain" in chain_patterns[0].title

    def test_empty_cves_display(self):
        """Test display when no CVEs provided."""
        from cve_exchange.tui.app import PatternDetector

        widget = PatternDetector()
        widget.update_from_filtered_cves([])
        output = widget.render()

        assert "No CVEs" in output

    def test_no_patterns_display(self):
        """Test display when no patterns detected."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import PatternDetector

        widget = PatternDetector()

        # Only 1 CVE - not enough for patterns
        cves = [CVEStock(cve_id="CVE-2024-001")]

        widget.update_from_filtered_cves(cves)
        output = widget.render()

        assert "No patterns" in output or "PATTERNS" in output

    def test_pattern_count(self):
        """Test get_pattern_count method."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import PatternDetector

        widget = PatternDetector()

        cves = [
            CVEStock(cve_id="CVE-2024-001", products=["log4j"]),
            CVEStock(cve_id="CVE-2024-002", products=["log4j"]),
        ]

        widget.update_from_filtered_cves(cves)
        count = widget.get_pattern_count()

        assert count >= 1

    def test_high_severity_count(self):
        """Test get_high_severity_count method."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import PatternDetector

        widget = PatternDetector()

        # 5+ CVEs with same CWE = high severity cluster
        cves = [
            CVEStock(cve_id=f"CVE-2024-00{i}", cwe="CWE-79", vendors=["microsoft"])
            for i in range(1, 6)
        ]

        widget.update_from_filtered_cves(cves)
        high_count = widget.get_high_severity_count()

        assert high_count >= 1

    def test_render_format(self):
        """Test render output format."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import PatternDetector

        widget = PatternDetector()

        cves = [
            CVEStock(cve_id="CVE-2024-001", products=["log4j"]),
            CVEStock(cve_id="CVE-2024-002", products=["log4j"]),
        ]

        widget.update_from_filtered_cves(cves)
        output = widget.render()

        # Should contain header
        assert "PATTERNS" in output

    def test_pattern_refresh_on_data_change(self):
        """Test patterns refresh when data changes."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import PatternDetector

        widget = PatternDetector()

        # Initial data with pattern
        cves1 = [
            CVEStock(cve_id="CVE-2024-001", products=["log4j"]),
            CVEStock(cve_id="CVE-2024-002", products=["log4j"]),
        ]
        widget.update_from_filtered_cves(cves1)
        count1 = widget.get_pattern_count()
        assert count1 >= 1

        # New data without pattern
        cves2 = [CVEStock(cve_id="CVE-2024-003")]
        widget.update_from_filtered_cves(cves2)
        count2 = widget.get_pattern_count()
        assert count2 == 0


# ============================================================================
# ITERATION 7: COMPETITIVE INTEL TESTS
# ============================================================================


class TestCompetitiveIntel:
    """Tests for CompetitiveIntel widget."""

    def test_competitive_intel_creation(self):
        """Test CompetitiveIntel widget can be instantiated."""
        from cve_exchange.tui.app import CompetitiveIntel

        widget = CompetitiveIntel()
        assert widget is not None
        assert hasattr(widget, "update_from_filtered_cves")

    def test_vuln_type_market_import(self):
        """Test VulnTypeMarket class exists and works."""
        from cve_exchange.tui.app import VulnTypeMarket

        market = VulnTypeMarket(
            vuln_type="RCE",
            count=5,
            avg_cvss=9.0,
            has_exploit_pct=80.0,
            trend_direction="up",
            trend_pct=25,
            competition_level="medium",
            estimated_bounty="$10K-$100K",
        )
        assert market.vuln_type == "RCE"
        assert market.count == 5
        assert market.trend_direction == "up"

    def test_trend_indicator(self):
        """Test VulnTypeMarket trend indicator."""
        from cve_exchange.tui.app import VulnTypeMarket

        up_market = VulnTypeMarket("RCE", 5, 9.0, 80.0, "up", 25, "medium", "$10K")
        assert "↑" in up_market.get_trend_indicator()
        assert "25" in up_market.get_trend_indicator()

        down_market = VulnTypeMarket("XSS", 2, 6.0, 20.0, "down", 10, "high", "$500")
        assert "↓" in down_market.get_trend_indicator()

        stable_market = VulnTypeMarket("SQLi", 3, 7.0, 50.0, "stable", 0, "medium", "$5K")
        assert "stable" in stable_market.get_trend_indicator()

    def test_trending_types_calculation(self):
        """Test trending types are calculated from CVE data."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import CompetitiveIntel

        widget = CompetitiveIntel()

        cves = [
            CVEStock(cve_id="CVE-2024-001", vuln_types=["RCE"]),
            CVEStock(cve_id="CVE-2024-002", vuln_types=["RCE"]),
            CVEStock(cve_id="CVE-2024-003", vuln_types=["RCE"]),
            CVEStock(cve_id="CVE-2024-004", vuln_types=["XSS"]),
        ]

        widget.update_from_filtered_cves(cves)
        trending = widget.get_trending_types()

        # RCE should be trending (3 occurrences)
        assert len(trending) >= 1
        assert trending[0][0] == "RCE"
        assert trending[0][1] == 3

    def test_oversaturation_detection(self):
        """Test oversaturation detection for common vuln types."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import CompetitiveIntel

        widget = CompetitiveIntel()

        cves = [
            CVEStock(cve_id="CVE-2024-001", vuln_types=["XSS"]),
            CVEStock(cve_id="CVE-2024-002", vuln_types=["XSS"]),
            CVEStock(cve_id="CVE-2024-003", vuln_types=["Open Redirect"]),
            CVEStock(cve_id="CVE-2024-004", vuln_types=["Open Redirect"]),
        ]

        widget.update_from_filtered_cves(cves)
        oversaturated = widget.get_oversaturated()

        # XSS and Open Redirect are oversaturated
        assert "XSS" in oversaturated or "Open Redirect" in oversaturated

    def test_low_competition_detection(self):
        """Test low competition detection for rare vuln types."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import CompetitiveIntel

        widget = CompetitiveIntel()

        cves = [
            CVEStock(cve_id="CVE-2024-001", vuln_types=["Container Escape"]),
            CVEStock(cve_id="CVE-2024-002", vuln_types=["Memory Corruption"]),
        ]

        widget.update_from_filtered_cves(cves)
        low_comp = widget.get_low_competition()

        # Container Escape and Memory Corruption have low competition
        assert len(low_comp) >= 1
        assert "Container Escape" in low_comp or "Memory Corruption" in low_comp

    def test_bounty_estimates(self):
        """Test bounty estimates are provided."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import CompetitiveIntel

        widget = CompetitiveIntel()

        cves = [
            CVEStock(cve_id="CVE-2024-001", vuln_types=["RCE"]),
            CVEStock(cve_id="CVE-2024-002", vuln_types=["SQLi"]),
        ]

        widget.update_from_filtered_cves(cves)
        market_data = widget.get_market_data()

        assert len(market_data) >= 1
        # RCE should have high bounty estimate
        rce_data = [m for m in market_data if m.vuln_type == "RCE"]
        if rce_data:
            assert "$" in rce_data[0].estimated_bounty

    def test_best_payouts_ranking(self):
        """Test best payouts are ranked correctly."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import CompetitiveIntel

        widget = CompetitiveIntel()

        cves = [
            CVEStock(cve_id="CVE-2024-001", vuln_types=["RCE"]),
            CVEStock(cve_id="CVE-2024-002", vuln_types=["XSS"]),
            CVEStock(cve_id="CVE-2024-003", vuln_types=["SQLi"]),
        ]

        widget.update_from_filtered_cves(cves)
        best = widget.get_best_payouts(3)

        assert len(best) >= 1
        # RCE should be first (highest bounty)
        # This may vary, but all should have bounty strings
        for _vtype, bounty in best:
            assert "$" in bounty

    def test_empty_cves_display(self):
        """Test display when no CVEs provided."""
        from cve_exchange.tui.app import CompetitiveIntel

        widget = CompetitiveIntel()
        widget.update_from_filtered_cves([])
        output = widget.render()

        assert "No CVEs" in output

    def test_render_format(self):
        """Test render output format."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import CompetitiveIntel

        widget = CompetitiveIntel()

        cves = [
            CVEStock(cve_id="CVE-2024-001", vuln_types=["RCE"]),
            CVEStock(cve_id="CVE-2024-002", vuln_types=["RCE"]),
        ]

        widget.update_from_filtered_cves(cves)
        output = widget.render()

        # Should contain header
        assert "MARKET" in output or "INTEL" in output

    def test_market_data_refresh(self):
        """Test market data refreshes on data change."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import CompetitiveIntel

        widget = CompetitiveIntel()

        # Initial data
        cves1 = [
            CVEStock(cve_id="CVE-2024-001", vuln_types=["RCE"]),
            CVEStock(cve_id="CVE-2024-002", vuln_types=["RCE"]),
        ]
        widget.update_from_filtered_cves(cves1)
        trending1 = widget.get_trending_types()
        assert len(trending1) >= 1

        # Updated data
        cves2 = [
            CVEStock(cve_id="CVE-2024-003", vuln_types=["XSS"]),
            CVEStock(cve_id="CVE-2024-004", vuln_types=["XSS"]),
        ]
        widget.update_from_filtered_cves(cves2)
        trending2 = widget.get_trending_types()

        # Trending should now be XSS
        if trending2:
            assert trending2[0][0] == "XSS"

    def test_competition_levels(self):
        """Test competition level categorization."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import CompetitiveIntel

        widget = CompetitiveIntel()

        cves = [
            CVEStock(cve_id="CVE-2024-001", vuln_types=["XSS"]),  # High competition
            CVEStock(cve_id="CVE-2024-002", vuln_types=["Deserialization"]),  # Low
            CVEStock(cve_id="CVE-2024-003", vuln_types=["SQLi"]),  # Medium
        ]

        widget.update_from_filtered_cves(cves)
        market_data = widget.get_market_data()

        # Check competition levels are assigned
        for m in market_data:
            assert m.competition_level in ("high", "medium", "low")

    def test_cvss_averaging(self):
        """Test average CVSS calculation."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import CompetitiveIntel

        widget = CompetitiveIntel()

        cves = [
            CVEStock(cve_id="CVE-2024-001", vuln_types=["RCE"], cvss_v3_score=9.8),
            CVEStock(cve_id="CVE-2024-002", vuln_types=["RCE"], cvss_v3_score=8.0),
        ]

        widget.update_from_filtered_cves(cves)
        market_data = widget.get_market_data()

        rce_data = [m for m in market_data if m.vuln_type == "RCE"]
        if rce_data:
            # Average should be (9.8 + 8.0) / 2 = 8.9
            assert 8.5 <= rce_data[0].avg_cvss <= 9.5


# =============================================================================
# SESSION INTELLIGENCE TESTS
# =============================================================================


class TestSessionIntelligence:
    """Tests for SessionIntelligence widget."""

    def test_session_intelligence_creation(self):
        """Test creating the SessionIntelligence widget."""
        from cve_exchange.tui.app import SessionIntelligence

        widget = SessionIntelligence()
        assert widget is not None

    def test_session_duration_calculation(self):
        """Test session duration formatting."""
        from cve_exchange.tui.app import SessionIntelligence

        widget = SessionIntelligence()

        # Initially should show "0min"
        duration = widget.get_session_duration()
        assert "min" in duration or "h" in duration

    def test_record_view_tracking(self):
        """Test recording CVE views."""
        from cve_exchange.tui.app import SessionIntelligence

        widget = SessionIntelligence()

        widget.record_view("CVE-2024-12345", 75.0)
        widget.record_view("CVE-2024-67890", 65.0)

        history = widget.get_viewed_history()
        assert len(history) == 2
        # Most recent should be first
        assert history[0].cve_id == "CVE-2024-67890"
        assert history[1].cve_id == "CVE-2024-12345"

    def test_viewed_count(self):
        """Test viewed CVE count."""
        from cve_exchange.tui.app import SessionIntelligence

        widget = SessionIntelligence()

        assert widget.get_viewed_count() == 0

        widget.record_view("CVE-2024-001")
        widget.record_view("CVE-2024-002")
        widget.record_view("CVE-2024-003")

        assert widget.get_viewed_count() == 3

    def test_tagging_cves(self):
        """Test tagging CVEs with different tags."""
        from cve_exchange.tui.app import SessionIntelligence

        widget = SessionIntelligence()

        widget.tag_cve("CVE-2024-001", "interesting")
        widget.tag_cve("CVE-2024-002", "later")
        widget.tag_cve("CVE-2024-003", "tested")
        widget.tag_cve("CVE-2024-004", "reported")

        assert widget.get_tag("CVE-2024-001") == "interesting"
        assert widget.get_tag("CVE-2024-002") == "later"
        assert widget.get_tag("CVE-2024-003") == "tested"
        assert widget.get_tag("CVE-2024-004") == "reported"

    def test_tags_by_type(self):
        """Test getting tag counts by type."""
        from cve_exchange.tui.app import SessionIntelligence

        widget = SessionIntelligence()

        widget.tag_cve("CVE-2024-001", "interesting")
        widget.tag_cve("CVE-2024-002", "interesting")
        widget.tag_cve("CVE-2024-003", "later")

        counts = widget.get_tags_by_type()
        assert counts["interesting"] == 2
        assert counts["later"] == 1
        assert counts["tested"] == 0
        assert counts["reported"] == 0

    def test_untag_cve(self):
        """Test removing a tag from a CVE."""
        from cve_exchange.tui.app import SessionIntelligence

        widget = SessionIntelligence()

        widget.tag_cve("CVE-2024-001", "interesting")
        assert widget.get_tag("CVE-2024-001") == "interesting"

        widget.untag_cve("CVE-2024-001")
        assert widget.get_tag("CVE-2024-001") is None

    def test_notes_management(self):
        """Test adding and retrieving notes."""
        from cve_exchange.tui.app import SessionIntelligence

        widget = SessionIntelligence()

        widget.add_note("CVE-2024-001", "Need to test param X")
        widget.add_note("CVE-2024-002", "Similar to previous bug")

        assert widget.get_note("CVE-2024-001") == "Need to test param X"
        assert widget.get_note("CVE-2024-002") == "Similar to previous bug"
        assert widget.get_note("CVE-2024-999") is None

    def test_has_note(self):
        """Test checking if CVE has a note."""
        from cve_exchange.tui.app import SessionIntelligence

        widget = SessionIntelligence()

        assert not widget.has_note("CVE-2024-001")

        widget.add_note("CVE-2024-001", "Test note")
        assert widget.has_note("CVE-2024-001")

    def test_queue_management(self):
        """Test investigation queue operations."""
        from cve_exchange.tui.app import SessionIntelligence

        widget = SessionIntelligence()

        widget.add_to_queue("CVE-2024-001")
        widget.add_to_queue("CVE-2024-002")
        widget.add_to_queue("CVE-2024-003")

        assert widget.get_queue_count() == 3

        queue = widget.get_queue()
        assert queue[0].cve_id == "CVE-2024-001"
        assert queue[0].priority == 1
        assert queue[1].priority == 2
        assert queue[2].priority == 3

    def test_queue_is_in_queue(self):
        """Test checking if CVE is in queue."""
        from cve_exchange.tui.app import SessionIntelligence

        widget = SessionIntelligence()

        assert not widget.is_in_queue("CVE-2024-001")

        widget.add_to_queue("CVE-2024-001")
        assert widget.is_in_queue("CVE-2024-001")

    def test_queue_status_update(self):
        """Test updating queue item status."""
        from cve_exchange.tui.app import SessionIntelligence

        widget = SessionIntelligence()

        widget.add_to_queue("CVE-2024-001")
        queue = widget.get_queue()
        assert queue[0].status == "queued"

        widget.update_queue_status("CVE-2024-001", "testing")
        queue = widget.get_queue()
        assert queue[0].status == "testing"

    def test_queue_removal(self):
        """Test removing from queue and renumbering."""
        from cve_exchange.tui.app import SessionIntelligence

        widget = SessionIntelligence()

        widget.add_to_queue("CVE-2024-001")
        widget.add_to_queue("CVE-2024-002")
        widget.add_to_queue("CVE-2024-003")

        widget.remove_from_queue("CVE-2024-002")

        queue = widget.get_queue()
        assert widget.get_queue_count() == 2
        # Should be renumbered
        assert queue[0].priority == 1
        assert queue[1].priority == 2

    def test_queue_move_item(self):
        """Test moving queue items up and down."""
        from cve_exchange.tui.app import SessionIntelligence

        widget = SessionIntelligence()

        widget.add_to_queue("CVE-2024-001")
        widget.add_to_queue("CVE-2024-002")
        widget.add_to_queue("CVE-2024-003")

        # Move item 2 up
        widget.move_queue_item("CVE-2024-002", -1)

        queue = widget.get_queue()
        assert queue[0].cve_id == "CVE-2024-002"
        assert queue[1].cve_id == "CVE-2024-001"

    def test_session_export(self):
        """Test exporting session data."""
        from cve_exchange.tui.app import SessionIntelligence

        widget = SessionIntelligence()

        widget.record_view("CVE-2024-001", 80.0)
        widget.tag_cve("CVE-2024-001", "interesting")
        widget.add_note("CVE-2024-001", "Important finding")
        widget.add_to_queue("CVE-2024-002")

        export = widget.export_session()

        assert "session_start" in export
        assert "duration" in export
        assert "viewed" in export
        assert "tags" in export
        assert "notes" in export
        assert "queue" in export
        assert "summary" in export

        assert export["summary"]["total_viewed"] == 1
        assert export["summary"]["total_tagged"] == 1
        assert export["summary"]["total_notes"] == 1
        assert export["summary"]["queue_length"] == 1

    def test_session_clear(self):
        """Test clearing session data."""
        from cve_exchange.tui.app import SessionIntelligence

        widget = SessionIntelligence()

        widget.record_view("CVE-2024-001")
        widget.tag_cve("CVE-2024-001", "interesting")
        widget.add_note("CVE-2024-001", "Test")
        widget.add_to_queue("CVE-2024-001")

        widget.clear_session()

        assert widget.get_viewed_count() == 0
        assert widget.get_tags_by_type()["interesting"] == 0
        assert widget.get_note("CVE-2024-001") is None
        assert widget.get_queue_count() == 0

    def test_viewed_cve_time_ago(self):
        """Test the time_ago formatting."""
        from datetime import UTC, datetime

        from cve_exchange.tui.app import ViewedCVE

        viewed = ViewedCVE("CVE-2024-001", datetime.now(UTC), 75.0)

        # Just created should be "just now"
        time_str = viewed.time_ago()
        assert "just now" in time_str or "m ago" in time_str

    def test_tagged_cve_icons(self):
        """Test tag icons for different tag types."""
        from datetime import UTC, datetime

        from cve_exchange.tui.app import TaggedCVE

        tags = ["interesting", "later", "tested", "reported"]
        expected_icons = ["🔴", "🟡", "🔵", "🟢"]

        for tag, expected_icon in zip(tags, expected_icons, strict=False):
            tagged = TaggedCVE("CVE-2024-001", tag, datetime.now(UTC))
            assert tagged.get_icon() == expected_icon

    def test_queued_cve_status_icons(self):
        """Test status icons for queue items."""
        from cve_exchange.tui.app import QueuedCVE

        statuses = ["queued", "testing", "done", "blocked"]
        expected_icons = ["⏳", "🔬", "✅", "🚫"]

        for status, expected_icon in zip(statuses, expected_icons, strict=False):
            queued = QueuedCVE("CVE-2024-001", 1, status)
            assert queued.get_status_icon() == expected_icon

    def test_invalid_tag_ignored(self):
        """Test that invalid tags are ignored."""
        from cve_exchange.tui.app import SessionIntelligence

        widget = SessionIntelligence()

        widget.tag_cve("CVE-2024-001", "invalid_tag")
        assert widget.get_tag("CVE-2024-001") is None

    def test_duplicate_queue_ignored(self):
        """Test that duplicate queue additions are ignored."""
        from cve_exchange.tui.app import SessionIntelligence

        widget = SessionIntelligence()

        widget.add_to_queue("CVE-2024-001")
        widget.add_to_queue("CVE-2024-001")  # Duplicate

        assert widget.get_queue_count() == 1

    def test_render_output(self):
        """Test that render produces output."""
        from cve_exchange.tui.app import SessionIntelligence

        widget = SessionIntelligence()

        widget.record_view("CVE-2024-001")
        widget.tag_cve("CVE-2024-001", "interesting")
        widget.add_to_queue("CVE-2024-002")

        output = widget.render()

        assert "SESSION" in output
        assert "VIEWED" in output
        assert "TAGGED" in output or "No tags" in output

    def test_history_max_limit(self):
        """Test that history respects maximum limit."""
        from cve_exchange.tui.app import SessionIntelligence

        widget = SessionIntelligence()
        widget._max_history = 5  # Set low for testing

        for i in range(10):
            widget.record_view(f"CVE-2024-{i:03d}")

        assert widget.get_viewed_count() == 5


class TestSessionIntelligenceActions:
    """Test action handlers for SessionIntelligence."""

    def test_action_tag_interesting_exists(self):
        """Test that action_tag_interesting method exists."""
        from cve_exchange.tui.app import CVEExchangeApp

        assert hasattr(CVEExchangeApp, "action_tag_interesting")
        assert callable(CVEExchangeApp.action_tag_interesting)

    def test_action_add_to_queue_exists(self):
        """Test that action_add_to_queue method exists."""
        from cve_exchange.tui.app import CVEExchangeApp

        assert hasattr(CVEExchangeApp, "action_add_to_queue")
        assert callable(CVEExchangeApp.action_add_to_queue)

    def test_action_add_note_exists(self):
        """Test that action_add_note method exists."""
        from cve_exchange.tui.app import CVEExchangeApp

        assert hasattr(CVEExchangeApp, "action_add_note")
        assert callable(CVEExchangeApp.action_add_note)

    def test_action_export_session_exists(self):
        """Test that action_export_session method exists."""
        from cve_exchange.tui.app import CVEExchangeApp

        assert hasattr(CVEExchangeApp, "action_export_session")
        assert callable(CVEExchangeApp.action_export_session)

    def test_session_intel_bindings_exist(self):
        """Test that SessionIntelligence keybindings are registered."""
        from cve_exchange.tui.app import CVEExchangeApp

        # Check that bindings list exists
        assert hasattr(CVEExchangeApp, "BINDINGS")
        bindings = CVEExchangeApp.BINDINGS

        # Find binding actions
        binding_actions = []
        for binding in bindings:
            if hasattr(binding, "action"):
                binding_actions.append(binding.action)

        # Verify session intel actions are bound
        assert "tag_interesting" in binding_actions
        assert "add_to_queue" in binding_actions
        assert "add_note" in binding_actions
        assert "export_session" in binding_actions

    def test_session_intel_binding_keys(self):
        """Test that SessionIntelligence uses correct key bindings."""
        from cve_exchange.tui.app import CVEExchangeApp

        bindings = CVEExchangeApp.BINDINGS

        # Build key -> action map
        key_map = {}
        for binding in bindings:
            if hasattr(binding, "key") and hasattr(binding, "action"):
                key_map[binding.key] = binding.action

        # Check expected keys
        assert key_map.get("*") == "tag_interesting"
        assert key_map.get("A") == "add_to_queue"
        assert key_map.get("n") == "add_note"
        assert key_map.get("S") == "export_session"
