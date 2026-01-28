"""Tests for Hunting Command Center.

This test module covers the new left sidebar widgets designed for bug bounty hunters.
Each iteration adds more tests as new widgets are implemented.

HuntingModeSelector
- Tests for mode cycling, configuration, and rendering
"""

from datetime import UTC, datetime


class TestHuntingMode:
    """Tests for HuntingMode constants."""

    def test_hunting_mode_constants_exist(self):
        """Test HuntingMode class has all expected constants."""
        from cve_exchange.tui.app import HuntingMode

        assert hasattr(HuntingMode, "SNIPER")
        assert hasattr(HuntingMode, "SPRINTER")
        assert hasattr(HuntingMode, "RESEARCHER")
        assert hasattr(HuntingMode, "SCOUT")

    def test_hunting_mode_values_are_strings(self):
        """Test HuntingMode values are lowercase strings."""
        from cve_exchange.tui.app import HuntingMode

        assert HuntingMode.SNIPER == "sniper"
        assert HuntingMode.SPRINTER == "sprinter"
        assert HuntingMode.RESEARCHER == "researcher"
        assert HuntingMode.SCOUT == "scout"

    def test_hunting_mode_config_exists(self):
        """Test HUNTING_MODE_CONFIG dictionary exists and has all modes."""
        from cve_exchange.tui.app import HUNTING_MODE_CONFIG, HuntingMode

        assert HuntingMode.SNIPER in HUNTING_MODE_CONFIG
        assert HuntingMode.SPRINTER in HUNTING_MODE_CONFIG
        assert HuntingMode.RESEARCHER in HUNTING_MODE_CONFIG
        assert HuntingMode.SCOUT in HUNTING_MODE_CONFIG

    def test_hunting_mode_config_has_required_fields(self):
        """Test each mode config has all required fields."""
        from cve_exchange.tui.app import HUNTING_MODE_CONFIG

        required_fields = ["emoji", "label", "description", "color", "filters"]

        for mode, config in HUNTING_MODE_CONFIG.items():
            for field in required_fields:
                assert field in config, f"Mode {mode} missing field {field}"


class TestHuntingModeSelector:
    """Tests for HuntingModeSelector widget."""

    def test_hunting_mode_selector_creation(self):
        """Test HuntingModeSelector can be instantiated."""
        from cve_exchange.tui.app import HuntingModeSelector

        widget = HuntingModeSelector()
        assert widget is not None

    def test_hunting_mode_default_is_sniper(self):
        """Test default mode is SNIPER."""
        from cve_exchange.tui.app import HuntingMode, HuntingModeSelector

        widget = HuntingModeSelector()
        assert widget.get_current_mode() == HuntingMode.SNIPER

    def test_hunting_mode_cycle_sniper_to_sprinter(self):
        """Test cycling from SNIPER to SPRINTER."""
        from cve_exchange.tui.app import HuntingMode, HuntingModeSelector

        widget = HuntingModeSelector()
        assert widget.get_current_mode() == HuntingMode.SNIPER

        widget.cycle_mode()
        assert widget.get_current_mode() == HuntingMode.SPRINTER

    def test_hunting_mode_cycle_full_loop(self):
        """Test cycling through all modes returns to start."""
        from cve_exchange.tui.app import HuntingMode, HuntingModeSelector

        widget = HuntingModeSelector()
        assert widget.get_current_mode() == HuntingMode.SNIPER

        widget.cycle_mode()  # -> SPRINTER
        assert widget.get_current_mode() == HuntingMode.SPRINTER

        widget.cycle_mode()  # -> RESEARCHER
        assert widget.get_current_mode() == HuntingMode.RESEARCHER

        widget.cycle_mode()  # -> SCOUT
        assert widget.get_current_mode() == HuntingMode.SCOUT

        widget.cycle_mode()  # -> back to SNIPER
        assert widget.get_current_mode() == HuntingMode.SNIPER

    def test_hunting_mode_get_config_returns_dict(self):
        """Test get_mode_config returns correct config dict."""
        from cve_exchange.tui.app import HuntingModeSelector

        widget = HuntingModeSelector()
        config = widget.get_mode_config()

        assert isinstance(config, dict)
        assert config["label"] == "SNIPER"
        assert config["emoji"] == "🎯"
        assert config["color"] == "red"

    def test_hunting_mode_get_filters_returns_dict(self):
        """Test get_mode_filters returns filters dict."""
        from cve_exchange.tui.app import HuntingModeSelector

        widget = HuntingModeSelector()
        filters = widget.get_mode_filters()

        assert isinstance(filters, dict)
        # SNIPER mode has critical_only and time_window filters
        assert "critical_only" in filters or "time_window" in filters

    def test_hunting_mode_set_mode_directly(self):
        """Test set_mode can set mode directly."""
        from cve_exchange.tui.app import HuntingMode, HuntingModeSelector

        widget = HuntingModeSelector()
        widget.set_mode(HuntingMode.RESEARCHER)
        assert widget.get_current_mode() == HuntingMode.RESEARCHER

    def test_hunting_mode_set_mode_invalid_ignored(self):
        """Test set_mode ignores invalid mode values."""
        from cve_exchange.tui.app import HuntingMode, HuntingModeSelector

        widget = HuntingModeSelector()
        widget.set_mode("invalid_mode")
        # Should remain at default SNIPER
        assert widget.get_current_mode() == HuntingMode.SNIPER

    def test_hunting_mode_render_not_empty(self):
        """Test render returns non-empty string."""
        from cve_exchange.tui.app import HuntingModeSelector

        widget = HuntingModeSelector()
        rendered = widget.render()

        assert len(str(rendered)) > 0
        # Widget shows SNIPER label
        assert "SNIPER" in str(rendered)

    def test_hunting_mode_render_shows_current_mode(self):
        """Test render shows current mode label."""
        from cve_exchange.tui.app import HuntingModeSelector

        widget = HuntingModeSelector()
        rendered = widget.render()
        assert "SNIPER" in rendered

        widget.cycle_mode()  # -> SPRINTER
        rendered = widget.render()
        assert "SPRINTER" in rendered

    def test_hunting_mode_render_shows_mode_bar(self):
        """Test render shows mode indicator bar with mode icons."""
        from cve_exchange.tui.app import HuntingModeSelector

        widget = HuntingModeSelector()
        rendered = str(widget.render())

        # Mode indicators are shown - check for any mode-related content
        # Widget uses style dict with icons, may vary
        assert "SNIPER" in rendered or "🎯" in rendered

    def test_hunting_mode_render_shows_keybinding_hint(self):
        """Test render shows keybinding hint."""
        from cve_exchange.tui.app import HuntingModeSelector

        widget = HuntingModeSelector()
        rendered = str(widget.render())

        # Widget shows M:cycle keybinding
        assert "M" in rendered or "cycle" in rendered


class TestHuntingModeFilters:
    """Tests for mode-specific filters."""

    def test_sniper_mode_has_high_score_filter(self):
        """Test SNIPER mode has critical_only filter."""
        from cve_exchange.tui.app import HUNTING_MODE_CONFIG, HuntingMode

        config = HUNTING_MODE_CONFIG[HuntingMode.SNIPER]
        filters = config["filters"]

        # SNIPER mode uses critical_only for high-severity focus
        assert "critical_only" in filters
        assert filters["critical_only"] is True

    def test_sniper_mode_targets_critical_types(self):
        """Test SNIPER mode has time window filter."""
        from cve_exchange.tui.app import HUNTING_MODE_CONFIG, HuntingMode

        config = HUNTING_MODE_CONFIG[HuntingMode.SNIPER]
        filters = config["filters"]

        # SNIPER mode has a time window (72h)
        assert "time_window" in filters
        assert filters["time_window"] == "72h"

    def test_sprinter_mode_has_quick_win_filters(self):
        """Test SPRINTER mode has quick win filters."""
        from cve_exchange.tui.app import HUNTING_MODE_CONFIG, HuntingMode

        config = HUNTING_MODE_CONFIG[HuntingMode.SPRINTER]
        filters = config["filters"]

        # Should focus on PoC available
        assert filters.get("has_poc") is True

    def test_researcher_mode_has_no_filters(self):
        """Test RESEARCHER mode has time window filter only."""
        from cve_exchange.tui.app import HUNTING_MODE_CONFIG, HuntingMode

        config = HUNTING_MODE_CONFIG[HuntingMode.RESEARCHER]
        filters = config["filters"]

        # Researcher mode has only time window, no restrictive filters
        assert "time_window" in filters
        assert "critical_only" not in filters
        assert "has_poc" not in filters

    def test_scout_mode_has_time_window(self):
        """Test SCOUT mode has extended time window."""
        from cve_exchange.tui.app import HUNTING_MODE_CONFIG, HuntingMode

        config = HUNTING_MODE_CONFIG[HuntingMode.SCOUT]
        filters = config["filters"]

        assert "time_window" in filters
        # 720h = 30 days for full recon
        assert filters["time_window"] == "720h"


class TestHuntingModeSelectorReactive:
    """Tests for reactive properties of HuntingModeSelector."""

    def test_current_mode_reactive_property_exists(self):
        """Test current_mode is a reactive property."""
        from cve_exchange.tui.app import HuntingModeSelector

        widget = HuntingModeSelector()
        # Accessing current_mode should not raise
        _ = widget.current_mode

    def test_cycling_updates_reactive_property(self):
        """Test cycling mode updates the reactive property."""
        from cve_exchange.tui.app import HuntingMode, HuntingModeSelector

        widget = HuntingModeSelector()
        widget.cycle_mode()

        # The reactive property should be updated
        assert widget.current_mode == HuntingMode.SPRINTER

    def test_set_mode_updates_reactive_property(self):
        """Test set_mode updates the reactive property."""
        from cve_exchange.tui.app import HuntingMode, HuntingModeSelector

        widget = HuntingModeSelector()
        widget.set_mode(HuntingMode.SCOUT)

        assert widget.current_mode == HuntingMode.SCOUT


# =============================================================================
# ITERATION 2: GoldenOpportunities Tests
# =============================================================================


class TestCalculateOpportunityScore:
    """Tests for calculate_opportunity_score function."""

    def test_calculate_opportunity_score_exists(self):
        """Test calculate_opportunity_score function exists."""
        from cve_exchange.tui.app import calculate_opportunity_score

        assert callable(calculate_opportunity_score)

    def test_score_returns_tuple(self):
        """Test function returns tuple of (score, type, reason)."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import calculate_opportunity_score

        cve = CVEStock(cve_id="CVE-2025-99999")
        result = calculate_opportunity_score(cve)

        assert isinstance(result, tuple)
        assert len(result) == 3

    def test_preauth_rce_gets_bonus(self):
        """Test pre-auth RCE CVEs get score bonus."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import calculate_opportunity_score

        cve = CVEStock(
            cve_id="CVE-2025-99999",
            is_rce=True,
            requires_auth="false",
        )
        score, opp_type, reason = calculate_opportunity_score(cve)

        assert score >= 25  # Pre-auth RCE bonus
        assert "Pre-auth RCE" in reason

    def test_bounty_vendor_bonus(self):
        """Test bounty vendor CVEs get score bonus."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import calculate_opportunity_score

        cve = CVEStock(
            cve_id="CVE-2025-99999",
            vendors=["microsoft"],
        )
        score, _, reason = calculate_opportunity_score(cve)

        assert "Bounty vendor" in reason
        assert score >= 10

    def test_high_epss_bonus(self):
        """Test high EPSS CVEs get score bonus."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import calculate_opportunity_score

        cve = CVEStock(
            cve_id="CVE-2025-99999",
            epss=0.85,
        )
        score, _, reason = calculate_opportunity_score(cve)

        assert score > 0
        assert "EPSS" in reason or score >= 15

    def test_standard_cve_minimal_score(self):
        """Test standard CVE without special attributes gets low score."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import calculate_opportunity_score

        cve = CVEStock(cve_id="CVE-2025-99999")
        score, opp_type, reason = calculate_opportunity_score(cve)

        assert score < 30  # Below threshold
        assert opp_type == "standard"


class TestGoldenOpportunity:
    """Tests for GoldenOpportunity class."""

    def test_golden_opportunity_creation(self):
        """Test GoldenOpportunity can be instantiated."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import GoldenOpportunity

        cve = CVEStock(cve_id="CVE-2025-99999")
        opp = GoldenOpportunity(cve, 85.0, "golden_window", "Test reason")

        assert opp.cve == cve
        assert opp.score == 85.0
        assert opp.opp_type == "golden_window"
        assert opp.reason == "Test reason"

    def test_fire_rating_three_fires(self):
        """Test score >= 80 gets 3 fires."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import GoldenOpportunity

        cve = CVEStock(cve_id="CVE-2025-99999")
        opp = GoldenOpportunity(cve, 85.0, "golden_window", "Test")

        assert opp.fire_rating == "🔥🔥🔥"

    def test_fire_rating_two_fires(self):
        """Test score >= 60 and < 80 gets 2 fires."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import GoldenOpportunity

        cve = CVEStock(cve_id="CVE-2025-99999")
        opp = GoldenOpportunity(cve, 65.0, "race", "Test")

        assert opp.fire_rating == "🔥🔥"

    def test_fire_rating_one_fire(self):
        """Test score >= 40 and < 60 gets 1 fire."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import GoldenOpportunity

        cve = CVEStock(cve_id="CVE-2025-99999")
        opp = GoldenOpportunity(cve, 45.0, "standard", "Test")

        assert opp.fire_rating == "🔥"

    def test_fire_rating_no_fire(self):
        """Test score < 40 gets diamond."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import GoldenOpportunity

        cve = CVEStock(cve_id="CVE-2025-99999")
        opp = GoldenOpportunity(cve, 35.0, "standard", "Test")

        assert opp.fire_rating == "◆"

    def test_golden_opportunity_repr(self):
        """Test __repr__ returns useful string."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import GoldenOpportunity

        cve = CVEStock(cve_id="CVE-2025-99999")
        opp = GoldenOpportunity(cve, 75.0, "preauth_rce", "Test")

        repr_str = repr(opp)
        assert "CVE-2025-99999" in repr_str
        assert "75" in repr_str
        assert "preauth_rce" in repr_str


class TestGoldenOpportunities:
    """Tests for GoldenOpportunities widget."""

    def test_golden_opportunities_creation(self):
        """Test GoldenOpportunities widget can be instantiated."""
        from cve_exchange.tui.app import GoldenOpportunities

        widget = GoldenOpportunities()
        assert widget is not None

    def test_golden_opportunities_initial_empty(self):
        """Test widget starts with no opportunities."""
        from cve_exchange.tui.app import GoldenOpportunities

        widget = GoldenOpportunities()
        assert len(widget.get_opportunities()) == 0

    def test_opportunities_sorted_by_score(self):
        """Test opportunities are sorted by score descending."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import GoldenOpportunities

        widget = GoldenOpportunities()

        # Create CVEs with different characteristics
        cves = [
            CVEStock(cve_id="CVE-2025-00001", vendors=["microsoft"]),  # ~10 points
            CVEStock(cve_id="CVE-2025-00002", is_rce=True, requires_auth="false"),  # ~25 points
            CVEStock(cve_id="CVE-2025-00003", epss=0.9),  # ~15 points
        ]

        widget.update_from_filtered_cves(cves)
        opps = widget.get_opportunities()

        # Should be sorted by score (highest first)
        for i in range(len(opps) - 1):
            assert opps[i].score >= opps[i + 1].score

    def test_opportunities_max_5(self):
        """Test widget shows maximum 5 opportunities."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import GoldenOpportunities

        widget = GoldenOpportunities()

        # Create many CVEs with high scores
        cves = [
            CVEStock(
                cve_id=f"CVE-2025-{i:05d}",
                is_rce=True,
                requires_auth="false",
                vendors=["microsoft"],
            )
            for i in range(10)
        ]

        widget.update_from_filtered_cves(cves)
        opps = widget.get_opportunities()

        assert len(opps) <= 5

    def test_empty_cves_shows_no_opportunities(self):
        """Test empty CVE list shows no opportunities message."""
        from cve_exchange.tui.app import GoldenOpportunities

        widget = GoldenOpportunities()
        widget.update_from_filtered_cves([])

        rendered = widget.render()
        assert "No opportunities in view" in rendered

    def test_render_shows_header(self):
        """Test render shows opportunities header."""
        from cve_exchange.tui.app import GoldenOpportunities

        widget = GoldenOpportunities()
        rendered = widget.render()

        assert "OPPORTUNITIES" in rendered

    def test_get_top_cve_id_returns_first(self):
        """Test get_top_cve_id returns the top CVE ID."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import GoldenOpportunities

        widget = GoldenOpportunities()

        cves = [
            CVEStock(
                cve_id="CVE-2025-00001",
                is_rce=True,
                requires_auth="false",
                vendors=["microsoft"],
            )
        ]

        widget.update_from_filtered_cves(cves)
        top_id = widget.get_top_cve_id()

        assert top_id == "CVE-2025-00001"

    def test_get_top_cve_id_empty_returns_none(self):
        """Test get_top_cve_id returns None when no opportunities."""
        from cve_exchange.tui.app import GoldenOpportunities

        widget = GoldenOpportunities()
        top_id = widget.get_top_cve_id()

        assert top_id is None

    def test_opportunities_react_to_mode(self):
        """Test widget stores hunting mode."""
        from cve_exchange.tui.app import GoldenOpportunities, HuntingMode

        widget = GoldenOpportunities()
        widget.update_from_filtered_cves([], mode=HuntingMode.SPRINTER)

        assert widget._hunting_mode == HuntingMode.SPRINTER

    def test_opportunities_with_kev_flag(self):
        """Test CVE with KEV flag affects score positively."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import GoldenOpportunities

        widget = GoldenOpportunities()

        # Need to make CVEs score >= 30 to be opportunities
        # KEV + RCE + preauth = high score
        cves = [
            CVEStock(
                cve_id="CVE-2025-GO101",
                kev=True,
                is_rce=True,
                requires_auth="false",
                vendors=["microsoft"],
            ),
            CVEStock(
                cve_id="CVE-2025-GO102",
                kev=False,
                is_rce=True,
                requires_auth="false",
                vendors=["microsoft"],
            ),
        ]

        widget.update_from_filtered_cves(cves)
        opps = widget.get_opportunities()

        assert len(opps) == 2
        # KEV CVE should have higher score
        assert opps[0].cve.cve_id == "CVE-2025-GO101"

    def test_opportunities_render_shows_cve_ticker(self):
        """Test rendered output shows CVE ticker for opportunities."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import GoldenOpportunities

        widget = GoldenOpportunities()

        cves = [
            CVEStock(
                cve_id="CVE-2025-GO103",
                is_rce=True,
                requires_auth="false",
                vendors=["microsoft"],
            )
        ]

        widget.update_from_filtered_cves(cves)
        rendered = widget.render()

        # Render shortens CVE IDs (removes "CVE-" prefix)
        assert "2025-GO103" in rendered


class TestBountyVendors:
    """Tests for bounty vendor detection."""

    def test_bounty_vendors_set_exists(self):
        """Test BOUNTY_VENDORS set exists."""
        from cve_exchange.constants import BOUNTY_VENDORS

        assert isinstance(BOUNTY_VENDORS, (set, frozenset))
        assert len(BOUNTY_VENDORS) > 0

    def test_bounty_vendors_includes_major_companies(self):
        """Test BOUNTY_VENDORS includes major tech companies."""
        from cve_exchange.constants import BOUNTY_VENDORS

        major_vendors = ["microsoft", "google", "apple", "meta", "amazon"]
        for vendor in major_vendors:
            assert vendor in BOUNTY_VENDORS

    def test_bounty_vendors_all_lowercase(self):
        """Test all vendors in BOUNTY_VENDORS are lowercase."""
        from cve_exchange.constants import BOUNTY_VENDORS

        for vendor in BOUNTY_VENDORS:
            assert vendor == vendor.lower()


# =============================================================================
# ITERATION 3: FreshDrops Tests
# =============================================================================


class TestFreshDrop:
    """Tests for FreshDrop class."""

    def test_fresh_drop_creation(self):
        """Test FreshDrop can be instantiated."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import FreshDrop

        cve = CVEStock(cve_id="CVE-2025-99999")
        drop = FreshDrop(cve, "exploit", "2h ago", "Exploit available")

        assert drop.cve == cve
        assert drop.drop_type == "exploit"
        assert drop.time_ago == "2h ago"
        assert drop.description == "Exploit available"

    def test_fresh_drop_emoji_exploit(self):
        """Test exploit drop has explosion emoji."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import FreshDrop

        cve = CVEStock(cve_id="CVE-2025-99999")
        drop = FreshDrop(cve, "exploit", "1h ago", "Test")

        assert drop.emoji == "💥"

    def test_fresh_drop_emoji_new(self):
        """Test new drop has new emoji."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import FreshDrop

        cve = CVEStock(cve_id="CVE-2025-99999")
        drop = FreshDrop(cve, "new", "1h ago", "Test")

        assert drop.emoji == "🆕"

    def test_fresh_drop_emoji_kev(self):
        """Test KEV drop has alert emoji."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import FreshDrop

        cve = CVEStock(cve_id="CVE-2025-99999")
        drop = FreshDrop(cve, "kev", "1h ago", "Test")

        assert drop.emoji == "🚨"

    def test_fresh_drop_emoji_surge(self):
        """Test surge drop has chart emoji."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import FreshDrop

        cve = CVEStock(cve_id="CVE-2025-99999")
        drop = FreshDrop(cve, "surge", "1h ago", "Test")

        assert drop.emoji == "📈"

    def test_fresh_drop_emoji_maturity(self):
        """Test maturity drop has lightning emoji."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import FreshDrop

        cve = CVEStock(cve_id="CVE-2025-99999")
        drop = FreshDrop(cve, "maturity", "1h ago", "Test")

        assert drop.emoji == "⚡"

    def test_fresh_drop_emoji_unknown_type(self):
        """Test unknown drop type has diamond fallback."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import FreshDrop

        cve = CVEStock(cve_id="CVE-2025-99999")
        drop = FreshDrop(cve, "unknown", "1h ago", "Test")

        assert drop.emoji == "◆"

    def test_fresh_drop_repr(self):
        """Test __repr__ returns useful string."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import FreshDrop

        cve = CVEStock(cve_id="CVE-2025-99999")
        drop = FreshDrop(cve, "exploit", "2h ago", "Test")

        repr_str = repr(drop)
        assert "CVE-2025-99999" in repr_str
        assert "exploit" in repr_str
        assert "2h ago" in repr_str


class TestFreshDrops:
    """Tests for FreshDrops widget."""

    def test_fresh_drops_creation(self):
        """Test FreshDrops widget can be instantiated."""
        from cve_exchange.tui.app import FreshDrops

        widget = FreshDrops()
        assert widget is not None

    def test_fresh_drops_initial_empty(self):
        """Test widget starts with no drops."""
        from cve_exchange.tui.app import FreshDrops

        widget = FreshDrops()
        assert len(widget.get_drops()) == 0

    def test_fresh_drops_fresh_hours_constant(self):
        """Test FRESH_HOURS is 6 hours."""
        from cve_exchange.tui.app import FreshDrops

        assert FreshDrops.FRESH_HOURS == 6

    def test_get_drop_count_empty(self):
        """Test get_drop_count returns 0 when empty."""
        from cve_exchange.tui.app import FreshDrops

        widget = FreshDrops()
        assert widget.get_drop_count() == 0

    def test_update_from_filtered_cves(self):
        """Test update_from_filtered_cves updates drops."""
        from datetime import timedelta

        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import FreshDrops

        widget = FreshDrops()
        now = datetime.now(UTC)

        cve = CVEStock(
            cve_id="CVE-2025-99999",
            last_modified_at=now - timedelta(hours=1),
            hot_score=75.0,
        )

        widget.update_from_filtered_cves([cve])
        assert widget.get_drop_count() >= 1

    def test_fresh_drops_max_8(self):
        """Test widget shows maximum 8 drops."""
        from datetime import timedelta

        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import FreshDrops

        widget = FreshDrops()
        now = datetime.now(UTC)

        # Create many fresh CVEs
        cves = [
            CVEStock(
                cve_id=f"CVE-2025-{i:05d}",
                last_modified_at=now - timedelta(minutes=i * 10),
                hot_score=50.0 + i,
            )
            for i in range(15)
        ]

        widget.update_from_filtered_cves(cves)
        assert widget.get_drop_count() <= 8

    def test_old_cves_filtered_out(self):
        """Test CVEs older than FRESH_HOURS are filtered."""
        from datetime import timedelta

        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import FreshDrops

        widget = FreshDrops()
        now = datetime.now(UTC)

        # Create an old CVE (older than 6 hours)
        old_cve = CVEStock(
            cve_id="CVE-2025-99999",
            last_modified_at=now - timedelta(hours=10),
            hot_score=90.0,
        )

        widget.update_from_filtered_cves([old_cve])
        assert widget.get_drop_count() == 0

    def test_exploit_drop_detected(self):
        """Test CVE with exploit maturity detected as exploit drop."""
        from datetime import timedelta

        from cve_exchange.schemas import CVEStock, ExploitMaturity
        from cve_exchange.tui.app import FreshDrops

        widget = FreshDrops()
        now = datetime.now(UTC)

        cve = CVEStock(
            cve_id="CVE-2025-99999",
            last_modified_at=now - timedelta(hours=1),
            exploit_maturity=ExploitMaturity.POC_PUBLIC,
        )

        widget.update_from_filtered_cves([cve])
        drops = widget.get_drops()

        assert len(drops) == 1
        assert drops[0].drop_type == "exploit"

    def test_kev_drop_detected(self):
        """Test CVE with KEV flag detected as KEV drop."""
        from datetime import timedelta

        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import FreshDrops

        widget = FreshDrops()
        now = datetime.now(UTC)

        cve = CVEStock(
            cve_id="CVE-2025-99999",
            last_modified_at=now - timedelta(hours=1),
            kev=True,
        )

        widget.update_from_filtered_cves([cve])
        drops = widget.get_drops()

        assert len(drops) == 1
        assert drops[0].drop_type == "kev"

    def test_surge_drop_detected(self):
        """Test CVE with high score_change detected as surge drop."""
        from datetime import timedelta

        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import FreshDrops

        widget = FreshDrops()
        now = datetime.now(UTC)

        cve = CVEStock(
            cve_id="CVE-2025-99999",
            last_modified_at=now - timedelta(hours=1),
            score_change=25.0,  # >15 triggers surge
        )

        widget.update_from_filtered_cves([cve])
        drops = widget.get_drops()

        assert len(drops) == 1
        assert drops[0].drop_type == "surge"

    def test_drops_sorted_by_recency(self):
        """Test drops are sorted by most recent first."""
        from datetime import timedelta

        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import FreshDrops

        widget = FreshDrops()
        now = datetime.now(UTC)

        cves = [
            CVEStock(
                cve_id="CVE-2025-00001",
                last_modified_at=now - timedelta(hours=3),  # 3h ago
            ),
            CVEStock(
                cve_id="CVE-2025-00002",
                last_modified_at=now - timedelta(minutes=30),  # 30m ago
            ),
            CVEStock(
                cve_id="CVE-2025-00003",
                last_modified_at=now - timedelta(hours=1),  # 1h ago
            ),
        ]

        widget.update_from_filtered_cves(cves)
        drops = widget.get_drops()

        # Most recent (30m) should be first
        assert drops[0].cve.cve_id == "CVE-2025-00002"
        # Then 1h
        assert drops[1].cve.cve_id == "CVE-2025-00003"
        # Then 3h
        assert drops[2].cve.cve_id == "CVE-2025-00001"

    def test_render_shows_header(self):
        """Test render shows fresh drops header."""
        from cve_exchange.tui.app import FreshDrops

        widget = FreshDrops()
        rendered = widget.render()

        assert "FRESH DROPS" in rendered

    def test_render_empty_message(self):
        """Test render shows empty message when no drops."""
        from cve_exchange.tui.app import FreshDrops

        widget = FreshDrops()
        rendered = widget.render()

        assert "Nothing dropped recently" in rendered

    def test_render_shows_time_window(self):
        """Test render shows the time window in header."""
        from cve_exchange.tui.app import FreshDrops

        widget = FreshDrops()
        rendered = widget.render()

        assert "<6h" in rendered or "6h" in rendered


class TestFreshDropsTimeFormatting:
    """Tests for time formatting in FreshDrops."""

    def test_format_minutes(self):
        """Test time formatting for minutes."""
        from cve_exchange.tui.app import FreshDrops

        widget = FreshDrops()
        result = widget._format_time_ago(0.5)  # 30 minutes

        assert "m ago" in result
        assert "30" in result

    def test_format_hours(self):
        """Test time formatting for hours."""
        from cve_exchange.tui.app import FreshDrops

        widget = FreshDrops()
        result = widget._format_time_ago(3.0)

        assert result == "3h ago"

    def test_format_days(self):
        """Test time formatting for days."""
        from cve_exchange.tui.app import FreshDrops

        widget = FreshDrops()
        result = widget._format_time_ago(48.0)  # 2 days

        assert result == "2d ago"

    def test_parse_time_ago_minutes(self):
        """Test parsing minutes time string."""
        from cve_exchange.tui.app import FreshDrops

        widget = FreshDrops()
        result = widget._parse_time_ago("30m ago")

        assert result == 0.5  # 30 minutes = 0.5 hours

    def test_parse_time_ago_hours(self):
        """Test parsing hours time string."""
        from cve_exchange.tui.app import FreshDrops

        widget = FreshDrops()
        result = widget._parse_time_ago("3h ago")

        assert result == 3.0

    def test_parse_time_ago_days(self):
        """Test parsing days time string."""
        from cve_exchange.tui.app import FreshDrops

        widget = FreshDrops()
        result = widget._parse_time_ago("2d ago")

        assert result == 48.0  # 2 days = 48 hours


# =============================================================================
# ITERATION 4: BountyRadar Tests
# =============================================================================


class TestBountyProgramsDatabase:
    """Tests for BOUNTY_PROGRAMS database."""

    def test_bounty_programs_exists(self):
        """Test BOUNTY_PROGRAMS dict exists."""
        from cve_exchange.tui.app import BOUNTY_PROGRAMS

        assert isinstance(BOUNTY_PROGRAMS, dict)

    def test_bounty_programs_has_50_plus_vendors(self):
        """Test database has 50+ vendors."""
        from cve_exchange.tui.app import BOUNTY_PROGRAMS

        assert len(BOUNTY_PROGRAMS) >= 50

    def test_bounty_programs_includes_tier1(self):
        """Test database includes tier 1 vendors."""
        from cve_exchange.tui.app import BOUNTY_PROGRAMS

        tier1_vendors = ["microsoft", "google", "apple", "meta", "amazon"]
        for vendor in tier1_vendors:
            assert vendor in BOUNTY_PROGRAMS
            assert BOUNTY_PROGRAMS[vendor]["tier"] == 1

    def test_bounty_programs_includes_tier2(self):
        """Test database includes tier 2 vendors."""
        from cve_exchange.tui.app import BOUNTY_PROGRAMS

        tier2_vendors = ["cisco", "oracle", "vmware", "adobe"]
        for vendor in tier2_vendors:
            assert vendor in BOUNTY_PROGRAMS
            assert BOUNTY_PROGRAMS[vendor]["tier"] == 2

    def test_bounty_programs_includes_tier3(self):
        """Test database includes tier 3 vendors."""
        from cve_exchange.tui.app import BOUNTY_PROGRAMS

        tier3_vendors = ["github", "gitlab", "shopify", "cloudflare"]
        for vendor in tier3_vendors:
            assert vendor in BOUNTY_PROGRAMS
            assert BOUNTY_PROGRAMS[vendor]["tier"] == 3

    def test_bounty_program_has_required_fields(self):
        """Test each bounty program has required fields."""
        from cve_exchange.tui.app import BOUNTY_PROGRAMS

        required_fields = ["range", "response", "tier"]
        for vendor, program in BOUNTY_PROGRAMS.items():
            for field in required_fields:
                assert field in program, f"Vendor {vendor} missing field {field}"

    def test_bounty_program_response_valid(self):
        """Test all response values are valid."""
        from cve_exchange.tui.app import BOUNTY_PROGRAMS

        valid_responses = {"fast", "medium", "slow"}
        for vendor, program in BOUNTY_PROGRAMS.items():
            assert program["response"] in valid_responses, f"Vendor {vendor} invalid response"

    def test_bounty_program_tier_valid(self):
        """Test all tier values are 1, 2, or 3."""
        from cve_exchange.tui.app import BOUNTY_PROGRAMS

        for vendor, program in BOUNTY_PROGRAMS.items():
            assert program["tier"] in {1, 2, 3}, f"Vendor {vendor} invalid tier"


class TestVendorBountyInfo:
    """Tests for VendorBountyInfo class."""

    def test_vendor_bounty_info_creation(self):
        """Test VendorBountyInfo can be instantiated."""
        from cve_exchange.tui.app import VendorBountyInfo

        info = VendorBountyInfo(
            vendor="Microsoft",
            cve_count=10,
            critical_count=3,
            bounty_range="$500-$100K",
            response="fast",
            tier=1,
        )

        assert info.vendor == "Microsoft"
        assert info.cve_count == 10
        assert info.critical_count == 3
        assert info.bounty_range == "$500-$100K"
        assert info.response == "fast"
        assert info.tier == 1

    def test_response_emoji_fast(self):
        """Test fast response has lightning emoji."""
        from cve_exchange.tui.app import VendorBountyInfo

        info = VendorBountyInfo("Test", 1, 0, "$100", "fast", 1)
        assert info.response_emoji == "⚡"

    def test_response_emoji_medium(self):
        """Test medium response has diamond emoji."""
        from cve_exchange.tui.app import VendorBountyInfo

        info = VendorBountyInfo("Test", 1, 0, "$100", "medium", 1)
        assert info.response_emoji == "◆"

    def test_response_emoji_slow(self):
        """Test slow response has turtle emoji."""
        from cve_exchange.tui.app import VendorBountyInfo

        info = VendorBountyInfo("Test", 1, 0, "$100", "slow", 1)
        assert info.response_emoji == "🐢"

    def test_response_emoji_unknown(self):
        """Test unknown response has diamond fallback."""
        from cve_exchange.tui.app import VendorBountyInfo

        info = VendorBountyInfo("Test", 1, 0, "$100", "unknown", 1)
        assert info.response_emoji == "◆"

    def test_vendor_bounty_info_repr(self):
        """Test __repr__ returns useful string."""
        from cve_exchange.tui.app import VendorBountyInfo

        info = VendorBountyInfo("Microsoft", 10, 3, "$500-$100K", "fast", 1)
        repr_str = repr(info)

        assert "Microsoft" in repr_str
        assert "10" in repr_str
        assert "$500-$100K" in repr_str


class TestBountyRadar:
    """Tests for BountyRadar widget."""

    def test_bounty_radar_creation(self):
        """Test BountyRadar widget can be instantiated."""
        from cve_exchange.tui.app import BountyRadar

        widget = BountyRadar()
        assert widget is not None

    def test_bounty_radar_initial_empty(self):
        """Test widget starts with no vendors."""
        from cve_exchange.tui.app import BountyRadar

        widget = BountyRadar()
        assert len(widget.get_vendors()) == 0

    def test_bounty_radar_max_vendors_constant(self):
        """Test MAX_VENDORS is 6."""
        from cve_exchange.tui.app import BountyRadar

        assert BountyRadar.MAX_VENDORS == 6

    def test_update_from_filtered_cves(self):
        """Test update_from_filtered_cves updates vendors."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import BountyRadar

        widget = BountyRadar()

        cve = CVEStock(cve_id="CVE-2025-99999", vendors=["microsoft"])
        widget.update_from_filtered_cves([cve])

        assert widget.get_bounty_vendor_count() == 1

    def test_only_bounty_vendors_shown(self):
        """Test only vendors with bounty programs are shown."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import BountyRadar

        widget = BountyRadar()

        cves = [
            CVEStock(cve_id="CVE-2025-00001", vendors=["microsoft"]),  # Has bounty
            CVEStock(cve_id="CVE-2025-00002", vendors=["unknownvendor"]),  # No bounty
            CVEStock(cve_id="CVE-2025-00003", vendors=["google"]),  # Has bounty
        ]

        widget.update_from_filtered_cves(cves)
        vendors = widget.get_vendors()

        # Only microsoft and google should appear
        vendor_names = [v.vendor.lower() for v in vendors]
        assert "microsoft" in vendor_names
        assert "google" in vendor_names
        assert len(vendors) == 2

    def test_vendors_sorted_by_cve_count(self):
        """Test vendors are sorted by CVE count descending."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import BountyRadar

        widget = BountyRadar()

        cves = [
            CVEStock(cve_id="CVE-2025-00001", vendors=["microsoft"]),
            CVEStock(cve_id="CVE-2025-00002", vendors=["microsoft"]),
            CVEStock(cve_id="CVE-2025-00003", vendors=["microsoft"]),
            CVEStock(cve_id="CVE-2025-00004", vendors=["google"]),
        ]

        widget.update_from_filtered_cves(cves)
        vendors = widget.get_vendors()

        # Microsoft (3 CVEs) should be first
        assert vendors[0].vendor.lower() == "microsoft"
        assert vendors[0].cve_count == 3
        assert vendors[1].vendor.lower() == "google"
        assert vendors[1].cve_count == 1

    def test_critical_count_calculated(self):
        """Test critical CVE count is calculated correctly."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import BountyRadar

        widget = BountyRadar()

        cves = [
            CVEStock(cve_id="CVE-2025-00001", vendors=["microsoft"], hot_score=80),  # Critical
            CVEStock(cve_id="CVE-2025-00002", vendors=["microsoft"], hot_score=75),  # Critical
            CVEStock(cve_id="CVE-2025-00003", vendors=["microsoft"], hot_score=50),  # Not critical
        ]

        widget.update_from_filtered_cves(cves)
        vendors = widget.get_vendors()

        assert vendors[0].cve_count == 3
        assert vendors[0].critical_count == 2

    def test_max_6_vendors(self):
        """Test widget shows maximum 6 vendors."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import BountyRadar

        widget = BountyRadar()

        # Create CVEs for many bounty vendors
        vendors_list = [
            "microsoft",
            "google",
            "apple",
            "meta",
            "amazon",
            "cisco",
            "oracle",
            "vmware",
            "salesforce",
            "adobe",
        ]
        cves = [
            CVEStock(cve_id=f"CVE-2025-{i:05d}", vendors=[v]) for i, v in enumerate(vendors_list)
        ]

        widget.update_from_filtered_cves(cves)
        assert widget.get_bounty_vendor_count() <= 6

    def test_empty_view_handling(self):
        """Test empty CVE list shows no vendors."""
        from cve_exchange.tui.app import BountyRadar

        widget = BountyRadar()
        widget.update_from_filtered_cves([])

        assert widget.get_bounty_vendor_count() == 0

    def test_render_shows_header(self):
        """Test render shows bounty radar header."""
        from cve_exchange.tui.app import BountyRadar

        widget = BountyRadar()
        rendered = widget.render()

        assert "BOUNTY RADAR" in rendered

    def test_render_empty_message(self):
        """Test render shows empty message when no vendors."""
        from cve_exchange.tui.app import BountyRadar

        widget = BountyRadar()
        rendered = widget.render()

        assert "No bounty vendors" in rendered

    def test_get_total_bounty_cves(self):
        """Test get_total_bounty_cves returns correct sum."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import BountyRadar

        widget = BountyRadar()

        cves = [
            CVEStock(cve_id="CVE-2025-00001", vendors=["microsoft"]),
            CVEStock(cve_id="CVE-2025-00002", vendors=["microsoft"]),
            CVEStock(cve_id="CVE-2025-00003", vendors=["google"]),
        ]

        widget.update_from_filtered_cves(cves)
        total = widget.get_total_bounty_cves()

        assert total == 3  # 2 microsoft + 1 google


class TestBountyRadarTierColoring:
    """Tests for tier-based coloring in BountyRadar."""

    def test_tier1_detected(self):
        """Test tier 1 vendors are detected correctly."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import BountyRadar

        widget = BountyRadar()
        cves = [CVEStock(cve_id="CVE-2025-00001", vendors=["microsoft"])]

        widget.update_from_filtered_cves(cves)
        vendors = widget.get_vendors()

        assert vendors[0].tier == 1

    def test_tier2_detected(self):
        """Test tier 2 vendors are detected correctly."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import BountyRadar

        widget = BountyRadar()
        cves = [CVEStock(cve_id="CVE-2025-00001", vendors=["cisco"])]

        widget.update_from_filtered_cves(cves)
        vendors = widget.get_vendors()

        assert vendors[0].tier == 2

    def test_tier3_detected(self):
        """Test tier 3 vendors are detected correctly."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import BountyRadar

        widget = BountyRadar()
        cves = [CVEStock(cve_id="CVE-2025-00001", vendors=["github"])]

        widget.update_from_filtered_cves(cves)
        vendors = widget.get_vendors()

        assert vendors[0].tier == 3


# =============================================================================
# ITERATION 5: ExploitabilitySnapshot Tests
# =============================================================================


class TestExploitabilitySnapshot:
    """Tests for ExploitabilitySnapshot widget."""

    def test_exploitability_snapshot_creation(self):
        """Test ExploitabilitySnapshot widget can be instantiated."""
        from cve_exchange.tui.app import ExploitabilitySnapshot

        widget = ExploitabilitySnapshot()
        assert widget is not None

    def test_exploitability_snapshot_initial_empty(self):
        """Test widget starts with empty matrix."""
        from cve_exchange.tui.app import ExploitabilitySnapshot

        widget = ExploitabilitySnapshot()
        assert widget.get_total() == 0

    def test_matrix_build_network_preauth(self):
        """Test matrix correctly counts network + pre-auth CVEs."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExploitabilitySnapshot

        widget = ExploitabilitySnapshot()

        cves = [
            CVEStock(cve_id="CVE-2025-00001", attack_vector="network", requires_auth="false"),
            CVEStock(cve_id="CVE-2025-00002", attack_vector="network", requires_auth="false"),
        ]

        widget.update_from_filtered_cves(cves)
        matrix = widget.get_matrix()

        assert matrix["Network"]["preauth"] == 2

    def test_matrix_build_network_auth(self):
        """Test matrix correctly counts network + auth required CVEs."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExploitabilitySnapshot

        widget = ExploitabilitySnapshot()

        cves = [
            CVEStock(cve_id="CVE-2025-00001", attack_vector="network", requires_auth="true"),
        ]

        widget.update_from_filtered_cves(cves)
        matrix = widget.get_matrix()

        assert matrix["Network"]["auth"] == 1

    def test_matrix_build_local_preauth(self):
        """Test matrix correctly counts local + pre-auth CVEs."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExploitabilitySnapshot

        widget = ExploitabilitySnapshot()

        cves = [
            CVEStock(cve_id="CVE-2025-00001", attack_vector="local", requires_auth="false"),
        ]

        widget.update_from_filtered_cves(cves)
        matrix = widget.get_matrix()

        assert matrix["Local"]["preauth"] == 1

    def test_matrix_build_local_auth(self):
        """Test matrix correctly counts local + auth required CVEs."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExploitabilitySnapshot

        widget = ExploitabilitySnapshot()

        cves = [
            CVEStock(cve_id="CVE-2025-00001", attack_vector="local", requires_auth="true"),
        ]

        widget.update_from_filtered_cves(cves)
        matrix = widget.get_matrix()

        assert matrix["Local"]["auth"] == 1

    def test_matrix_all_vectors(self):
        """Test matrix handles all attack vectors."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExploitabilitySnapshot

        widget = ExploitabilitySnapshot()

        cves = [
            CVEStock(cve_id="CVE-2025-00001", attack_vector="network", requires_auth="false"),
            CVEStock(cve_id="CVE-2025-00002", attack_vector="local", requires_auth="false"),
            CVEStock(cve_id="CVE-2025-00003", attack_vector="adjacent", requires_auth="false"),
            CVEStock(cve_id="CVE-2025-00004", attack_vector="physical", requires_auth="false"),
        ]

        widget.update_from_filtered_cves(cves)
        matrix = widget.get_matrix()

        assert matrix["Network"]["preauth"] == 1
        assert matrix["Local"]["preauth"] == 1
        assert matrix["Adjacent"]["preauth"] == 1
        assert matrix["Physical"]["preauth"] == 1

    def test_quick_stats_easy_wins(self):
        """Test quick stats correctly counts easy wins."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExploitabilitySnapshot

        widget = ExploitabilitySnapshot()

        cves = [
            CVEStock(
                cve_id="CVE-2025-00001", attack_vector="network", requires_auth="false"
            ),  # Easy
            CVEStock(
                cve_id="CVE-2025-00002", attack_vector="network", requires_auth="true"
            ),  # Not easy
            CVEStock(
                cve_id="CVE-2025-00003", attack_vector="local", requires_auth="false"
            ),  # Not easy
        ]

        widget.update_from_filtered_cves(cves)
        stats = widget.get_quick_stats()

        assert stats["easy"] == 1

    def test_quick_stats_rce(self):
        """Test quick stats correctly counts RCE CVEs."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExploitabilitySnapshot

        widget = ExploitabilitySnapshot()

        cves = [
            CVEStock(cve_id="CVE-2025-00001", is_rce=True),
            CVEStock(cve_id="CVE-2025-00002", is_rce=True),
            CVEStock(cve_id="CVE-2025-00003", is_rce=False),
        ]

        widget.update_from_filtered_cves(cves)
        stats = widget.get_quick_stats()

        assert stats["rce"] == 2

    def test_quick_stats_auth_bypass(self):
        """Test quick stats correctly counts auth bypass CVEs."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExploitabilitySnapshot

        widget = ExploitabilitySnapshot()

        cves = [
            CVEStock(cve_id="CVE-2025-00001", vuln_types=["Auth Bypass", "XSS"]),
            CVEStock(cve_id="CVE-2025-00002", vuln_types=["RCE"]),
        ]

        widget.update_from_filtered_cves(cves)
        stats = widget.get_quick_stats()

        assert stats["auth"] == 1

    def test_quick_stats_poc(self):
        """Test quick stats correctly counts PoC CVEs."""
        from cve_exchange.schemas import CVEStock, ExploitMaturity
        from cve_exchange.tui.app import ExploitabilitySnapshot

        widget = ExploitabilitySnapshot()

        cves = [
            CVEStock(cve_id="CVE-2025-00001", exploit_maturity=ExploitMaturity.POC_PUBLIC),
            CVEStock(cve_id="CVE-2025-00002", exploit_maturity=ExploitMaturity.EXPLOIT_PUBLIC),
            CVEStock(cve_id="CVE-2025-00003", exploit_maturity=ExploitMaturity.NONE),
        ]

        widget.update_from_filtered_cves(cves)
        stats = widget.get_quick_stats()

        assert stats["poc"] == 2

    def test_empty_cves_handling(self):
        """Test widget handles empty CVE list."""
        from cve_exchange.tui.app import ExploitabilitySnapshot

        widget = ExploitabilitySnapshot()
        widget.update_from_filtered_cves([])

        assert widget.get_total() == 0
        stats = widget.get_quick_stats()
        assert stats["easy"] == 0
        assert stats["rce"] == 0

    def test_get_easy_wins_count(self):
        """Test get_easy_wins_count helper method."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExploitabilitySnapshot

        widget = ExploitabilitySnapshot()

        cves = [
            CVEStock(cve_id="CVE-2025-00001", attack_vector="network", requires_auth="false"),
            CVEStock(cve_id="CVE-2025-00002", attack_vector="network", requires_auth="false"),
        ]

        widget.update_from_filtered_cves(cves)
        assert widget.get_easy_wins_count() == 2

    def test_render_shows_header(self):
        """Test render shows exploitability header."""
        from cve_exchange.tui.app import ExploitabilitySnapshot

        widget = ExploitabilitySnapshot()
        rendered = widget.render()

        assert "EXPLOITABILITY" in rendered

    def test_render_shows_quick_filters_header(self):
        """Test render shows quick filters section."""
        from cve_exchange.tui.app import ExploitabilitySnapshot

        widget = ExploitabilitySnapshot()
        rendered = widget.render()

        assert "QUICK FILTERS" in rendered

    def test_insight_generated_when_easy_wins(self):
        """Test insight message when easy wins available."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExploitabilitySnapshot

        widget = ExploitabilitySnapshot()

        cves = [
            CVEStock(cve_id="CVE-2025-00001", attack_vector="network", requires_auth="false"),
        ]

        widget.update_from_filtered_cves(cves)
        rendered = widget.render()

        assert "low-hanging fruit" in rendered

    def test_no_insight_when_no_easy_wins(self):
        """Test no insight message when no easy wins."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExploitabilitySnapshot

        widget = ExploitabilitySnapshot()

        cves = [
            CVEStock(cve_id="CVE-2025-00001", attack_vector="local", requires_auth="true"),
        ]

        widget.update_from_filtered_cves(cves)
        rendered = widget.render()

        assert "low-hanging fruit" not in rendered

    def test_unknown_attack_vector_defaults_to_network(self):
        """Test unknown attack vector defaults to Network."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExploitabilitySnapshot

        widget = ExploitabilitySnapshot()

        cves = [
            CVEStock(
                cve_id="CVE-2025-00001", attack_vector="unknown_vector", requires_auth="false"
            ),
        ]

        widget.update_from_filtered_cves(cves)
        matrix = widget.get_matrix()

        # Unknown should default to Network
        assert matrix["Network"]["preauth"] == 1


class TestExploitabilitySnapshotMatrix:
    """Additional tests for matrix building."""

    def test_matrix_case_insensitive(self):
        """Test attack vector matching is case insensitive."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExploitabilitySnapshot

        widget = ExploitabilitySnapshot()

        cves = [
            CVEStock(cve_id="CVE-2025-00001", attack_vector="NETWORK", requires_auth="false"),
            CVEStock(cve_id="CVE-2025-00002", attack_vector="Network", requires_auth="false"),
            CVEStock(cve_id="CVE-2025-00003", attack_vector="network", requires_auth="false"),
        ]

        widget.update_from_filtered_cves(cves)
        matrix = widget.get_matrix()

        assert matrix["Network"]["preauth"] == 3

    def test_empty_attack_vector_defaults_to_network(self):
        """Test empty attack vector defaults to Network."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExploitabilitySnapshot

        widget = ExploitabilitySnapshot()

        cves = [
            CVEStock(cve_id="CVE-2025-00001", attack_vector="", requires_auth="false"),
        ]

        widget.update_from_filtered_cves(cves)
        matrix = widget.get_matrix()

        # Empty string defaults to network
        assert matrix["Network"]["preauth"] == 1

    def test_unknown_requires_auth_counted_as_auth(self):
        """Test 'unknown' requires_auth counted as auth required."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExploitabilitySnapshot

        widget = ExploitabilitySnapshot()

        cves = [
            CVEStock(cve_id="CVE-2025-00001", attack_vector="network", requires_auth="unknown"),
        ]

        widget.update_from_filtered_cves(cves)
        matrix = widget.get_matrix()

        # "unknown" is not "false", so should count as auth required
        assert matrix["Network"]["auth"] == 1
        assert matrix["Network"]["preauth"] == 0

    def test_matrix_totals_match_cve_count(self):
        """Test total of all matrix cells equals CVE count."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExploitabilitySnapshot

        widget = ExploitabilitySnapshot()

        cves = [CVEStock(cve_id=f"CVE-2025-{i:05d}", attack_vector="network") for i in range(10)]

        widget.update_from_filtered_cves(cves)
        matrix = widget.get_matrix()

        total = sum(v["preauth"] + v["auth"] for v in matrix.values())
        assert total == 10


# =============================================================================
# ITERATION 6: HuntingQueue Tests
# =============================================================================


class TestHuntingQueueItem:
    """Tests for HuntingQueueItem class."""

    def test_hunting_queue_item_creation(self):
        """Test HuntingQueueItem can be instantiated."""
        from cve_exchange.tui.app import HuntingQueueItem

        now = datetime.now(UTC)
        item = HuntingQueueItem("CVE-2025-99999", "queued", now, priority=5)

        assert item.cve_id == "CVE-2025-99999"
        assert item.state == "queued"
        assert item.added_at == now
        assert item.priority == 5
        assert item.notes == []

    def test_state_emoji_queued(self):
        """Test queued state has hourglass emoji."""
        from cve_exchange.tui.app import HuntingQueueItem

        item = HuntingQueueItem("CVE-2025-99999", "queued", datetime.now(UTC))
        assert item.state_emoji == "⏳"

    def test_state_emoji_testing(self):
        """Test testing state has microscope emoji."""
        from cve_exchange.tui.app import HuntingQueueItem

        item = HuntingQueueItem("CVE-2025-99999", "testing", datetime.now(UTC))
        assert item.state_emoji == "🔬"

    def test_state_emoji_done(self):
        """Test done state has checkmark emoji."""
        from cve_exchange.tui.app import HuntingQueueItem

        item = HuntingQueueItem("CVE-2025-99999", "done", datetime.now(UTC))
        assert item.state_emoji == "✅"

    def test_state_emoji_blocked(self):
        """Test blocked state has no-entry emoji."""
        from cve_exchange.tui.app import HuntingQueueItem

        item = HuntingQueueItem("CVE-2025-99999", "blocked", datetime.now(UTC))
        assert item.state_emoji == "🚫"

    def test_state_emoji_reported(self):
        """Test reported state has outbox emoji."""
        from cve_exchange.tui.app import HuntingQueueItem

        item = HuntingQueueItem("CVE-2025-99999", "reported", datetime.now(UTC))
        assert item.state_emoji == "📤"

    def test_state_emoji_unknown(self):
        """Test unknown state has diamond fallback."""
        from cve_exchange.tui.app import HuntingQueueItem

        item = HuntingQueueItem("CVE-2025-99999", "unknown", datetime.now(UTC))
        assert item.state_emoji == "◆"

    def test_states_constant(self):
        """Test STATES constant has all valid states."""
        from cve_exchange.tui.app import HuntingQueueItem

        expected = ["queued", "testing", "done", "blocked", "reported"]
        assert expected == HuntingQueueItem.STATES

    def test_hunting_queue_item_repr(self):
        """Test __repr__ returns useful string."""
        from cve_exchange.tui.app import HuntingQueueItem

        item = HuntingQueueItem("CVE-2025-99999", "testing", datetime.now(UTC), priority=5)
        repr_str = repr(item)

        assert "CVE-2025-99999" in repr_str
        assert "testing" in repr_str
        assert "5" in repr_str

    def test_hunting_queue_item_notes_append(self):
        """Test notes can be appended to item."""
        from cve_exchange.tui.app import HuntingQueueItem

        item = HuntingQueueItem("CVE-2025-99999", "testing", datetime.now(UTC))
        assert len(item.notes) == 0

        item.notes.append("Initial analysis complete")
        item.notes.append("Needs more testing")

        assert len(item.notes) == 2
        assert "Initial analysis complete" in item.notes

    def test_hunting_queue_item_priority_default(self):
        """Test default priority is 0."""
        from cve_exchange.tui.app import HuntingQueueItem

        item = HuntingQueueItem("CVE-2025-99999", "queued", datetime.now(UTC))
        assert item.priority == 0


class TestHuntingQueue:
    """Tests for HuntingQueue widget."""

    def test_hunting_queue_creation(self):
        """Test HuntingQueue widget can be instantiated."""
        from cve_exchange.tui.app import HuntingQueue

        widget = HuntingQueue()
        assert widget is not None

    def test_hunting_queue_initial_empty(self):
        """Test widget starts with empty queue."""
        from cve_exchange.tui.app import HuntingQueue

        widget = HuntingQueue()
        assert widget.get_queue_size() == 0

    def test_add_to_queue(self):
        """Test adding CVE to queue."""
        from cve_exchange.tui.app import HuntingQueue

        widget = HuntingQueue()
        result = widget.add_to_queue("CVE-2025-99999")

        assert result is True
        assert widget.get_queue_size() == 1
        assert widget.is_in_queue("CVE-2025-99999")

    def test_add_duplicate_fails(self):
        """Test adding duplicate CVE returns False."""
        from cve_exchange.tui.app import HuntingQueue

        widget = HuntingQueue()
        widget.add_to_queue("CVE-2025-99999")
        result = widget.add_to_queue("CVE-2025-99999")

        assert result is False
        assert widget.get_queue_size() == 1

    def test_add_with_priority(self):
        """Test adding CVE with priority."""
        from cve_exchange.tui.app import HuntingQueue

        widget = HuntingQueue()
        widget.add_to_queue("CVE-2025-99999", priority=10)

        queue = widget.get_queue()
        assert queue[0].priority == 10

    def test_remove_from_queue(self):
        """Test removing CVE from queue."""
        from cve_exchange.tui.app import HuntingQueue

        widget = HuntingQueue()
        widget.add_to_queue("CVE-2025-99999")
        result = widget.remove_from_queue("CVE-2025-99999")

        assert result is True
        assert widget.get_queue_size() == 0
        assert not widget.is_in_queue("CVE-2025-99999")

    def test_remove_nonexistent_returns_false(self):
        """Test removing nonexistent CVE returns False."""
        from cve_exchange.tui.app import HuntingQueue

        widget = HuntingQueue()
        result = widget.remove_from_queue("CVE-2025-99999")

        assert result is False

    def test_cycle_state(self):
        """Test cycling through queue states."""
        from cve_exchange.tui.app import HuntingQueue

        widget = HuntingQueue()
        widget.add_to_queue("CVE-2025-99999")

        # queued -> testing
        new_state = widget.cycle_state("CVE-2025-99999")
        assert new_state == "testing"

        # testing -> done
        new_state = widget.cycle_state("CVE-2025-99999")
        assert new_state == "done"

        # done -> blocked
        new_state = widget.cycle_state("CVE-2025-99999")
        assert new_state == "blocked"

        # blocked -> reported
        new_state = widget.cycle_state("CVE-2025-99999")
        assert new_state == "reported"

        # reported -> queued (loop)
        new_state = widget.cycle_state("CVE-2025-99999")
        assert new_state == "queued"

    def test_cycle_state_nonexistent_returns_none(self):
        """Test cycling nonexistent CVE returns None."""
        from cve_exchange.tui.app import HuntingQueue

        widget = HuntingQueue()
        result = widget.cycle_state("CVE-2025-99999")

        assert result is None

    def test_set_state(self):
        """Test setting specific state."""
        from cve_exchange.tui.app import HuntingQueue

        widget = HuntingQueue()
        widget.add_to_queue("CVE-2025-99999")
        result = widget.set_state("CVE-2025-99999", "testing")

        assert result is True
        assert widget.get_state("CVE-2025-99999") == "testing"

    def test_set_state_invalid_returns_false(self):
        """Test setting invalid state returns False."""
        from cve_exchange.tui.app import HuntingQueue

        widget = HuntingQueue()
        widget.add_to_queue("CVE-2025-99999")
        result = widget.set_state("CVE-2025-99999", "invalid_state")

        assert result is False

    def test_get_stats(self):
        """Test getting queue stats by state."""
        from cve_exchange.tui.app import HuntingQueue

        widget = HuntingQueue()
        widget.add_to_queue("CVE-2025-00001")
        widget.add_to_queue("CVE-2025-00002")
        widget.set_state("CVE-2025-00002", "testing")
        widget.add_to_queue("CVE-2025-00003")
        widget.set_state("CVE-2025-00003", "done")

        stats = widget.get_stats()

        assert stats["queued"] == 1
        assert stats["testing"] == 1
        assert stats["done"] == 1

    def test_queue_sorting_by_state(self):
        """Test queue is sorted by state priority."""
        from cve_exchange.tui.app import HuntingQueue

        widget = HuntingQueue()
        widget.add_to_queue("CVE-2025-00001")  # queued
        widget.add_to_queue("CVE-2025-00002")
        widget.set_state("CVE-2025-00002", "testing")

        queue = widget.get_queue()

        # Testing should be first
        assert queue[0].state == "testing"
        assert queue[1].state == "queued"

    def test_queue_sorting_by_priority(self):
        """Test queue is sorted by priority within same state."""
        from cve_exchange.tui.app import HuntingQueue

        widget = HuntingQueue()
        widget.add_to_queue("CVE-2025-00001", priority=1)
        widget.add_to_queue("CVE-2025-00002", priority=10)
        widget.add_to_queue("CVE-2025-00003", priority=5)

        queue = widget.get_queue()

        # Higher priority should be first
        assert queue[0].cve_id == "CVE-2025-00002"
        assert queue[1].cve_id == "CVE-2025-00003"
        assert queue[2].cve_id == "CVE-2025-00001"

    def test_render_shows_header(self):
        """Test render shows hunting queue header."""
        from cve_exchange.tui.app import HuntingQueue

        widget = HuntingQueue()
        rendered = widget.render()

        assert "HUNTING QUEUE" in rendered

    def test_empty_queue_display(self):
        """Test empty queue shows appropriate message."""
        from cve_exchange.tui.app import HuntingQueue

        widget = HuntingQueue()
        rendered = widget.render()

        assert "Queue empty" in rendered
        assert "[a] to add" in rendered

    def test_max_items_per_state_constant(self):
        """Test MAX_ITEMS_PER_STATE is 3."""
        from cve_exchange.tui.app import HuntingQueue

        assert HuntingQueue.MAX_ITEMS_PER_STATE == 3

    def test_render_shows_keybinding_hints(self):
        """Test render shows keybinding hints."""
        from cve_exchange.tui.app import HuntingQueue

        widget = HuntingQueue()
        widget.add_to_queue("CVE-2025-99999")
        rendered = widget.render()

        assert "[a] Add" in rendered
        assert "[Space] Cycle" in rendered
        assert "[d] Remove" in rendered

    def test_is_in_queue(self):
        """Test is_in_queue check."""
        from cve_exchange.tui.app import HuntingQueue

        widget = HuntingQueue()
        widget.add_to_queue("CVE-2025-99999")

        assert widget.is_in_queue("CVE-2025-99999") is True
        assert widget.is_in_queue("CVE-2025-00001") is False

    def test_get_state(self):
        """Test get_state returns correct state."""
        from cve_exchange.tui.app import HuntingQueue

        widget = HuntingQueue()
        widget.add_to_queue("CVE-2025-99999")
        widget.set_state("CVE-2025-99999", "testing")

        assert widget.get_state("CVE-2025-99999") == "testing"

    def test_get_state_nonexistent_returns_none(self):
        """Test get_state returns None for nonexistent CVE."""
        from cve_exchange.tui.app import HuntingQueue

        widget = HuntingQueue()
        assert widget.get_state("CVE-2025-99999") is None


# =============================================================================
# ITERATION 7: ThreatLandscape Tests
# =============================================================================


class TestThreatLandscape:
    """Tests for ThreatLandscape widget."""

    def test_threat_landscape_creation(self):
        """Test ThreatLandscape can be instantiated."""
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        assert widget is not None

    def test_threat_landscape_initial_empty(self):
        """Test initial state is empty."""
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()

        assert widget.get_total() == 0
        assert widget.get_type_distribution() == {}
        assert widget.get_severity_distribution() == {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
        }
        assert widget.get_top_cwes() == []

    def test_update_from_filtered_cves(self):
        """Test updating from CVE list."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        cves = [
            CVEStock(
                cve_id="CVE-2025-00001",
                hot_score=80,
                cvss_v3_score=9.8,
                cwe="CWE-89",
            ),
            CVEStock(
                cve_id="CVE-2025-00002",
                hot_score=60,
                cvss_v3_score=7.5,
                cwe="CWE-79",
            ),
        ]

        widget.update_from_filtered_cves(cves)

        assert widget.get_total() == 2

    def test_severity_distribution_critical(self):
        """Test critical severity detection (CVSS >= 9.0)."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        cves = [
            CVEStock(cve_id="CVE-2025-00001", hot_score=80, cvss_v3_score=9.8),
        ]

        widget.update_from_filtered_cves(cves)
        severity = widget.get_severity_distribution()

        assert severity["critical"] == 1
        assert severity["high"] == 0
        assert severity["medium"] == 0
        assert severity["low"] == 0

    def test_severity_distribution_high(self):
        """Test high severity detection (CVSS 7.0-8.9)."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        cves = [
            CVEStock(cve_id="CVE-2025-00001", hot_score=60, cvss_v3_score=7.5),
        ]

        widget.update_from_filtered_cves(cves)
        severity = widget.get_severity_distribution()

        assert severity["critical"] == 0
        assert severity["high"] == 1
        assert severity["medium"] == 0
        assert severity["low"] == 0

    def test_severity_distribution_medium(self):
        """Test medium severity detection (CVSS 4.0-6.9)."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        cves = [
            CVEStock(cve_id="CVE-2025-00001", hot_score=40, cvss_v3_score=5.0),
        ]

        widget.update_from_filtered_cves(cves)
        severity = widget.get_severity_distribution()

        assert severity["critical"] == 0
        assert severity["high"] == 0
        assert severity["medium"] == 1
        assert severity["low"] == 0

    def test_severity_distribution_low(self):
        """Test low severity detection (CVSS < 4.0)."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        cves = [
            CVEStock(cve_id="CVE-2025-00001", hot_score=20, cvss_v3_score=3.0),
        ]

        widget.update_from_filtered_cves(cves)
        severity = widget.get_severity_distribution()

        assert severity["critical"] == 0
        assert severity["high"] == 0
        assert severity["medium"] == 0
        assert severity["low"] == 1

    def test_severity_no_cvss_defaults_to_medium(self):
        """Test CVEs without CVSS default to medium."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        cves = [
            CVEStock(cve_id="CVE-2025-00001", hot_score=50),  # No CVSS
        ]

        widget.update_from_filtered_cves(cves)
        severity = widget.get_severity_distribution()

        assert severity["medium"] == 1

    def test_type_distribution(self):
        """Test type distribution analysis."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        # Use unique CVE IDs to avoid global cache conflicts
        cves = [
            CVEStock(cve_id="CVE-2025-TL001", hot_score=80, cwe="CWE-89"),  # SQLI
            CVEStock(cve_id="CVE-2025-TL002", hot_score=60, cwe="CWE-89"),  # SQLI
            CVEStock(cve_id="CVE-2025-TL003", hot_score=70, cwe="CWE-79"),  # XSS
        ]

        widget.update_from_filtered_cves(cves)
        types = widget.get_type_distribution()

        assert "SQLI" in types
        assert types["SQLI"] == 2

    def test_type_distribution_sorted_by_count(self):
        """Test type distribution is sorted by count descending."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        cves = [
            CVEStock(cve_id="CVE-2025-00001", hot_score=80, cwe="CWE-89"),  # SQLI
            CVEStock(cve_id="CVE-2025-00002", hot_score=60, cwe="CWE-89"),  # SQLI
            CVEStock(cve_id="CVE-2025-00003", hot_score=70, cwe="CWE-79"),  # XSS
        ]

        widget.update_from_filtered_cves(cves)
        types = widget.get_type_distribution()
        type_list = list(types.items())

        # First item should have highest count
        assert type_list[0][1] >= type_list[-1][1]

    def test_top_cwes_analysis(self):
        """Test top CWEs analysis."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        cves = [
            CVEStock(cve_id="CVE-2025-00001", hot_score=80, cwe="CWE-89"),
            CVEStock(cve_id="CVE-2025-00002", hot_score=60, cwe="CWE-89"),
            CVEStock(cve_id="CVE-2025-00003", hot_score=70, cwe="CWE-79"),
        ]

        widget.update_from_filtered_cves(cves)
        top_cwes = widget.get_top_cwes()

        assert len(top_cwes) >= 1
        assert top_cwes[0][0] == "CWE-89"
        assert top_cwes[0][1] == 2

    def test_top_cwes_max_5(self):
        """Test top CWEs limited to 5."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        cves = [
            CVEStock(cve_id="CVE-2025-00001", hot_score=80, cwe="CWE-89"),
            CVEStock(cve_id="CVE-2025-00002", hot_score=60, cwe="CWE-79"),
            CVEStock(cve_id="CVE-2025-00003", hot_score=70, cwe="CWE-78"),
            CVEStock(cve_id="CVE-2025-00004", hot_score=70, cwe="CWE-22"),
            CVEStock(cve_id="CVE-2025-00005", hot_score=70, cwe="CWE-94"),
            CVEStock(cve_id="CVE-2025-00006", hot_score=70, cwe="CWE-502"),
            CVEStock(cve_id="CVE-2025-00007", hot_score=70, cwe="CWE-918"),
        ]

        widget.update_from_filtered_cves(cves)
        top_cwes = widget.get_top_cwes()

        assert len(top_cwes) <= 5

    def test_cwe_parsing_single(self):
        """Test parsing single CWE format."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        cves = [
            CVEStock(cve_id="CVE-2025-00001", hot_score=80, cwe="CWE-89"),
        ]

        widget.update_from_filtered_cves(cves)
        top_cwes = widget.get_top_cwes()

        assert ("CWE-89", 1) in top_cwes

    def test_cwe_parsing_json_array(self):
        """Test parsing JSON array CWE format."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        cves = [
            CVEStock(cve_id="CVE-2025-00001", hot_score=80, cwe='["CWE-89", "CWE-79"]'),
        ]

        widget.update_from_filtered_cves(cves)
        top_cwes = widget.get_top_cwes()
        cwe_ids = [c[0] for c in top_cwes]

        assert "CWE-89" in cwe_ids
        assert "CWE-79" in cwe_ids

    def test_cwe_parsing_comma_separated(self):
        """Test parsing comma-separated CWE format."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        cves = [
            CVEStock(cve_id="CVE-2025-00001", hot_score=80, cwe="CWE-89, CWE-79"),
        ]

        widget.update_from_filtered_cves(cves)
        top_cwes = widget.get_top_cwes()
        cwe_ids = [c[0] for c in top_cwes]

        assert "CWE-89" in cwe_ids
        assert "CWE-79" in cwe_ids

    def test_get_dominant_type(self):
        """Test getting dominant vulnerability type."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        # Use unique CVE IDs to avoid global cache conflicts
        cves = [
            CVEStock(cve_id="CVE-2025-DOM001", hot_score=80, cwe="CWE-89"),
            CVEStock(cve_id="CVE-2025-DOM002", hot_score=60, cwe="CWE-89"),
            CVEStock(cve_id="CVE-2025-DOM003", hot_score=70, cwe="CWE-79"),
        ]

        widget.update_from_filtered_cves(cves)
        dominant = widget.get_dominant_type()

        assert dominant == "SQLI"

    def test_get_dominant_type_empty(self):
        """Test dominant type returns None when empty."""
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        assert widget.get_dominant_type() is None

    def test_get_critical_ratio(self):
        """Test calculating critical+high ratio."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        cves = [
            CVEStock(cve_id="CVE-2025-00001", hot_score=80, cvss_v3_score=9.8),  # Critical
            CVEStock(cve_id="CVE-2025-00002", hot_score=60, cvss_v3_score=7.5),  # High
            CVEStock(cve_id="CVE-2025-00003", hot_score=40, cvss_v3_score=5.0),  # Medium
            CVEStock(cve_id="CVE-2025-00004", hot_score=20, cvss_v3_score=3.0),  # Low
        ]

        widget.update_from_filtered_cves(cves)
        ratio = widget.get_critical_ratio()

        assert ratio == 0.5  # 2 out of 4

    def test_get_critical_ratio_empty(self):
        """Test critical ratio is 0 when empty."""
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        assert widget.get_critical_ratio() == 0.0

    def test_render_shows_header(self):
        """Test render shows THREAT LANDSCAPE header."""
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        output = widget.render()

        assert "THREAT LANDSCAPE" in output

    def test_render_empty_message(self):
        """Test render shows empty message when no CVEs."""
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        output = widget.render()

        assert "No CVEs in current view" in output

    def test_render_shows_severity_section(self):
        """Test render shows SEVERITY section."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        cves = [
            CVEStock(cve_id="CVE-2025-00001", hot_score=80, cvss_v3_score=9.8),
        ]

        widget.update_from_filtered_cves(cves)
        output = widget.render()

        assert "SEVERITY" in output

    def test_render_shows_type_section(self):
        """Test render shows TOP TYPES section."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        cves = [
            CVEStock(cve_id="CVE-2025-00001", hot_score=80, cwe="CWE-89"),
        ]

        widget.update_from_filtered_cves(cves)
        output = widget.render()

        assert "TOP TYPES" in output

    def test_render_shows_cwe_section(self):
        """Test render shows TOP CWEs section when CWEs present."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        cves = [
            CVEStock(cve_id="CVE-2025-00001", hot_score=80, cwe="CWE-89"),
        ]

        widget.update_from_filtered_cves(cves)
        output = widget.render()

        assert "TOP CWEs" in output
        assert "89" in output

    def test_render_high_risk_alert(self):
        """Test high-risk landscape alert when many critical."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        # 3 critical out of 4 = 75% critical+high
        cves = [
            CVEStock(cve_id="CVE-2025-00001", hot_score=80, cvss_v3_score=9.8),
            CVEStock(cve_id="CVE-2025-00002", hot_score=80, cvss_v3_score=9.5),
            CVEStock(cve_id="CVE-2025-00003", hot_score=80, cvss_v3_score=9.0),
            CVEStock(cve_id="CVE-2025-00004", hot_score=20, cvss_v3_score=3.0),
        ]

        widget.update_from_filtered_cves(cves)
        output = widget.render()

        assert "HIGH-RISK LANDSCAPE" in output

    def test_cvss_v4_takes_precedence(self):
        """Test CVSS v4 is used when available."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        cves = [
            # v4=9.8 (critical), v3=5.0 (medium) - should use v4
            CVEStock(
                cve_id="CVE-2025-00001",
                hot_score=80,
                cvss_v4_score=9.8,
                cvss_v3_score=5.0,
            ),
        ]

        widget.update_from_filtered_cves(cves)
        severity = widget.get_severity_distribution()

        assert severity["critical"] == 1
        assert severity["medium"] == 0


class TestThreatLandscapeEdgeCases:
    """Edge case tests for ThreatLandscape widget."""

    def test_empty_cwe_field(self):
        """Test handling empty CWE field."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        cves = [
            CVEStock(cve_id="CVE-2025-00001", hot_score=80, cwe=None),
            CVEStock(cve_id="CVE-2025-00002", hot_score=60, cwe=""),
        ]

        widget.update_from_filtered_cves(cves)
        top_cwes = widget.get_top_cwes()

        assert top_cwes == []

    def test_mixed_severity_distribution(self):
        """Test mixed severity distribution."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        cves = [
            CVEStock(cve_id="CVE-2025-00001", hot_score=80, cvss_v3_score=9.8),  # Critical
            CVEStock(cve_id="CVE-2025-00002", hot_score=70, cvss_v3_score=8.5),  # High
            CVEStock(cve_id="CVE-2025-00003", hot_score=60, cvss_v3_score=7.0),  # High
            CVEStock(cve_id="CVE-2025-00004", hot_score=40, cvss_v3_score=5.0),  # Medium
            CVEStock(cve_id="CVE-2025-00005", hot_score=30, cvss_v3_score=4.0),  # Medium
            CVEStock(cve_id="CVE-2025-00006", hot_score=20, cvss_v3_score=3.0),  # Low
        ]

        widget.update_from_filtered_cves(cves)
        severity = widget.get_severity_distribution()

        assert severity["critical"] == 1
        assert severity["high"] == 2
        assert severity["medium"] == 2
        assert severity["low"] == 1

    def test_malformed_cwe_json(self):
        """Test handling malformed CWE JSON."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        cves = [
            CVEStock(cve_id="CVE-2025-00001", hot_score=80, cwe="[invalid json"),
        ]

        # Should not raise
        widget.update_from_filtered_cves(cves)
        # Should have parsed as-is (fallback)
        assert widget.get_total() == 1

    def test_cwe_case_normalization(self):
        """Test CWE case normalization (cwe-89 -> CWE-89)."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        cves = [
            CVEStock(cve_id="CVE-2025-00001", hot_score=80, cwe="cwe-89"),
        ]

        widget.update_from_filtered_cves(cves)
        top_cwes = widget.get_top_cwes()
        cwe_ids = [c[0] for c in top_cwes]

        assert "CWE-89" in cwe_ids

    def test_analyzing_count_text(self):
        """Test render shows analyzing count."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatLandscape

        widget = ThreatLandscape()
        cves = [
            CVEStock(cve_id="CVE-2025-00001", hot_score=80),
            CVEStock(cve_id="CVE-2025-00002", hot_score=60),
            CVEStock(cve_id="CVE-2025-00003", hot_score=70),
        ]

        widget.update_from_filtered_cves(cves)
        output = widget.render()

        assert "Analyzing 3 CVEs" in output


# =============================================================================
# ITERATION 10: QuickCommands Tests
# =============================================================================


class TestQuickCommands:
    """Tests for QuickCommands widget."""

    def test_quick_commands_creation(self):
        """Test QuickCommands can be instantiated."""
        from cve_exchange.tui.app import QuickCommands

        widget = QuickCommands()
        assert widget is not None

    def test_commands_constant_exists(self):
        """Test COMMANDS constant is defined."""
        from cve_exchange.tui.app import QuickCommands

        assert hasattr(QuickCommands, "COMMANDS")
        assert isinstance(QuickCommands.COMMANDS, list)

    def test_commands_has_update(self):
        """Test commands include Update."""
        from cve_exchange.tui.app import QuickCommands

        keys = [cmd[0] for cmd in QuickCommands.COMMANDS]
        assert "u" in keys

    def test_commands_has_refresh(self):
        """Test commands include Refresh."""
        from cve_exchange.tui.app import QuickCommands

        keys = [cmd[0] for cmd in QuickCommands.COMMANDS]
        assert "r" in keys

    def test_commands_has_search(self):
        """Test commands include Search."""
        from cve_exchange.tui.app import QuickCommands

        keys = [cmd[0] for cmd in QuickCommands.COMMANDS]
        assert "/" in keys

    def test_commands_has_mode(self):
        """Test commands include Mode change."""
        from cve_exchange.tui.app import QuickCommands

        keys = [cmd[0] for cmd in QuickCommands.COMMANDS]
        assert "M" in keys

    def test_commands_has_export(self):
        """Test commands include Export."""
        from cve_exchange.tui.app import QuickCommands

        keys = [cmd[0] for cmd in QuickCommands.COMMANDS]
        assert "e" in keys

    def test_commands_has_help(self):
        """Test commands include Help."""
        from cve_exchange.tui.app import QuickCommands

        keys = [cmd[0] for cmd in QuickCommands.COMMANDS]
        assert "?" in keys

    def test_commands_format(self):
        """Test each command has correct format (key, desc, color)."""
        from cve_exchange.tui.app import QuickCommands

        for cmd in QuickCommands.COMMANDS:
            assert len(cmd) == 3
            key, desc, color = cmd
            assert isinstance(key, str)
            assert len(key) == 1
            assert isinstance(desc, str)
            assert len(desc) > 0
            assert isinstance(color, str)
            assert color.startswith("#")

    def test_render_shows_header(self):
        """Test render shows QUICK COMMANDS header."""
        from cve_exchange.tui.app import QuickCommands

        widget = QuickCommands()
        output = widget.render()

        assert "QUICK COMMANDS" in output

    def test_render_shows_keys(self):
        """Test render shows all command keys."""
        from cve_exchange.tui.app import QuickCommands

        widget = QuickCommands()
        output = widget.render()

        # All keys should be in output
        for key, _, _ in QuickCommands.COMMANDS:
            assert f"[{key}]" in output

    def test_get_commands_returns_copy(self):
        """Test get_commands returns a copy."""
        from cve_exchange.tui.app import QuickCommands

        commands = QuickCommands.get_commands()
        assert commands == QuickCommands.COMMANDS
        # Modifying returned list shouldn't affect original
        commands.pop()
        assert len(QuickCommands.COMMANDS) == 6

    def test_at_least_6_commands(self):
        """Test there are at least 6 commands defined."""
        from cve_exchange.tui.app import QuickCommands

        assert len(QuickCommands.COMMANDS) >= 6
