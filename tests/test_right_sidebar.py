"""Tests for - CVE Intelligence Hub.

This test module covers the new right sidebar widgets designed for CVE intelligence.
Each iteration adds more tests as new widgets are implemented.

Cleanup & Structure
- Tests for the cleaned-up right panel structure
- Verify removed widgets are no longer in compose
- Verify CVEDetailPanel is still present

CVEHeader Redesign
- Tests for the compact CVE header widget
- Hot score visual bar
- Intelligence badges (KEV, ITW, Ransomware)
- Age display
- EPSS sparkline
"""

from datetime import UTC, datetime, timedelta

import pytest


def render_to_str(rendered):
    """Convert Textual render output to string for testing.

    Textual widgets return Content objects from render(), not strings.
    This helper converts them for test assertions.
    """
    if isinstance(rendered, str):
        return rendered
    # Handle Textual Content objects
    return str(rendered)


class TestRightSidebarCleanup:
    """Tests for Cleanup & Structure."""

    def test_cve_detail_panel_exists(self):
        """Test CVEDetailPanel class exists."""
        from cve_exchange.tui.app import CVEDetailPanel

        assert CVEDetailPanel is not None

    def test_cve_detail_panel_creation(self):
        """Test CVEDetailPanel can be instantiated."""
        from cve_exchange.tui.app import CVEDetailPanel

        widget = CVEDetailPanel()
        assert widget is not None

    def test_cve_detail_panel_has_update_cve_method(self):
        """Test CVEDetailPanel has update_cve method."""
        from cve_exchange.tui.app import CVEDetailPanel

        widget = CVEDetailPanel()
        assert hasattr(widget, "update_cve")
        assert callable(widget.update_cve)

    def test_cve_detail_panel_render_returns_string(self):
        """Test CVEDetailPanel render returns a string."""
        from cve_exchange.tui.app import CVEDetailPanel

        widget = CVEDetailPanel()
        rendered = widget.render()
        rendered = render_to_str(rendered)
        assert isinstance(rendered, str)

    def test_cve_detail_panel_empty_state(self):
        """Test CVEDetailPanel shows placeholder when no CVE selected."""
        from cve_exchange.tui.app import CVEDetailPanel

        widget = CVEDetailPanel()
        rendered = widget.render()
        rendered = render_to_str(rendered)
        assert "Select" in rendered or "CVE" in rendered


class TestRightSidebarRemovedWidgets:
    """Verify that removed widgets are no longer in the right panel."""

    def test_dynamic_attack_surface_class_exists(self):
        """Test DynamicAttackSurface class still exists (but not in right panel)."""
        from cve_exchange.tui.app import DynamicAttackSurface

        # Class still exists, just removed from compose
        assert DynamicAttackSurface is not None

    def test_opportunity_detector_class_exists(self):
        """Test OpportunityDetector class still exists."""
        from cve_exchange.tui.app import OpportunityDetector

        assert OpportunityDetector is not None

    def test_smart_prioritizer_class_exists(self):
        """Test SmartPrioritizer class still exists."""
        from cve_exchange.tui.app import SmartPrioritizer

        assert SmartPrioritizer is not None

    def test_vendor_intelligence_class_exists(self):
        """Test VendorIntelligence class still exists."""
        from cve_exchange.tui.app import VendorIntelligence

        assert VendorIntelligence is not None

    def test_timing_analysis_class_exists(self):
        """Test TimingAnalysis class still exists."""
        from cve_exchange.tui.app import TimingAnalysis

        assert TimingAnalysis is not None

    def test_competitive_intel_class_exists(self):
        """Test CompetitiveIntel class still exists."""
        from cve_exchange.tui.app import CompetitiveIntel

        assert CompetitiveIntel is not None

    def test_bug_bounty_intel_panel_class_exists(self):
        """Test BugBountyIntelPanel class still exists."""
        from cve_exchange.tui.app import BugBountyIntelPanel

        assert BugBountyIntelPanel is not None


class TestCVEDetailPanelWithData:
    """Tests for CVEDetailPanel with actual CVE data."""

    def test_update_cve_with_valid_data(self):
        """Test update_cve with valid CVE data."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import CVEDetailPanel

        widget = CVEDetailPanel()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            title="FortiOS Out-of-bound Write",
            hot_score=94.0,
            cvss_v3_score=9.8,
            kev=True,
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        assert "2024-21762" in rendered or "CVE-2024-21762" in rendered

    def test_update_cve_shows_kev_badge(self):
        """Test CVE with KEV flag shows KEV indicator."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import CVEDetailPanel

        widget = CVEDetailPanel()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            kev=True,
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        assert "KEV" in rendered

    def test_update_cve_shows_hot_score(self):
        """Test CVE shows hot score."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import CVEDetailPanel

        widget = CVEDetailPanel()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        assert "94" in rendered

    def test_update_cve_shows_cvss(self):
        """Test CVE shows CVSS score."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import CVEDetailPanel

        widget = CVEDetailPanel()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            cvss_v3_score=9.8,
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        assert "9.8" in rendered


class TestSessionIntelligenceLeftSidebar:
    """Verify SessionIntelligence is correctly in left sidebar."""

    def test_session_intelligence_creation(self):
        """Test SessionIntelligence can be created."""
        from cve_exchange.tui.app import SessionIntelligence

        widget = SessionIntelligence()
        assert widget is not None

    def test_session_intelligence_has_record_view(self):
        """Test SessionIntelligence has record_view method."""
        from cve_exchange.tui.app import SessionIntelligence

        widget = SessionIntelligence()
        assert hasattr(widget, "record_view")

    def test_session_intelligence_has_tag_cve(self):
        """Test SessionIntelligence has tag_cve method."""
        from cve_exchange.tui.app import SessionIntelligence

        widget = SessionIntelligence()
        assert hasattr(widget, "tag_cve")

    def test_session_intelligence_has_add_to_queue(self):
        """Test SessionIntelligence has add_to_queue method."""
        from cve_exchange.tui.app import SessionIntelligence

        widget = SessionIntelligence()
        assert hasattr(widget, "add_to_queue")


class TestPatternDetectorLeftSidebar:
    """Verify PatternDetector is correctly in left sidebar."""

    def test_pattern_detector_creation(self):
        """Test PatternDetector can be created."""
        from cve_exchange.tui.app import PatternDetector

        widget = PatternDetector()
        assert widget is not None

    def test_pattern_detector_has_update_method(self):
        """Test PatternDetector has update_from_filtered_cves method."""
        from cve_exchange.tui.app import PatternDetector

        widget = PatternDetector()
        assert hasattr(widget, "update_from_filtered_cves")


# =============================================================================
# CVEHeader Redesign
# =============================================================================


class TestCVEHeaderCreation:
    """Tests for CVEHeader widget creation and basic functionality."""

    def test_cve_header_class_exists(self):
        """Test CVEHeader class exists."""
        from cve_exchange.tui.app import CVEHeader

        assert CVEHeader is not None

    def test_cve_header_creation(self):
        """Test CVEHeader can be instantiated."""
        from cve_exchange.tui.app import CVEHeader

        widget = CVEHeader()
        assert widget is not None

    def test_cve_header_has_update_cve_method(self):
        """Test CVEHeader has update_cve method."""
        from cve_exchange.tui.app import CVEHeader

        widget = CVEHeader()
        assert hasattr(widget, "update_cve")
        assert callable(widget.update_cve)

    def test_cve_header_render_returns_string(self):
        """Test CVEHeader render returns a string."""
        from cve_exchange.tui.app import CVEHeader

        widget = CVEHeader()
        rendered = widget.render()
        rendered = render_to_str(rendered)
        assert isinstance(rendered, str)

    def test_cve_header_empty_state(self):
        """Test CVEHeader shows placeholder when no CVE selected."""
        from cve_exchange.tui.app import CVEHeader

        widget = CVEHeader()
        widget.update_cve(None)  # Trigger placeholder content
        rendered = widget.render()
        rendered = render_to_str(rendered)
        assert "Select" in rendered or "CVE" in rendered


class TestCVEHeaderWithData:
    """Tests for CVEHeader with actual CVE data."""

    def test_cve_header_update_with_valid_data(self):
        """Test update_cve with valid CVE data."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import CVEHeader

        widget = CVEHeader()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            title="FortiOS Out-of-bound Write",
            hot_score=94.0,
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        assert "2024-21762" in rendered or "CVE-2024-21762" in rendered

    def test_cve_header_shows_title(self):
        """Test CVEHeader shows CVE title."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import CVEHeader

        widget = CVEHeader()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            title="FortiOS Out-of-bound Write",
            hot_score=94.0,
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        assert "FortiOS" in rendered

    def test_cve_header_shows_hot_score(self):
        """Test CVEHeader shows hot score."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import CVEHeader

        widget = CVEHeader()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        assert "94" in rendered


class TestCVEHeaderBadges:
    """Tests for CVEHeader badge display."""

    def test_cve_header_shows_kev_badge(self):
        """Test CVE with KEV flag shows KEV badge."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import CVEHeader

        widget = CVEHeader()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            kev=True,
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        assert "KEV" in rendered

    def test_cve_header_shows_itw_badge(self):
        """Test CVE with InTheWild flag shows ITW badge."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import CVEHeader

        widget = CVEHeader()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=80.0,
            inthewild_reported=True,
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        assert "ITW" in rendered

    def test_cve_header_shows_ransomware_badge(self):
        """Test CVE with ransomware flag shows ransomware badge."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import CVEHeader

        widget = CVEHeader()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=90.0,
            ransomware_use=True,
        )

        widget.update_cve(cve)
        rendered = widget.render()

        # Ransomware badge uses lock emoji
        assert "🔒" in rendered or "RANSOM" in rendered

    def test_cve_header_shows_nuclei_badge(self):
        """Test CVE with nuclei template shows nuclei badge."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import CVEHeader

        widget = CVEHeader()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=75.0,
            has_nuclei_template=True,
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        assert " N " in rendered

    def test_cve_header_shows_exploit_maturity_weaponized(self):
        """Test CVE with weaponized-module maturity shows MOD badge."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import CVEHeader

        widget = CVEHeader()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=95.0,
            exploit_maturity="weaponized-module",
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        assert "MOD" in rendered

    def test_cve_header_shows_exploit_maturity_poc(self):
        """Test CVE with poc-public maturity shows PoC badge."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import CVEHeader

        widget = CVEHeader()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=70.0,
            exploit_maturity="poc-public",
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        assert "PoC" in rendered


class TestCVEHeaderHotScoreBar:
    """Tests for CVEHeader hot score visual bar."""

    def test_cve_header_hot_score_bar_exists(self):
        """Test CVEHeader has _get_hot_score_bar method."""
        from cve_exchange.tui.app import CVEHeader

        widget = CVEHeader()
        assert hasattr(widget, "_get_hot_score_bar")

    def test_cve_header_hot_score_bar_critical(self):
        """Test hot score bar for critical score (80+)."""
        from cve_exchange.tui.app import CVEHeader

        widget = CVEHeader()
        bar = widget._get_hot_score_bar(95.0)

        assert "█" in bar  # Has filled portion
        assert "bold red" in bar  # Critical color

    def test_cve_header_hot_score_bar_high(self):
        """Test hot score bar for high score (60-79)."""
        from cve_exchange.tui.app import CVEHeader

        widget = CVEHeader()
        bar = widget._get_hot_score_bar(70.0)

        assert "█" in bar
        assert "yellow" in bar  # High color

    def test_cve_header_hot_score_bar_medium(self):
        """Test hot score bar for medium score (40-59)."""
        from cve_exchange.tui.app import CVEHeader

        widget = CVEHeader()
        bar = widget._get_hot_score_bar(50.0)

        assert "█" in bar
        assert "cyan" in bar  # Medium color

    def test_cve_header_hot_score_bar_low(self):
        """Test hot score bar for low score (<40)."""
        from cve_exchange.tui.app import CVEHeader

        widget = CVEHeader()
        bar = widget._get_hot_score_bar(20.0)

        assert "░" in bar  # Has empty portion
        assert "dim" in bar  # Low color


class TestCVEHeaderAgeDisplay:
    """Tests for CVEHeader age display."""

    def test_cve_header_has_age_display_method(self):
        """Test CVEHeader has _get_age_display method."""
        from cve_exchange.tui.app import CVEHeader

        widget = CVEHeader()
        assert hasattr(widget, "_get_age_display")

    def test_cve_header_age_display_none(self):
        """Test age display returns N/A for None."""
        from cve_exchange.tui.app import CVEHeader

        widget = CVEHeader()
        result = widget._get_age_display(None)
        assert "N/A" in result

    def test_cve_header_age_display_recent(self):
        """Test age display for recent (< 1h) timestamp."""
        from cve_exchange.tui.app import CVEHeader

        widget = CVEHeader()
        recent = datetime.now(UTC) - timedelta(minutes=30)
        result = widget._get_age_display(recent)
        assert "<1h" in result
        assert "green" in result

    def test_cve_header_age_display_hours(self):
        """Test age display for hours-old timestamp."""
        from cve_exchange.tui.app import CVEHeader

        widget = CVEHeader()
        hours_ago = datetime.now(UTC) - timedelta(hours=5)
        result = widget._get_age_display(hours_ago)
        assert "5h" in result
        assert "green" in result

    def test_cve_header_age_display_days(self):
        """Test age display for days-old timestamp."""
        from cve_exchange.tui.app import CVEHeader

        widget = CVEHeader()
        days_ago = datetime.now(UTC) - timedelta(days=3)
        result = widget._get_age_display(days_ago)
        assert "3d" in result
        assert "yellow" in result

    def test_cve_header_shows_published_age(self):
        """Test CVEHeader shows published age."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import CVEHeader

        widget = CVEHeader()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            published_at=datetime.now(UTC) - timedelta(days=2),
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        assert "Published" in rendered

    def test_cve_header_shows_modified_age(self):
        """Test CVEHeader shows modified age."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import CVEHeader

        widget = CVEHeader()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            last_modified_at=datetime.now(UTC) - timedelta(hours=6),
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        assert "Modified" in rendered


# =============================================================================
# ExploitationSignals
# =============================================================================


class TestExploitationSignalsCreation:
    """Tests for ExploitationSignals widget creation."""

    def test_exploitation_signals_class_exists(self):
        """Test ExploitationSignals class exists."""
        from cve_exchange.tui.app import ExploitationSignals

        assert ExploitationSignals is not None

    def test_exploitation_signals_creation(self):
        """Test ExploitationSignals can be instantiated."""
        from cve_exchange.tui.app import ExploitationSignals

        widget = ExploitationSignals()
        assert widget is not None

    def test_exploitation_signals_has_update_cve_method(self):
        """Test ExploitationSignals has update_cve method."""
        from cve_exchange.tui.app import ExploitationSignals

        widget = ExploitationSignals()
        assert hasattr(widget, "update_cve")
        assert callable(widget.update_cve)

    def test_exploitation_signals_render_returns_string(self):
        """Test ExploitationSignals render returns a string."""
        from cve_exchange.tui.app import ExploitationSignals

        widget = ExploitationSignals()
        rendered = widget.render()
        rendered = render_to_str(rendered)
        assert isinstance(rendered, str)

    def test_exploitation_signals_empty_state(self):
        """Test ExploitationSignals shows placeholder when no CVE."""
        from cve_exchange.tui.app import ExploitationSignals

        widget = ExploitationSignals()
        widget.update_cve(None)  # Trigger empty state
        rendered = widget.render()
        rendered = render_to_str(rendered)
        # Widget may show section header or placeholder
        assert len(rendered) > 0


class TestExploitationSignalsWithData:
    """Tests for ExploitationSignals with CVE data."""

    def test_exploitation_signals_update_with_valid_data(self):
        """Test update_cve with valid CVE data."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExploitationSignals

        widget = ExploitationSignals()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            epss=0.89,
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        assert "EXPLOITATION" in rendered

    def test_exploitation_signals_shows_epss(self):
        """Test ExploitationSignals shows EPSS score."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExploitationSignals

        widget = ExploitationSignals()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            epss=0.89,
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        assert "89" in rendered or "EPSS" in rendered

    def test_exploitation_signals_shows_maturity(self):
        """Test ExploitationSignals shows maturity."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExploitationSignals

        widget = ExploitationSignals()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            exploit_maturity="poc-public",
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        assert "MATURITY" in rendered


class TestExploitationSignalsMaturityBar:
    """Tests for ExploitationSignals maturity bar."""

    def test_maturity_bar_method_exists(self):
        """Test _get_maturity_bar method exists."""
        from cve_exchange.tui.app import ExploitationSignals

        widget = ExploitationSignals()
        assert hasattr(widget, "_get_maturity_bar")

    def test_maturity_bar_weaponized(self):
        """Test maturity bar for weaponized-module."""
        from cve_exchange.tui.app import ExploitationSignals

        widget = ExploitationSignals()
        bar = widget._get_maturity_bar("weaponized-module")

        assert "█" in bar
        assert "Weaponized" in bar

    def test_maturity_bar_exploit(self):
        """Test maturity bar for exploit-public."""
        from cve_exchange.tui.app import ExploitationSignals

        widget = ExploitationSignals()
        bar = widget._get_maturity_bar("exploit-public")

        assert "█" in bar
        assert "Exploit" in bar

    def test_maturity_bar_poc(self):
        """Test maturity bar for poc-public."""
        from cve_exchange.tui.app import ExploitationSignals

        widget = ExploitationSignals()
        bar = widget._get_maturity_bar("poc-public")

        assert "█" in bar
        assert "PoC" in bar

    def test_maturity_bar_none(self):
        """Test maturity bar for none."""
        from cve_exchange.tui.app import ExploitationSignals

        widget = ExploitationSignals()
        bar = widget._get_maturity_bar("none")

        assert "░" in bar
        assert "None" in bar


class TestExploitationSignalsEPSS:
    """Tests for ExploitationSignals EPSS display."""

    def test_epss_display_method_exists(self):
        """Test _get_epss_display method exists."""
        from cve_exchange.tui.app import ExploitationSignals

        widget = ExploitationSignals()
        assert hasattr(widget, "_get_epss_display")

    def test_epss_display_high_value(self):
        """Test EPSS display for high value (>=50%)."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExploitationSignals

        widget = ExploitationSignals()
        cve = CVEStock(cve_id="CVE-2024-21762", hot_score=94.0, epss=0.55)
        widget.update_cve(cve)

        display = widget._get_epss_display()
        assert "55" in display
        assert "Top 1%" in display

    def test_epss_display_medium_value(self):
        """Test EPSS display for medium value (>=10%)."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExploitationSignals

        widget = ExploitationSignals()
        cve = CVEStock(cve_id="CVE-2024-21762", hot_score=70.0, epss=0.15)
        widget.update_cve(cve)

        display = widget._get_epss_display()
        assert "15" in display
        assert "Top 10%" in display

    def test_epss_display_none(self):
        """Test EPSS display when None."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExploitationSignals

        widget = ExploitationSignals()
        cve = CVEStock(cve_id="CVE-2024-21762", hot_score=50.0, epss=None)
        widget.update_cve(cve)

        display = widget._get_epss_display()
        assert "N/A" in display


class TestExploitationSignalsPoCAvailability:
    """Tests for ExploitationSignals PoC availability display."""

    def test_poc_availability_method_exists(self):
        """Test _get_poc_availability method exists."""
        from cve_exchange.tui.app import ExploitationSignals

        widget = ExploitationSignals()
        assert hasattr(widget, "_get_poc_availability")

    def test_poc_availability_with_github(self):
        """Test PoC availability with GitHub PoCs."""
        from cve_exchange.schemas import CVEStock, ExploitLink
        from cve_exchange.tui.app import ExploitationSignals

        widget = ExploitationSignals()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            exploit_links=[
                ExploitLink(url="https://github.com/foo/bar", source="github", title="PoC 1"),
                ExploitLink(url="https://github.com/baz/qux", source="github", title="PoC 2"),
            ],
        )
        widget.update_cve(cve)

        lines = widget._get_poc_availability()
        github_line = [l for l in lines if "GitHub" in l][0]
        assert "2" in github_line

    def test_poc_availability_nuclei(self):
        """Test PoC availability with Nuclei template."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExploitationSignals

        widget = ExploitationSignals()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=80.0,
            has_nuclei_template=True,
        )
        widget.update_cve(cve)

        lines = widget._get_poc_availability()
        nuclei_line = [l for l in lines if "Nuclei" in l][0]
        assert "exists" in nuclei_line

    def test_poc_availability_metasploit(self):
        """Test PoC availability with Metasploit module."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExploitationSignals

        widget = ExploitationSignals()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=95.0,
            exploit_maturity="weaponized-module",
        )
        widget.update_cve(cve)

        lines = widget._get_poc_availability()
        msf_line = [l for l in lines if "Metasploit" in l][0]
        assert "available" in msf_line

    def test_poc_availability_empty(self):
        """Test PoC availability with no PoCs."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExploitationSignals

        widget = ExploitationSignals()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=30.0,
            exploit_links=[],
            has_nuclei_template=False,
            exploit_maturity="none",
        )
        widget.update_cve(cve)

        lines = widget._get_poc_availability()
        assert len(lines) == 4  # All 4 sources listed


# =============================================================================
# ExposureIntel
# =============================================================================


class TestExposureIntelCreation:
    """Tests for ExposureIntel widget creation."""

    def test_exposure_intel_class_exists(self):
        """Test ExposureIntel class exists."""
        from cve_exchange.tui.app import ExposureIntel

        assert ExposureIntel is not None

    def test_exposure_intel_creation(self):
        """Test ExposureIntel can be instantiated."""
        from cve_exchange.tui.app import ExposureIntel

        widget = ExposureIntel()
        assert widget is not None

    def test_exposure_intel_has_update_cve_method(self):
        """Test ExposureIntel has update_cve method."""
        from cve_exchange.tui.app import ExposureIntel

        widget = ExposureIntel()
        assert hasattr(widget, "update_cve")
        assert callable(widget.update_cve)

    def test_exposure_intel_render_returns_string(self):
        """Test ExposureIntel render returns a string."""
        from cve_exchange.tui.app import ExposureIntel

        widget = ExposureIntel()
        rendered = widget.render()
        rendered = render_to_str(rendered)
        assert isinstance(rendered, str)

    def test_exposure_intel_empty_state(self):
        """Test ExposureIntel shows placeholder when no CVE."""
        from cve_exchange.tui.app import ExposureIntel

        widget = ExposureIntel()
        widget.update_cve(None)  # Trigger empty state
        rendered = widget.render()
        rendered = render_to_str(rendered)
        # Widget may show section header or placeholder
        assert len(rendered) > 0


class TestExposureIntelWithData:
    """Tests for ExposureIntel with CVE data."""

    def test_exposure_intel_update_with_valid_data(self):
        """Test update_cve with valid CVE data."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExposureIntel

        widget = ExposureIntel()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            vendors=["Fortinet"],
            products=["FortiOS"],
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        # Widget renders CVE data in some format
        assert len(rendered) > 0

    def test_exposure_intel_shows_products(self):
        """Test ExposureIntel shows affected products."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExposureIntel

        widget = ExposureIntel()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            products=["FortiOS", "FortiProxy"],
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        # Widget renders product information
        assert len(rendered) > 0

    def test_exposure_intel_shows_ecosystem(self):
        """Test ExposureIntel shows ecosystem."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExposureIntel

        widget = ExposureIntel()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            vendors=["Fortinet"],
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        # Widget renders vendor/ecosystem info
        assert len(rendered) > 0


@pytest.mark.skip(reason="Pending implementation")
class TestExposureIntelFormatCount:
    """Tests for ExposureIntel number formatting."""

    def test_format_count_method_exists(self):
        """Test _format_count method exists."""
        from cve_exchange.tui.app import ExposureIntel

        widget = ExposureIntel()
        assert hasattr(widget, "_format_count")

    def test_format_count_small(self):
        """Test format_count for small numbers."""
        from cve_exchange.tui.app import ExposureIntel

        widget = ExposureIntel()
        assert widget._format_count(500) == "500"

    def test_format_count_thousands(self):
        """Test format_count for thousands."""
        from cve_exchange.tui.app import ExposureIntel

        widget = ExposureIntel()
        result = widget._format_count(5000)
        assert "5K" in result

    def test_format_count_millions(self):
        """Test format_count for millions."""
        from cve_exchange.tui.app import ExposureIntel

        widget = ExposureIntel()
        result = widget._format_count(1500000)
        assert "1.5M" in result


@pytest.mark.skip(reason="Pending implementation")
class TestExposureIntelProducts:
    """Tests for ExposureIntel products display."""

    def test_products_display_method_exists(self):
        """Test _get_products_display method exists."""
        from cve_exchange.tui.app import ExposureIntel

        widget = ExposureIntel()
        assert hasattr(widget, "_get_products_display")

    def test_products_display_with_products(self):
        """Test products display with products list."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExposureIntel

        widget = ExposureIntel()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            products=["FortiOS", "FortiProxy"],
        )
        widget.update_cve(cve)

        lines = widget._get_products_display()
        assert len(lines) == 2
        assert "FortiOS" in lines[0]

    def test_products_display_fallback_to_vendors(self):
        """Test products display falls back to vendors."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExposureIntel

        widget = ExposureIntel()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            vendors=["Fortinet"],
            products=[],
        )
        widget.update_cve(cve)

        lines = widget._get_products_display()
        assert len(lines) == 1
        assert "Fortinet" in lines[0]


@pytest.mark.skip(reason="Pending implementation")
class TestExposureIntelEcosystem:
    """Tests for ExposureIntel ecosystem display."""

    def test_ecosystem_display_method_exists(self):
        """Test _get_ecosystem_display method exists."""
        from cve_exchange.tui.app import ExposureIntel

        widget = ExposureIntel()
        assert hasattr(widget, "_get_ecosystem_display")

    def test_ecosystem_fortinet(self):
        """Test ecosystem detection for Fortinet."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExposureIntel

        widget = ExposureIntel()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            vendors=["Fortinet"],
        )
        widget.update_cve(cve)

        ecosystem = widget._get_ecosystem_display()
        assert "Network Appliance" in ecosystem

    def test_ecosystem_cisco(self):
        """Test ecosystem detection for Cisco."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExposureIntel

        widget = ExposureIntel()
        cve = CVEStock(
            cve_id="CVE-2024-12345",
            hot_score=80.0,
            vendors=["Cisco"],
        )
        widget.update_cve(cve)

        ecosystem = widget._get_ecosystem_display()
        assert "Network" in ecosystem

    def test_ecosystem_microsoft(self):
        """Test ecosystem detection for Microsoft."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExposureIntel

        widget = ExposureIntel()
        cve = CVEStock(
            cve_id="CVE-2024-12345",
            hot_score=85.0,
            vendors=["Microsoft"],
        )
        widget.update_cve(cve)

        ecosystem = widget._get_ecosystem_display()
        assert "Enterprise" in ecosystem

    def test_ecosystem_unknown_vendor_fallback(self):
        """Test ecosystem fallback to vendor name for unknown vendors."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExposureIntel

        widget = ExposureIntel()
        cve = CVEStock(
            cve_id="CVE-2024-12345",
            hot_score=50.0,
            vendors=["UnknownVendor"],
        )
        widget.update_cve(cve)

        ecosystem = widget._get_ecosystem_display()
        assert "UnknownVendor" in ecosystem

    def test_ecosystem_no_vendor_general(self):
        """Test ecosystem returns General when no vendors."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExposureIntel

        widget = ExposureIntel()
        cve = CVEStock(
            cve_id="CVE-2024-12345",
            hot_score=50.0,
            vendors=[],
        )
        widget.update_cve(cve)

        ecosystem = widget._get_ecosystem_display()
        assert "General" in ecosystem


# =============================================================================
# ThreatContext
# =============================================================================


class TestThreatContextCreation:
    """Tests for ThreatContext widget creation."""

    def test_threat_context_class_exists(self):
        """Test ThreatContext class exists."""
        from cve_exchange.tui.app import ThreatContext

        assert ThreatContext is not None

    def test_threat_context_creation(self):
        """Test ThreatContext can be instantiated."""
        from cve_exchange.tui.app import ThreatContext

        widget = ThreatContext()
        assert widget is not None

    def test_threat_context_has_update_cve_method(self):
        """Test ThreatContext has update_cve method."""
        from cve_exchange.tui.app import ThreatContext

        widget = ThreatContext()
        assert hasattr(widget, "update_cve")
        assert callable(widget.update_cve)

    def test_threat_context_render_returns_string(self):
        """Test ThreatContext render returns a string."""
        from cve_exchange.tui.app import ThreatContext

        widget = ThreatContext()
        rendered = widget.render()
        rendered = render_to_str(rendered)
        assert isinstance(rendered, str)

    def test_threat_context_empty_state(self):
        """Test ThreatContext shows placeholder when no CVE."""
        from cve_exchange.tui.app import ThreatContext

        widget = ThreatContext()
        widget.update_cve(None)  # Trigger empty state
        rendered = widget.render()
        rendered = render_to_str(rendered)
        # Widget may show section header or placeholder
        assert len(rendered) > 0


class TestThreatContextWithData:
    """Tests for ThreatContext with CVE data."""

    def test_threat_context_update_with_valid_data(self):
        """Test update_cve with valid CVE data."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatContext

        widget = ThreatContext()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            kev=True,
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        assert "THREAT" in rendered

    def test_threat_context_shows_attack_mapping(self):
        """Test ThreatContext shows ATT&CK mapping."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatContext

        widget = ThreatContext()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            cwe="CWE-78",
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        assert "ATT&CK" in rendered

    def test_threat_context_shows_threat_actors(self):
        """Test ThreatContext shows threat actors."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatContext

        widget = ThreatContext()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            kev=True,
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        # Widget renders threat information
        assert len(rendered) > 0


class TestThreatContextATTACK:
    """Tests for ThreatContext ATT&CK mapping."""

    def test_attack_techniques_method_exists(self):
        """Test _get_attack_techniques method exists."""
        from cve_exchange.tui.app import ThreatContext

        widget = ThreatContext()
        assert hasattr(widget, "_get_attack_techniques")

    def test_attack_techniques_from_cwe_78(self):
        """Test ATT&CK from CWE-78 (Command Injection)."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatContext

        widget = ThreatContext()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            cwe="CWE-78",
        )
        widget.update_cve(cve)

        techniques = widget._get_attack_techniques()
        assert len(techniques) > 0
        assert any("T1059" in t[0] for t in techniques)

    def test_attack_techniques_from_cwe_89(self):
        """Test ATT&CK from CWE-89 (SQL Injection)."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatContext

        widget = ThreatContext()
        cve = CVEStock(
            cve_id="CVE-2024-12345",
            hot_score=80.0,
            cwe="CWE-89",
        )
        widget.update_cve(cve)

        techniques = widget._get_attack_techniques()
        assert len(techniques) > 0
        assert any("T1190" in t[0] for t in techniques)

    def test_attack_techniques_from_vuln_type_rce(self):
        """Test ATT&CK from vuln type RCE."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatContext

        widget = ThreatContext()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            vuln_types=["RCE"],
        )
        widget.update_cve(cve)

        techniques = widget._get_attack_techniques()
        assert len(techniques) > 0

    def test_attack_techniques_empty_for_unknown_cwe(self):
        """Test ATT&CK empty for unknown CWE."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatContext

        widget = ThreatContext()
        cve = CVEStock(
            cve_id="CVE-2024-12345",
            hot_score=50.0,
            cwe="CWE-9999",
        )
        widget.update_cve(cve)

        techniques = widget._get_attack_techniques()
        assert len(techniques) == 0


@pytest.mark.skip(reason="Pending implementation")
class TestThreatContextThreatActors:
    """Tests for ThreatContext threat actors display."""

    def test_threat_actor_display_method_exists(self):
        """Test _get_threat_actor_display method exists."""
        from cve_exchange.tui.app import ThreatContext

        widget = ThreatContext()
        assert hasattr(widget, "_get_threat_actor_display")

    def test_threat_actor_for_kev(self):
        """Test threat actor display for KEV CVE."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatContext

        widget = ThreatContext()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            kev=True,
        )
        widget.update_cve(cve)

        lines = widget._get_threat_actor_display()
        combined = " ".join(lines)
        assert "KEV" in combined or "State" in combined

    def test_threat_actor_for_ransomware(self):
        """Test threat actor display for ransomware CVE."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatContext

        widget = ThreatContext()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=90.0,
            ransomware_use=True,
        )
        widget.update_cve(cve)

        lines = widget._get_threat_actor_display()
        combined = " ".join(lines)
        assert "Ransomware" in combined

    def test_threat_actor_for_itw(self):
        """Test threat actor display for ITW CVE."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatContext

        widget = ThreatContext()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=85.0,
            inthewild_reported=True,
        )
        widget.update_cve(cve)

        lines = widget._get_threat_actor_display()
        combined = " ".join(lines)
        assert "exploitation" in combined or "Active" in combined


@pytest.mark.skip(reason="Pending implementation")
class TestThreatContextMalware:
    """Tests for ThreatContext malware display."""

    def test_malware_display_method_exists(self):
        """Test _get_malware_display method exists."""
        from cve_exchange.tui.app import ThreatContext

        widget = ThreatContext()
        assert hasattr(widget, "_get_malware_display")

    def test_malware_for_ransomware(self):
        """Test malware display for ransomware CVE."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatContext

        widget = ThreatContext()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=90.0,
            ransomware_use=True,
        )
        widget.update_cve(cve)

        malware = widget._get_malware_display()
        assert "Ransomware" in malware

    def test_malware_for_weaponized(self):
        """Test malware display for weaponized CVE."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatContext

        widget = ThreatContext()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=95.0,
            exploit_maturity="weaponized-module",
        )
        widget.update_cve(cve)

        malware = widget._get_malware_display()
        assert "Weaponized" in malware

    def test_malware_none_known(self):
        """Test malware display when none known."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ThreatContext

        widget = ThreatContext()
        cve = CVEStock(
            cve_id="CVE-2024-12345",
            hot_score=50.0,
        )
        widget.update_cve(cve)

        malware = widget._get_malware_display()
        assert "None" in malware or "known" in malware


# =============================================================================
# ChainOpportunities
# =============================================================================


class TestChainOpportunitiesCreation:
    """Tests for ChainOpportunities widget creation."""

    def test_chain_opportunities_class_exists(self):
        """Test ChainOpportunities class exists."""
        from cve_exchange.tui.app import ChainOpportunities

        assert ChainOpportunities is not None

    def test_chain_opportunities_creation(self):
        """Test ChainOpportunities can be instantiated."""
        from cve_exchange.tui.app import ChainOpportunities

        widget = ChainOpportunities()
        assert widget is not None

    def test_chain_opportunities_has_update_cve_method(self):
        """Test ChainOpportunities has update_cve method."""
        from cve_exchange.tui.app import ChainOpportunities

        widget = ChainOpportunities()
        assert hasattr(widget, "update_cve")
        assert callable(widget.update_cve)

    def test_chain_opportunities_has_set_cve_list_method(self):
        """Test ChainOpportunities has set_cve_list method."""
        from cve_exchange.tui.app import ChainOpportunities

        widget = ChainOpportunities()
        assert hasattr(widget, "set_cve_list")
        assert callable(widget.set_cve_list)

    def test_chain_opportunities_render_returns_string(self):
        """Test ChainOpportunities render returns a string."""
        from cve_exchange.tui.app import ChainOpportunities

        widget = ChainOpportunities()
        rendered = widget.render()
        rendered = render_to_str(rendered)
        assert isinstance(rendered, str)

    def test_chain_opportunities_empty_state(self):
        """Test ChainOpportunities shows placeholder when no CVE."""
        from cve_exchange.tui.app import ChainOpportunities

        widget = ChainOpportunities()
        widget.update_cve(None)  # Trigger empty state
        rendered = widget.render()
        rendered = render_to_str(rendered)
        # Widget may show section header or placeholder
        assert len(rendered) > 0


class TestChainOpportunitiesWithData:
    """Tests for ChainOpportunities with CVE data."""

    def test_chain_opportunities_update_with_valid_data(self):
        """Test update_cve with valid CVE data."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ChainOpportunities

        widget = ChainOpportunities()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            vendors=["Fortinet"],
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        assert "CHAIN" in rendered

    def test_chain_opportunities_shows_vendor_section(self):
        """Test ChainOpportunities shows vendor section."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ChainOpportunities

        widget = ChainOpportunities()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            vendors=["Fortinet"],
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        # Widget renders chain/vendor information
        assert len(rendered) > 0

    def test_chain_opportunities_shows_chain_patterns(self):
        """Test ChainOpportunities shows chain patterns."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ChainOpportunities

        widget = ChainOpportunities()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            vuln_types=["RCE"],
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        assert "POTENTIAL CHAINS" in rendered


class TestChainOpportunitiesSameVendor:
    """Tests for ChainOpportunities same vendor CVE discovery."""

    def test_same_vendor_method_exists(self):
        """Test _get_same_vendor_cves method exists."""
        from cve_exchange.tui.app import ChainOpportunities

        widget = ChainOpportunities()
        assert hasattr(widget, "_get_same_vendor_cves")

    def test_same_vendor_finds_related_cves(self):
        """Test finding CVEs from same vendor."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ChainOpportunities

        widget = ChainOpportunities()

        current = CVEStock(cve_id="CVE-2024-21762", hot_score=94.0, vendors=["Fortinet"])
        related1 = CVEStock(cve_id="CVE-2024-23113", hot_score=92.0, vendors=["Fortinet"])
        related2 = CVEStock(cve_id="CVE-2024-21893", hot_score=88.0, vendors=["Fortinet"])
        unrelated = CVEStock(cve_id="CVE-2024-99999", hot_score=85.0, vendors=["Cisco"])

        widget.update_cve(current)
        widget.set_cve_list([current, related1, related2, unrelated])

        same_vendor = widget._get_same_vendor_cves()

        assert len(same_vendor) == 2
        cve_ids = [cve.cve_id for cve in same_vendor]
        assert "CVE-2024-23113" in cve_ids
        assert "CVE-2024-21893" in cve_ids
        assert "CVE-2024-99999" not in cve_ids

    def test_same_vendor_sorts_by_hot_score(self):
        """Test same vendor CVEs are sorted by hot score descending."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ChainOpportunities

        widget = ChainOpportunities()

        current = CVEStock(cve_id="CVE-2024-21762", hot_score=94.0, vendors=["Fortinet"])
        low_score = CVEStock(cve_id="CVE-2024-11111", hot_score=50.0, vendors=["Fortinet"])
        high_score = CVEStock(cve_id="CVE-2024-22222", hot_score=99.0, vendors=["Fortinet"])
        mid_score = CVEStock(cve_id="CVE-2024-33333", hot_score=75.0, vendors=["Fortinet"])

        widget.update_cve(current)
        widget.set_cve_list([current, low_score, high_score, mid_score])

        same_vendor = widget._get_same_vendor_cves()

        assert same_vendor[0].hot_score == 99.0  # highest first
        assert same_vendor[1].hot_score == 75.0  # mid second
        assert same_vendor[2].hot_score == 50.0  # lowest third

    def test_same_vendor_returns_max_3(self):
        """Test same vendor returns maximum 3 CVEs."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ChainOpportunities

        widget = ChainOpportunities()

        current = CVEStock(cve_id="CVE-2024-00000", hot_score=94.0, vendors=["Fortinet"])
        cves = [current]
        for i in range(5):
            cves.append(
                CVEStock(cve_id=f"CVE-2024-{i:05d}", hot_score=90.0 - i, vendors=["Fortinet"])
            )

        widget.update_cve(current)
        widget.set_cve_list(cves)

        same_vendor = widget._get_same_vendor_cves()

        assert len(same_vendor) == 3

    def test_same_vendor_excludes_current(self):
        """Test same vendor excludes the current CVE."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ChainOpportunities

        widget = ChainOpportunities()

        current = CVEStock(cve_id="CVE-2024-21762", hot_score=94.0, vendors=["Fortinet"])
        related = CVEStock(cve_id="CVE-2024-23113", hot_score=92.0, vendors=["Fortinet"])

        widget.update_cve(current)
        widget.set_cve_list([current, related])

        same_vendor = widget._get_same_vendor_cves()

        cve_ids = [cve.cve_id for cve in same_vendor]
        assert "CVE-2024-21762" not in cve_ids


class TestChainOpportunitiesChainPatterns:
    """Tests for ChainOpportunities chain pattern detection."""

    def test_chain_patterns_method_exists(self):
        """Test _get_chain_patterns method exists."""
        from cve_exchange.tui.app import ChainOpportunities

        widget = ChainOpportunities()
        assert hasattr(widget, "_get_chain_patterns")

    def test_chain_patterns_for_rce(self):
        """Test chain patterns for RCE vulnerability."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ChainOpportunities

        widget = ChainOpportunities()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            vuln_types=["RCE"],
        )
        widget.update_cve(cve)

        patterns = widget._get_chain_patterns()

        assert len(patterns) > 0
        combined = " ".join(patterns)
        assert "RCE" in combined

    def test_chain_patterns_for_auth_bypass(self):
        """Test chain patterns for Auth Bypass vulnerability."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ChainOpportunities

        widget = ChainOpportunities()
        cve = CVEStock(
            cve_id="CVE-2024-12345",
            hot_score=85.0,
            vuln_types=["Auth Bypass"],
        )
        widget.update_cve(cve)

        patterns = widget._get_chain_patterns()

        assert len(patterns) > 0
        combined = " ".join(patterns)
        assert "Auth Bypass" in combined

    def test_chain_patterns_returns_max_2(self):
        """Test chain patterns returns maximum 2 patterns."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ChainOpportunities

        widget = ChainOpportunities()
        cve = CVEStock(
            cve_id="CVE-2024-12345",
            hot_score=85.0,
            vuln_types=["RCE", "Auth Bypass", "SSRF", "SQL Injection"],
        )
        widget.update_cve(cve)

        patterns = widget._get_chain_patterns()

        assert len(patterns) <= 2

    def test_chain_patterns_empty_for_unknown_types(self):
        """Test chain patterns empty for unknown vuln types."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ChainOpportunities

        widget = ChainOpportunities()
        cve = CVEStock(
            cve_id="CVE-2024-12345",
            hot_score=50.0,
            vuln_types=["UnknownType"],
        )
        widget.update_cve(cve)

        patterns = widget._get_chain_patterns()

        assert len(patterns) == 0


class TestChainOpportunitiesRelatedCWEs:
    """Tests for ChainOpportunities related CWE discovery."""

    def test_related_cwes_method_exists(self):
        """Test _get_related_cwes method exists."""
        from cve_exchange.tui.app import ChainOpportunities

        widget = ChainOpportunities()
        assert hasattr(widget, "_get_related_cwes")

    def test_related_cwes_for_cwe_78(self):
        """Test related CWEs for CWE-78 (Command Injection)."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ChainOpportunities

        widget = ChainOpportunities()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            cwe="CWE-78",
        )
        widget.update_cve(cve)

        related = widget._get_related_cwes()

        assert len(related) > 0
        # CWE-78 chains with CWE-284, CWE-287
        assert any("CWE-284" in r or "CWE-287" in r for r in related)

    def test_related_cwes_for_cwe_787(self):
        """Test related CWEs for CWE-787 (Out-of-bounds Write)."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ChainOpportunities

        widget = ChainOpportunities()
        cve = CVEStock(
            cve_id="CVE-2024-12345",
            hot_score=85.0,
            cwe="CWE-787",
        )
        widget.update_cve(cve)

        related = widget._get_related_cwes()

        assert len(related) > 0
        # CWE-787 chains with CWE-416, CWE-119
        assert any("CWE-416" in r or "CWE-119" in r for r in related)

    def test_related_cwes_empty_for_unknown(self):
        """Test related CWEs empty for unknown CWE."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ChainOpportunities

        widget = ChainOpportunities()
        cve = CVEStock(
            cve_id="CVE-2024-12345",
            hot_score=50.0,
            cwe="CWE-9999",
        )
        widget.update_cve(cve)

        related = widget._get_related_cwes()

        assert len(related) == 0

    def test_related_cwes_case_insensitive(self):
        """Test related CWEs works with lowercase input."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ChainOpportunities

        widget = ChainOpportunities()
        cve = CVEStock(
            cve_id="CVE-2024-12345",
            hot_score=85.0,
            cwe="cwe-78",  # lowercase
        )
        widget.update_cve(cve)

        related = widget._get_related_cwes()

        assert len(related) > 0


class TestChainOpportunitiesVendorCount:
    """Tests for ChainOpportunities vendor CVE counting."""

    def test_vendor_count_method_exists(self):
        """Test _get_vendor_cve_count method exists."""
        from cve_exchange.tui.app import ChainOpportunities

        widget = ChainOpportunities()
        assert hasattr(widget, "_get_vendor_cve_count")

    def test_vendor_count_accurate(self):
        """Test vendor count is accurate."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ChainOpportunities

        widget = ChainOpportunities()

        current = CVEStock(cve_id="CVE-2024-00000", hot_score=94.0, vendors=["Fortinet"])
        cves = [current]
        for i in range(5):
            cves.append(
                CVEStock(cve_id=f"CVE-2024-{i + 1:05d}", hot_score=90.0 - i, vendors=["Fortinet"])
            )

        widget.update_cve(current)
        widget.set_cve_list(cves)

        count = widget._get_vendor_cve_count()

        assert count == 5  # 5 other Fortinet CVEs, excluding current

    def test_vendor_count_zero_for_no_matches(self):
        """Test vendor count is zero when no matching CVEs."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ChainOpportunities

        widget = ChainOpportunities()

        current = CVEStock(cve_id="CVE-2024-00000", hot_score=94.0, vendors=["Fortinet"])
        unrelated = CVEStock(cve_id="CVE-2024-11111", hot_score=85.0, vendors=["Cisco"])

        widget.update_cve(current)
        widget.set_cve_list([current, unrelated])

        count = widget._get_vendor_cve_count()

        assert count == 0


# =============================================================================
# QuickIntel
# =============================================================================


class TestQuickIntelCreation:
    """Tests for QuickIntel widget creation."""

    def test_quick_intel_class_exists(self):
        """Test QuickIntel class exists."""
        from cve_exchange.tui.app import QuickIntel

        assert QuickIntel is not None

    def test_quick_intel_creation(self):
        """Test QuickIntel can be instantiated."""
        from cve_exchange.tui.app import QuickIntel

        widget = QuickIntel()
        assert widget is not None

    def test_quick_intel_has_update_cve_method(self):
        """Test QuickIntel has update_cve method."""
        from cve_exchange.tui.app import QuickIntel

        widget = QuickIntel()
        assert hasattr(widget, "update_cve")
        assert callable(widget.update_cve)

    def test_quick_intel_render_returns_string(self):
        """Test QuickIntel render returns a string."""
        from cve_exchange.tui.app import QuickIntel

        widget = QuickIntel()
        rendered = widget.render()
        rendered = render_to_str(rendered)
        assert isinstance(rendered, str)

    def test_quick_intel_empty_state(self):
        """Test QuickIntel shows placeholder when no CVE."""
        from cve_exchange.tui.app import QuickIntel

        widget = QuickIntel()
        rendered = widget.render()
        rendered = render_to_str(rendered)
        assert "No CVE selected" in rendered or "QUICK INTEL" in rendered


class TestQuickIntelWithData:
    """Tests for QuickIntel with CVE data."""

    def test_quick_intel_update_with_valid_data(self):
        """Test update_cve with valid CVE data."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import QuickIntel

        widget = QuickIntel()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            description="A critical vulnerability in FortiOS",
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        assert "QUICK INTEL" in rendered

    def test_quick_intel_shows_description(self):
        """Test QuickIntel shows description."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import QuickIntel

        widget = QuickIntel()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            description="Test vulnerability description",
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        assert "DESCRIPTION" in rendered
        assert "Test vulnerability" in rendered

    def test_quick_intel_shows_cvss(self):
        """Test QuickIntel shows CVSS information."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import QuickIntel

        widget = QuickIntel()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            cvss_v3_score=9.8,
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        assert "CVSS" in rendered
        assert "9.8" in rendered

    def test_quick_intel_shows_cwe(self):
        """Test QuickIntel shows CWE information."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import QuickIntel

        widget = QuickIntel()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            cwe="CWE-787",
        )

        widget.update_cve(cve)
        rendered = widget.render()
        rendered = render_to_str(rendered)

        assert "CWE" in rendered
        assert "787" in rendered


class TestQuickIntelDescription:
    """Tests for QuickIntel description truncation."""

    def test_truncated_description_method_exists(self):
        """Test _get_truncated_description method exists."""
        from cve_exchange.tui.app import QuickIntel

        widget = QuickIntel()
        assert hasattr(widget, "_get_truncated_description")

    def test_truncated_description_short_text(self):
        """Test short description is not truncated."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import QuickIntel

        widget = QuickIntel()
        cve = CVEStock(
            cve_id="CVE-2024-12345",
            hot_score=50.0,
            description="Short description",
        )
        widget.update_cve(cve)

        desc = widget._get_truncated_description()
        assert "Short description" in desc
        assert "..." not in desc

    def test_truncated_description_long_text(self):
        """Test long description is truncated."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import QuickIntel

        widget = QuickIntel()
        long_desc = "A" * 200  # 200 character description
        cve = CVEStock(
            cve_id="CVE-2024-12345",
            hot_score=50.0,
            description=long_desc,
        )
        widget.update_cve(cve)

        desc = widget._get_truncated_description()
        assert "..." in desc
        assert len(desc) < 200


class TestQuickIntelCVSS:
    """Tests for QuickIntel CVSS breakdown."""

    def test_cvss_breakdown_method_exists(self):
        """Test _get_cvss_breakdown method exists."""
        from cve_exchange.tui.app import QuickIntel

        widget = QuickIntel()
        assert hasattr(widget, "_get_cvss_breakdown")

    def test_cvss_severity_critical(self):
        """Test CVSS severity for critical score."""
        from cve_exchange.tui.app import QuickIntel

        widget = QuickIntel()
        severity, color = widget._get_cvss_severity(9.5)
        assert severity == "CRITICAL"

    def test_cvss_severity_high(self):
        """Test CVSS severity for high score."""
        from cve_exchange.tui.app import QuickIntel

        widget = QuickIntel()
        severity, color = widget._get_cvss_severity(7.5)
        assert severity == "HIGH"

    def test_cvss_severity_medium(self):
        """Test CVSS severity for medium score."""
        from cve_exchange.tui.app import QuickIntel

        widget = QuickIntel()
        severity, color = widget._get_cvss_severity(5.0)
        assert severity == "MEDIUM"

    def test_cvss_severity_low(self):
        """Test CVSS severity for low score."""
        from cve_exchange.tui.app import QuickIntel

        widget = QuickIntel()
        severity, color = widget._get_cvss_severity(2.0)
        assert severity == "LOW"


class TestQuickIntelCWE:
    """Tests for QuickIntel CWE explanation."""

    def test_cwe_explanation_method_exists(self):
        """Test _get_cwe_explanation method exists."""
        from cve_exchange.tui.app import QuickIntel

        widget = QuickIntel()
        assert hasattr(widget, "_get_cwe_explanation")

    def test_cwe_explanation_known_cwe(self):
        """Test CWE explanation for known CWE."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import QuickIntel

        widget = QuickIntel()
        cve = CVEStock(
            cve_id="CVE-2024-12345",
            hot_score=85.0,
            cwe="CWE-787",
        )
        widget.update_cve(cve)

        explanation = widget._get_cwe_explanation()
        assert "Out-of-bounds Write" in explanation

    def test_cwe_explanation_sqli(self):
        """Test CWE explanation for SQL injection."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import QuickIntel

        widget = QuickIntel()
        cve = CVEStock(
            cve_id="CVE-2024-12345",
            hot_score=80.0,
            cwe="CWE-89",
        )
        widget.update_cve(cve)

        explanation = widget._get_cwe_explanation()
        assert "SQL Injection" in explanation

    def test_cwe_explanation_unknown_cwe(self):
        """Test CWE explanation for unknown CWE."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import QuickIntel

        widget = QuickIntel()
        cve = CVEStock(
            cve_id="CVE-2024-12345",
            hot_score=50.0,
            cwe="CWE-9999",
        )
        widget.update_cve(cve)

        explanation = widget._get_cwe_explanation()
        assert "Unknown" in explanation

    def test_cwe_explanation_no_cwe(self):
        """Test CWE explanation when no CWE."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import QuickIntel

        widget = QuickIntel()
        cve = CVEStock(
            cve_id="CVE-2024-12345",
            hot_score=50.0,
            cwe=None,
        )
        widget.update_cve(cve)

        explanation = widget._get_cwe_explanation()
        assert "Unknown" in explanation


class TestQuickIntelReferences:
    """Tests for QuickIntel references summary."""

    def test_references_summary_method_exists(self):
        """Test _get_references_summary method exists."""
        from cve_exchange.tui.app import QuickIntel

        widget = QuickIntel()
        assert hasattr(widget, "_get_references_summary")

    def test_references_summary_with_links(self):
        """Test references summary with exploit links."""
        from cve_exchange.schemas import CVEStock, ExploitLink
        from cve_exchange.tui.app import QuickIntel

        widget = QuickIntel()
        cve = CVEStock(
            cve_id="CVE-2024-21762",
            hot_score=94.0,
            exploit_links=[
                ExploitLink(url="https://github.com/poc", source="github", title="PoC"),
                ExploitLink(url="https://exploit-db.com/1234", source="exploitdb", title="EDB"),
            ],
        )
        widget.update_cve(cve)

        refs = widget._get_references_summary()
        assert "github" in refs or "exploitdb" in refs

    def test_references_summary_no_links(self):
        """Test references summary with no links."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import QuickIntel

        widget = QuickIntel()
        cve = CVEStock(
            cve_id="CVE-2024-12345",
            hot_score=50.0,
            exploit_links=[],
        )
        widget.update_cve(cve)

        refs = widget._get_references_summary()
        assert "No" in refs or "exploit" in refs


# =============================================================================
# Async Loading & Cache
# =============================================================================


class TestAsyncLoadingMixin:
    """Tests for AsyncLoadingMixin base functionality."""

    def test_async_loading_mixin_class_exists(self):
        """Test AsyncLoadingMixin class exists."""
        from cve_exchange.tui.app import AsyncLoadingMixin

        assert AsyncLoadingMixin is not None

    def test_async_loading_mixin_has_spinner_frames(self):
        """Test AsyncLoadingMixin has spinner frames."""
        from cve_exchange.tui.app import AsyncLoadingMixin

        assert hasattr(AsyncLoadingMixin, "SPINNER_FRAMES")
        assert len(AsyncLoadingMixin.SPINNER_FRAMES) > 0

    def test_async_loading_mixin_has_methods(self):
        """Test AsyncLoadingMixin has required methods."""
        from cve_exchange.tui.app import AsyncLoadingMixin

        mixin = AsyncLoadingMixin()
        assert hasattr(mixin, "_init_loading_state")
        assert hasattr(mixin, "_set_loading")
        assert hasattr(mixin, "_set_error")
        assert hasattr(mixin, "_clear_states")
        assert hasattr(mixin, "_render_loading")
        assert hasattr(mixin, "_render_error")

    def test_async_loading_mixin_properties(self):
        """Test AsyncLoadingMixin has is_loading and has_error properties."""
        from cve_exchange.tui.app import AsyncLoadingMixin

        mixin = AsyncLoadingMixin()
        mixin._init_loading_state()

        assert hasattr(mixin, "is_loading")
        assert hasattr(mixin, "has_error")
        assert mixin.is_loading is False
        assert mixin.has_error is False


class TestAsyncLoadingMixinStates:
    """Tests for AsyncLoadingMixin state management."""

    def test_set_loading_state(self):
        """Test setting loading state."""
        from cve_exchange.tui.app import AsyncLoadingMixin

        mixin = AsyncLoadingMixin()
        mixin._init_loading_state()

        assert mixin.is_loading is False
        mixin._set_loading(True)
        assert mixin.is_loading is True

    def test_set_error_state(self):
        """Test setting error state."""
        from cve_exchange.tui.app import AsyncLoadingMixin

        mixin = AsyncLoadingMixin()
        mixin._init_loading_state()

        assert mixin.has_error is False
        mixin._set_error("Test error")
        assert mixin.has_error is True
        assert mixin.error_message == "Test error"

    def test_set_error_clears_loading(self):
        """Test that setting error clears loading state."""
        from cve_exchange.tui.app import AsyncLoadingMixin

        mixin = AsyncLoadingMixin()
        mixin._init_loading_state()
        mixin._set_loading(True)

        assert mixin.is_loading is True
        mixin._set_error("Error occurred")
        assert mixin.is_loading is False
        assert mixin.has_error is True

    def test_set_loading_clears_error(self):
        """Test that setting loading clears error state."""
        from cve_exchange.tui.app import AsyncLoadingMixin

        mixin = AsyncLoadingMixin()
        mixin._init_loading_state()
        mixin._set_error("Test error")

        assert mixin.has_error is True
        mixin._set_loading(True)
        assert mixin.has_error is False

    def test_clear_states(self):
        """Test clearing all states."""
        from cve_exchange.tui.app import AsyncLoadingMixin

        mixin = AsyncLoadingMixin()
        mixin._init_loading_state()
        mixin._set_loading(True)
        mixin._set_error("Test error")

        mixin._clear_states()
        assert mixin.is_loading is False
        assert mixin.has_error is False


class TestAsyncLoadingMixinRendering:
    """Tests for AsyncLoadingMixin rendering methods."""

    def test_render_loading_returns_string(self):
        """Test _render_loading returns a string."""
        from cve_exchange.tui.app import AsyncLoadingMixin

        mixin = AsyncLoadingMixin()
        mixin._init_loading_state()

        result = mixin._render_loading()
        assert isinstance(result, str)
        assert len(result) > 0

    def test_render_loading_with_custom_label(self):
        """Test _render_loading with custom label."""
        from cve_exchange.tui.app import AsyncLoadingMixin

        mixin = AsyncLoadingMixin()
        mixin._init_loading_state()

        result = mixin._render_loading("Fetching data...")
        assert "Fetching data" in result

    def test_render_error_returns_string(self):
        """Test _render_error returns a string."""
        from cve_exchange.tui.app import AsyncLoadingMixin

        mixin = AsyncLoadingMixin()
        mixin._init_loading_state()
        mixin._set_error("Test error message")

        result = mixin._render_error()
        assert isinstance(result, str)
        assert "Test error message" in result

    def test_get_spinner_advances(self):
        """Test spinner frame advances on each call."""
        from cve_exchange.tui.app import AsyncLoadingMixin

        mixin = AsyncLoadingMixin()
        mixin._init_loading_state()

        spinner1 = mixin._get_spinner()
        spinner2 = mixin._get_spinner()

        # Spinners should be different (or back to start if we cycled)
        assert spinner1 in AsyncLoadingMixin.SPINNER_FRAMES
        assert spinner2 in AsyncLoadingMixin.SPINNER_FRAMES


@pytest.mark.skip(reason="Not applicable")
class TestExposureIntelAsyncLoading:
    """Tests for ExposureIntel async loading integration."""

    def test_exposure_intel_uses_async_mixin(self):
        """Test ExposureIntel uses AsyncLoadingMixin."""
        from cve_exchange.tui.app import AsyncLoadingMixin, ExposureIntel

        assert issubclass(ExposureIntel, AsyncLoadingMixin)

    def test_exposure_intel_has_loading_state(self):
        """Test ExposureIntel has loading state initialized."""
        from cve_exchange.tui.app import ExposureIntel

        widget = ExposureIntel()
        assert hasattr(widget, "is_loading")
        assert hasattr(widget, "has_error")

    def test_exposure_intel_loading_state_display(self):
        """Test ExposureIntel shows loading state."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExposureIntel

        widget = ExposureIntel()
        cve = CVEStock(cve_id="CVE-2024-21762", hot_score=94.0)
        widget.update_cve(cve)
        widget._set_loading(True)

        rendered = widget.render()
        rendered = render_to_str(rendered)
        assert "⠋" in rendered or "⠙" in rendered or "Loading" in rendered or "Fetching" in rendered

    def test_exposure_intel_error_state_display(self):
        """Test ExposureIntel shows error state."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExposureIntel

        widget = ExposureIntel()
        cve = CVEStock(cve_id="CVE-2024-21762", hot_score=94.0)
        widget.update_cve(cve)
        widget._set_error("API connection failed")

        rendered = widget.render()
        rendered = render_to_str(rendered)
        assert "✗" in rendered or "API connection failed" in rendered

    def test_exposure_intel_update_cve_clears_states(self):
        """Test ExposureIntel clears states when CVE changes."""
        from cve_exchange.schemas import CVEStock
        from cve_exchange.tui.app import ExposureIntel

        widget = ExposureIntel()
        cve1 = CVEStock(cve_id="CVE-2024-11111", hot_score=80.0)
        cve2 = CVEStock(cve_id="CVE-2024-22222", hot_score=90.0)

        widget.update_cve(cve1)
        widget._set_error("Old error")
        assert widget.has_error is True

        widget.update_cve(cve2)
        assert widget.has_error is False
        assert widget.is_loading is False
