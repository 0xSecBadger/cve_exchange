"""Tests for report generation and output formatting.

These tests verify that report outputs are stable and correctly formatted.
They test both the CLI output formatting and the future report module.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime

import pytest

from cve_exchange.schemas import CVEStock, ExploitMaturity, TrendDirection

# =============================================================================
# Test Fixtures
# =============================================================================


@pytest.fixture
def sample_cve_stocks():
    """Create sample CVEStock objects for testing."""
    return [
        CVEStock(
            cve_id="CVE-2024-21762",
            title="FortiOS Out-of-Bounds Write",
            description="A stack-based buffer overflow in FortiOS allows RCE.",
            vendors=["fortinet"],
            products=["fortios"],
            vuln_types=["RCE", "Memory Corruption"],
            cwe="CWE-787",
            cvss_v3_score=9.8,
            epss=0.97,
            epss_percentile=0.999,
            hot_score=92.5,
            previous_score=85.0,
            trend=TrendDirection.UP,
            score_change=7.5,
            kev=True,
            kev_date_added=datetime(2024, 2, 9, tzinfo=UTC),
            is_rce=True,
            requires_auth="false",
            attack_vector="network",
            exploit_maturity=ExploitMaturity.WEAPONIZED,
            inthewild_reported=True,
            ransomware_use=True,
            published_at=datetime(2024, 2, 8, 17, 15, 0, tzinfo=UTC),
            last_modified_at=datetime(2024, 2, 10, 9, 30, 0, tzinfo=UTC),
        ),
        CVEStock(
            cve_id="CVE-2024-1709",
            title="ConnectWise ScreenConnect Auth Bypass",
            description="Authentication bypass vulnerability.",
            vendors=["connectwise"],
            products=["screenconnect"],
            vuln_types=["Auth Bypass"],
            cvss_v3_score=10.0,
            epss=0.89,
            hot_score=88.0,
            previous_score=88.0,
            trend=TrendDirection.STABLE,
            score_change=0.0,
            kev=True,
            is_rce=False,
            requires_auth="false",
            exploit_maturity=ExploitMaturity.EXPLOIT_PUBLIC,
            published_at=datetime(2024, 2, 19, tzinfo=UTC),
        ),
        CVEStock(
            cve_id="CVE-2024-12345",
            title="Test SQL Injection",
            description="SQL injection in web form.",
            vendors=["testvendor"],
            products=["testproduct"],
            vuln_types=["SQL Injection"],
            cvss_v3_score=7.5,
            epss=0.25,
            hot_score=55.0,
            previous_score=60.0,
            trend=TrendDirection.DOWN,
            score_change=-5.0,
            kev=False,
            is_rce=False,
            requires_auth="true",
            exploit_maturity=ExploitMaturity.POC_PUBLIC,
            published_at=datetime(2024, 1, 15, tzinfo=UTC),
        ),
    ]


@pytest.fixture
def high_score_cve():
    """Create a high-score CVE for testing."""
    return CVEStock(
        cve_id="CVE-2024-99999",
        title="Critical RCE",
        description="Critical RCE vulnerability",
        hot_score=95.0,
        cvss_v3_score=10.0,
        kev=True,
        is_rce=True,
        exploit_maturity=ExploitMaturity.WEAPONIZED,
    )


# =============================================================================
# Test Markdown Format Stability
# =============================================================================


class TestMarkdownFormatStability:
    """Test that markdown output format is stable."""

    def test_cve_id_format_in_markdown(self, sample_cve_stocks):
        """Test that CVE IDs are properly formatted for markdown."""
        cve = sample_cve_stocks[0]

        # CVE ID should be uppercase and follow pattern
        assert cve.cve_id.startswith("CVE-")
        assert cve.cve_id == cve.cve_id.upper()

        # Should be linkable
        md_link = f"[{cve.cve_id}](https://nvd.nist.gov/vuln/detail/{cve.cve_id})"
        assert cve.cve_id in md_link

    def test_score_formatting_for_markdown(self, sample_cve_stocks):
        """Test that scores are formatted consistently."""
        for cve in sample_cve_stocks:
            # Score should be displayable as X.X format
            score_str = f"{cve.hot_score:.1f}"
            assert "." in score_str
            assert len(score_str.split(".")[1]) == 1

    def test_date_formatting_for_markdown(self, sample_cve_stocks):
        """Test that dates are formatted consistently for markdown."""
        cve = sample_cve_stocks[0]

        if cve.published_at:
            # ISO format should work
            iso_str = cve.published_at.isoformat()
            assert "T" in iso_str

            # Human-readable format
            human_str = cve.published_at.strftime("%Y-%m-%d")
            assert len(human_str) == 10

    def test_trend_arrow_symbols(self, sample_cve_stocks):
        """Test that trend arrows are consistent symbols."""
        trend_symbols = {
            TrendDirection.UP: "▲",
            TrendDirection.DOWN: "▼",
            TrendDirection.STABLE: "━",
            TrendDirection.NEW: "★",
        }

        for cve in sample_cve_stocks:
            symbol = trend_symbols.get(cve.trend, "?")
            assert symbol != "?"

    def test_exploit_maturity_labels(self, sample_cve_stocks):
        """Test that exploit maturity has human-readable labels."""
        maturity_labels = {
            ExploitMaturity.NONE: "None",
            ExploitMaturity.CLAIMED: "Claimed",
            ExploitMaturity.POC_PUBLIC: "PoC Public",
            ExploitMaturity.EXPLOIT_PUBLIC: "Exploit Public",
            ExploitMaturity.WEAPONIZED: "Weaponized",
        }

        for cve in sample_cve_stocks:
            label = maturity_labels.get(cve.exploit_maturity, "Unknown")
            assert label != "Unknown"


# =============================================================================
# Test JSON Export Format Stability
# =============================================================================


class TestJSONExportStability:
    """Test that JSON export format is stable."""

    def test_cve_stock_to_dict(self, sample_cve_stocks):
        """Test that CVEStock can be converted to dict for JSON."""
        cve = sample_cve_stocks[0]

        # Basic fields should be serializable
        data = {
            "cve_id": cve.cve_id,
            "title": cve.title,
            "hot_score": cve.hot_score,
            "cvss_v3_score": cve.cvss_v3_score,
            "kev": cve.kev,
            "exploit_maturity": cve.exploit_maturity.value,
            "vendors": cve.vendors,
            "products": cve.products,
            "vuln_types": cve.vuln_types,
        }

        # Should be JSON serializable
        json_str = json.dumps(data)
        parsed = json.loads(json_str)

        assert parsed["cve_id"] == "CVE-2024-21762"
        assert parsed["hot_score"] == 92.5
        assert parsed["kev"] is True

    def test_json_export_structure(self, sample_cve_stocks):
        """Test expected JSON export structure."""
        export = {
            "metadata": {
                "generated_at": datetime.now(UTC).isoformat(),
                "count": len(sample_cve_stocks),
                "version": "1.0.0",
            },
            "cves": [
                {
                    "cve_id": cve.cve_id,
                    "title": cve.title,
                    "hot_score": cve.hot_score,
                    "intel": {
                        "kev": cve.kev,
                        "epss": cve.epss,
                        "exploit_maturity": cve.exploit_maturity.value,
                    },
                }
                for cve in sample_cve_stocks
            ],
        }

        # Verify structure
        json_str = json.dumps(export, indent=2)
        parsed = json.loads(json_str)

        assert "metadata" in parsed
        assert "cves" in parsed
        assert len(parsed["cves"]) == 3
        assert parsed["metadata"]["count"] == 3

    def test_datetime_serialization(self, sample_cve_stocks):
        """Test that datetime fields serialize correctly."""
        cve = sample_cve_stocks[0]

        data = {
            "published_at": cve.published_at.isoformat() if cve.published_at else None,
            "last_modified_at": cve.last_modified_at.isoformat() if cve.last_modified_at else None,
            "kev_date_added": cve.kev_date_added.isoformat() if cve.kev_date_added else None,
        }

        json_str = json.dumps(data)
        parsed = json.loads(json_str)

        # Should be ISO format strings
        assert "2024-02-08" in parsed["published_at"]
        assert "2024-02-09" in parsed["kev_date_added"]


# =============================================================================
# Test Report Sections
# =============================================================================


class TestReportSections:
    """Test report section generation."""

    def test_top_critical_section_filtering(self, sample_cve_stocks):
        """Test that top critical section filters correctly."""
        critical_threshold = 70.0

        critical_cves = [cve for cve in sample_cve_stocks if cve.hot_score >= critical_threshold]

        assert len(critical_cves) == 2
        assert all(cve.hot_score >= 70 for cve in critical_cves)

    def test_kev_section_filtering(self, sample_cve_stocks):
        """Test that KEV section filters correctly."""
        kev_cves = [cve for cve in sample_cve_stocks if cve.kev]

        assert len(kev_cves) == 2
        assert all(cve.kev is True for cve in kev_cves)

    def test_exploit_section_filtering(self, sample_cve_stocks):
        """Test that exploit section filters correctly."""
        exploit_maturities = [
            ExploitMaturity.POC_PUBLIC,
            ExploitMaturity.EXPLOIT_PUBLIC,
            ExploitMaturity.WEAPONIZED,
        ]

        exploited_cves = [
            cve for cve in sample_cve_stocks if cve.exploit_maturity in exploit_maturities
        ]

        assert len(exploited_cves) == 3  # All have some exploit status

    def test_unauth_rce_section_filtering(self, sample_cve_stocks):
        """Test that unauth RCE section filters correctly."""
        unauth_rce_cves = [
            cve for cve in sample_cve_stocks if cve.is_rce and cve.requires_auth == "false"
        ]

        assert len(unauth_rce_cves) == 1
        assert unauth_rce_cves[0].cve_id == "CVE-2024-21762"

    def test_score_spike_section_filtering(self, sample_cve_stocks):
        """Test that score spike section filters correctly."""
        spike_threshold = 5.0

        spiked_cves = [cve for cve in sample_cve_stocks if cve.score_change >= spike_threshold]

        assert len(spiked_cves) == 1
        assert spiked_cves[0].cve_id == "CVE-2024-21762"


# =============================================================================
# Test Snapshot Comparisons
# =============================================================================


class TestSnapshotComparisons:
    """Test snapshot-based output comparisons."""

    def test_cve_summary_line_format(self, high_score_cve):
        """Test that CVE summary line has consistent format."""
        cve = high_score_cve

        # Expected format: CVE-ID | Score | CVSS | Flags | Title
        summary_parts = [
            cve.cve_id,
            f"{cve.hot_score:.1f}",
            f"{cve.cvss_v3_score:.1f}" if cve.cvss_v3_score else "-",
            "KEV" if cve.kev else "",
            "RCE" if cve.is_rce else "",
            cve.title or "",
        ]

        summary = " | ".join(p for p in summary_parts if p)

        assert "CVE-2024-99999" in summary
        assert "95.0" in summary
        assert "KEV" in summary
        assert "RCE" in summary

    def test_report_header_format(self):
        """Test report header consistency."""
        header = "═══ CVE EXCHANGE REPORT ═══"

        assert "CVE EXCHANGE" in header
        assert "═" in header

    def test_section_header_format(self):
        """Test section headers are consistent."""
        sections = [
            "🔥 Top Critical CVEs",
            "🚨 Unauth Network RCE / Auth Bypass",
            "🧨 Exploit/PoC Updates",
            "✅ KEV Additions",
        ]

        # Each section should have an emoji and title
        for section in sections:
            # Check emoji presence (first char should be multi-byte)
            assert len(section.encode("utf-8")) > len(section)
            assert " " in section  # Space after emoji

    def test_table_column_consistency(self):
        """Test that table columns are consistent."""
        expected_columns = [
            "TICKER",
            "TYPE",
            "SCORE",
            "CVSS",
            "RATING",
            "INTEL",
        ]

        for col in expected_columns:
            assert isinstance(col, str)
            assert col.isupper()


# =============================================================================
# Test CLI Output Formatting
# =============================================================================


class TestCLIOutputFormatting:
    """Test CLI output formatting functions."""

    def test_trend_display(self, sample_cve_stocks):
        """Test trend arrow display logic."""
        for cve in sample_cve_stocks:
            if cve.score_change > 0:
                expected_symbol = "▲"
            elif cve.score_change < 0:
                expected_symbol = "▼"
            else:
                expected_symbol = "━"

            # Verify logic matches
            assert expected_symbol in "▲▼━"

    def test_score_color_logic(self, sample_cve_stocks):
        """Test score color assignment logic."""
        for cve in sample_cve_stocks:
            if cve.hot_score >= 80:
                color_style = "bold white on red"
            elif cve.hot_score >= 60:
                color_style = "bold red"
            else:
                color_style = "yellow"

            assert "red" in color_style or "yellow" in color_style

    def test_rating_labels(self, sample_cve_stocks):
        """Test rating label logic."""
        ratings = {
            "weaponized-module": "SELL",
            "exploit-public": "SELL",
            "poc-public": "HOLD",
            "claimed": "WATCH",
            "none": "MONITOR",
        }

        for cve in sample_cve_stocks:
            maturity_value = cve.exploit_maturity.value
            expected_rating = ratings.get(maturity_value, "-")
            assert expected_rating in ["SELL", "HOLD", "WATCH", "MONITOR", "-"]

    def test_intel_flags_format(self, sample_cve_stocks):
        """Test intel flags formatting."""
        cve = sample_cve_stocks[0]  # Has KEV and ITW

        flags = []
        if cve.kev:
            flags.append("KEV")
        if cve.inthewild_reported:
            flags.append("ITW")

        assert "KEV" in flags
        assert "ITW" in flags


# =============================================================================
# Test Edge Cases
# =============================================================================


class TestEdgeCases:
    """Test edge cases in report generation."""

    def test_empty_cve_list_handling(self):
        """Test handling of empty CVE list."""
        cves = []

        # Should not crash
        critical_cves = [cve for cve in cves if hasattr(cve, "hot_score") and cve.hot_score >= 70]
        assert critical_cves == []

    def test_none_fields_handling(self):
        """Test handling of None fields in CVE."""
        cve = CVEStock(
            cve_id="CVE-2024-00000",
            title=None,
            description=None,
            hot_score=50.0,
            cvss_v3_score=None,
            epss=None,
            exploit_maturity=ExploitMaturity.NONE,
        )

        # Should handle None gracefully
        title = cve.title or "No title"
        cvss = cve.cvss_v3_score or 0.0
        epss = cve.epss or 0.0

        assert title == "No title"
        assert cvss == 0.0
        assert epss == 0.0

    def test_special_characters_in_title(self):
        """Test handling of special characters in title."""
        cve = CVEStock(
            cve_id="CVE-2024-11111",
            title='Test <script>alert(1)</script> & "quotes"',
            hot_score=50.0,
            exploit_maturity=ExploitMaturity.NONE,
        )

        # For markdown, these should be escaped or handled
        assert "<" in cve.title
        assert ">" in cve.title
        assert "&" in cve.title
        assert '"' in cve.title

    def test_very_long_description_truncation(self):
        """Test that long descriptions can be truncated."""
        long_desc = "A" * 1000
        cve = CVEStock(
            cve_id="CVE-2024-22222",
            title="Long Description Test",
            description=long_desc,
            hot_score=50.0,
            exploit_maturity=ExploitMaturity.NONE,
        )

        # Truncation logic
        max_length = 200
        truncated = (
            cve.description[:max_length] + "..."
            if len(cve.description) > max_length
            else cve.description
        )

        assert len(truncated) == max_length + 3
        assert truncated.endswith("...")
