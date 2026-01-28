"""Tests for CLI commands."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from typer.testing import CliRunner

from cve_exchange.cli import app, format_time_window, get_vuln_type_cli
from cve_exchange.schemas import CVEStock, ExploitMaturity, TrendDirection
from cve_exchange.tui.type_detection import _TYPE_CACHE

runner = CliRunner()


@pytest.fixture(autouse=True)
def clear_type_cache():
    """Clear the type detection cache before each test to avoid cache pollution."""
    _TYPE_CACHE.clear()
    yield
    _TYPE_CACHE.clear()


# === Helper Functions Tests ===


class TestGetVulnTypeCli:
    """Tests for get_vuln_type_cli helper function."""

    def test_vuln_type_from_cwe_rce(self):
        """Test RCE detection from CWE-94 (Code Injection)."""
        cve = CVEStock(cve_id="CVE-2024-1234", cwe="CWE-94")
        result = get_vuln_type_cli(cve)
        assert "RCE" in result

    def test_vuln_type_from_cwe_cmdi(self):
        """Test Command Injection detection from CWE-78."""
        cve = CVEStock(cve_id="CVE-2024-1234", cwe="CWE-78")
        result = get_vuln_type_cli(cve)
        assert "CMDI" in result

    def test_vuln_type_from_cwe_sqli(self):
        """Test SQL Injection detection from CWE-89."""
        cve = CVEStock(cve_id="CVE-2024-1234", cwe="CWE-89")
        result = get_vuln_type_cli(cve)
        assert "SQLI" in result

    def test_vuln_type_from_cwe_xss(self):
        """Test XSS detection from CWE-79."""
        cve = CVEStock(cve_id="CVE-2024-1234", cwe="CWE-79")
        result = get_vuln_type_cli(cve)
        assert "XSS" in result

    def test_vuln_type_from_cwe_path_traversal(self):
        """Test Path Traversal detection from CWE-22."""
        cve = CVEStock(cve_id="CVE-2024-1234", cwe="CWE-22")
        result = get_vuln_type_cli(cve)
        assert "PATH" in result

    def test_vuln_type_from_cwe_ssrf(self):
        """Test SSRF detection from CWE-918."""
        cve = CVEStock(cve_id="CVE-2024-1234", cwe="CWE-918")
        result = get_vuln_type_cli(cve)
        assert "SSRF" in result

    def test_vuln_type_from_cwe_xxe(self):
        """Test XXE detection from CWE-611."""
        cve = CVEStock(cve_id="CVE-2024-1234", cwe="CWE-611")
        result = get_vuln_type_cli(cve)
        assert "XXE" in result

    def test_vuln_type_from_cwe_auth(self):
        """Test Auth Bypass detection from CWE-287."""
        cve = CVEStock(cve_id="CVE-2024-1234", cwe="CWE-287")
        result = get_vuln_type_cli(cve)
        assert "AUTH" in result

    def test_vuln_type_from_cwe_priv_esc(self):
        """Test Privilege Escalation detection from CWE-269."""
        cve = CVEStock(cve_id="CVE-2024-1234", cwe="CWE-269")
        result = get_vuln_type_cli(cve)
        assert "PRIV" in result

    def test_vuln_type_from_cwe_memory(self):
        """Test Memory Corruption detection from CWE-416 (UAF)."""
        cve = CVEStock(cve_id="CVE-2024-1234", cwe="CWE-416")
        result = get_vuln_type_cli(cve)
        assert "MEM" in result

    def test_vuln_type_from_cwe_deserialization(self):
        """Test Deserialization detection from CWE-502."""
        cve = CVEStock(cve_id="CVE-2024-1234", cwe="CWE-502")
        result = get_vuln_type_cli(cve)
        assert "DESR" in result

    def test_vuln_type_from_cwe_json_array(self):
        """Test CWE detection from JSON array format."""
        cve = CVEStock(cve_id="CVE-2024-1234", cwe='["CWE-22", "CWE-79"]')
        result = get_vuln_type_cli(cve)
        assert "PATH" in result  # First CWE takes precedence

    def test_vuln_type_from_cwe_comma_separated(self):
        """Test CWE detection from comma-separated format."""
        cve = CVEStock(cve_id="CVE-2024-1234", cwe="CWE-89, CWE-79")
        result = get_vuln_type_cli(cve)
        assert "SQLI" in result  # First CWE takes precedence

    def test_vuln_type_from_vuln_types_list(self):
        """Test vuln type from vuln_types field."""
        cve = CVEStock(cve_id="CVE-2024-1234", vuln_types=["Auth Bypass", "XSS"])
        result = get_vuln_type_cli(cve)
        assert "AUTH" in result

    def test_vuln_type_from_is_rce_flag(self):
        """Test RCE detection from is_rce flag."""
        cve = CVEStock(cve_id="CVE-2024-1234", is_rce=True)
        result = get_vuln_type_cli(cve)
        assert "RCE" in result

    def test_vuln_type_from_description_rce(self):
        """Test RCE detection from description keywords."""
        cve = CVEStock(
            cve_id="CVE-2024-1234",
            description="A remote code execution vulnerability allows attackers to execute arbitrary code.",
        )
        result = get_vuln_type_cli(cve)
        assert "RCE" in result

    def test_vuln_type_from_description_sql_injection(self):
        """Test SQL Injection detection from description."""
        cve = CVEStock(
            cve_id="CVE-2024-1234",
            description="A SQL injection vulnerability in the login form.",
        )
        result = get_vuln_type_cli(cve)
        assert "SQLI" in result

    def test_vuln_type_from_description_buffer_overflow(self):
        """Test Memory Corruption detection from description."""
        cve = CVEStock(
            cve_id="CVE-2024-1234",
            description="A buffer overflow in the parsing module leads to memory corruption.",
        )
        result = get_vuln_type_cli(cve)
        assert "MEM" in result

    def test_vuln_type_from_description_auth_bypass(self):
        """Test Auth Bypass detection from description."""
        cve = CVEStock(
            cve_id="CVE-2024-1234",
            description="Authentication bypass allows unauthenticated access to admin panel.",
        )
        result = get_vuln_type_cli(cve)
        assert "AUTH" in result

    def test_vuln_type_high_cvss_unauth_network(self):
        """Test RCE fallback for high CVSS with unauth network access."""
        cve = CVEStock(
            cve_id="CVE-2024-1234",
            cvss_v3_score=9.8,
            attack_vector="network",
            requires_auth="false",
        )
        result = get_vuln_type_cli(cve)
        assert "RCE" in result

    def test_vuln_type_fallback_network(self):
        """Test VULN fallback for network attack vector."""
        cve = CVEStock(cve_id="CVE-2024-1234", attack_vector="network")
        result = get_vuln_type_cli(cve)
        assert "VULN" in result

    def test_vuln_type_fallback_local(self):
        """Test PRIV fallback for local attack vector."""
        cve = CVEStock(cve_id="CVE-2024-1234", attack_vector="local")
        result = get_vuln_type_cli(cve)
        assert "PRIV" in result

    def test_vuln_type_default_fallback(self):
        """Test CONF fallback when no other type detected."""
        cve = CVEStock(cve_id="CVE-2024-1234")
        result = get_vuln_type_cli(cve)
        assert "CONF" in result


class TestFormatTimeWindow:
    """Tests for format_time_window helper function."""

    def test_format_minutes(self):
        """Test formatting minutes."""
        assert format_time_window(0.167) == "10m"
        assert format_time_window(0.5) == "30m"

    def test_format_hours(self):
        """Test formatting hours."""
        assert format_time_window(1) == "1h"
        assert format_time_window(12) == "12h"
        assert format_time_window(24) == "1d"

    def test_format_days(self):
        """Test formatting days."""
        assert format_time_window(48) == "2d"
        assert format_time_window(72) == "3d"
        assert format_time_window(168) == "7d"

    def test_format_weeks(self):
        """Test formatting weeks (as days)."""
        assert format_time_window(336) == "14d"


# === Init Command Tests ===


class TestInitCommand:
    """Tests for the init command."""

    def test_init_creates_database(self, tmp_path):
        """Test init command creates database."""
        db_path = tmp_path / ".cveexchange" / "cve_exchange.db"
        db_path.parent.mkdir(parents=True, exist_ok=True)

        with (
            patch("cve_exchange.cli.core.settings") as mock_settings,
            patch("cve_exchange.cli.core.init_database") as mock_init_db,
        ):
            mock_settings.db_path = db_path
            mock_settings.ensure_dirs = MagicMock()

            result = runner.invoke(app, ["init"])

            assert result.exit_code == 0
            assert "Initializing CVE Exchange" in result.stdout
            mock_settings.ensure_dirs.assert_called_once()

    def test_init_shows_next_steps(self, tmp_path):
        """Test init command shows next steps."""
        db_path = tmp_path / ".cveexchange" / "cve_exchange.db"
        db_path.parent.mkdir(parents=True, exist_ok=True)

        with (
            patch("cve_exchange.cli.core.settings") as mock_settings,
            patch("cve_exchange.cli.core.init_database") as mock_init_db,
        ):
            mock_settings.db_path = db_path
            mock_settings.ensure_dirs = MagicMock()

            result = runner.invoke(app, ["init"])

            assert result.exit_code == 0
            assert "Next steps" in result.stdout
            assert "cveexchange update" in result.stdout
            assert "cveexchange tui" in result.stdout

    def test_init_handles_error(self, tmp_path):
        """Test init command handles errors gracefully."""
        with patch("cve_exchange.cli.core.settings") as mock_settings:
            mock_settings.ensure_dirs.side_effect = PermissionError("Access denied")

            result = runner.invoke(app, ["init"])

            assert result.exit_code == 1
            assert "Error" in result.stdout


# === Update Command Tests ===


class TestUpdateCommand:
    """Tests for the update command."""

    def test_update_initializes_db_if_missing(self, tmp_path):
        """Test update command creates DB if it doesn't exist."""
        db_path = tmp_path / "test.db"

        with (
            patch("cve_exchange.cli.core.settings") as mock_settings,
            patch("cve_exchange.cli.core.init_database") as mock_init_db,
            patch("cve_exchange.sync.run_sync", new_callable=AsyncMock) as mock_sync,
        ):
            mock_settings.db_path = db_path
            mock_settings.ensure_dirs = MagicMock()
            mock_sync.return_value = {
                "sources": {},
                "totals": {"cves_processed": 0, "intel_updated": 0, "errors": 0},
                "duration_seconds": 1.0,
            }

            result = runner.invoke(app, ["update"])

            assert "Database not found, initializing" in result.stdout
            mock_init_db.assert_called()

    def test_update_with_specific_sources(self, tmp_path):
        """Test update command with specific sources."""
        db_path = tmp_path / "test.db"
        db_path.touch()

        with (
            patch("cve_exchange.cli.core.settings") as mock_settings,
            patch("cve_exchange.sync.run_sync", new_callable=AsyncMock) as mock_sync,
        ):
            mock_settings.db_path = db_path
            mock_settings.ensure_dirs = MagicMock()
            mock_sync.return_value = {
                "sources": {
                    "nvd": {"fetched": 100, "processed": 100},
                },
                "totals": {"cves_processed": 100, "intel_updated": 50, "errors": 0},
                "duration_seconds": 5.0,
            }

            result = runner.invoke(app, ["update", "--sources", "nvd"])

            assert result.exit_code == 0
            assert "nvd" in result.stdout
            mock_sync.assert_called_once()
            call_kwargs = mock_sync.call_args[1]
            assert call_kwargs["sources"] == ["nvd"]

    def test_update_with_force_flag(self, tmp_path):
        """Test update command with force flag."""
        db_path = tmp_path / "test.db"
        db_path.touch()

        with (
            patch("cve_exchange.cli.core.settings") as mock_settings,
            patch("cve_exchange.sync.run_sync", new_callable=AsyncMock) as mock_sync,
        ):
            mock_settings.db_path = db_path
            mock_settings.ensure_dirs = MagicMock()
            mock_sync.return_value = {
                "sources": {},
                "totals": {"cves_processed": 0, "intel_updated": 0, "errors": 0},
                "duration_seconds": 1.0,
            }

            result = runner.invoke(app, ["update", "--force"])

            assert result.exit_code == 0
            assert "Force mode" in result.stdout
            mock_sync.assert_called_once()
            call_kwargs = mock_sync.call_args[1]
            assert call_kwargs["force"] is True

    def test_update_displays_results_table(self, tmp_path):
        """Test update command displays results table."""
        db_path = tmp_path / "test.db"
        db_path.touch()

        with (
            patch("cve_exchange.cli.core.settings") as mock_settings,
            patch("cve_exchange.sync.run_sync", new_callable=AsyncMock) as mock_sync,
        ):
            mock_settings.db_path = db_path
            mock_settings.ensure_dirs = MagicMock()
            mock_sync.return_value = {
                "sources": {
                    "nvd": {"fetched": 100, "processed": 100},
                    "cisa_kev": {"fetched": 50, "processed": 50},
                    "epss": {"error": "Connection timeout"},
                    "exploitdb": {"skipped": True},
                },
                "totals": {"cves_processed": 150, "intel_updated": 75, "errors": 1},
                "duration_seconds": 10.5,
            }

            result = runner.invoke(app, ["update"])

            assert result.exit_code == 0
            assert "SYNC RESULTS" in result.stdout
            assert "SOURCE" in result.stdout
            assert "CVEs Processed" in result.stdout
            assert "150" in result.stdout

    def test_update_handles_sync_error(self, tmp_path):
        """Test update command handles sync errors."""
        db_path = tmp_path / "test.db"
        db_path.touch()

        with (
            patch("cve_exchange.cli.core.settings") as mock_settings,
            patch("cve_exchange.sync.run_sync", new_callable=AsyncMock) as mock_sync,
        ):
            mock_settings.db_path = db_path
            mock_settings.ensure_dirs = MagicMock()
            mock_sync.side_effect = Exception("Network error")

            result = runner.invoke(app, ["update"])

            assert result.exit_code == 1
            assert "Error during sync" in result.stdout


# === TUI Command Tests ===


class TestTuiCommand:
    """Tests for the tui command."""

    def test_tui_requires_database(self, tmp_path):
        """Test TUI command requires database to exist."""
        db_path = tmp_path / "nonexistent.db"

        with patch("cve_exchange.cli.core.settings") as mock_settings:
            mock_settings.db_path = db_path

            result = runner.invoke(app, ["tui"])

            assert result.exit_code == 1
            assert "Database not found" in result.stdout
            assert "cveexchange init" in result.stdout

    def test_tui_launches_with_database(self, tmp_path):
        """Test TUI command launches when database exists."""
        db_path = tmp_path / "test.db"
        db_path.touch()

        with (
            patch("cve_exchange.cli.core.settings") as mock_settings,
            patch("cve_exchange.cli.run_app") as mock_run_app,
        ):
            mock_settings.db_path = db_path

            result = runner.invoke(app, ["tui"])

            assert result.exit_code == 0
            mock_run_app.assert_called_once_with(db_path)


# === Sources Command Tests ===


class TestSourcesCommand:
    """Tests for the sources command."""

    def test_sources_lists_all_sources(self):
        """Test sources command lists all available sources."""
        result = runner.invoke(app, ["sources"])

        assert result.exit_code == 0
        assert "AVAILABLE DATA SOURCES" in result.stdout
        assert "nvd" in result.stdout
        assert "cisa_kev" in result.stdout
        assert "epss" in result.stdout
        assert "exploitdb" in result.stdout

    def test_sources_shows_default_status(self):
        """Test sources command shows default status."""
        result = runner.invoke(app, ["sources"])

        assert result.exit_code == 0
        # Column header may be truncated to "DEF..." in narrow terminals
        assert "DEF" in result.stdout  # Column header
        assert "Yes" in result.stdout or "No" in result.stdout

    def test_sources_shows_descriptions(self):
        """Test sources command shows source descriptions."""
        result = runner.invoke(app, ["sources"])

        assert result.exit_code == 0
        assert "National Vulnerability Database" in result.stdout
        assert "Known Exploited Vulnerabilities" in result.stdout


# === Top Command Tests ===


class TestTopCommand:
    """Tests for the top command."""

    def test_top_default(self, populated_db):
        """Test top command with defaults."""
        with patch("cve_exchange.cli.listings.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["top", "--limit", "5"])
            assert result.exit_code == 0
            assert "CVE EXCHANGE" in result.stdout or "TICKER" in result.stdout

    def test_top_with_sort_options(self, populated_db):
        """Test top command with different sort options."""
        with patch("cve_exchange.cli.listings.init_database") as mock_init:
            mock_init.return_value = populated_db

            # Test recency sort
            result = runner.invoke(app, ["top", "--sort", "recency"])
            assert result.exit_code == 0
            assert "MOST RECENT" in result.stdout

            # Test published sort
            result = runner.invoke(app, ["top", "--sort", "published"])
            assert result.exit_code == 0
            assert "NEWLY PUBLISHED" in result.stdout

            # Test change sort
            result = runner.invoke(app, ["top", "--sort", "change"])
            assert result.exit_code == 0
            assert "TOP MOVERS" in result.stdout

    def test_top_with_min_score(self, populated_db):
        """Test top command with minimum score filter."""
        with patch("cve_exchange.cli.listings.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["top", "--min-score", "50"])
            assert result.exit_code == 0

    def test_top_with_window(self, populated_db):
        """Test top command with time window."""
        with patch("cve_exchange.cli.listings.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["top", "--window", "24"])
            assert result.exit_code == 0

    def test_top_no_database(self, tmp_path):
        """Test top command without database."""
        db_path = tmp_path / "nonexistent.db"

        with patch("cve_exchange.cli.listings.settings") as mock_settings:
            mock_settings.db_path = db_path

            result = runner.invoke(app, ["top"])

            assert result.exit_code == 1
            assert "Database not found" in result.stdout

    def test_top_empty_database(self, db_manager):
        """Test top command with empty database."""
        with patch("cve_exchange.cli.listings.init_database") as mock_init:
            mock_init.return_value = db_manager

            result = runner.invoke(app, ["top"])

            assert result.exit_code == 0
            assert "No CVEs found" in result.stdout


# === Fresh Command Tests ===


class TestFreshCommand:
    """Tests for the fresh command."""

    def test_fresh_default(self, populated_db):
        """Test fresh command with defaults."""
        with patch("cve_exchange.cli.listings.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["fresh"])
            assert result.exit_code == 0

    def test_fresh_with_custom_window(self, populated_db):
        """Test fresh command with custom window."""
        with patch("cve_exchange.cli.listings.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["fresh", "--window", "0.5"])
            assert result.exit_code == 0
            assert "30m" in result.stdout

    def test_fresh_with_limit(self, populated_db):
        """Test fresh command with limit."""
        with patch("cve_exchange.cli.listings.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["fresh", "--limit", "10"])
            assert result.exit_code == 0

    def test_fresh_no_database(self, tmp_path):
        """Test fresh command without database."""
        db_path = tmp_path / "nonexistent.db"

        with patch("cve_exchange.cli.listings.settings") as mock_settings:
            mock_settings.db_path = db_path

            result = runner.invoke(app, ["fresh"])

            assert result.exit_code == 1
            assert "Database not found" in result.stdout

    def test_fresh_no_recent_cves(self, db_manager):
        """Test fresh command when no CVEs in window."""
        with patch("cve_exchange.cli.listings.init_database") as mock_init:
            mock_init.return_value = db_manager

            # Use a very short window to get no results
            result = runner.invoke(app, ["fresh", "--window", "0.001"])

            assert result.exit_code == 0
            assert "No CVEs modified" in result.stdout


# === Stats Command Tests ===


class TestStatsCommand:
    """Tests for the stats command."""

    def test_stats(self, populated_db):
        """Test stats command."""
        with patch("cve_exchange.cli.core.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["stats"])
            assert result.exit_code == 0
            assert "MARKET OVERVIEW" in result.stdout

    def test_stats_shows_all_sections(self, populated_db):
        """Test stats command shows all sections."""
        with patch("cve_exchange.cli.core.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["stats"])

            assert result.exit_code == 0
            assert "Total CVEs" in result.stdout
            assert "CRITICAL" in result.stdout
            assert "KEV Listed" in result.stdout
            assert "MARKET ACTIVITY" in result.stdout

    def test_stats_no_database(self, tmp_path):
        """Test stats command without database."""
        db_path = tmp_path / "nonexistent.db"

        with patch("cve_exchange.cli.core.settings") as mock_settings:
            mock_settings.db_path = db_path

            result = runner.invoke(app, ["stats"])

            assert result.exit_code == 1
            assert "Database not found" in result.stdout


# === Show Command Tests ===


class TestShowCommand:
    """Tests for the show command."""

    def test_show_cve(self, populated_db):
        """Test showing CVE details."""
        with patch("cve_exchange.cli.listings.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["show", "CVE-2024-99999"])
            assert result.exit_code == 0
            assert "CVE-2024-99999" in result.stdout

    def test_show_cve_details(self, populated_db):
        """Test show command displays all details."""
        with patch("cve_exchange.cli.listings.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["show", "CVE-2024-99999"])

            assert result.exit_code == 0
            assert "TYPE" in result.stdout
            assert "HOT SCORE" in result.stdout
            assert "DESCRIPTION" in result.stdout

    def test_show_cve_json_output(self, populated_db):
        """Test show command with JSON output."""
        with patch("cve_exchange.cli.listings.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["show", "CVE-2024-99999", "--json"])

            assert result.exit_code == 0
            # The JSON output contains valid JSON structure
            # Check for JSON-like patterns in output
            assert '"cve_id"' in result.stdout
            assert '"CVE-2024-99999"' in result.stdout
            assert '"hot_score"' in result.stdout
            assert '"exploit_maturity"' in result.stdout

    def test_show_cve_not_found(self, populated_db):
        """Test showing non-existent CVE."""
        with patch("cve_exchange.cli.listings.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["show", "CVE-0000-00000"])
            # Expect exit code 1 for not found
            assert result.exit_code == 1
            assert "not found" in result.stdout.lower()

    def test_show_cve_case_insensitive(self, populated_db):
        """Test show command is case insensitive."""
        with patch("cve_exchange.cli.listings.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["show", "cve-2024-99999"])
            assert result.exit_code == 0
            assert "CVE-2024-99999" in result.stdout

    def test_show_no_database(self, tmp_path):
        """Test show command without database."""
        db_path = tmp_path / "nonexistent.db"

        with patch("cve_exchange.cli.listings.settings") as mock_settings:
            mock_settings.db_path = db_path

            result = runner.invoke(app, ["show", "CVE-2024-1234"])

            assert result.exit_code == 1
            assert "Database not found" in result.stdout


# === Watchlist Command Tests ===


class TestWatchlistCommand:
    """Tests for the watchlist command."""

    def test_watchlist_list(self, populated_db):
        """Test watchlist list command."""
        with patch("cve_exchange.cli.collections.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["watchlist"])
            assert result.exit_code == 0
            assert "WATCHLIST" in result.stdout

    def test_watchlist_list_explicit(self, populated_db):
        """Test watchlist list command with explicit action."""
        with patch("cve_exchange.cli.collections.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["watchlist", "list"])
            assert result.exit_code == 0
            assert "WATCHLIST" in result.stdout

    def test_watchlist_add(self, populated_db):
        """Test adding to watchlist."""
        with patch("cve_exchange.cli.collections.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["watchlist", "add", "CVE-2024-88888"])
            assert result.exit_code == 0
            assert "Added" in result.stdout

    def test_watchlist_add_without_prefix(self, populated_db):
        """Test adding to watchlist without CVE- prefix."""
        with patch("cve_exchange.cli.collections.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["watchlist", "add", "2024-77777"])
            assert result.exit_code == 0
            # Should auto-add CVE- prefix

    def test_watchlist_add_duplicate(self, populated_db):
        """Test adding duplicate to watchlist."""
        with patch("cve_exchange.cli.collections.init_database") as mock_init:
            mock_init.return_value = populated_db

            # CVE-2024-99999 is already in watchlist from fixture
            result = runner.invoke(app, ["watchlist", "add", "CVE-2024-99999"])
            assert result.exit_code == 0
            assert "already in watchlist" in result.stdout

    def test_watchlist_add_missing_cve_id(self, populated_db):
        """Test adding to watchlist without CVE ID."""
        with patch("cve_exchange.cli.collections.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["watchlist", "add"])
            # Typer returns exit code 2 for missing required arguments
            assert result.exit_code == 2
            assert "Missing argument" in result.output

    def test_watchlist_remove(self, populated_db):
        """Test removing from watchlist."""
        with patch("cve_exchange.cli.collections.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["watchlist", "remove", "CVE-2024-99999"])
            assert result.exit_code == 0
            assert "Removed" in result.stdout

    def test_watchlist_remove_not_found(self, populated_db):
        """Test removing non-existent from watchlist."""
        with patch("cve_exchange.cli.collections.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["watchlist", "remove", "CVE-9999-99999"])
            assert result.exit_code == 0
            assert "not found in watchlist" in result.stdout

    def test_watchlist_remove_missing_cve_id(self, populated_db):
        """Test removing from watchlist without CVE ID."""
        with patch("cve_exchange.cli.collections.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["watchlist", "remove"])
            # Typer returns exit code 2 for missing required arguments
            assert result.exit_code == 2
            assert "Missing argument" in result.output

    def test_watchlist_unknown_action(self, populated_db):
        """Test watchlist with unknown action."""
        with patch("cve_exchange.cli.collections.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["watchlist", "invalid"])
            # Typer returns exit code 2 for unknown commands
            assert result.exit_code == 2
            assert "No such command" in result.output

    def test_watchlist_no_database(self, tmp_path):
        """Test watchlist command without database."""
        db_path = tmp_path / "nonexistent.db"

        with patch("cve_exchange.cli.collections.settings") as mock_settings:
            mock_settings.db_path = db_path

            result = runner.invoke(app, ["watchlist"])

            assert result.exit_code == 1
            assert "Database not found" in result.stdout

    def test_watchlist_empty(self, db_manager):
        """Test watchlist when empty."""
        with patch("cve_exchange.cli.collections.init_database") as mock_init:
            mock_init.return_value = db_manager

            result = runner.invoke(app, ["watchlist"])

            assert result.exit_code == 0
            assert "Watchlist is empty" in result.stdout


# === Portfolio Command Tests ===


class TestPortfolioCommand:
    """Tests for the portfolio command."""

    def test_portfolio_list(self, populated_db):
        """Test portfolio list command."""
        with patch("cve_exchange.cli.collections.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["portfolio"])
            assert result.exit_code == 0
            assert "PORTFOLIO" in result.stdout

    def test_portfolio_list_explicit(self, populated_db):
        """Test portfolio list command with explicit action."""
        with patch("cve_exchange.cli.collections.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["portfolio", "list"])
            assert result.exit_code == 0
            assert "PORTFOLIO" in result.stdout

    def test_portfolio_add(self, populated_db):
        """Test adding to portfolio."""
        with patch("cve_exchange.cli.collections.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(
                app, ["portfolio", "add", "CVE-2024-88888", "--category", "tracking"]
            )
            assert result.exit_code == 0
            assert "Added" in result.stdout

    def test_portfolio_add_with_category(self, populated_db):
        """Test adding to portfolio with category."""
        with patch("cve_exchange.cli.collections.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(
                app, ["portfolio", "add", "CVE-2024-77777", "--category", "investigating"]
            )
            assert result.exit_code == 0
            assert "Added" in result.stdout
            assert "investigating" in result.stdout

    def test_portfolio_add_missing_cve_id(self, populated_db):
        """Test adding to portfolio without CVE ID."""
        with patch("cve_exchange.cli.collections.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["portfolio", "add"])
            # Typer returns exit code 2 for missing required arguments
            assert result.exit_code == 2
            assert "Missing argument" in result.output

    def test_portfolio_remove(self, populated_db):
        """Test removing from portfolio."""
        with patch("cve_exchange.cli.collections.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["portfolio", "remove", "CVE-2024-99999"])
            assert result.exit_code == 0
            assert "Removed" in result.stdout

    def test_portfolio_remove_not_found(self, populated_db):
        """Test removing non-existent from portfolio."""
        with patch("cve_exchange.cli.collections.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["portfolio", "remove", "CVE-9999-99999"])
            assert result.exit_code == 0
            assert "not found in portfolio" in result.stdout

    def test_portfolio_remove_missing_cve_id(self, populated_db):
        """Test removing from portfolio without CVE ID."""
        with patch("cve_exchange.cli.collections.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["portfolio", "remove"])
            # Typer returns exit code 2 for missing required arguments
            assert result.exit_code == 2
            assert "Missing argument" in result.output

    def test_portfolio_unknown_action(self, populated_db):
        """Test portfolio with unknown action."""
        with patch("cve_exchange.cli.collections.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["portfolio", "invalid"])
            # Typer returns exit code 2 for unknown commands
            assert result.exit_code == 2
            assert "No such command" in result.output

    def test_portfolio_filter_by_category(self, populated_db):
        """Test adding to portfolio with specific category."""
        with patch("cve_exchange.cli.collections.init_database") as mock_init:
            mock_init.return_value = populated_db

            # --category is an option for the add command, not the main portfolio command
            result = runner.invoke(app, ["portfolio", "add", "CVE-2024-1111", "--category", "remediated"])
            assert result.exit_code == 0

    def test_portfolio_no_database(self, tmp_path):
        """Test portfolio command without database."""
        db_path = tmp_path / "nonexistent.db"

        with patch("cve_exchange.cli.collections.settings") as mock_settings:
            mock_settings.db_path = db_path

            result = runner.invoke(app, ["portfolio"])

            assert result.exit_code == 1
            assert "Database not found" in result.stdout

    def test_portfolio_empty(self, db_manager):
        """Test portfolio when empty."""
        with patch("cve_exchange.cli.collections.init_database") as mock_init:
            mock_init.return_value = db_manager

            result = runner.invoke(app, ["portfolio"])

            assert result.exit_code == 0
            assert "Portfolio is empty" in result.stdout


# === Report Command Tests ===


class TestReportCommand:
    """Tests for the report command."""

    def test_report_generates_files(self, populated_db, tmp_path):
        """Test report command generates output files."""
        with patch("cve_exchange.cli.core.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["report", "--output-dir", str(tmp_path)])

            assert result.exit_code == 0
            assert "Report generated successfully" in result.stdout
            assert (tmp_path / "report_latest.md").exists()
            assert (tmp_path / "export_latest.json").exists()

    def test_report_markdown_content(self, populated_db, tmp_path):
        """Test report markdown content."""
        with patch("cve_exchange.cli.core.init_database") as mock_init:
            mock_init.return_value = populated_db

            runner.invoke(app, ["report", "--output-dir", str(tmp_path)])

            md_content = (tmp_path / "report_latest.md").read_text()
            assert "CVE Exchange Report" in md_content
            assert "Market Summary" in md_content
            assert "Top Critical CVEs" in md_content

    def test_report_json_content(self, populated_db, tmp_path):
        """Test report JSON content."""
        with patch("cve_exchange.cli.core.init_database") as mock_init:
            mock_init.return_value = populated_db

            runner.invoke(app, ["report", "--output-dir", str(tmp_path)])

            json_content = json.loads((tmp_path / "export_latest.json").read_text())
            assert "metadata" in json_content
            assert "summary" in json_content
            assert "cves" in json_content

    def test_report_with_window(self, populated_db, tmp_path):
        """Test report with custom window."""
        with patch("cve_exchange.cli.core.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(
                app, ["report", "--window", "24", "--output-dir", str(tmp_path)]
            )

            assert result.exit_code == 0

    def test_report_markdown_only(self, populated_db, tmp_path):
        """Test report with markdown only."""
        with patch("cve_exchange.cli.core.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(
                app, ["report", "--output-dir", str(tmp_path), "--no-json"]
            )

            assert result.exit_code == 0
            assert (tmp_path / "report_latest.md").exists()
            # JSON should not be created
            assert not (tmp_path / "export_latest.json").exists()

    def test_report_json_only(self, populated_db, tmp_path):
        """Test report with JSON only."""
        with patch("cve_exchange.cli.core.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(
                app, ["report", "--output-dir", str(tmp_path), "--no-markdown"]
            )

            assert result.exit_code == 0
            assert (tmp_path / "export_latest.json").exists()
            # Markdown should not be created
            assert not (tmp_path / "report_latest.md").exists()

    def test_report_no_database(self, tmp_path):
        """Test report command without database."""
        db_path = tmp_path / "nonexistent.db"

        with patch("cve_exchange.cli.core.settings") as mock_settings:
            mock_settings.db_path = db_path

            result = runner.invoke(app, ["report"])

            assert result.exit_code == 1
            assert "Database not found" in result.stdout


# === Vacuum Command Tests ===


class TestVacuumCommand:
    """Tests for the vacuum command."""

    def test_vacuum_optimizes_database(self, populated_db, tmp_path):
        """Test vacuum command optimizes database."""
        # Create a temp db path that we can measure
        db_path = tmp_path / "vacuum_test.db"
        db_path.parent.mkdir(parents=True, exist_ok=True)

        with (
            patch("cve_exchange.cli.core.init_database") as mock_init,
            patch("cve_exchange.cli.core.settings") as mock_settings,
        ):
            mock_init.return_value = populated_db
            mock_settings.db_path = db_path
            # Create the file so exists() returns True
            db_path.touch()

            result = runner.invoke(app, ["vacuum"])

            assert result.exit_code == 0
            assert "Database optimization complete" in result.stdout

    def test_vacuum_shows_statistics(self, populated_db, tmp_path):
        """Test vacuum command shows statistics."""
        db_path = tmp_path / "vacuum_test.db"
        db_path.touch()

        with (
            patch("cve_exchange.cli.core.init_database") as mock_init,
            patch("cve_exchange.cli.core.settings") as mock_settings,
        ):
            mock_init.return_value = populated_db
            mock_settings.db_path = db_path

            result = runner.invoke(app, ["vacuum"])

            assert result.exit_code == 0
            assert "Price history removed" in result.stdout
            assert "Alerts cleaned" in result.stdout
            assert "Size before" in result.stdout
            assert "Size after" in result.stdout

    def test_vacuum_no_database(self, tmp_path):
        """Test vacuum command without database."""
        db_path = tmp_path / "nonexistent.db"

        with patch("cve_exchange.cli.core.settings") as mock_settings:
            mock_settings.db_path = db_path

            result = runner.invoke(app, ["vacuum"])

            assert result.exit_code == 1
            assert "Database not found" in result.stdout


# === Main Callback Tests ===


class TestMainCallback:
    """Tests for the main CLI callback."""

    def test_version_flag(self):
        """Test --version flag prints version."""
        result = runner.invoke(app, ["--version"])

        assert result.exit_code == 0
        assert "CVE Exchange" in result.output
        assert "3.0.0" in result.output

    def test_version_short_flag(self):
        """Test -v flag prints version."""
        result = runner.invoke(app, ["-v"])

        assert result.exit_code == 0
        assert "CVE Exchange" in result.output

    def test_no_args_shows_help(self):
        """Test that no arguments shows help."""
        result = runner.invoke(app, [])

        # May exit with 0 or 2 depending on Typer version, but should show help
        assert "Usage:" in result.output
        assert "Commands" in result.output

    def test_verbose_flag(self, populated_db, tmp_path):
        """Test --verbose flag sets logging."""
        db_path = tmp_path / "test.db"
        db_path.touch()

        with (
            patch("cve_exchange.cli.settings") as mock_settings,
            patch("cve_exchange.cli.setup_logging") as mock_setup,
            patch("cve_exchange.cli.init_database") as mock_init,
        ):
            mock_settings.db_path = db_path
            mock_init.return_value = populated_db

            runner.invoke(app, ["--verbose", "top"])

            mock_setup.assert_called_with(level="INFO")

    def test_debug_flag(self, populated_db, tmp_path):
        """Test --debug flag sets logging."""
        db_path = tmp_path / "test.db"
        db_path.touch()

        with (
            patch("cve_exchange.cli.settings") as mock_settings,
            patch("cve_exchange.cli.setup_logging") as mock_setup,
            patch("cve_exchange.cli.init_database") as mock_init,
        ):
            mock_settings.db_path = db_path
            mock_init.return_value = populated_db

            runner.invoke(app, ["--debug", "top"])

            mock_setup.assert_called_with(level="DEBUG")

    def test_help_command(self):
        """Test --help flag."""
        result = runner.invoke(app, ["--help"])

        assert result.exit_code == 0
        assert "Usage:" in result.stdout
        assert "init" in result.stdout
        assert "update" in result.stdout
        assert "tui" in result.stdout


# === Edge Cases and Error Handling ===


class TestEdgeCases:
    """Tests for edge cases and error handling."""

    def test_invalid_command(self):
        """Test invalid command."""
        result = runner.invoke(app, ["invalid_command"])

        assert result.exit_code != 0

    def test_top_with_invalid_sort(self, populated_db):
        """Test top command with invalid sort option."""
        with patch("cve_exchange.cli.init_database") as mock_init:
            mock_init.return_value = populated_db

            # Invalid sort should still work (falls back to default)
            result = runner.invoke(app, ["top", "--sort", "invalid"])
            assert result.exit_code == 0

    def test_show_with_special_characters(self, populated_db):
        """Test show command with special characters in CVE ID."""
        with patch("cve_exchange.cli.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["show", "CVE-2024-<script>"])
            assert result.exit_code == 1
            assert "not found" in result.stdout.lower()

    def test_report_creates_output_directory(self, populated_db, tmp_path):
        """Test report command creates output directory if it doesn't exist."""
        output_dir = tmp_path / "new" / "nested" / "directory"

        with patch("cve_exchange.cli.init_database") as mock_init:
            mock_init.return_value = populated_db

            result = runner.invoke(app, ["report", "--output-dir", str(output_dir)])

            assert result.exit_code == 0
            assert output_dir.exists()
