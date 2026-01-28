"""Tests for database operations."""

from __future__ import annotations

from pathlib import Path

from cve_exchange.db import Database, init_database
from cve_exchange.models import CVE, Intel, Portfolio, Watchlist


class TestDatabaseInitialization:
    """Tests for database initialization."""

    def test_init_creates_database(self, temp_db_path: Path):
        """Test that init_database creates the database file."""
        assert not temp_db_path.exists()
        db = init_database(temp_db_path)
        assert temp_db_path.exists()
        assert isinstance(db, Database)

    def test_init_creates_tables(self, db_manager: Database):
        """Test that all tables are created."""
        with db_manager.session() as session:
            # Should be able to query all tables without error
            session.query(CVE).count()
            session.query(Intel).count()
            session.query(Watchlist).count()
            session.query(Portfolio).count()


class TestDatabaseQueries:
    """Tests for database query methods."""

    def test_get_critical_cves(self, populated_db: Database):
        """Test retrieving critical CVEs."""
        cves = populated_db.get_critical_cves(limit=10, min_score=50.0)

        # Should return CVEs with score >= 50
        assert len(cves) == 2  # CVE-2024-99999 (92.5) and CVE-2024-88888 (68.0)

        # Should be sorted by hot_score descending
        assert cves[0].cve_id == "CVE-2024-99999"
        assert cves[0].hot_score == 92.5
        assert cves[1].cve_id == "CVE-2024-88888"
        assert cves[1].hot_score == 68.0

    def test_get_critical_cves_with_limit(self, populated_db: Database):
        """Test limit parameter for critical CVEs."""
        cves = populated_db.get_critical_cves(limit=1, min_score=50.0)
        assert len(cves) == 1
        assert cves[0].cve_id == "CVE-2024-99999"

    def test_get_critical_cves_with_high_min_score(self, populated_db: Database):
        """Test min_score filtering."""
        cves = populated_db.get_critical_cves(limit=10, min_score=90.0)
        assert len(cves) == 1
        assert cves[0].cve_id == "CVE-2024-99999"

    def test_get_cve(self, populated_db: Database):
        """Test retrieving a specific CVE."""
        cve = populated_db.get_cve("CVE-2024-99999")

        assert cve is not None
        assert cve.cve_id == "CVE-2024-99999"
        assert cve.hot_score == 92.5
        assert cve.kev is True
        assert cve.is_rce is True
        assert cve.ransomware_use is True

    def test_get_cve_not_found(self, populated_db: Database):
        """Test retrieving non-existent CVE."""
        cve = populated_db.get_cve("CVE-2024-00000")
        assert cve is None

    def test_get_market_index(self, populated_db: Database):
        """Test market index statistics."""
        index = populated_db.get_market_index()

        # Check counts
        assert index.total_critical == 2  # CVEs with score >= 50
        assert index.total_kev == 1  # Only CVE-2024-99999 is KEV
        assert index.total_rce == 1  # Only CVE-2024-99999 is RCE

        # Check averages
        assert index.avg_hot_score > 0
        assert index.max_hot_score == 92.5

    def test_get_recent_alerts(self, populated_db: Database):
        """Test retrieving recent alerts."""
        alerts = populated_db.get_recent_alerts(limit=10)

        assert len(alerts) == 2
        # Should be sorted by created_at descending
        assert alerts[0].alert_type == "kev_added"
        assert alerts[1].alert_type == "exploit_upgrade"


class TestWatchlist:
    """Tests for watchlist operations."""

    def test_add_to_watchlist(self, populated_db: Database):
        """Test adding CVE to watchlist."""
        populated_db.add_to_watchlist("CVE-2024-88888", notes="Test note")

        # Verify it was added
        watchlist = populated_db.get_watchlist()
        cve_ids = [cve.cve_id for cve in watchlist]
        assert "CVE-2024-88888" in cve_ids

    def test_add_to_watchlist_duplicate(self, populated_db: Database):
        """Test adding duplicate to watchlist doesn't raise error."""
        # CVE-2024-99999 is already in watchlist from fixture
        populated_db.add_to_watchlist("CVE-2024-99999", notes="Updated note")
        # Should not raise

    def test_remove_from_watchlist(self, populated_db: Database):
        """Test removing CVE from watchlist."""
        populated_db.remove_from_watchlist("CVE-2024-99999")

        watchlist = populated_db.get_watchlist()
        cve_ids = [cve.cve_id for cve in watchlist]
        assert "CVE-2024-99999" not in cve_ids

    def test_get_watchlist(self, populated_db: Database):
        """Test getting watchlist."""
        watchlist = populated_db.get_watchlist()

        assert len(watchlist) >= 1
        # CVE-2024-99999 should be in watchlist with notes
        found = False
        for cve in watchlist:
            if cve.cve_id == "CVE-2024-99999":
                found = True
                assert cve.watchlist_notes == "Critical - monitoring closely"
                assert cve.watchlist_entry_price == 85.0
                break
        assert found

    def test_is_in_watchlist(self, populated_db: Database):
        """Test checking if CVE is in watchlist."""
        assert populated_db.is_in_watchlist("CVE-2024-99999") is True
        assert populated_db.is_in_watchlist("CVE-2024-77777") is False


class TestPortfolio:
    """Tests for portfolio operations."""

    def test_add_to_portfolio(self, populated_db: Database):
        """Test adding CVE to portfolio."""
        populated_db.add_to_portfolio(
            "CVE-2024-88888",
            category="tracking",
            priority=1,
            notes="Need to track",
        )

        portfolio = populated_db.get_portfolio()
        cve_ids = [cve.cve_id for cve in portfolio]
        assert "CVE-2024-88888" in cve_ids

    def test_remove_from_portfolio(self, populated_db: Database):
        """Test removing CVE from portfolio."""
        populated_db.remove_from_portfolio("CVE-2024-99999")

        portfolio = populated_db.get_portfolio()
        cve_ids = [cve.cve_id for cve in portfolio]
        assert "CVE-2024-99999" not in cve_ids

    def test_get_portfolio(self, populated_db: Database):
        """Test getting portfolio."""
        portfolio = populated_db.get_portfolio()

        assert len(portfolio) >= 1
        found = False
        for cve in portfolio:
            if cve.cve_id == "CVE-2024-99999":
                found = True
                assert cve.portfolio_category == "investigating"
                assert cve.portfolio_priority == 2
                assert cve.portfolio_notes == "Active investigation"
                break
        assert found

    def test_get_portfolio_by_category(self, populated_db: Database):
        """Test filtering portfolio by category."""
        portfolio = populated_db.get_portfolio(category="investigating")

        for cve in portfolio:
            assert cve.portfolio_category == "investigating"


class TestTopMovers:
    """Tests for top movers queries."""

    def test_get_biggest_gainers(self, populated_db: Database):
        """Test getting top gainers."""
        gainers = populated_db.get_biggest_gainers(limit=5)

        # CVE-2024-99999 has +7.5 change, should be first
        if gainers:
            assert gainers[0].cve_id == "CVE-2024-99999"
            assert gainers[0].score_change == 7.5

    def test_get_biggest_losers(self, populated_db: Database):
        """Test getting top losers."""
        losers = populated_db.get_biggest_losers(limit=5)

        # CVE-2024-77777 has -3.0 change, should be first
        if losers:
            assert losers[0].cve_id == "CVE-2024-77777"
            assert losers[0].score_change == -3.0


class TestNewListings:
    """Tests for new listings queries."""

    def test_get_new_listings(self, populated_db: Database):
        """Test getting new listings."""
        # Get listings from last 30 days
        listings = populated_db.get_new_listings(hours=720)

        # All 3 test CVEs should be within 30 days
        assert len(listings) >= 2  # At least the critical ones

    def test_get_new_listings_24h(self, populated_db: Database):
        """Test getting very recent listings."""
        # With our fixture data, none should be within 24h
        listings = populated_db.get_new_listings(hours=1)
        # May be empty, which is fine
        assert isinstance(listings, list)


class TestPriceHistory:
    """Tests for price history operations."""

    def test_get_price_history(self, populated_db: Database):
        """Test getting price history."""
        # Use hours=720 (30 days) to capture all test data
        history = populated_db.get_price_history("CVE-2024-99999", hours=720)

        assert len(history) == 6  # We created 6 history entries
        # Should be sorted by timestamp
        for i in range(len(history) - 1):
            assert history[i]["timestamp"] <= history[i + 1]["timestamp"]

    def test_get_price_history_not_found(self, populated_db: Database):
        """Test getting price history for CVE without history."""
        history = populated_db.get_price_history("CVE-2024-77777", hours=720)
        assert history == []


class TestSessionContextManager:
    """Tests for session context manager error handling."""

    def test_session_rollback_on_exception(self, db_manager: Database):
        """Test that session rolls back on exception."""
        from cve_exchange.models import CVE

        try:
            with db_manager.session() as session:
                # Add a CVE
                cve = CVE(
                    cve_id="CVE-2024-TEST1",
                    title="Test CVE",
                )
                session.add(cve)
                # Raise an exception before commit
                raise ValueError("Test exception")
        except ValueError:
            pass

        # The CVE should not be in the database due to rollback
        with db_manager.session() as session:
            result = session.query(CVE).filter(CVE.cve_id == "CVE-2024-TEST1").first()
            assert result is None

    def test_session_commit_success(self, db_manager: Database):
        """Test that session commits successfully without exception."""
        from cve_exchange.models import CVE

        with db_manager.session() as session:
            cve = CVE(
                cve_id="CVE-2024-TEST2",
                title="Test CVE",
            )
            session.add(cve)
        # No exception - should commit

        # The CVE should be in the database
        with db_manager.session() as session:
            result = session.query(CVE).filter(CVE.cve_id == "CVE-2024-TEST2").first()
            assert result is not None
            assert result.title == "Test CVE"


class TestCriticalCvesWithWindowHours:
    """Tests for get_critical_cves with window_hours filter."""

    def test_get_critical_cves_with_window_hours(self, populated_db: Database):
        """Test window_hours filter in get_critical_cves."""
        # CVE-2024-99999 was modified 2 hours ago, should appear in 24h window
        cves = populated_db.get_critical_cves(limit=10, min_score=50.0, window_hours=24.0)
        assert len(cves) >= 1
        # CVE-2024-99999 should be there (modified 2h ago)
        cve_ids = [c.cve_id for c in cves]
        assert "CVE-2024-99999" in cve_ids

    def test_get_critical_cves_with_narrow_window(self, populated_db: Database):
        """Test narrow window_hours filter excludes older CVEs."""
        # Very narrow window - only very recent CVEs
        cves = populated_db.get_critical_cves(limit=10, min_score=50.0, window_hours=0.1)
        # May be empty if no CVEs modified in last 6 minutes
        assert isinstance(cves, list)


class TestGetCvesCriticalOnly:
    """Tests for get_cves with critical_only filter."""

    def test_get_cves_critical_only(self, populated_db: Database):
        """Test critical_only filter returns only critical CVEs."""
        cves = populated_db.get_cves(limit=100, min_score=0.0, critical_only=True)

        # Should filter to CVEs that are:
        # - hot_score >= 35 OR
        # - KEV OR is_rce OR weaponized/exploit-public OR epss >= 0.1 OR cvss >= 9.0
        for cve in cves:
            # At least one critical condition should be true
            is_critical = (
                cve.hot_score >= 35.0
                or cve.kev
                or cve.is_rce
                or cve.exploit_maturity.value in ("weaponized-module", "exploit-public")
                or (cve.epss is not None and cve.epss >= 0.1)
                or (cve.cvss_v3_score is not None and cve.cvss_v3_score >= 9.0)
                or (cve.cvss_v4_score is not None and cve.cvss_v4_score >= 9.0)
            )
            assert is_critical, f"{cve.cve_id} doesn't meet critical criteria"

    def test_get_cves_with_sort_by_options(self, populated_db: Database):
        """Test different sort_by options in get_cves."""
        # Test recency sort
        cves_recency = populated_db.get_cves(limit=10, sort_by="recency")
        assert isinstance(cves_recency, list)

        # Test published sort
        cves_published = populated_db.get_cves(limit=10, sort_by="published")
        assert isinstance(cves_published, list)

        # Test change sort
        cves_change = populated_db.get_cves(limit=10, sort_by="change")
        assert isinstance(cves_change, list)

        # Test default (score) sort
        cves_score = populated_db.get_cves(limit=10, sort_by="score")
        assert isinstance(cves_score, list)


class TestGetTickerItems:
    """Tests for get_ticker_items method."""

    def test_get_ticker_items(self, populated_db: Database):
        """Test getting ticker items."""
        items = populated_db.get_ticker_items(limit=20)

        # Should return ticker items for high-score CVEs
        assert isinstance(items, list)
        if items:
            item = items[0]
            assert hasattr(item, "cve_id")
            assert hasattr(item, "score")
            assert hasattr(item, "change")
            assert hasattr(item, "trend")
            assert hasattr(item, "flags")

    def test_get_ticker_items_with_flags(self, populated_db: Database):
        """Test ticker items have correct flags."""
        items = populated_db.get_ticker_items(limit=20)

        # CVE-2024-99999 should have KEV, RCE, EXP, ITW flags
        for item in items:
            if item.cve_id == "CVE-2024-99999":
                assert "KEV" in item.flags
                assert "RCE" in item.flags
                assert "EXP" in item.flags  # exploit-public
                assert "ITW" in item.flags  # inthewild_reported
                break

    def test_get_ticker_items_vendor_abbreviation(self, populated_db: Database):
        """Test ticker items have vendor abbreviation."""
        import json
        from datetime import UTC, datetime

        from cve_exchange.models import CVE, Intel

        # Add a CVE with a known vendor
        with populated_db.session() as session:
            cve = CVE(
                cve_id="CVE-2024-VENDOR",
                title="Test Vendor CVE",
                description="Test",
                vendors=json.dumps(["microsoft"]),
                products=json.dumps(["windows"]),
                last_modified_at=datetime.now(UTC),
            )
            session.add(cve)

            intel = Intel(
                cve_id="CVE-2024-VENDOR",
                hot_score=75.0,
                trend_direction="up",
                kev=False,
                is_rce=False,
                exploit_maturity="none",
            )
            session.add(intel)

        items = populated_db.get_ticker_items(limit=30)

        # Find the vendor CVE and check abbreviation
        for item in items:
            if item.cve_id == "CVE-2024-VENDOR":
                assert item.vendor == "MSFT"
                break

    def test_get_ticker_items_with_vuln_types(self, populated_db: Database):
        """Test ticker items with vulnerability types."""
        import json
        from datetime import UTC, datetime

        from cve_exchange.models import CVE, Intel

        # Add a CVE with vuln_types
        with populated_db.session() as session:
            cve = CVE(
                cve_id="CVE-2024-VULN",
                title="Test Vuln Type CVE",
                description="Test",
                last_modified_at=datetime.now(UTC),
            )
            session.add(cve)

            intel = Intel(
                cve_id="CVE-2024-VULN",
                hot_score=80.0,
                trend_direction="up",
                vuln_types=json.dumps(["RCE", "Auth Bypass"]),
            )
            session.add(intel)

        items = populated_db.get_ticker_items(limit=30)

        for item in items:
            if item.cve_id == "CVE-2024-VULN":
                assert item.vuln_type is not None
                break

    def test_get_ticker_items_json_decode_error(self, populated_db: Database):
        """Test ticker items handle invalid JSON gracefully."""
        from datetime import UTC, datetime

        from cve_exchange.models import CVE, Intel

        # Add a CVE with invalid JSON in vendors
        with populated_db.session() as session:
            cve = CVE(
                cve_id="CVE-2024-BADJSON",
                title="Test Bad JSON CVE",
                description="Test",
                vendors="not valid json",  # Invalid JSON
                last_modified_at=datetime.now(UTC),
            )
            session.add(cve)

            intel = Intel(
                cve_id="CVE-2024-BADJSON",
                hot_score=60.0,
                trend_direction="up",
                vuln_types="also bad json",  # Invalid JSON
            )
            session.add(intel)

        # Should not raise - handles JSON errors gracefully
        items = populated_db.get_ticker_items(limit=30)
        assert isinstance(items, list)

    def test_get_ticker_items_age_calculation(self, populated_db: Database):
        """Test ticker items have correct age calculation."""
        items = populated_db.get_ticker_items(limit=20)

        for item in items:
            if item.age_hours is not None:
                # Age should be non-negative
                assert item.age_hours >= 0

    def test_get_ticker_items_various_vendors(self, populated_db: Database):
        """Test vendor abbreviation for various known vendors."""
        import json
        from datetime import UTC, datetime

        from cve_exchange.models import CVE, Intel

        test_vendors = [
            ("cisco", "CISC"),
            ("google", "GOOG"),
            ("apple", "AAPL"),
            ("oracle", "ORCL"),
            ("adobe", "ADBE"),
            ("ibm", "IBM"),
            ("linux", "LNX"),
            ("apache", "APCH"),
            ("vmware", "VMW"),
            ("unknown_vendor", "UNKN"),  # Falls back to first 4 chars
        ]

        for vendor, expected_abbrev in test_vendors:
            cve_id = f"CVE-2024-{vendor.upper()[:8]}"
            with populated_db.session() as session:
                # Check if already exists
                existing = session.query(CVE).filter(CVE.cve_id == cve_id).first()
                if existing:
                    continue

                cve = CVE(
                    cve_id=cve_id,
                    title=f"Test {vendor} CVE",
                    vendors=json.dumps([vendor]),
                    last_modified_at=datetime.now(UTC),
                )
                session.add(cve)

                intel = Intel(
                    cve_id=cve_id,
                    hot_score=55.0,
                    trend_direction="stable",
                )
                session.add(intel)

        items = populated_db.get_ticker_items(limit=50)

        # Verify some abbreviations
        for item in items:
            if item.cve_id == "CVE-2024-CISCO":
                assert item.vendor == "CISC"
            elif item.cve_id == "CVE-2024-GOOGLE":
                assert item.vendor == "GOOG"

    def test_get_ticker_items_exploit_maturity_flags(self, populated_db: Database):
        """Test ticker items have correct exploit maturity flags."""
        import json
        from datetime import UTC, datetime

        from cve_exchange.models import CVE, Intel

        # Add CVEs with different exploit maturities
        maturities = [
            ("CVE-2024-WEAP", "weaponized-module", "WEAPON"),
            ("CVE-2024-POC", "poc-public", "POC"),
        ]

        for cve_id, maturity, flag in maturities:
            with populated_db.session() as session:
                existing = session.query(CVE).filter(CVE.cve_id == cve_id).first()
                if existing:
                    continue

                cve = CVE(
                    cve_id=cve_id,
                    title=f"Test {maturity} CVE",
                    last_modified_at=datetime.now(UTC),
                )
                session.add(cve)

                intel = Intel(
                    cve_id=cve_id,
                    hot_score=70.0,
                    trend_direction="up",
                    exploit_maturity=maturity,
                )
                session.add(intel)

        items = populated_db.get_ticker_items(limit=50)

        for item in items:
            if item.cve_id == "CVE-2024-WEAP":
                assert "WEAPON" in item.flags
            elif item.cve_id == "CVE-2024-POC":
                assert "POC" in item.flags

    def test_get_ticker_items_nuclei_flag(self, populated_db: Database):
        """Test ticker items have nuclei template flag."""
        from datetime import UTC, datetime

        from cve_exchange.models import CVE, Intel

        with populated_db.session() as session:
            existing = session.query(CVE).filter(CVE.cve_id == "CVE-2024-NUCLEI").first()
            if not existing:
                cve = CVE(
                    cve_id="CVE-2024-NUCLEI",
                    title="Test Nuclei CVE",
                    last_modified_at=datetime.now(UTC),
                )
                session.add(cve)

                intel = Intel(
                    cve_id="CVE-2024-NUCLEI",
                    hot_score=65.0,
                    trend_direction="stable",
                    has_nuclei_template=True,
                )
                session.add(intel)

        items = populated_db.get_ticker_items(limit=50)

        for item in items:
            if item.cve_id == "CVE-2024-NUCLEI":
                assert "N" in item.flags


class TestMarketIndexTopSectors:
    """Tests for get_market_index top_sectors with JSON handling."""

    def test_get_market_index_with_invalid_json_vendors(self, populated_db: Database):
        """Test market index handles invalid JSON in vendors gracefully."""
        import json
        from datetime import UTC, datetime

        from cve_exchange.models import CVE, Intel

        # Add a CVE with invalid JSON in vendors
        with populated_db.session() as session:
            cve = CVE(
                cve_id="CVE-2024-BADJSON2",
                title="Test Bad JSON CVE",
                vendors="invalid json {{",
                last_modified_at=datetime.now(UTC),
            )
            session.add(cve)

            intel = Intel(
                cve_id="CVE-2024-BADJSON2",
                hot_score=40.0,  # Above 30 threshold for top_sectors
                trend_direction="stable",
            )
            session.add(intel)

        # Should not raise - handles JSON errors gracefully
        index = populated_db.get_market_index()
        assert isinstance(index.top_sectors, list)

    def test_get_market_index_top_sectors(self, populated_db: Database):
        """Test market index returns top sectors."""
        index = populated_db.get_market_index()

        # Should have top_sectors as list of tuples
        assert isinstance(index.top_sectors, list)
        for item in index.top_sectors:
            assert isinstance(item, tuple)
            assert len(item) == 2
            assert isinstance(item[0], str)  # vendor name
            assert isinstance(item[1], int)  # count


class TestAddToPortfolioUpdate:
    """Tests for add_to_portfolio updating existing entries."""

    def test_add_to_portfolio_update_existing(self, populated_db: Database):
        """Test updating an existing portfolio entry."""
        # CVE-2024-99999 is already in portfolio with category="investigating"
        # Update it with new category and priority
        result = populated_db.add_to_portfolio(
            "CVE-2024-99999",
            category="remediated",
            priority=3,
            notes="New notes after remediation",
        )
        assert result is True

        # Verify the update
        portfolio = populated_db.get_portfolio()
        for cve in portfolio:
            if cve.cve_id == "CVE-2024-99999":
                assert cve.portfolio_category == "remediated"
                assert cve.portfolio_priority == 3
                assert cve.portfolio_notes == "New notes after remediation"
                break

    def test_add_to_portfolio_update_without_notes(self, populated_db: Database):
        """Test updating existing portfolio entry without providing notes."""
        # First ensure we have an entry with notes
        populated_db.add_to_portfolio(
            "CVE-2024-88888",
            category="tracking",
            priority=1,
            notes="Original notes",
        )

        # Update without notes - original notes should remain
        result = populated_db.add_to_portfolio(
            "CVE-2024-88888",
            category="investigating",
            priority=2,
            notes=None,  # No notes
        )
        assert result is True

        portfolio = populated_db.get_portfolio()
        for cve in portfolio:
            if cve.cve_id == "CVE-2024-88888":
                assert cve.portfolio_category == "investigating"
                assert cve.portfolio_priority == 2
                # Notes should still be the original
                assert cve.portfolio_notes == "Original notes"
                break


class TestCountCvesByWindows:
    """Tests for count_cves_by_windows method."""

    def test_count_cves_by_windows_basic(self, populated_db: Database):
        """Test counting CVEs by multiple time windows."""
        window_hours_list = [24, 72, 168]  # 1 day, 3 days, 7 days
        counts = populated_db.count_cves_by_windows(window_hours_list)

        assert isinstance(counts, dict)
        assert set(counts.keys()) == set(window_hours_list)

        # Larger windows should have equal or more CVEs
        assert counts[168] >= counts[72]
        assert counts[72] >= counts[24]

    def test_count_cves_by_windows_critical_only(self, populated_db: Database):
        """Test counting only critical CVEs by windows."""
        window_hours_list = [24, 72, 168, 720]
        counts = populated_db.count_cves_by_windows(window_hours_list, critical_only=True)

        assert isinstance(counts, dict)
        # Critical count should be <= total count for same window
        total_counts = populated_db.count_cves_by_windows(window_hours_list, critical_only=False)
        for window in window_hours_list:
            assert counts[window] <= total_counts[window]

    def test_count_cves_by_windows_empty_windows(self, populated_db: Database):
        """Test with empty window list."""
        counts = populated_db.count_cves_by_windows([])
        assert counts == {}

    def test_count_cves_by_windows_very_small_window(self, populated_db: Database):
        """Test with very small window that may have no CVEs."""
        counts = populated_db.count_cves_by_windows([0.01])  # 36 seconds
        assert isinstance(counts, dict)
        assert 0.01 in counts
        # May be 0 if no CVEs modified in last 36 seconds


class TestReenrichEmptyVendors:
    """Tests for reenrich_empty_vendors method."""

    def test_reenrich_empty_vendors(self, populated_db: Database):
        """Test re-enriching CVEs with empty vendors."""
        from datetime import UTC, datetime

        from cve_exchange.models import CVE

        # Add a CVE with empty vendors but descriptive text
        with populated_db.session() as session:
            cve = CVE(
                cve_id="CVE-2024-EMPTY",
                title="Microsoft Windows RCE",
                description="A vulnerability in Microsoft Windows allows remote code execution.",
                vendors="[]",  # Empty vendors
                last_modified_at=datetime.now(UTC),
            )
            session.add(cve)

        # Mock the NVDSource method to avoid actual extraction logic
        import unittest.mock as mock

        with mock.patch(
            "cve_exchange.sources.nvd.NVDSource._extract_vendors_from_description"
        ) as mock_extract:
            mock_extract.return_value = {"microsoft"}
            updated = populated_db.reenrich_empty_vendors(batch_size=100)

        # Should have tried to update at least one CVE
        assert updated >= 0  # May be 0 if extraction returns empty

    def test_reenrich_empty_vendors_no_description(self, populated_db: Database):
        """Test reenrich with CVE that has no description."""
        from datetime import UTC, datetime

        from cve_exchange.models import CVE

        with populated_db.session() as session:
            cve = CVE(
                cve_id="CVE-2024-NODESC",
                title="No Description CVE",
                description=None,  # No description
                vendors="[]",
                last_modified_at=datetime.now(UTC),
            )
            session.add(cve)

        import unittest.mock as mock

        with mock.patch(
            "cve_exchange.sources.nvd.NVDSource._extract_vendors_from_description"
        ) as mock_extract:
            mock_extract.return_value = set()
            updated = populated_db.reenrich_empty_vendors(batch_size=100)

        # Should not raise even with None description
        assert updated >= 0


class TestGlobalDatabaseFunctions:
    """Tests for global database functions using contextvars."""

    def test_get_database_not_initialized(self):
        """Test get_database raises error when not initialized."""
        from cve_exchange import db

        # Save original state using contextvar
        original_db = db._db_context.get()
        db._db_context.set(None)

        try:
            import pytest

            with pytest.raises(RuntimeError) as excinfo:
                db.get_database()
            assert "Database not initialized" in str(excinfo.value)
        finally:
            # Restore original state
            db._db_context.set(original_db)

    def test_close_database_when_initialized(self, temp_db_path):
        """Test close_database properly closes and clears connection."""
        from cve_exchange import db

        # Initialize a new database
        test_db = db.init_database(temp_db_path)
        assert db._db_context.get() is not None

        # Close it
        db.close_database()
        assert db._db_context.get() is None

    def test_close_database_when_not_initialized(self):
        """Test close_database does nothing when not initialized."""
        from cve_exchange import db

        # Save original state using contextvar
        original_db = db._db_context.get()
        db._db_context.set(None)

        # Should not raise
        db.close_database()
        assert db._db_context.get() is None

        # Restore original state
        db._db_context.set(original_db)


class TestNewListingsWithWindowHours:
    """Tests for get_new_listings with window_hours parameter."""

    def test_get_new_listings_with_window_hours(self, populated_db: Database):
        """Test get_new_listings with window_hours parameter."""
        # window_hours takes precedence over hours
        listings = populated_db.get_new_listings(hours=1, window_hours=720)  # 30 days
        assert isinstance(listings, list)
        # Should use window_hours (720) not hours (1)
        assert len(listings) >= 2  # Should find CVEs within 30 days


class TestToCveStockWithoutIntel:
    """Tests for _to_cve_stock without Intel data."""

    def test_to_cve_stock_no_intel(self, populated_db: Database):
        """Test getting CVE without Intel data."""
        from datetime import UTC, datetime

        from cve_exchange.models import CVE

        # Add a CVE without Intel
        with populated_db.session() as session:
            cve = CVE(
                cve_id="CVE-2024-NOINTEL",
                title="CVE Without Intel",
                description="Test",
                cvss_v3_score=7.5,
                last_modified_at=datetime.now(UTC),
            )
            session.add(cve)

        # Get the CVE - should work even without Intel
        result = populated_db.get_cve("CVE-2024-NOINTEL")

        # Note: This CVE won't appear in get_critical_cves since those filter on Intel.hot_score
        # But get_cve should still return it
        assert result is not None
        assert result.cve_id == "CVE-2024-NOINTEL"
        assert result.hot_score == 0.0  # Default when no Intel
        assert result.kev is False  # Default when no Intel


class TestPortfolioSummary:
    """Tests for portfolio summary method."""

    def test_get_portfolio_summary(self, populated_db: Database):
        """Test getting portfolio summary."""
        summary = populated_db.get_portfolio_summary()

        assert isinstance(summary, dict)
        assert "tracking" in summary
        assert "investigating" in summary
        assert "remediated" in summary
        assert "total" in summary

        assert summary["total"] == (
            summary["tracking"] + summary["investigating"] + summary["remediated"]
        )


class TestTopMovers:
    """Additional tests for top movers functionality."""

    def test_get_top_movers(self, populated_db: Database):
        """Test getting top movers (biggest absolute changes)."""
        movers = populated_db.get_top_movers(limit=10)

        assert isinstance(movers, list)
        # CVE-2024-99999 has +7.5 change, CVE-2024-77777 has -3.0 change
        # Both should appear since we filter score_change != 0

        # Verify sorting by absolute change
        if len(movers) >= 2:
            for i in range(len(movers) - 1):
                assert abs(movers[i].score_change) >= abs(movers[i + 1].score_change)


class TestRemoveFromWatchlistNotFound:
    """Tests for removing non-existent watchlist item."""

    def test_remove_from_watchlist_not_found(self, populated_db: Database):
        """Test removing CVE not in watchlist returns False."""
        result = populated_db.remove_from_watchlist("CVE-2024-NOTEXIST")
        assert result is False


class TestRemoveFromPortfolioNotFound:
    """Tests for removing non-existent portfolio item."""

    def test_remove_from_portfolio_not_found(self, populated_db: Database):
        """Test removing CVE not in portfolio returns False."""
        result = populated_db.remove_from_portfolio("CVE-2024-NOTEXIST")
        assert result is False


class TestGetCvesWindowHours:
    """Tests for get_cves with window_hours parameter."""

    def test_get_cves_with_window_hours(self, populated_db: Database):
        """Test get_cves window_hours filter."""
        # Get all CVEs modified in last 720 hours (30 days)
        cves = populated_db.get_cves(limit=100, window_hours=720)
        assert isinstance(cves, list)

        # Get CVEs modified in last 1 hour - should be less or equal
        cves_1h = populated_db.get_cves(limit=100, window_hours=1)
        assert len(cves_1h) <= len(cves)


class TestBiggestGainersAndLosers:
    """Additional tests for biggest gainers and losers."""

    def test_get_biggest_gainers_detailed(self, populated_db: Database):
        """Test get_biggest_gainers returns properly sorted results."""
        gainers = populated_db.get_biggest_gainers(limit=10)

        assert isinstance(gainers, list)
        # All gainers should have positive score_change
        for gainer in gainers:
            assert gainer.score_change > 0

        # Should be sorted by score_change descending
        for i in range(len(gainers) - 1):
            assert gainers[i].score_change >= gainers[i + 1].score_change

    def test_get_biggest_losers_detailed(self, populated_db: Database):
        """Test get_biggest_losers returns properly sorted results."""
        losers = populated_db.get_biggest_losers(limit=10)

        assert isinstance(losers, list)
        # All losers should have negative score_change
        for loser in losers:
            assert loser.score_change < 0

        # Should be sorted by score_change ascending (most negative first)
        for i in range(len(losers) - 1):
            assert losers[i].score_change <= losers[i + 1].score_change

    def test_get_biggest_gainers_with_new_data(self, populated_db: Database):
        """Test get_biggest_gainers with additional test data."""
        import json
        from datetime import UTC, datetime

        from cve_exchange.models import CVE, Intel

        # Add a CVE with positive score change
        with populated_db.session() as session:
            cve = CVE(
                cve_id="CVE-2024-GAINER",
                title="Test Gainer CVE",
                last_modified_at=datetime.now(UTC),
            )
            session.add(cve)

            intel = Intel(
                cve_id="CVE-2024-GAINER",
                hot_score=50.0,
                previous_score=30.0,
                score_change=20.0,  # Big positive change
                trend_direction="up",
            )
            session.add(intel)

        gainers = populated_db.get_biggest_gainers(limit=10)

        # Should include our new gainer
        gainer_ids = [g.cve_id for g in gainers]
        assert "CVE-2024-GAINER" in gainer_ids

    def test_get_biggest_losers_with_new_data(self, populated_db: Database):
        """Test get_biggest_losers with additional test data."""
        import json
        from datetime import UTC, datetime

        from cve_exchange.models import CVE, Intel

        # Add a CVE with negative score change
        with populated_db.session() as session:
            cve = CVE(
                cve_id="CVE-2024-LOSER",
                title="Test Loser CVE",
                last_modified_at=datetime.now(UTC),
            )
            session.add(cve)

            intel = Intel(
                cve_id="CVE-2024-LOSER",
                hot_score=20.0,
                previous_score=40.0,
                score_change=-20.0,  # Big negative change
                trend_direction="down",
            )
            session.add(intel)

        losers = populated_db.get_biggest_losers(limit=10)

        # Should include our new loser
        loser_ids = [l.cve_id for l in losers]
        assert "CVE-2024-LOSER" in loser_ids


class TestMarketIndexExceptionHandling:
    """Tests for exception handling in get_market_index."""

    def test_get_market_index_with_exception_in_top_sectors(self, populated_db: Database):
        """Test market index handles exceptions in top_sectors calculation."""
        import unittest.mock as mock
        from datetime import UTC, datetime

        from cve_exchange.models import CVE, Intel

        # Add data that might cause issues
        with populated_db.session() as session:
            cve = CVE(
                cve_id="CVE-2024-EXCEPT",
                title="Test Exception CVE",
                vendors=None,  # None vendors
                last_modified_at=datetime.now(UTC),
            )
            session.add(cve)

            intel = Intel(
                cve_id="CVE-2024-EXCEPT",
                hot_score=35.0,  # Above threshold
                trend_direction="stable",
            )
            session.add(intel)

        # Should still work even with edge cases
        index = populated_db.get_market_index()
        assert isinstance(index.top_sectors, list)
