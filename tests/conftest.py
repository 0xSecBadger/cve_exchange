"""Pytest configuration and shared fixtures for CVE Exchange tests."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from cve_exchange.db import Database, init_database
from cve_exchange.models import CVE, Intel, MarketAlert, Portfolio, PriceHistory, Watchlist
from cve_exchange.schemas import CVEStock, ExploitMaturity, TrendDirection

# Path to test fixtures
FIXTURES_DIR = Path(__file__).parent / "fixtures"


@pytest.fixture
def nvd_sample() -> dict:
    """Load NVD sample fixture."""
    with open(FIXTURES_DIR / "nvd_sample.json") as f:
        return json.load(f)


@pytest.fixture
def kev_sample() -> dict:
    """Load KEV sample fixture."""
    with open(FIXTURES_DIR / "kev_sample.json") as f:
        return json.load(f)


@pytest.fixture
def epss_sample() -> dict:
    """Load EPSS sample fixture."""
    with open(FIXTURES_DIR / "epss_sample.json") as f:
        return json.load(f)


@pytest.fixture
def temp_db_path(tmp_path: Path) -> Path:
    """Create a temporary database path."""
    return tmp_path / "test_cve_exchange.db"


@pytest.fixture
def db_manager(temp_db_path: Path) -> Database:
    """Create a database manager with temporary database."""
    return init_database(temp_db_path)


@pytest.fixture
def populated_db(db_manager: Database) -> Database:
    """Create a database populated with test data."""
    with db_manager.session() as session:
        # Create test CVEs
        cve1 = CVE(
            cve_id="CVE-2024-99999",
            title="Critical RCE in ExampleProduct",
            description="A critical remote code execution vulnerability exists in ExampleProduct 1.0 through 2.5.",
            published_at=datetime.now(UTC) - timedelta(days=14),
            last_modified_at=datetime.now(UTC) - timedelta(hours=2),
            cvss_v3_score=9.8,
            cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            vendors=json.dumps(["examplevendor"]),
            products=json.dumps(["exampleproduct"]),
            cwe="CWE-78",
        )

        cve2 = CVE(
            cve_id="CVE-2024-88888",
            title="Authentication Bypass in TestSoftware",
            description="An authentication bypass vulnerability in TestSoftware 3.0.",
            published_at=datetime.now(UTC) - timedelta(days=25),
            last_modified_at=datetime.now(UTC) - timedelta(days=5),
            cvss_v3_score=9.1,
            cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            vendors=json.dumps(["testsoftware"]),
            products=json.dumps(["testsoftware"]),
            cwe="CWE-287",
        )

        cve3 = CVE(
            cve_id="CVE-2024-77777",
            title="Low Severity Info Disclosure",
            description="An information disclosure vulnerability that requires authentication.",
            published_at=datetime.now(UTC) - timedelta(days=30),
            last_modified_at=datetime.now(UTC) - timedelta(days=30),
            cvss_v3_score=4.3,
            cvss_v3_vector="CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N",
            vendors=json.dumps(["somevendor"]),
            products=json.dumps(["someproduct"]),
        )

        session.add_all([cve1, cve2, cve3])

        # Create Intel entries
        intel1 = Intel(
            cve_id="CVE-2024-99999",
            hot_score=92.5,
            previous_score=85.0,
            score_change=7.5,
            score_change_pct=8.8,
            trend_direction="up",
            is_rce=True,
            kev=True,
            kev_date_added=datetime.now(UTC) - timedelta(days=5),
            epss=0.85,
            epss_percentile=0.99,
            exploit_maturity="exploit-public",
            attack_vector="network",
            requires_auth="false",
            ransomware_use=True,
            inthewild_reported=True,
            score_breakdown=json.dumps(
                {
                    "cvss": 25,
                    "epss": 20,
                    "kev": 20,
                    "exploit": 15,
                    "rce": 10,
                    "recency": 2.5,
                }
            ),
            score_history=json.dumps([75.0, 78.0, 82.0, 85.0, 88.0, 92.5]),
        )

        intel2 = Intel(
            cve_id="CVE-2024-88888",
            hot_score=68.0,
            previous_score=68.0,
            score_change=0.0,
            score_change_pct=0.0,
            trend_direction="stable",
            is_rce=False,
            kev=False,
            epss=0.45,
            epss_percentile=0.87,
            exploit_maturity="poc-public",
            attack_vector="network",
            requires_auth="false",
            score_breakdown=json.dumps(
                {
                    "cvss": 23,
                    "epss": 15,
                    "exploit": 10,
                    "recency": 5,
                }
            ),
            score_history=json.dumps([65.0, 66.0, 67.0, 68.0]),
        )

        intel3 = Intel(
            cve_id="CVE-2024-77777",
            hot_score=25.0,
            previous_score=28.0,
            score_change=-3.0,
            score_change_pct=-10.7,
            trend_direction="down",
            is_rce=False,
            kev=False,
            epss=0.05,
            epss_percentile=0.30,
            exploit_maturity="none",
            attack_vector="network",
            requires_auth="true",
            score_breakdown=json.dumps(
                {
                    "cvss": 10,
                    "epss": 5,
                    "recency": -5,
                }
            ),
        )

        session.add_all([intel1, intel2, intel3])

        # Create alerts
        alert1 = MarketAlert(
            cve_id="CVE-2024-99999",
            alert_type="kev_added",
            message="CVE-2024-99999 added to CISA KEV",
            severity="critical",
            created_at=datetime.now(UTC) - timedelta(hours=1),
        )

        alert2 = MarketAlert(
            cve_id="CVE-2024-99999",
            alert_type="exploit_upgrade",
            message="Exploit maturity upgraded to exploit-public",
            severity="high",
            created_at=datetime.now(UTC) - timedelta(hours=5),
        )

        session.add_all([alert1, alert2])

        # Create price history
        for i in range(6):
            ph = PriceHistory(
                cve_id="CVE-2024-99999",
                timestamp=datetime.now(UTC) - timedelta(hours=(6 - i) * 4),
                hot_score=[75.0, 78.0, 82.0, 85.0, 88.0, 92.5][i],
                epss=0.85,
                exploit_maturity="exploit-public" if i >= 3 else "poc-public",
            )
            session.add(ph)

        # Create watchlist item
        watchlist = Watchlist(
            cve_id="CVE-2024-99999",
            notes="Critical - monitoring closely",
            price_at_add=85.0,
            alert_threshold=90.0,
        )
        session.add(watchlist)

        # Create portfolio item
        portfolio = Portfolio(
            cve_id="CVE-2024-99999",
            category="investigating",
            priority=2,
            entry_score=85.0,
            notes="Active investigation",
            tags=json.dumps(["critical", "ransomware"]),
        )
        session.add(portfolio)

        session.commit()

    return db_manager


@pytest.fixture
def sample_cve_stock() -> CVEStock:
    """Create a sample CVEStock for testing."""
    return CVEStock(
        cve_id="CVE-2024-99999",
        title="Critical RCE in ExampleProduct",
        description="A critical remote code execution vulnerability exists.",
        vendors=["examplevendor"],
        products=["exampleproduct"],
        cvss_v3_score=9.8,
        epss=0.85,
        epss_percentile=0.99,
        hot_score=92.5,
        previous_score=85.0,
        trend=TrendDirection.UP,
        score_change=7.5,
        score_change_pct=8.8,
        score_history=[75.0, 78.0, 82.0, 85.0, 88.0, 92.5],
        kev=True,
        kev_date_added=datetime.now(UTC) - timedelta(days=5),
        is_rce=True,
        requires_auth="false",
        attack_vector="network",
        exploit_maturity=ExploitMaturity.EXPLOIT_PUBLIC,
        inthewild_reported=True,
        ransomware_use=True,
        score_breakdown={
            "cvss": 25,
            "epss": 20,
            "kev": 20,
            "exploit": 15,
            "rce": 10,
        },
        published_at=datetime.now(UTC) - timedelta(days=14),
        last_modified_at=datetime.now(UTC) - timedelta(hours=2),
    )
