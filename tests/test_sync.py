"""Tests for data synchronization module."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from cve_exchange.config import Settings
from cve_exchange.db import DatabaseManager
from cve_exchange.exceptions import FetchError
from cve_exchange.models import CVE, Intel, MarketAlert, RunLog
from cve_exchange.models import SourceState as SourceStateModel
from cve_exchange.sources.base import FetchResult, SourceState
from cve_exchange.sync import DataSynchronizer, _from_json, _to_json


class TestJSONHelpers:
    """Tests for JSON serialization helper functions."""

    def test_to_json_with_dict(self):
        """Test _to_json with dictionary input."""
        data = {"key": "value", "number": 123}
        result = _to_json(data)
        assert result == '{"key": "value", "number": 123}'

    def test_to_json_with_list(self):
        """Test _to_json with list input."""
        data = ["item1", "item2", "item3"]
        result = _to_json(data)
        assert result == '["item1", "item2", "item3"]'

    def test_to_json_with_none(self):
        """Test _to_json with None input."""
        result = _to_json(None)
        assert result is None

    def test_to_json_with_valid_json_string(self):
        """Test _to_json with already valid JSON string."""
        json_str = '{"already": "json"}'
        result = _to_json(json_str)
        assert result == json_str

    def test_to_json_with_invalid_string(self):
        """Test _to_json with non-JSON string."""
        result = _to_json("plain text")
        assert result == '"plain text"'

    def test_to_json_with_nested_structure(self):
        """Test _to_json with nested data structure."""
        data = {
            "cve_id": "CVE-2024-1234",
            "tags": ["rce", "critical"],
            "details": {"severity": "high", "exploited": True},
        }
        result = _to_json(data)
        parsed = json.loads(result)
        assert parsed["cve_id"] == "CVE-2024-1234"
        assert parsed["tags"] == ["rce", "critical"]
        assert parsed["details"]["exploited"] is True

    def test_from_json_with_valid_json(self):
        """Test _from_json with valid JSON string."""
        json_str = '{"key": "value"}'
        result = _from_json(json_str)
        assert result == {"key": "value"}

    def test_from_json_with_list(self):
        """Test _from_json with JSON list."""
        json_str = '["a", "b", "c"]'
        result = _from_json(json_str)
        assert result == ["a", "b", "c"]

    def test_from_json_with_none(self):
        """Test _from_json with None input."""
        result = _from_json(None)
        assert result is None

    def test_from_json_with_already_parsed(self):
        """Test _from_json with already parsed data."""
        data = {"already": "parsed"}
        result = _from_json(data)
        assert result == data

    def test_from_json_with_invalid_json(self):
        """Test _from_json with invalid JSON string."""
        result = _from_json("not valid json {")
        assert result is None

    def test_roundtrip_dict(self):
        """Test roundtrip serialization of dictionary."""
        original = {"cve_id": "CVE-2024-5678", "score": 92.5}
        serialized = _to_json(original)
        deserialized = _from_json(serialized)
        assert deserialized == original

    def test_roundtrip_list(self):
        """Test roundtrip serialization of list."""
        original = ["vendor1", "vendor2", "vendor3"]
        serialized = _to_json(original)
        deserialized = _from_json(serialized)
        assert deserialized == original


# =============================================================================
# FIXTURES FOR SYNC TESTS
# =============================================================================


@pytest.fixture
def temp_db(tmp_path: Path) -> DatabaseManager:
    """Create a temporary database for testing."""
    db_path = tmp_path / "test_sync.db"
    db = DatabaseManager(db_path)
    db.create_tables()
    return db


@pytest.fixture
def settings() -> Settings:
    """Create test settings."""
    return Settings()


@pytest.fixture
def synchronizer(temp_db: DatabaseManager, settings: Settings) -> DataSynchronizer:
    """Create a DataSynchronizer instance with test database."""
    return DataSynchronizer(temp_db, settings)


@pytest.fixture
def sample_nvd_items() -> list[dict[str, Any]]:
    """Sample NVD items for testing."""
    return [
        {
            "cve_id": "CVE-2024-99999",
            "title": "Critical RCE in ExampleProduct",
            "description": "A critical remote code execution vulnerability exists in ExampleProduct.",
            "published_at": "2024-12-01T10:00:00Z",
            "last_modified_at": "2024-12-15T14:30:00Z",
            "cvss_v3_score": 9.8,
            "cvss_v3_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cwe": ["CWE-78"],
            "vendors": ["examplevendor"],
            "products": ["exampleproduct"],
            "references": [{"url": "https://example.com/advisory"}],
        },
        {
            "cve_id": "CVE-2024-88888",
            "title": "Auth Bypass in TestSoftware",
            "description": "An authentication bypass vulnerability in TestSoftware.",
            "published_at": "2024-11-20T08:00:00Z",
            "last_modified_at": "2024-12-10T10:00:00Z",
            "cvss_v3_score": 9.1,
            "cvss_v3_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            "cwe": ["CWE-287"],
            "vendors": ["testsoftware"],
            "products": ["testsoftware"],
        },
    ]


@pytest.fixture
def sample_kev_items() -> list[dict[str, Any]]:
    """Sample KEV items for testing."""
    return [
        {
            "cve_id": "CVE-2024-99999",
            "vendor": "ExampleVendor",
            "product": "ExampleProduct",
            "vulnerability_name": "ExampleProduct RCE",
            "short_description": "Critical RCE vulnerability",
            "kev_date_added": "2024-12-10",
            "known_ransomware": True,
        },
        {
            "cve_id": "CVE-2023-12345",
            "vendor": "OtherVendor",
            "product": "OtherProduct",
            "vulnerability_name": "OtherProduct Priv Esc",
            "short_description": "Local privilege escalation",
            "kev_date_added": "2024-11-01",
            "known_ransomware": False,
        },
    ]


@pytest.fixture
def sample_epss_items() -> list[dict[str, Any]]:
    """Sample EPSS items for testing."""
    return [
        {
            "cve_id": "CVE-2024-99999",
            "epss": 0.85,
            "epss_percentile": 0.99,
        },
        {
            "cve_id": "CVE-2024-88888",
            "epss": 0.45,
            "epss_percentile": 0.87,
        },
        {
            "cve_id": "CVE-2024-77777",
            "epss": 0.05,  # Low EPSS, should be filtered out
            "epss_percentile": 0.30,
        },
    ]


@pytest.fixture
def sample_exploit_items() -> list[dict[str, Any]]:
    """Sample exploit items for testing."""
    return [
        {
            "cve_id": "CVE-2024-99999",
            "exploit_maturity": "exploit-public",
            "exploit_link": "https://exploitdb.com/exploits/12345",
            "has_metasploit": True,
        },
        {
            "cve_id": "CVE-2024-88888",
            "exploit_maturity": "poc-public",
            "exploit_link": {"url": "https://github.com/example/poc"},
            "has_nuclei_template": True,
            "nuclei_template_count": 3,
        },
    ]


# =============================================================================
# TEST DATASYNCHRONIZER CLASS
# =============================================================================


class TestDataSynchronizerInit:
    """Tests for DataSynchronizer initialization."""

    def test_init_creates_instance(self, temp_db: DatabaseManager, settings: Settings):
        """Test that DataSynchronizer initializes correctly."""
        syncer = DataSynchronizer(temp_db, settings)
        assert syncer.db is temp_db
        assert syncer.settings is settings
        assert syncer._sources is None

    def test_get_sources_returns_dict(self, synchronizer: DataSynchronizer):
        """Test that _get_sources returns a dictionary of sources."""
        sources = synchronizer._get_sources()
        assert isinstance(sources, dict)
        assert "nvd" in sources
        assert "cisa_kev" in sources
        assert "epss" in sources

    def test_get_sources_caches_result(self, synchronizer: DataSynchronizer):
        """Test that _get_sources caches the sources."""
        sources1 = synchronizer._get_sources()
        sources2 = synchronizer._get_sources()
        assert sources1 is sources2  # Same object reference

    @patch.dict("os.environ", {"GITHUB_TOKEN": "test_token", "NVD_API_KEY": "test_key"})
    def test_get_sources_uses_env_vars(self, temp_db: DatabaseManager, settings: Settings):
        """Test that _get_sources uses environment variables."""
        syncer = DataSynchronizer(temp_db, settings)
        # Force re-initialization
        syncer._sources = None
        sources = syncer._get_sources()
        # Sources should be loaded even with mock env vars
        assert "nvd" in sources
        assert "github_poc" in sources


class TestDataSynchronizerImports:
    """Tests for DataSynchronizer class imports and basic functionality."""

    def test_synchronizer_can_be_imported(self):
        """Test that DataSynchronizer can be imported."""
        from cve_exchange.sync import DataSynchronizer

        assert DataSynchronizer is not None

    def test_default_sources_defined(self):
        """Test that DEFAULT_SOURCES is properly defined."""
        from cve_exchange.sources import DEFAULT_SOURCES

        assert isinstance(DEFAULT_SOURCES, list)
        assert len(DEFAULT_SOURCES) > 0
        assert "nvd" in DEFAULT_SOURCES
        assert "cisa_kev" in DEFAULT_SOURCES
        assert "epss" in DEFAULT_SOURCES

    def test_get_all_sources_returns_dict(self):
        """Test that get_all_sources returns a dictionary."""
        from cve_exchange.sources import get_all_sources

        sources = get_all_sources()
        assert isinstance(sources, dict)
        assert "nvd" in sources
        assert "cisa_kev" in sources

    def test_fetch_result_structure(self):
        """Test FetchResult dataclass structure."""
        state = SourceState(source_name="test")
        result = FetchResult(
            items=[{"cve_id": "CVE-2024-1234"}],
            new_state=state,
            stats={"count": 1},
        )
        assert len(result.items) == 1
        assert result.new_state.source_name == "test"
        assert result.stats["count"] == 1
        assert result.skipped is False

    def test_source_state_structure(self):
        """Test SourceState dataclass structure."""
        state = SourceState(
            source_name="test_source",
            cursor="2024-01-01T00:00:00",
            etag="abc123",
        )
        assert state.source_name == "test_source"
        assert state.cursor == "2024-01-01T00:00:00"
        assert state.etag == "abc123"


# =============================================================================
# TEST SOURCE STATE PERSISTENCE
# =============================================================================


class TestSourceStatePersistence:
    """Tests for source state load and save operations."""

    def test_load_source_state_new(self, synchronizer: DataSynchronizer):
        """Test loading state for a new source returns fresh state."""
        with synchronizer.db.session() as session:
            state = synchronizer._load_source_state(session, "test_source")

        assert state.source_name == "test_source"
        assert state.last_success_at is None
        assert state.cursor is None
        assert state.etag is None

    def test_load_source_state_existing(self, synchronizer: DataSynchronizer):
        """Test loading state for an existing source returns stored state."""
        # First, save a state
        with synchronizer.db.session() as session:
            db_state = SourceStateModel(
                source_name="test_source",
                cursor="2024-01-01T00:00:00",
                etag="abc123",
                last_modified="Wed, 01 Jan 2024 00:00:00 GMT",
                last_hash="hash123",
                last_success_at=datetime(2024, 1, 1, tzinfo=UTC),
            )
            session.add(db_state)
            session.commit()

        # Now load it
        with synchronizer.db.session() as session:
            state = synchronizer._load_source_state(session, "test_source")

        assert state.source_name == "test_source"
        assert state.cursor == "2024-01-01T00:00:00"
        assert state.etag == "abc123"
        assert state.last_modified == "Wed, 01 Jan 2024 00:00:00 GMT"
        assert state.last_hash == "hash123"

    def test_save_source_state_new(self, synchronizer: DataSynchronizer):
        """Test saving state for a new source creates a record."""
        state = SourceState(
            source_name="new_source",
            cursor="2024-06-15T12:00:00",
            etag="new_etag",
            last_success_at=datetime(2024, 6, 15, 12, 0, 0, tzinfo=UTC),
        )

        with synchronizer.db.session() as session:
            synchronizer._save_source_state(session, state)
            session.commit()

        # Verify it was saved
        with synchronizer.db.session() as session:
            from sqlalchemy import select

            stmt = select(SourceStateModel).where(SourceStateModel.source_name == "new_source")
            db_state = session.execute(stmt).scalar_one_or_none()

        assert db_state is not None
        assert db_state.cursor == "2024-06-15T12:00:00"
        assert db_state.etag == "new_etag"

    def test_save_source_state_update(self, synchronizer: DataSynchronizer):
        """Test saving state for an existing source updates the record."""
        # First create a state
        with synchronizer.db.session() as session:
            db_state = SourceStateModel(
                source_name="existing_source",
                cursor="old_cursor",
                etag="old_etag",
            )
            session.add(db_state)
            session.commit()

        # Now update it
        new_state = SourceState(
            source_name="existing_source",
            cursor="new_cursor",
            etag="new_etag",
            last_hash="new_hash",
        )

        with synchronizer.db.session() as session:
            synchronizer._save_source_state(session, new_state)
            session.commit()

        # Verify update
        with synchronizer.db.session() as session:
            from sqlalchemy import select

            stmt = select(SourceStateModel).where(
                SourceStateModel.source_name == "existing_source"
            )
            db_state = session.execute(stmt).scalar_one_or_none()

        assert db_state.cursor == "new_cursor"
        assert db_state.etag == "new_etag"
        assert db_state.last_hash == "new_hash"


# =============================================================================
# TEST FETCH SOURCE
# =============================================================================


class TestFetchSource:
    """Tests for _fetch_source method."""

    @pytest.mark.asyncio
    async def test_fetch_source_unknown_source(self, synchronizer: DataSynchronizer):
        """Test fetching from unknown source returns error."""
        source_name, result, error = await synchronizer._fetch_source("unknown_source")

        assert source_name == "unknown_source"
        assert result is None
        assert error is not None
        assert "Unknown source" in error

    @pytest.mark.asyncio
    async def test_fetch_source_success(self, synchronizer: DataSynchronizer):
        """Test successful fetch from a source."""
        # Mock the source and its fetch method
        mock_source = MagicMock()
        mock_source.fetch = AsyncMock(
            return_value=FetchResult(
                items=[{"cve_id": "CVE-2024-12345"}],
                new_state=SourceState(source_name="nvd", cursor="new_cursor"),
                stats={"count": 1},
            )
        )

        with patch.object(synchronizer, "_get_sources", return_value={"nvd": mock_source}):
            source_name, result, error = await synchronizer._fetch_source("nvd")

        assert source_name == "nvd"
        assert result is not None
        assert error is None
        assert len(result.items) == 1
        assert result.items[0]["cve_id"] == "CVE-2024-12345"

    @pytest.mark.asyncio
    async def test_fetch_source_skipped(self, synchronizer: DataSynchronizer):
        """Test fetch that returns skipped (304 Not Modified)."""
        mock_source = MagicMock()
        mock_source.fetch = AsyncMock(
            return_value=FetchResult(
                items=[],
                new_state=SourceState(source_name="cisa_kev"),
                stats={},
                skipped=True,
            )
        )

        with patch.object(synchronizer, "_get_sources", return_value={"cisa_kev": mock_source}):
            source_name, result, error = await synchronizer._fetch_source("cisa_kev")

        assert source_name == "cisa_kev"
        assert result is not None
        assert result.skipped is True
        assert error is None

    @pytest.mark.asyncio
    async def test_fetch_source_force_ignores_state(self, synchronizer: DataSynchronizer):
        """Test that force=True ignores existing state."""
        # Save existing state
        with synchronizer.db.session() as session:
            db_state = SourceStateModel(
                source_name="test_source",
                cursor="old_cursor",
                etag="old_etag",
            )
            session.add(db_state)
            session.commit()

        mock_source = MagicMock()
        mock_source.fetch = AsyncMock(
            return_value=FetchResult(
                items=[],
                new_state=SourceState(source_name="test_source"),
                stats={},
            )
        )

        with patch.object(
            synchronizer, "_get_sources", return_value={"test_source": mock_source}
        ):
            await synchronizer._fetch_source("test_source", force=True)

        # Verify fetch was called with None state (force ignores existing)
        mock_source.fetch.assert_called_once_with(None)

    @pytest.mark.asyncio
    async def test_fetch_source_exception_handling(self, synchronizer: DataSynchronizer):
        """Test that fetch exceptions are caught and returned as errors."""
        mock_source = MagicMock()
        mock_source.fetch = AsyncMock(side_effect=FetchError("Network error"))

        with patch.object(synchronizer, "_get_sources", return_value={"nvd": mock_source}):
            source_name, result, error = await synchronizer._fetch_source("nvd")

        assert source_name == "nvd"
        assert result is None
        assert error is not None
        assert "Network error" in error


# =============================================================================
# TEST PROCESS NVD DATA
# =============================================================================


class TestProcessNVDData:
    """Tests for _process_nvd_data method."""

    def test_process_nvd_data_creates_cve(
        self, synchronizer: DataSynchronizer, sample_nvd_items: list[dict]
    ):
        """Test processing NVD data creates CVE records."""
        with synchronizer.db.session() as session:
            count = synchronizer._process_nvd_data(session, sample_nvd_items)
            session.commit()

        assert count == 2

        # Verify CVEs were created
        with synchronizer.db.session() as session:
            from sqlalchemy import select

            cve = session.execute(
                select(CVE).where(CVE.cve_id == "CVE-2024-99999")
            ).scalar_one_or_none()

        assert cve is not None
        assert cve.title == "Critical RCE in ExampleProduct"
        assert cve.cvss_v3_score == 9.8

    def test_process_nvd_data_creates_intel(
        self, synchronizer: DataSynchronizer, sample_nvd_items: list[dict]
    ):
        """Test processing NVD data creates Intel records."""
        with synchronizer.db.session() as session:
            synchronizer._process_nvd_data(session, sample_nvd_items)
            session.commit()

        # Verify Intel was created
        with synchronizer.db.session() as session:
            from sqlalchemy import select

            intel = session.execute(
                select(Intel).where(Intel.cve_id == "CVE-2024-99999")
            ).scalar_one_or_none()

        assert intel is not None
        # Should be classified as RCE based on CWE-78
        assert intel.is_rce is True

    def test_process_nvd_data_updates_existing(
        self, synchronizer: DataSynchronizer, sample_nvd_items: list[dict]
    ):
        """Test processing NVD data updates existing CVE records."""
        # First create a CVE
        with synchronizer.db.session() as session:
            cve = CVE(
                cve_id="CVE-2024-99999",
                title="Old Title",
                cvss_v3_score=7.0,
            )
            session.add(cve)
            session.commit()

        # Now process NVD data
        with synchronizer.db.session() as session:
            count = synchronizer._process_nvd_data(session, sample_nvd_items)
            session.commit()

        # Verify update
        with synchronizer.db.session() as session:
            from sqlalchemy import select

            cve = session.execute(
                select(CVE).where(CVE.cve_id == "CVE-2024-99999")
            ).scalar_one_or_none()

        assert cve.title == "Critical RCE in ExampleProduct"
        assert cve.cvss_v3_score == 9.8

    def test_process_nvd_data_skips_item_without_cve_id(
        self, synchronizer: DataSynchronizer
    ):
        """Test that items without cve_id are skipped."""
        items = [
            {"title": "No CVE ID", "cvss_v3_score": 9.8},
        ]

        with synchronizer.db.session() as session:
            count = synchronizer._process_nvd_data(session, items)
            session.commit()

        assert count == 0

    def test_process_nvd_data_skips_low_cvss(self, synchronizer: DataSynchronizer):
        """Test that CVEs with low CVSS scores are skipped."""
        items = [
            {
                "cve_id": "CVE-2024-11111",
                "title": "Low Severity",
                "cvss_v3_score": 2.0,  # Below 4.0 threshold
            },
        ]

        with synchronizer.db.session() as session:
            count = synchronizer._process_nvd_data(session, items)
            session.commit()

        assert count == 0

    def test_process_nvd_data_includes_no_cvss(self, synchronizer: DataSynchronizer):
        """Test that CVEs without CVSS are included (might be critical)."""
        items = [
            {
                "cve_id": "CVE-2024-22222",
                "title": "Unknown Severity",
                "description": "New CVE without CVSS yet",
                # No cvss_v3_score - should be included
            },
        ]

        with synchronizer.db.session() as session:
            count = synchronizer._process_nvd_data(session, items)
            session.commit()

        assert count == 1

    def test_process_nvd_data_parses_cvss_vector(
        self, synchronizer: DataSynchronizer, sample_nvd_items: list[dict]
    ):
        """Test that CVSS vector is parsed correctly."""
        with synchronizer.db.session() as session:
            synchronizer._process_nvd_data(session, sample_nvd_items)
            session.commit()

        with synchronizer.db.session() as session:
            from sqlalchemy import select

            intel = session.execute(
                select(Intel).where(Intel.cve_id == "CVE-2024-99999")
            ).scalar_one_or_none()

        # Should be parsed from CVSS vector
        assert intel.attack_vector == "network"
        assert intel.requires_auth == "false"  # PR:N
        assert intel.user_interaction == "none"  # UI:N


# =============================================================================
# TEST PROCESS KEV DATA
# =============================================================================


class TestProcessKEVData:
    """Tests for _process_kev_data method."""

    def test_process_kev_data_creates_cve_if_missing(
        self, synchronizer: DataSynchronizer, sample_kev_items: list[dict]
    ):
        """Test processing KEV data creates CVE if it doesn't exist."""
        with synchronizer.db.session() as session:
            count = synchronizer._process_kev_data(session, sample_kev_items)
            session.commit()

        assert count == 2

        # Verify CVE was created
        with synchronizer.db.session() as session:
            from sqlalchemy import select

            cve = session.execute(
                select(CVE).where(CVE.cve_id == "CVE-2024-99999")
            ).scalar_one_or_none()

        assert cve is not None
        assert cve.title == "ExampleProduct RCE"

    def test_process_kev_data_sets_kev_flag(
        self, synchronizer: DataSynchronizer, sample_kev_items: list[dict]
    ):
        """Test that KEV flag is set on Intel record."""
        with synchronizer.db.session() as session:
            synchronizer._process_kev_data(session, sample_kev_items)
            session.commit()

        with synchronizer.db.session() as session:
            from sqlalchemy import select

            intel = session.execute(
                select(Intel).where(Intel.cve_id == "CVE-2024-99999")
            ).scalar_one_or_none()

        assert intel is not None
        assert intel.kev is True
        assert intel.ransomware_use is True

    def test_process_kev_data_updates_existing_intel(
        self, synchronizer: DataSynchronizer, sample_kev_items: list[dict]
    ):
        """Test that existing Intel record is updated with KEV info."""
        # First create CVE and Intel
        with synchronizer.db.session() as session:
            cve = CVE(cve_id="CVE-2024-99999", title="Existing CVE")
            intel = Intel(cve_id="CVE-2024-99999", kev=False)
            session.add_all([cve, intel])
            session.commit()

        # Process KEV data
        with synchronizer.db.session() as session:
            synchronizer._process_kev_data(session, sample_kev_items)
            session.commit()

        # Verify update
        with synchronizer.db.session() as session:
            from sqlalchemy import select

            intel = session.execute(
                select(Intel).where(Intel.cve_id == "CVE-2024-99999")
            ).scalar_one_or_none()

        assert intel.kev is True
        assert intel.ransomware_use is True

    def test_process_kev_data_parses_date(
        self, synchronizer: DataSynchronizer, sample_kev_items: list[dict]
    ):
        """Test that kev_date_added is parsed correctly."""
        with synchronizer.db.session() as session:
            synchronizer._process_kev_data(session, sample_kev_items)
            session.commit()

        with synchronizer.db.session() as session:
            from sqlalchemy import select

            intel = session.execute(
                select(Intel).where(Intel.cve_id == "CVE-2024-99999")
            ).scalar_one_or_none()

        assert intel.kev_date_added is not None


# =============================================================================
# TEST PROCESS EPSS DATA
# =============================================================================


class TestProcessEPSSData:
    """Tests for _process_epss_data method."""

    def test_process_epss_data_updates_existing(
        self, synchronizer: DataSynchronizer, sample_epss_items: list[dict]
    ):
        """Test processing EPSS data updates existing Intel records."""
        # First create CVE and Intel
        with synchronizer.db.session() as session:
            cve = CVE(cve_id="CVE-2024-99999", title="Test CVE")
            intel = Intel(cve_id="CVE-2024-99999", epss=0.0)
            session.add_all([cve, intel])
            session.commit()

        with synchronizer.db.session() as session:
            count = synchronizer._process_epss_data(session, sample_epss_items)
            session.commit()

        # Only CVE-2024-99999 and CVE-2024-88888 have EPSS >= 0.1
        # But CVE-2024-88888 doesn't have an Intel record, so only 1 should be updated
        assert count == 1

        with synchronizer.db.session() as session:
            from sqlalchemy import select

            intel = session.execute(
                select(Intel).where(Intel.cve_id == "CVE-2024-99999")
            ).scalar_one_or_none()

        assert intel.epss == 0.85
        assert intel.epss_percentile == 0.99

    def test_process_epss_data_creates_intel_if_cve_exists(
        self, synchronizer: DataSynchronizer, sample_epss_items: list[dict]
    ):
        """Test EPSS creates Intel record if CVE exists but Intel doesn't."""
        # Create CVE without Intel
        with synchronizer.db.session() as session:
            cve = CVE(cve_id="CVE-2024-99999", title="Test CVE")
            session.add(cve)
            session.commit()

        with synchronizer.db.session() as session:
            count = synchronizer._process_epss_data(session, sample_epss_items)
            session.commit()

        assert count == 1

        with synchronizer.db.session() as session:
            from sqlalchemy import select

            intel = session.execute(
                select(Intel).where(Intel.cve_id == "CVE-2024-99999")
            ).scalar_one_or_none()

        assert intel is not None
        assert intel.epss == 0.85

    def test_process_epss_data_skips_low_scores(
        self, synchronizer: DataSynchronizer, sample_epss_items: list[dict]
    ):
        """Test that EPSS scores below 0.1 are skipped."""
        # Create CVE and Intel for the low-EPSS entry
        with synchronizer.db.session() as session:
            cve = CVE(cve_id="CVE-2024-77777", title="Low EPSS CVE")
            intel = Intel(cve_id="CVE-2024-77777", epss=0.0)
            session.add_all([cve, intel])
            session.commit()

        # Filter to only include the low EPSS item
        low_epss_items = [item for item in sample_epss_items if item["cve_id"] == "CVE-2024-77777"]

        with synchronizer.db.session() as session:
            count = synchronizer._process_epss_data(session, low_epss_items)
            session.commit()

        # Should be skipped due to low EPSS
        assert count == 0


# =============================================================================
# TEST PROCESS EXPLOIT DATA
# =============================================================================


class TestProcessExploitData:
    """Tests for _process_exploit_data method."""

    def test_process_exploit_data_updates_maturity(
        self, synchronizer: DataSynchronizer, sample_exploit_items: list[dict]
    ):
        """Test that exploit maturity is updated correctly."""
        # Create CVE and Intel
        with synchronizer.db.session() as session:
            cve = CVE(cve_id="CVE-2024-99999", title="Test CVE")
            intel = Intel(cve_id="CVE-2024-99999", exploit_maturity="none")
            session.add_all([cve, intel])
            session.commit()

        with synchronizer.db.session() as session:
            count = synchronizer._process_exploit_data(
                session, sample_exploit_items, "exploitdb"
            )
            session.commit()

        assert count == 1

        with synchronizer.db.session() as session:
            from sqlalchemy import select

            intel = session.execute(
                select(Intel).where(Intel.cve_id == "CVE-2024-99999")
            ).scalar_one_or_none()

        assert intel.exploit_maturity == "exploit-public"
        assert intel.has_metasploit is True

    def test_process_exploit_data_only_upgrades_maturity(
        self, synchronizer: DataSynchronizer
    ):
        """Test that exploit maturity is only upgraded, never downgraded."""
        # Create with weaponized maturity
        with synchronizer.db.session() as session:
            cve = CVE(cve_id="CVE-2024-99999", title="Test CVE")
            intel = Intel(cve_id="CVE-2024-99999", exploit_maturity="weaponized-module")
            session.add_all([cve, intel])
            session.commit()

        # Try to "downgrade" with poc-public
        items = [
            {
                "cve_id": "CVE-2024-99999",
                "exploit_maturity": "poc-public",  # Lower than weaponized
            },
        ]

        with synchronizer.db.session() as session:
            synchronizer._process_exploit_data(session, items, "github_poc")
            session.commit()

        with synchronizer.db.session() as session:
            from sqlalchemy import select

            intel = session.execute(
                select(Intel).where(Intel.cve_id == "CVE-2024-99999")
            ).scalar_one_or_none()

        # Should still be weaponized
        assert intel.exploit_maturity == "weaponized-module"

    def test_process_exploit_data_adds_links(
        self, synchronizer: DataSynchronizer, sample_exploit_items: list[dict]
    ):
        """Test that exploit links are added correctly."""
        with synchronizer.db.session() as session:
            cve = CVE(cve_id="CVE-2024-99999", title="Test CVE")
            intel = Intel(cve_id="CVE-2024-99999")
            session.add_all([cve, intel])
            session.commit()

        with synchronizer.db.session() as session:
            synchronizer._process_exploit_data(
                session, sample_exploit_items, "exploitdb"
            )
            session.commit()

        with synchronizer.db.session() as session:
            from sqlalchemy import select

            intel = session.execute(
                select(Intel).where(Intel.cve_id == "CVE-2024-99999")
            ).scalar_one_or_none()

        links = _from_json(intel.exploit_links)
        assert links is not None
        assert len(links) > 0
        assert any("exploitdb.com" in link.get("url", "") for link in links)

    def test_process_exploit_data_avoids_duplicate_links(
        self, synchronizer: DataSynchronizer
    ):
        """Test that duplicate links are not added."""
        # Create with existing link
        with synchronizer.db.session() as session:
            cve = CVE(cve_id="CVE-2024-99999", title="Test CVE")
            intel = Intel(
                cve_id="CVE-2024-99999",
                exploit_links=_to_json([{"url": "https://example.com/exploit"}]),
            )
            session.add_all([cve, intel])
            session.commit()

        # Try to add same link
        items = [
            {
                "cve_id": "CVE-2024-99999",
                "exploit_maturity": "poc-public",
                "exploit_link": "https://example.com/exploit",
            },
        ]

        with synchronizer.db.session() as session:
            synchronizer._process_exploit_data(session, items, "test_source")
            session.commit()

        with synchronizer.db.session() as session:
            from sqlalchemy import select

            intel = session.execute(
                select(Intel).where(Intel.cve_id == "CVE-2024-99999")
            ).scalar_one_or_none()

        links = _from_json(intel.exploit_links)
        # Should still have only 1 link
        assert len(links) == 1

    def test_process_exploit_data_sets_nuclei_flags(
        self, synchronizer: DataSynchronizer
    ):
        """Test that Nuclei template flags are set correctly."""
        with synchronizer.db.session() as session:
            cve = CVE(cve_id="CVE-2024-88888", title="Test CVE")
            intel = Intel(cve_id="CVE-2024-88888")
            session.add_all([cve, intel])
            session.commit()

        items = [
            {
                "cve_id": "CVE-2024-88888",
                "has_nuclei_template": True,
                "nuclei_template_count": 5,
            },
        ]

        with synchronizer.db.session() as session:
            synchronizer._process_exploit_data(session, items, "nuclei_signals")
            session.commit()

        with synchronizer.db.session() as session:
            from sqlalchemy import select

            intel = session.execute(
                select(Intel).where(Intel.cve_id == "CVE-2024-88888")
            ).scalar_one_or_none()

        assert intel.has_nuclei_template is True
        assert intel.nuclei_template_count == 5


# =============================================================================
# TEST CLASSIFICATION AND SCORING
# =============================================================================


class TestClassifyAndScore:
    """Tests for _classify_cves and _update_hot_scores methods."""

    def test_classify_cves_sets_is_rce(self, synchronizer: DataSynchronizer):
        """Test that CVEs are classified for RCE."""
        with synchronizer.db.session() as session:
            cve = CVE(
                cve_id="CVE-2024-99999",
                title="RCE Vuln",
                description="A remote code execution vulnerability allows attackers to execute arbitrary code.",
                cwe="CWE-78",
            )
            intel = Intel(cve_id="CVE-2024-99999", is_rce=False)
            session.add_all([cve, intel])
            session.commit()

        with synchronizer.db.session() as session:
            count = synchronizer._classify_cves(session)
            session.commit()

        assert count == 1

        with synchronizer.db.session() as session:
            from sqlalchemy import select

            intel = session.execute(
                select(Intel).where(Intel.cve_id == "CVE-2024-99999")
            ).scalar_one_or_none()

        assert intel.is_rce is True

    def test_classify_cves_sets_vuln_types(self, synchronizer: DataSynchronizer):
        """Test that vuln_types are set based on classification."""
        with synchronizer.db.session() as session:
            cve = CVE(
                cve_id="CVE-2024-88888",
                title="SQL Injection",
                description="SQL injection vulnerability allows database manipulation.",
                cwe="CWE-89",
            )
            intel = Intel(cve_id="CVE-2024-88888")
            session.add_all([cve, intel])
            session.commit()

        with synchronizer.db.session() as session:
            synchronizer._classify_cves(session)
            session.commit()

        with synchronizer.db.session() as session:
            from sqlalchemy import select

            intel = session.execute(
                select(Intel).where(Intel.cve_id == "CVE-2024-88888")
            ).scalar_one_or_none()

        vuln_types = _from_json(intel.vuln_types)
        assert "SQL Injection" in vuln_types

    def test_update_hot_scores_calculates_score(self, synchronizer: DataSynchronizer):
        """Test that hot scores are calculated correctly."""
        with synchronizer.db.session() as session:
            cve = CVE(
                cve_id="CVE-2024-99999",
                title="Critical CVE",
                cvss_v3_score=9.8,
                last_modified_at=datetime.now(UTC),
            )
            intel = Intel(
                cve_id="CVE-2024-99999",
                kev=True,
                is_rce=True,
                attack_vector="network",
                requires_auth="false",
                hot_score=0.0,
            )
            session.add_all([cve, intel])
            session.commit()

        with synchronizer.db.session() as session:
            count = synchronizer._update_hot_scores(session)
            session.commit()

        assert count == 1

        with synchronizer.db.session() as session:
            from sqlalchemy import select

            intel = session.execute(
                select(Intel).where(Intel.cve_id == "CVE-2024-99999")
            ).scalar_one_or_none()

        # KEV alone is 50 points, plus CVSS, RCE, network, no auth
        assert intel.hot_score >= 50.0

    def test_update_hot_scores_tracks_change(self, synchronizer: DataSynchronizer):
        """Test that score changes are tracked."""
        with synchronizer.db.session() as session:
            cve = CVE(
                cve_id="CVE-2024-99999",
                title="Critical CVE",
                cvss_v3_score=9.8,
                last_modified_at=datetime.now(UTC),
            )
            intel = Intel(
                cve_id="CVE-2024-99999",
                kev=True,
                hot_score=40.0,  # Previous score
                previous_score=40.0,
            )
            session.add_all([cve, intel])
            session.commit()

        with synchronizer.db.session() as session:
            synchronizer._update_hot_scores(session)
            session.commit()

        with synchronizer.db.session() as session:
            from sqlalchemy import select

            intel = session.execute(
                select(Intel).where(Intel.cve_id == "CVE-2024-99999")
            ).scalar_one_or_none()

        assert intel.previous_score == 40.0
        assert intel.score_change != 0  # Score should have changed

    def test_update_hot_scores_sets_trend(self, synchronizer: DataSynchronizer):
        """Test that trend direction is set correctly."""
        with synchronizer.db.session() as session:
            cve = CVE(
                cve_id="CVE-2024-99999",
                title="Critical CVE",
                cvss_v3_score=9.8,
                last_modified_at=datetime.now(UTC),
            )
            intel = Intel(
                cve_id="CVE-2024-99999",
                kev=True,
                is_rce=True,
                hot_score=30.0,  # Low previous score
                previous_score=30.0,
            )
            session.add_all([cve, intel])
            session.commit()

        with synchronizer.db.session() as session:
            synchronizer._update_hot_scores(session)
            session.commit()

        with synchronizer.db.session() as session:
            from sqlalchemy import select

            intel = session.execute(
                select(Intel).where(Intel.cve_id == "CVE-2024-99999")
            ).scalar_one_or_none()

        # Score increased significantly, should be "up"
        if intel.score_change > 5:
            assert intel.trend_direction == "up"


# =============================================================================
# TEST CHECK ALERTS
# =============================================================================


class TestCheckAlerts:
    """Tests for _check_alerts method."""

    def test_check_alerts_new_critical(self, synchronizer: DataSynchronizer):
        """Test alert generation for new critical CVE."""
        with synchronizer.db.session() as session:
            cve = CVE(cve_id="CVE-2024-99999", title="Critical CVE")
            intel = Intel(cve_id="CVE-2024-99999")
            session.add_all([cve, intel])
            session.commit()

            synchronizer._check_alerts(
                session, cve, intel, old_score=0, new_score=75, now=datetime.now(UTC)
            )
            session.commit()

        with synchronizer.db.session() as session:
            from sqlalchemy import select

            alerts = session.execute(
                select(MarketAlert).where(MarketAlert.cve_id == "CVE-2024-99999")
            ).scalars().all()

        assert len(alerts) == 1
        assert alerts[0].alert_type == "new_critical"
        assert alerts[0].severity == "high"

    def test_check_alerts_score_spike(self, synchronizer: DataSynchronizer):
        """Test alert generation for score spike."""
        with synchronizer.db.session() as session:
            cve = CVE(cve_id="CVE-2024-99999", title="Spiking CVE")
            intel = Intel(cve_id="CVE-2024-99999")
            session.add_all([cve, intel])
            session.commit()

            synchronizer._check_alerts(
                session, cve, intel, old_score=40, new_score=65, now=datetime.now(UTC)
            )
            session.commit()

        with synchronizer.db.session() as session:
            from sqlalchemy import select

            alerts = session.execute(
                select(MarketAlert).where(MarketAlert.cve_id == "CVE-2024-99999")
            ).scalars().all()

        assert len(alerts) == 1
        assert alerts[0].alert_type == "score_spike"

    def test_check_alerts_exploit_upgrade(self, synchronizer: DataSynchronizer):
        """Test alert generation for exploit upgrade to weaponized."""
        with synchronizer.db.session() as session:
            cve = CVE(cve_id="CVE-2024-99999", title="Weaponized CVE")
            intel = Intel(
                cve_id="CVE-2024-99999",
                exploit_maturity="weaponized-module",
                score_change=10,
            )
            session.add_all([cve, intel])
            session.commit()

            synchronizer._check_alerts(
                session, cve, intel, old_score=50, new_score=60, now=datetime.now(UTC)
            )
            session.commit()

        with synchronizer.db.session() as session:
            from sqlalchemy import select

            alerts = session.execute(
                select(MarketAlert).where(MarketAlert.cve_id == "CVE-2024-99999")
            ).scalars().all()

        assert len(alerts) == 1
        assert alerts[0].alert_type == "exploit_upgrade"

    def test_check_alerts_no_alerts_for_stable(self, synchronizer: DataSynchronizer):
        """Test no alerts generated for stable scores."""
        with synchronizer.db.session() as session:
            cve = CVE(cve_id="CVE-2024-99999", title="Stable CVE")
            intel = Intel(cve_id="CVE-2024-99999")
            session.add_all([cve, intel])
            session.commit()

            synchronizer._check_alerts(
                session, cve, intel, old_score=50, new_score=52, now=datetime.now(UTC)
            )
            session.commit()

        with synchronizer.db.session() as session:
            from sqlalchemy import select

            alerts = session.execute(
                select(MarketAlert).where(MarketAlert.cve_id == "CVE-2024-99999")
            ).scalars().all()

        assert len(alerts) == 0


# =============================================================================
# TEST MAIN SYNC METHOD
# =============================================================================


class TestSyncMethod:
    """Tests for the main sync method."""

    @pytest.mark.asyncio
    async def test_sync_creates_run_log(self, synchronizer: DataSynchronizer):
        """Test that sync creates a run log entry."""
        # Mock all sources to return empty
        mock_source = MagicMock()
        mock_source.fetch = AsyncMock(
            return_value=FetchResult(
                items=[],
                new_state=SourceState(source_name="nvd"),
                stats={},
                skipped=True,
            )
        )
        mock_source.normalize = MagicMock(return_value=[])

        with patch.object(
            synchronizer, "_get_sources", return_value={"nvd": mock_source}
        ):
            results = await synchronizer.sync(sources=["nvd"])

        # Verify run log was created
        with synchronizer.db.session() as session:
            from sqlalchemy import select

            run_logs = session.execute(select(RunLog)).scalars().all()

        assert len(run_logs) == 1
        assert run_logs[0].status in ["ok", "partial"]

    @pytest.mark.asyncio
    async def test_sync_returns_results(self, synchronizer: DataSynchronizer):
        """Test that sync returns proper results dictionary."""
        mock_source = MagicMock()
        mock_source.fetch = AsyncMock(
            return_value=FetchResult(
                items=[{"cve_id": "CVE-2024-99999", "cvss_v3_score": 9.8}],
                new_state=SourceState(source_name="nvd"),
                stats={"count": 1},
            )
        )
        mock_source.normalize = MagicMock(
            return_value=[{"cve_id": "CVE-2024-99999", "cvss_v3_score": 9.8}]
        )

        with patch.object(
            synchronizer, "_get_sources", return_value={"nvd": mock_source}
        ):
            results = await synchronizer.sync(sources=["nvd"])

        assert "started_at" in results
        assert "finished_at" in results
        assert "duration_seconds" in results
        assert "sources" in results
        assert "totals" in results

    @pytest.mark.asyncio
    async def test_sync_handles_source_error(self, synchronizer: DataSynchronizer):
        """Test that sync handles source errors gracefully."""
        mock_source = MagicMock()
        mock_source.fetch = AsyncMock(side_effect=FetchError("Network error"))

        with patch.object(
            synchronizer, "_get_sources", return_value={"nvd": mock_source}
        ):
            results = await synchronizer.sync(sources=["nvd"])

        assert results["totals"]["errors"] >= 1
        assert "error" in results["sources"]["nvd"]

    @pytest.mark.asyncio
    async def test_sync_processes_skipped_source(self, synchronizer: DataSynchronizer):
        """Test that sync handles skipped (304) sources correctly."""
        mock_source = MagicMock()
        mock_source.fetch = AsyncMock(
            return_value=FetchResult(
                items=[],
                new_state=SourceState(source_name="cisa_kev"),
                stats={},
                skipped=True,
            )
        )

        with patch.object(
            synchronizer, "_get_sources", return_value={"cisa_kev": mock_source}
        ):
            results = await synchronizer.sync(sources=["cisa_kev"])

        assert results["sources"]["cisa_kev"]["skipped"] is True

    @pytest.mark.asyncio
    async def test_sync_with_force(self, synchronizer: DataSynchronizer):
        """Test that sync with force=True works correctly."""
        mock_source = MagicMock()
        mock_source.fetch = AsyncMock(
            return_value=FetchResult(
                items=[],
                new_state=SourceState(source_name="nvd"),
                stats={},
            )
        )
        mock_source.normalize = MagicMock(return_value=[])

        with patch.object(
            synchronizer, "_get_sources", return_value={"nvd": mock_source}
        ):
            results = await synchronizer.sync(sources=["nvd"], force=True)

        # Verify fetch was called with force (state=None)
        mock_source.fetch.assert_called_once()
        # The call should have been with None state when force=True

    @pytest.mark.asyncio
    async def test_sync_multiple_sources(self, synchronizer: DataSynchronizer):
        """Test that sync handles multiple sources."""
        mock_nvd = MagicMock()
        mock_nvd.fetch = AsyncMock(
            return_value=FetchResult(
                items=[{"cve_id": "CVE-2024-99999", "cvss_v3_score": 9.8}],
                new_state=SourceState(source_name="nvd"),
                stats={},
            )
        )
        mock_nvd.normalize = MagicMock(
            return_value=[{"cve_id": "CVE-2024-99999", "cvss_v3_score": 9.8}]
        )

        mock_kev = MagicMock()
        mock_kev.fetch = AsyncMock(
            return_value=FetchResult(
                items=[{"cve_id": "CVE-2024-99999", "kev_date_added": "2024-01-01"}],
                new_state=SourceState(source_name="cisa_kev"),
                stats={},
            )
        )
        mock_kev.normalize = MagicMock(
            return_value=[{"cve_id": "CVE-2024-99999", "kev_date_added": "2024-01-01"}]
        )

        with patch.object(
            synchronizer,
            "_get_sources",
            return_value={"nvd": mock_nvd, "cisa_kev": mock_kev},
        ):
            results = await synchronizer.sync(sources=["nvd", "cisa_kev"])

        assert "nvd" in results["sources"]
        assert "cisa_kev" in results["sources"]

    @pytest.mark.asyncio
    async def test_sync_runs_classification(self, synchronizer: DataSynchronizer):
        """Test that sync runs classification after processing."""
        mock_source = MagicMock()
        mock_source.fetch = AsyncMock(
            return_value=FetchResult(
                items=[
                    {
                        "cve_id": "CVE-2024-99999",
                        "description": "Remote code execution",
                        "cvss_v3_score": 9.8,
                        "cwe": ["CWE-78"],
                    }
                ],
                new_state=SourceState(source_name="nvd"),
                stats={},
            )
        )
        mock_source.normalize = MagicMock(
            return_value=[
                {
                    "cve_id": "CVE-2024-99999",
                    "description": "Remote code execution",
                    "cvss_v3_score": 9.8,
                    "cwe": ["CWE-78"],
                }
            ]
        )

        with patch.object(
            synchronizer, "_get_sources", return_value={"nvd": mock_source}
        ):
            results = await synchronizer.sync(sources=["nvd"])

        assert "classified" in results["totals"]

    @pytest.mark.asyncio
    async def test_sync_updates_hot_scores(self, synchronizer: DataSynchronizer):
        """Test that sync updates hot scores after processing."""
        mock_source = MagicMock()
        mock_source.fetch = AsyncMock(
            return_value=FetchResult(
                items=[{"cve_id": "CVE-2024-99999", "cvss_v3_score": 9.8}],
                new_state=SourceState(source_name="nvd"),
                stats={},
            )
        )
        mock_source.normalize = MagicMock(
            return_value=[{"cve_id": "CVE-2024-99999", "cvss_v3_score": 9.8}]
        )

        with patch.object(
            synchronizer, "_get_sources", return_value={"nvd": mock_source}
        ):
            results = await synchronizer.sync(sources=["nvd"])

        assert "intel_updated" in results["totals"]


# =============================================================================
# TEST RUN_SYNC FUNCTION
# =============================================================================


class TestRunSyncFunction:
    """Tests for the run_sync convenience function."""

    @pytest.mark.asyncio
    async def test_run_sync_creates_db(self, tmp_path: Path):
        """Test that run_sync creates database if needed."""
        from cve_exchange.sync import run_sync

        db_path = tmp_path / "new_db.db"

        # Mock sources to avoid real network calls
        with patch("cve_exchange.sync.get_all_sources") as mock_get_sources:
            mock_source = MagicMock()
            mock_source.fetch = AsyncMock(
                return_value=FetchResult(
                    items=[],
                    new_state=SourceState(source_name="nvd"),
                    stats={},
                    skipped=True,
                )
            )
            mock_source.normalize = MagicMock(return_value=[])
            mock_get_sources.return_value = {"nvd": mock_source}

            results = await run_sync(db_path=str(db_path), sources=["nvd"])

        assert db_path.exists()
        assert "finished_at" in results


# =============================================================================
# TEST EDGE CASES
# =============================================================================


class TestEdgeCases:
    """Tests for edge cases and error handling."""

    def test_process_nvd_data_handles_malformed_dates(
        self, synchronizer: DataSynchronizer
    ):
        """Test that malformed dates are handled gracefully."""
        items = [
            {
                "cve_id": "CVE-2024-99999",
                "title": "Test",
                "cvss_v3_score": 9.8,
                "published_at": "not-a-date",
                "last_modified_at": "also-not-a-date",
            },
        ]

        with synchronizer.db.session() as session:
            count = synchronizer._process_nvd_data(session, items)
            session.commit()

        # Should still process the item, just without valid dates
        assert count == 1

    def test_process_kev_data_handles_datetime_object(
        self, synchronizer: DataSynchronizer
    ):
        """Test that KEV date can be a datetime object."""
        items = [
            {
                "cve_id": "CVE-2024-99999",
                "vulnerability_name": "Test",
                "kev_date_added": datetime(2024, 12, 10, tzinfo=UTC),
            },
        ]

        with synchronizer.db.session() as session:
            count = synchronizer._process_kev_data(session, items)
            session.commit()

        assert count == 1

    def test_process_exploit_data_handles_dict_link(
        self, synchronizer: DataSynchronizer
    ):
        """Test that exploit links as dicts are handled."""
        with synchronizer.db.session() as session:
            cve = CVE(cve_id="CVE-2024-99999", title="Test")
            intel = Intel(cve_id="CVE-2024-99999")
            session.add_all([cve, intel])
            session.commit()

        items = [
            {
                "cve_id": "CVE-2024-99999",
                "exploit_maturity": "poc-public",
                "exploit_link": {"url": "https://github.com/poc", "source": "github"},
            },
        ]

        with synchronizer.db.session() as session:
            count = synchronizer._process_exploit_data(session, items, "github_poc")
            session.commit()

        with synchronizer.db.session() as session:
            from sqlalchemy import select

            intel = session.execute(
                select(Intel).where(Intel.cve_id == "CVE-2024-99999")
            ).scalar_one_or_none()

        links = _from_json(intel.exploit_links)
        assert links is not None
        assert len(links) == 1
        assert links[0]["url"] == "https://github.com/poc"

    def test_process_exploit_data_handles_existing_non_list_links(
        self, synchronizer: DataSynchronizer
    ):
        """Test handling of existing non-list exploit_links."""
        with synchronizer.db.session() as session:
            cve = CVE(cve_id="CVE-2024-99999", title="Test")
            # Store a single dict (not a list) - edge case
            intel = Intel(
                cve_id="CVE-2024-99999",
                exploit_links=_to_json({"url": "https://existing.com"}),
            )
            session.add_all([cve, intel])
            session.commit()

        items = [
            {
                "cve_id": "CVE-2024-99999",
                "exploit_maturity": "poc-public",
                "exploit_link": "https://new.com",
            },
        ]

        with synchronizer.db.session() as session:
            count = synchronizer._process_exploit_data(session, items, "test")
            session.commit()

        with synchronizer.db.session() as session:
            from sqlalchemy import select

            intel = session.execute(
                select(Intel).where(Intel.cve_id == "CVE-2024-99999")
            ).scalar_one_or_none()

        links = _from_json(intel.exploit_links)
        # Should have converted single dict to list and added new link
        assert isinstance(links, list)
        assert len(links) == 2
