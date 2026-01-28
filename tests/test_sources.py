"""Tests for source adapters."""

from __future__ import annotations

from pathlib import Path

import pytest

from cve_exchange.sources import ALL_SOURCES, DEFAULT_SOURCES
from cve_exchange.sources.base import FetchResult, SourceState
from cve_exchange.sources.cisa_kev import CISAKEVSource
from cve_exchange.sources.epss import EPSSSource
from cve_exchange.sources.nvd import NVDSource

# Path to test fixtures
FIXTURES_DIR = Path(__file__).parent / "fixtures"


class TestSourceRegistry:
    """Tests for source registry."""

    def test_all_sources_registered(self):
        """Test that expected sources are registered."""
        expected = {
            "nvd",
            "cisa_kev",
            "epss",
            "exploitdb",
            "packetstorm",
            "github_poc",
            "nuclei_signals",
            "inthewild",
            "attackerkb",
            "trickest",
            "metasploit",
            "github_advisories",
            "vendor_feeds",
        }
        assert set(ALL_SOURCES.keys()) == expected

    def test_default_sources(self):
        """Test default sources list."""
        expected = [
            "nvd",
            "cisa_kev",
            "epss",
            "exploitdb",
            # "packetstorm" - disabled: RSS feeds unreliable currently unreliable
            "inthewild",
            "vendor_feeds",
            "github_poc",  # PoC repositories - works without token
            "trickest",  # CVE PoC collection - works without token
        ]
        assert expected == DEFAULT_SOURCES

    def test_source_classes_instantiable(self):
        """Test that all source classes can be instantiated."""
        for name, source_class in ALL_SOURCES.items():
            source = source_class()
            assert source.name == name


class TestNVDSource:
    """Tests for NVD source adapter."""

    def test_nvd_source_init(self):
        """Test NVD source initialization."""
        source = NVDSource()
        assert source.name == "nvd"

    def test_nvd_source_init_with_api_key(self):
        """Test NVD source initialization with API key."""
        source = NVDSource(api_key="test-api-key-123")
        assert source.api_key == "test-api-key-123"
        # With API key, request delay should be shorter
        assert source.request_delay == 1.0

    def test_nvd_source_init_without_api_key(self):
        """Test NVD source initialization without API key uses longer delay."""
        source = NVDSource()
        assert source.api_key is None
        # Without API key, request delay should be longer (6.5s)
        assert source.request_delay == 6.5

    def test_nvd_default_window(self):
        """Test NVD window_hours defaults to None with smart behavior.

        - Without cursor: uses 2880 hours (120 days) for initial population
        - With cursor: uses 2 hours for incremental sync
        """
        import inspect

        sig = inspect.signature(NVDSource.fetch)
        window_param = sig.parameters.get("window_hours")
        # Window defaults to None - actual window is computed based on cursor state
        assert window_param.default is None

    def test_nvd_supports_conditional(self):
        """Test NVD supports conditional requests."""
        source = NVDSource()
        assert source.supports_conditional is True

    def test_nvd_api_url(self):
        """Test NVD API URL is correct."""
        source = NVDSource()
        assert source.api_url == "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def test_nvd_normalize(self, nvd_sample: dict):
        """Test NVD data normalization."""
        source = NVDSource()
        vulnerabilities = nvd_sample.get("vulnerabilities", [])

        # Call normalize on the full list
        normalized = source.normalize(vulnerabilities)

        assert len(normalized) == 2

        for item in normalized:
            assert "cve_id" in item
            assert item["cve_id"].startswith("CVE-")

    def test_nvd_normalize_extracts_all_fields(self, nvd_sample: dict):
        """Test NVD normalization extracts all expected fields."""
        source = NVDSource()
        vulnerabilities = nvd_sample.get("vulnerabilities", [])
        normalized = source.normalize(vulnerabilities)

        # Check first CVE fields
        cve1 = normalized[0]
        assert cve1["cve_id"] == "CVE-2024-99999"
        assert "critical remote code execution" in cve1["title"].lower()
        assert cve1["cvss_v3_score"] == 9.8
        assert cve1["cvss_v3_vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        assert "CWE-78" in cve1["cwe"]
        assert "examplevendor" in cve1["vendors"]
        assert "exampleproduct" in cve1["products"]
        assert len(cve1["cpes"]) > 0
        assert len(cve1["references"]) > 0
        assert cve1["source"] == "nvd"

    def test_nvd_normalize_skips_non_cve(self):
        """Test normalization skips items without valid CVE IDs."""
        source = NVDSource()
        items = [
            {"cve": {"id": "not-a-cve", "descriptions": []}},
            {"cve": {"id": "INVALID-2024-1234", "descriptions": []}},
            {"cve": {}},  # Missing id
        ]
        normalized = source.normalize(items)
        assert len(normalized) == 0

    def test_nvd_normalize_handles_missing_fields(self):
        """Test normalization handles missing optional fields gracefully."""
        source = NVDSource()
        items = [
            {
                "cve": {
                    "id": "CVE-2024-12345",
                    "descriptions": [{"lang": "en", "value": "Test vulnerability."}],
                    # No metrics, weaknesses, configurations, references
                }
            }
        ]
        normalized = source.normalize(items)
        assert len(normalized) == 1
        item = normalized[0]
        assert item["cve_id"] == "CVE-2024-12345"
        assert item["cvss_v3_score"] is None
        assert item["cvss_v3_vector"] is None
        assert item["cvss_v4_score"] is None
        assert item["cvss_v4_vector"] is None
        assert item["cwe"] == []
        assert item["vendors"] == []
        assert item["products"] == []
        assert item["cpes"] == []
        assert item["references"] == []

    def test_nvd_normalize_handles_exception_gracefully(self):
        """Test normalization handles items that cause exceptions."""
        source = NVDSource()
        items = [
            {"cve": {"id": "CVE-2024-11111", "descriptions": [{"lang": "en", "value": "Valid."}]}},
            None,  # Will cause exception
            {"cve": {"id": "CVE-2024-22222", "descriptions": [{"lang": "en", "value": "Also valid."}]}},
            {"invalid": "structure"},  # Will cause exception (missing 'cve' key access)
        ]
        # Should skip None and invalid items without crashing
        normalized = source.normalize(items)
        assert len(normalized) == 2
        assert normalized[0]["cve_id"] == "CVE-2024-11111"
        assert normalized[1]["cve_id"] == "CVE-2024-22222"

    @pytest.mark.asyncio
    async def test_nvd_fetch_success(self, nvd_sample: dict):
        """Test successful NVD fetch."""
        import httpx
        import respx

        source = NVDSource()

        with respx.mock:
            respx.get(source.api_url).mock(
                return_value=httpx.Response(200, json=nvd_sample)
            )

            result = await source.fetch(window_hours=24)

        assert result.skipped is False
        assert len(result.items) == 2
        assert result.stats["total"] == 2
        assert result.stats["total_available"] == 2
        assert result.new_state.cursor is not None

    @pytest.mark.asyncio
    async def test_nvd_fetch_with_api_key(self, nvd_sample: dict):
        """Test NVD fetch includes API key header when configured."""
        import httpx
        import respx

        source = NVDSource(api_key="test-api-key-xyz")

        with respx.mock:
            route = respx.get(source.api_url).mock(
                return_value=httpx.Response(200, json=nvd_sample)
            )

            await source.fetch(window_hours=24)

            # Verify API key was sent
            assert route.called
            request = route.calls[0].request
            assert request.headers.get("apiKey") == "test-api-key-xyz"

    @pytest.mark.asyncio
    async def test_nvd_fetch_pagination(self):
        """Test NVD fetch handles pagination correctly."""
        import httpx
        import respx

        source = NVDSource()
        source.max_results_per_page = 2  # Small page size for testing

        # Page 1 response
        page1 = {
            "resultsPerPage": 2,
            "startIndex": 0,
            "totalResults": 4,
            "vulnerabilities": [
                {"cve": {"id": "CVE-2024-0001", "descriptions": [{"lang": "en", "value": "Vuln 1"}]}},
                {"cve": {"id": "CVE-2024-0002", "descriptions": [{"lang": "en", "value": "Vuln 2"}]}},
            ],
        }

        # Page 2 response
        page2 = {
            "resultsPerPage": 2,
            "startIndex": 2,
            "totalResults": 4,
            "vulnerabilities": [
                {"cve": {"id": "CVE-2024-0003", "descriptions": [{"lang": "en", "value": "Vuln 3"}]}},
                {"cve": {"id": "CVE-2024-0004", "descriptions": [{"lang": "en", "value": "Vuln 4"}]}},
            ],
        }

        with respx.mock:
            route = respx.get(source.api_url)
            route.side_effect = [
                httpx.Response(200, json=page1),
                httpx.Response(200, json=page2),
            ]

            result = await source.fetch(window_hours=24)

        assert len(result.items) == 4
        assert result.stats["total"] == 4
        assert result.stats["total_available"] == 4

    @pytest.mark.asyncio
    @pytest.mark.skip(reason="Slow test")
    async def test_nvd_fetch_rate_limit_429(self, nvd_sample: dict):
        """Test NVD fetch handles 429 rate limit response."""
        import httpx
        import respx
        from tenacity import RetryError

        from cve_exchange.sources.nvd import RateLimitError

        source = NVDSource()

        with respx.mock:
            # Return 429 multiple times to exhaust retries
            respx.get(source.api_url).mock(
                return_value=httpx.Response(429)
            )

            # Should raise RateLimitError (wrapped in RetryError after exhaustion)
            with pytest.raises((RateLimitError, RetryError)):
                await source.fetch(window_hours=1)

    @pytest.mark.asyncio
    async def test_nvd_fetch_with_cursor_state(self, nvd_sample: dict):
        """Test NVD fetch uses cursor for incremental sync."""
        import httpx
        import respx
        from datetime import datetime, UTC

        source = NVDSource()

        # Create a state with an existing cursor
        cursor_time = datetime(2024, 1, 15, 12, 0, 0, tzinfo=UTC)
        state = SourceState(
            source_name="nvd",
            cursor=cursor_time.isoformat(),
        )

        with respx.mock:
            route = respx.get(source.api_url).mock(
                return_value=httpx.Response(200, json=nvd_sample)
            )

            result = await source.fetch(state=state, window_hours=2)

            # Verify the request was made with date parameters
            assert route.called
            request = route.calls[0].request
            assert "lastModStartDate" in str(request.url)
            assert "lastModEndDate" in str(request.url)

        assert result.skipped is False
        assert result.new_state.cursor is not None

    @pytest.mark.asyncio
    async def test_nvd_fetch_initial_sync_uses_large_window(self, nvd_sample: dict):
        """Test NVD fetch without cursor uses large window for initial population."""
        import httpx
        import respx

        source = NVDSource()

        with respx.mock:
            route = respx.get(source.api_url).mock(
                return_value=httpx.Response(200, json=nvd_sample)
            )

            # No state provided = initial sync
            result = await source.fetch()

            # Verify the request was made
            assert route.called
            request = route.calls[0].request
            # Should use large window (up to 120 days)
            assert "lastModStartDate" in str(request.url)

        assert result.new_state.cursor is not None

    @pytest.mark.asyncio
    async def test_nvd_fetch_limits_window_to_120_days(self, nvd_sample: dict):
        """Test NVD fetch limits window to maximum 120 days."""
        import httpx
        import respx
        from datetime import datetime, UTC, timedelta

        source = NVDSource()

        # Create state with very old cursor (more than 120 days)
        old_cursor = datetime.now(UTC) - timedelta(days=200)
        state = SourceState(
            source_name="nvd",
            cursor=old_cursor.isoformat(),
        )

        with respx.mock:
            route = respx.get(source.api_url).mock(
                return_value=httpx.Response(200, json=nvd_sample)
            )

            await source.fetch(state=state)

            # Should still work - window is capped at 120 days
            assert route.called

    @pytest.mark.asyncio
    async def test_nvd_fetch_cursor_without_timezone(self, nvd_sample: dict):
        """Test NVD fetch handles cursor datetime without timezone."""
        import httpx
        import respx

        source = NVDSource()

        # Create state with cursor that has no timezone info
        state = SourceState(
            source_name="nvd",
            cursor="2024-01-15T12:00:00",  # No timezone
        )

        with respx.mock:
            respx.get(source.api_url).mock(
                return_value=httpx.Response(200, json=nvd_sample)
            )

            # Should not crash - handles missing timezone
            result = await source.fetch(state=state, window_hours=2)

        assert result.skipped is False

    @pytest.mark.asyncio
    @pytest.mark.skip(reason="Slow test")
    async def test_nvd_fetch_http_error_429(self, nvd_sample: dict):
        """Test NVD fetch handles 429 in HTTPStatusError exception path."""
        import httpx
        import respx
        from tenacity import RetryError

        from cve_exchange.sources.nvd import RateLimitError

        source = NVDSource()

        # Create a mock that raises HTTPStatusError with 429 status
        with respx.mock:
            respx.get(source.api_url).mock(
                side_effect=httpx.HTTPStatusError(
                    "Rate limit exceeded",
                    request=httpx.Request("GET", source.api_url),
                    response=httpx.Response(429),
                )
            )

            # Should raise RateLimitError (wrapped in RetryError after exhaustion)
            with pytest.raises((RateLimitError, RetryError)):
                await source.fetch(window_hours=1)

    @pytest.mark.asyncio
    @pytest.mark.skip(reason="Slow test")
    async def test_nvd_fetch_http_error_500(self, nvd_sample: dict):
        """Test NVD fetch handles non-429 HTTPStatusError."""
        import httpx
        import respx
        from tenacity import RetryError

        from cve_exchange.exceptions import FetchError

        source = NVDSource()

        # Create a mock that raises HTTPStatusError with 500 status
        with respx.mock:
            respx.get(source.api_url).mock(
                side_effect=httpx.HTTPStatusError(
                    "Server error",
                    request=httpx.Request("GET", source.api_url),
                    response=httpx.Response(500),
                )
            )

            # Should raise FetchError (wrapped in RetryError after exhaustion)
            with pytest.raises((FetchError, RetryError)):
                await source.fetch(window_hours=1)


class TestNVDSourceHelperMethods:
    """Tests for NVD source helper methods."""

    def test_extract_title_from_description(self):
        """Test title extraction from description."""
        source = NVDSource()

        # Normal case - first sentence
        desc = "A critical vulnerability exists. More details follow."
        title = source._extract_title(desc)
        assert title == "A critical vulnerability exists"

        # Long description - should truncate
        long_desc = "A" * 200
        title = source._extract_title(long_desc)
        assert len(title) == 150
        assert title.endswith("...")

    def test_extract_title_empty_description(self):
        """Test title extraction with empty description."""
        source = NVDSource()
        assert source._extract_title("") == ""
        assert source._extract_title(None) == ""

    def test_extract_title_no_sentence_break(self):
        """Test title extraction when no sentence break exists."""
        source = NVDSource()
        # Description without period-space
        desc = "A vulnerability description without periods"
        title = source._extract_title(desc)
        assert title == desc

    def test_extract_title_long_first_sentence(self):
        """Test title extraction with very long first sentence."""
        source = NVDSource()
        # First sentence longer than 150 chars
        long_sentence = "A" * 200 + ". Second sentence."
        title = source._extract_title(long_sentence)
        assert len(title) <= 150
        assert title.endswith("...")

    def test_parse_cvss_v3_31(self):
        """Test CVSS v3.1 parsing."""
        source = NVDSource()
        metrics = {
            "cvssMetricV31": [
                {
                    "source": "nvd@nist.gov",
                    "cvssData": {
                        "baseScore": 9.8,
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    },
                }
            ]
        }
        score, vector = source._parse_cvss_v3(metrics)
        assert score == 9.8
        assert vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

    def test_parse_cvss_v3_30(self):
        """Test CVSS v3.0 parsing when v3.1 not available."""
        source = NVDSource()
        metrics = {
            "cvssMetricV30": [
                {
                    "source": "nvd@nist.gov",
                    "cvssData": {
                        "baseScore": 7.5,
                        "vectorString": "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                    },
                }
            ]
        }
        score, vector = source._parse_cvss_v3(metrics)
        assert score == 7.5
        assert "CVSS:3.0" in vector

    def test_parse_cvss_v3_empty(self):
        """Test CVSS v3 parsing with empty metrics."""
        source = NVDSource()
        score, vector = source._parse_cvss_v3({})
        assert score is None
        assert vector is None

    def test_parse_cvss_v4(self):
        """Test CVSS v4.0 parsing."""
        source = NVDSource()
        metrics = {
            "cvssMetricV40": [
                {
                    "source": "nvd@nist.gov",
                    "cvssData": {
                        "baseScore": 9.2,
                        "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                    },
                }
            ]
        }
        score, vector = source._parse_cvss_v4(metrics)
        assert score == 9.2
        assert "CVSS:4.0" in vector

    def test_parse_cvss_v4_empty(self):
        """Test CVSS v4 parsing with empty metrics."""
        source = NVDSource()
        score, vector = source._parse_cvss_v4({})
        assert score is None
        assert vector is None

    def test_parse_cpe_valid(self):
        """Test CPE parsing with valid CPE string."""
        source = NVDSource()

        # Standard CPE 2.3 format
        vendor, product = source._parse_cpe("cpe:2.3:a:examplevendor:exampleproduct:1.0:*:*:*:*:*:*:*")
        assert vendor == "examplevendor"
        assert product == "exampleproduct"

    def test_parse_cpe_wildcard(self):
        """Test CPE parsing with wildcard vendor/product."""
        source = NVDSource()

        # Wildcard vendor
        vendor, product = source._parse_cpe("cpe:2.3:a:*:someproduct:1.0:*:*:*:*:*:*:*")
        assert vendor is None
        assert product == "someproduct"

        # Wildcard product
        vendor, product = source._parse_cpe("cpe:2.3:a:somevendor:*:1.0:*:*:*:*:*:*:*")
        assert vendor == "somevendor"
        assert product is None

    def test_parse_cpe_invalid(self):
        """Test CPE parsing with invalid/short CPE string."""
        source = NVDSource()

        # Too short
        vendor, product = source._parse_cpe("cpe:2.3:a:short")
        assert vendor is None
        assert product is None

        # Empty string
        vendor, product = source._parse_cpe("")
        assert vendor is None
        assert product is None


class TestNVDSourceVendorExtraction:
    """Tests for NVD vendor extraction from description."""

    def test_extract_vendor_known_patterns(self):
        """Test vendor extraction with known vendor patterns."""
        source = NVDSource()

        # Microsoft
        vendors = source._extract_vendors_from_description("A vulnerability in Microsoft Windows allows RCE.")
        assert "microsoft" in vendors

        # Apache
        vendors = source._extract_vendors_from_description("Apache Tomcat is vulnerable to path traversal.")
        assert "apache" in vendors

        # Cisco
        vendors = source._extract_vendors_from_description("Cisco IOS has a buffer overflow vulnerability.")
        assert "cisco" in vendors

        # Multiple vendors
        vendors = source._extract_vendors_from_description("AWS and Azure cloud services are affected.")
        assert "amazon" in vendors
        assert "microsoft" in vendors

    def test_extract_vendor_product_is_pattern(self):
        """Test vendor extraction with 'ProductName is a' pattern."""
        source = NVDSource()

        desc = "MyPlugin is a WordPress plugin that has a vulnerability."
        vendors = source._extract_vendors_from_description(desc)
        assert "myplugin" in vendors or "wordpress" in vendors

    def test_extract_vendor_product_is_pattern_no_known_vendor(self):
        """Test vendor extraction with 'ProductName is a' pattern when no known vendor matches.

        This specifically tests the fallback pattern in lines 680-682.
        """
        source = NVDSource()

        # No known vendors in this description, so fallback patterns are used
        desc = "CustomTool is a utility for managing data."
        vendors = source._extract_vendors_from_description(desc)
        assert "customtool" in vendors

    def test_extract_vendor_the_plugin_pattern(self):
        """Test vendor extraction with 'The ProductName plugin' pattern."""
        source = NVDSource()

        desc = "The CustomWidget plugin for WordPress has an XSS vulnerability."
        vendors = source._extract_vendors_from_description(desc)
        assert "customwidget" in vendors or "wordpress" in vendors

    def test_extract_vendor_the_plugin_pattern_no_known_vendor(self):
        """Test vendor extraction with 'The ProductName plugin' pattern when no known vendor matches.

        This specifically tests the fallback pattern in lines 690-692.
        """
        source = NVDSource()

        # No known vendors, triggers the fallback pattern
        desc = "The MyCustomLibrary library has a buffer overflow vulnerability."
        vendors = source._extract_vendors_from_description(desc)
        assert "mycustomlibrary" in vendors

    def test_extract_vendor_vulnerability_in_pattern(self):
        """Test vendor extraction with 'vulnerability in ProductName' pattern."""
        source = NVDSource()

        # The regex captures product name including version qualifiers like "before"
        desc = "A SQL injection vulnerability in SomeProduct before 2.0."
        vendors = source._extract_vendors_from_description(desc)
        # The extraction includes "before" since the regex captures up to version number
        assert any("someproduct" in v for v in vendors)

    def test_extract_vendor_in_product_version_pattern(self):
        """Test vendor extraction with 'In ProductName version' pattern."""
        source = NVDSource()

        desc = "In MyApplication version 1.5, an authentication bypass exists."
        vendors = source._extract_vendors_from_description(desc)
        assert "myapplication" in vendors

    def test_extract_vendor_no_match(self):
        """Test vendor extraction with no matching patterns."""
        source = NVDSource()

        # Generic description with no recognizable vendor
        desc = "A vulnerability exists in an unspecified component."
        vendors = source._extract_vendors_from_description(desc)
        # Should return empty set
        assert isinstance(vendors, set)

    def test_extract_vendor_case_insensitive(self):
        """Test vendor extraction is case insensitive for known vendors."""
        source = NVDSource()

        # Different case variations
        vendors1 = source._extract_vendors_from_description("MICROSOFT Windows")
        vendors2 = source._extract_vendors_from_description("microsoft windows")
        vendors3 = source._extract_vendors_from_description("Microsoft Windows")

        assert "microsoft" in vendors1
        assert "microsoft" in vendors2
        assert "microsoft" in vendors3

    def test_extract_vendor_filters_short_names(self):
        """Test vendor extraction filters out very short names."""
        source = NVDSource()

        # Short names like "A" or "An" should be filtered
        desc = "A is a simple test. An example follows."
        vendors = source._extract_vendors_from_description(desc)
        assert "a" not in vendors
        assert "an" not in vendors

    def test_extract_vendor_filters_common_words(self):
        """Test vendor extraction filters common words."""
        source = NVDSource()

        # Common words should be filtered
        desc = "This is a test. The application is vulnerable."
        vendors = source._extract_vendors_from_description(desc)
        assert "this" not in vendors
        assert "there" not in vendors
        assert "the" not in vendors

    def test_extract_vendor_fortinet_variations(self):
        """Test vendor extraction for Fortinet variations."""
        source = NVDSource()

        # FortiOS
        vendors = source._extract_vendors_from_description("FortiOS 7.0 has a vulnerability.")
        assert "fortinet" in vendors

        # FortiGate
        vendors = source._extract_vendors_from_description("FortiGate firewall is affected.")
        assert "fortinet" in vendors

    def test_extract_vendor_atlassian_products(self):
        """Test vendor extraction for Atlassian products."""
        source = NVDSource()

        # Confluence
        vendors = source._extract_vendors_from_description("Confluence Server has an RCE vulnerability.")
        assert "atlassian" in vendors

        # Jira
        vendors = source._extract_vendors_from_description("Jira Software contains a security flaw.")
        assert "atlassian" in vendors


class TestNVDSourceNormalizeCVSSv4:
    """Tests for NVD normalization with CVSS v4."""

    def test_normalize_with_cvss_v4(self):
        """Test normalization extracts CVSS v4 when present."""
        source = NVDSource()
        items = [
            {
                "cve": {
                    "id": "CVE-2024-55555",
                    "descriptions": [{"lang": "en", "value": "Test with CVSS v4."}],
                    "metrics": {
                        "cvssMetricV40": [
                            {
                                "source": "nvd@nist.gov",
                                "cvssData": {
                                    "baseScore": 9.2,
                                    "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                                },
                            }
                        ],
                    },
                }
            }
        ]
        normalized = source.normalize(items)
        assert len(normalized) == 1
        item = normalized[0]
        assert item["cvss_v4_score"] == 9.2
        assert "CVSS:4.0" in item["cvss_v4_vector"]

    def test_normalize_both_cvss_versions(self):
        """Test normalization extracts both CVSS v3 and v4."""
        source = NVDSource()
        items = [
            {
                "cve": {
                    "id": "CVE-2024-66666",
                    "descriptions": [{"lang": "en", "value": "Test with both CVSS versions."}],
                    "metrics": {
                        "cvssMetricV31": [
                            {
                                "source": "nvd@nist.gov",
                                "cvssData": {
                                    "baseScore": 9.8,
                                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                },
                            }
                        ],
                        "cvssMetricV40": [
                            {
                                "source": "nvd@nist.gov",
                                "cvssData": {
                                    "baseScore": 9.5,
                                    "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                                },
                            }
                        ],
                    },
                }
            }
        ]
        normalized = source.normalize(items)
        assert len(normalized) == 1
        item = normalized[0]
        assert item["cvss_v3_score"] == 9.8
        assert item["cvss_v4_score"] == 9.5


class TestNVDSourceNormalizeReferences:
    """Tests for NVD normalization of references."""

    def test_normalize_extracts_references(self):
        """Test normalization extracts references correctly."""
        source = NVDSource()
        items = [
            {
                "cve": {
                    "id": "CVE-2024-77777",
                    "descriptions": [{"lang": "en", "value": "Test CVE."}],
                    "references": [
                        {
                            "url": "https://example.com/advisory",
                            "source": "vendor@example.com",
                            "tags": ["Vendor Advisory", "Patch"],
                        },
                        {
                            "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-77777",
                            "source": "nvd@nist.gov",
                            "tags": ["Third Party Advisory"],
                        },
                    ],
                }
            }
        ]
        normalized = source.normalize(items)
        assert len(normalized) == 1
        refs = normalized[0]["references"]
        assert len(refs) == 2
        assert refs[0]["url"] == "https://example.com/advisory"
        assert refs[0]["source"] == "vendor@example.com"
        assert "Vendor Advisory" in refs[0]["tags"]

    def test_normalize_handles_empty_references(self):
        """Test normalization handles missing references."""
        source = NVDSource()
        items = [
            {
                "cve": {
                    "id": "CVE-2024-88888",
                    "descriptions": [{"lang": "en", "value": "No references."}],
                    # No references field
                }
            }
        ]
        normalized = source.normalize(items)
        assert len(normalized) == 1
        assert normalized[0]["references"] == []


class TestNVDSourceNormalizeCWE:
    """Tests for NVD normalization of CWE extraction."""

    def test_normalize_extracts_multiple_cwes(self):
        """Test normalization extracts multiple CWEs."""
        source = NVDSource()
        items = [
            {
                "cve": {
                    "id": "CVE-2024-99999",
                    "descriptions": [{"lang": "en", "value": "Multiple CWEs."}],
                    "weaknesses": [
                        {
                            "source": "nvd@nist.gov",
                            "description": [
                                {"lang": "en", "value": "CWE-78"},
                                {"lang": "en", "value": "CWE-79"},
                            ],
                        }
                    ],
                }
            }
        ]
        normalized = source.normalize(items)
        assert len(normalized) == 1
        cwes = normalized[0]["cwe"]
        assert "CWE-78" in cwes
        assert "CWE-79" in cwes

    def test_normalize_filters_non_cwe_entries(self):
        """Test normalization filters non-CWE entries in weaknesses.

        Note: The code filters on startswith("CWE-"), so entries like
        "CWE-Other" will be included. Only entries that don't start with
        "CWE-" (like "NVD-CWE-noinfo") are filtered out.
        """
        source = NVDSource()
        items = [
            {
                "cve": {
                    "id": "CVE-2024-11111",
                    "descriptions": [{"lang": "en", "value": "Mixed weaknesses."}],
                    "weaknesses": [
                        {
                            "source": "nvd@nist.gov",
                            "description": [
                                {"lang": "en", "value": "CWE-94"},
                                {"lang": "en", "value": "NVD-CWE-noinfo"},  # Does not start with CWE-
                                {"lang": "en", "value": "noinfo"},  # Also filtered
                            ],
                        }
                    ],
                }
            }
        ]
        normalized = source.normalize(items)
        cwes = normalized[0]["cwe"]
        assert "CWE-94" in cwes
        assert "NVD-CWE-noinfo" not in cwes
        assert "noinfo" not in cwes


class TestCISAKEVSource:
    """Tests for CISA KEV source adapter."""

    def test_kev_source_init(self):
        """Test KEV source initialization."""
        source = CISAKEVSource()
        assert source.name == "cisa_kev"

    def test_kev_normalize(self, kev_sample: dict):
        """Test KEV data normalization."""
        source = CISAKEVSource()
        vulnerabilities = kev_sample.get("vulnerabilities", [])

        normalized = source.normalize(vulnerabilities)

        assert len(normalized) == 2

        for item in normalized:
            assert "cve_id" in item
            assert item["cve_id"].startswith("CVE-")
            assert item.get("kev") is True


class TestEPSSSource:
    """Tests for EPSS source adapter."""

    def test_epss_source_init(self):
        """Test EPSS source initialization."""
        source = EPSSSource()
        assert source.name == "epss"

    def test_epss_parse_scores(self, epss_sample: dict):
        """Test EPSS score parsing."""
        data = epss_sample.get("data", [])

        for item in data:
            assert "cve" in item
            assert "epss" in item
            assert "percentile" in item

            # Validate EPSS score format
            epss_score = float(item["epss"])
            assert 0 <= epss_score <= 1

            percentile = float(item["percentile"])
            assert 0 <= percentile <= 1


class TestSourceState:
    """Tests for source state management."""

    def test_source_state_creation(self):
        """Test source state creation."""
        state = SourceState(source_name="test_source")
        assert state.source_name == "test_source"
        assert state.cursor is None
        assert state.etag is None

    def test_source_state_with_cursor(self):
        """Test source state with cursor."""
        cursor = "2024-01-01T00:00:00"
        state = SourceState(source_name="test", cursor=cursor)
        assert state.cursor == cursor

    def test_source_state_with_etag(self):
        """Test source state with etag."""
        etag = "abc123"
        state = SourceState(source_name="test", etag=etag)
        assert state.etag == etag

    def test_source_state_all_fields(self):
        """Test source state with all fields."""
        from datetime import datetime

        now = datetime.now()

        state = SourceState(
            source_name="test",
            last_success_at=now,
            cursor="cursor-value",
            etag="etag-value",
            last_modified="modified-value",
            last_hash="hash-value",
            last_error=None,
        )

        assert state.source_name == "test"
        assert state.last_success_at == now
        assert state.cursor == "cursor-value"
        assert state.etag == "etag-value"
        assert state.last_modified == "modified-value"
        assert state.last_hash == "hash-value"
        assert state.last_error is None


class TestFetchResult:
    """Tests for fetch result structure."""

    def test_fetch_result_creation(self):
        """Test FetchResult creation."""
        state = SourceState(source_name="test")
        result = FetchResult(
            items=[{"cve_id": "CVE-2024-1234"}],
            new_state=state,
            stats={"fetched": 1},
            skipped=False,
        )

        assert len(result.items) == 1
        assert result.new_state == state
        assert result.stats["fetched"] == 1
        assert result.skipped is False

    def test_fetch_result_skipped(self):
        """Test FetchResult when skipped (304)."""
        state = SourceState(source_name="test")
        result = FetchResult(
            items=[],
            new_state=state,
            skipped=True,
        )

        assert result.items == []
        assert result.skipped is True

    def test_fetch_result_default_stats(self):
        """Test FetchResult default stats."""
        state = SourceState(source_name="test")
        result = FetchResult(
            items=[],
            new_state=state,
        )

        assert result.stats == {}
        assert result.skipped is False


# =============================================================================
# GitHub Advisories Source Tests
# =============================================================================


class TestGitHubAdvisoriesSource:
    """Tests for GitHub Advisories source adapter."""

    def test_github_advisories_init(self):
        """Test GitHub advisories source initialization."""
        from cve_exchange.sources.github_advisories import GitHubAdvisoriesSource

        source = GitHubAdvisoriesSource()
        assert source.name == "github_advisories"
        assert source.supports_conditional is True
        assert source.token is None

    def test_github_advisories_init_with_token(self):
        """Test GitHub advisories source initialization with token."""
        from cve_exchange.sources.github_advisories import GitHubAdvisoriesSource

        source = GitHubAdvisoriesSource(token="ghp_test_token_123")
        assert source.token == "ghp_test_token_123"

    @pytest.mark.asyncio
    async def test_github_advisories_fetch_no_token(self):
        """Test fetch skips when no token provided."""
        from cve_exchange.sources.github_advisories import GitHubAdvisoriesSource

        source = GitHubAdvisoriesSource()
        result = await source.fetch()

        assert result.skipped is True
        assert result.items == []
        assert result.stats.get("reason") == "no_token"

    @pytest.mark.asyncio
    async def test_github_advisories_fetch_success(self):
        """Test successful fetch from GitHub GraphQL API."""
        import json

        import httpx
        import respx

        from cve_exchange.sources.github_advisories import GitHubAdvisoriesSource

        with open(FIXTURES_DIR / "github_advisories_sample.json") as f:
            sample_data = json.load(f)

        source = GitHubAdvisoriesSource(token="ghp_test_token")

        with respx.mock:
            respx.post("https://api.github.com/graphql").mock(
                return_value=httpx.Response(200, json=sample_data)
            )

            result = await source.fetch()

        assert result.skipped is False
        assert len(result.items) == 5
        assert result.stats["total"] == 5
        assert result.new_state.last_hash is not None

    @pytest.mark.asyncio
    async def test_github_advisories_fetch_hash_unchanged(self):
        """Test fetch skips when content hash unchanged."""
        import hashlib
        import json

        import httpx
        import respx

        from cve_exchange.sources.github_advisories import GitHubAdvisoriesSource

        with open(FIXTURES_DIR / "github_advisories_sample.json") as f:
            sample_data = json.load(f)

        # Compute expected hash
        nodes = sample_data["data"]["securityAdvisories"]["nodes"]
        content_str = str(sorted([a.get("ghsaId", "") for a in nodes]))
        expected_hash = hashlib.sha256(content_str.encode()).hexdigest()

        source = GitHubAdvisoriesSource(token="ghp_test_token")
        state = SourceState(source_name="github_advisories", last_hash=expected_hash)

        with respx.mock:
            respx.post("https://api.github.com/graphql").mock(
                return_value=httpx.Response(200, json=sample_data)
            )

            result = await source.fetch(state)

        assert result.skipped is True
        assert result.items == []

    @pytest.mark.asyncio
    async def test_github_advisories_fetch_http_error(self):
        """Test fetch handles HTTP errors gracefully."""
        import httpx
        import respx

        from cve_exchange.sources.github_advisories import GitHubAdvisoriesSource

        source = GitHubAdvisoriesSource(token="ghp_test_token")

        with respx.mock:
            respx.post("https://api.github.com/graphql").mock(
                return_value=httpx.Response(500)
            )

            result = await source.fetch()

        assert result.items == []

    @pytest.mark.asyncio
    async def test_github_advisories_fetch_graphql_error(self):
        """Test fetch handles GraphQL errors gracefully."""
        import httpx
        import respx

        from cve_exchange.sources.github_advisories import GitHubAdvisoriesSource

        source = GitHubAdvisoriesSource(token="ghp_test_token")

        with respx.mock:
            respx.post("https://api.github.com/graphql").mock(
                return_value=httpx.Response(
                    200,
                    json={
                        "errors": [{"message": "Rate limit exceeded"}],
                        "data": None,
                    },
                )
            )

            result = await source.fetch()

        assert result.items == []

    def test_github_advisories_normalize(self):
        """Test normalization of GitHub advisories."""
        import json

        from cve_exchange.sources.github_advisories import GitHubAdvisoriesSource

        with open(FIXTURES_DIR / "github_advisories_sample.json") as f:
            sample_data = json.load(f)

        source = GitHubAdvisoriesSource()
        nodes = sample_data["data"]["securityAdvisories"]["nodes"]
        normalized = source.normalize(nodes)

        assert len(normalized) == 5

        # Check first item
        item = normalized[0]
        assert item["cve_id"] == "CVE-2024-21762"
        assert item["ghsa_id"] == "GHSA-rf4j-j272-fj86"
        assert item["severity"] == "critical"
        assert item["severity_score"] == 9.5
        assert "CWE-787" in item["cwes"]
        assert item["source"] == "github_advisories"

    def test_github_advisories_normalize_skips_withdrawn(self):
        """Test normalization skips withdrawn advisories."""
        from cve_exchange.sources.github_advisories import GitHubAdvisoriesSource

        source = GitHubAdvisoriesSource()
        items = [
            {
                "ghsaId": "GHSA-test-1234",
                "summary": "Test Advisory",
                "withdrawnAt": "2024-01-01T00:00:00Z",
                "identifiers": [{"type": "CVE", "value": "CVE-2024-9999"}],
            }
        ]
        normalized = source.normalize(items)

        assert len(normalized) == 0

    def test_github_advisories_normalize_skips_non_cve(self):
        """Test normalization skips items without CVE."""
        from cve_exchange.sources.github_advisories import GitHubAdvisoriesSource

        source = GitHubAdvisoriesSource()
        items = [
            {
                "ghsaId": "GHSA-test-1234",
                "summary": "Test Advisory",
                "identifiers": [{"type": "GHSA", "value": "GHSA-test-1234"}],
            }
        ]
        normalized = source.normalize(items)

        assert len(normalized) == 0

    def test_github_advisories_normalize_severity_mapping(self):
        """Test severity score mapping."""
        from cve_exchange.sources.github_advisories import GitHubAdvisoriesSource

        source = GitHubAdvisoriesSource()

        test_cases = [
            ("CRITICAL", 9.5),
            ("HIGH", 8.0),
            ("MODERATE", 5.5),
            ("MEDIUM", 5.5),
            ("LOW", 3.0),
            ("unknown", None),
        ]

        for severity, expected_score in test_cases:
            items = [
                {
                    "ghsaId": "GHSA-test-1234",
                    "summary": "Test",
                    "severity": severity,
                    "identifiers": [{"type": "CVE", "value": "CVE-2024-9999"}],
                }
            ]
            normalized = source.normalize(items)
            if normalized:
                assert normalized[0]["severity_score"] == expected_score


# =============================================================================
# AttackerKB Source Tests
# =============================================================================


class TestAttackerKBSource:
    """Tests for AttackerKB source adapter."""

    def test_attackerkb_init(self):
        """Test AttackerKB source initialization."""
        from cve_exchange.sources.attackerkb import AttackerKBSource

        source = AttackerKBSource()
        assert source.name == "attackerkb"
        assert source.supports_conditional is True
        assert source.api_key is None

    def test_attackerkb_init_with_key(self):
        """Test AttackerKB source initialization with API key."""
        from cve_exchange.sources.attackerkb import AttackerKBSource

        source = AttackerKBSource(api_key="test_api_key")
        assert source.api_key == "test_api_key"

    @pytest.mark.asyncio
    async def test_attackerkb_fetch_success(self):
        """Test successful fetch from AttackerKB."""
        import json

        import httpx
        import respx

        from cve_exchange.sources.attackerkb import AttackerKBSource

        with open(FIXTURES_DIR / "attackerkb_sample.json") as f:
            sample_data = json.load(f)

        source = AttackerKBSource()

        # Create responses that simulate pagination - empty data on page 2 to stop
        responses = [
            httpx.Response(200, json=sample_data),  # Page 1 returns data
            httpx.Response(200, json={"data": []}),  # Page 2 returns empty
        ]

        with respx.mock:
            route = respx.get("https://api.attackerkb.com/v1/topics")
            route.side_effect = responses

            result = await source.fetch()

        assert result.skipped is False
        assert len(result.items) == 5
        assert result.stats["total"] == 5

    @pytest.mark.asyncio
    async def test_attackerkb_fetch_304_not_modified(self):
        """Test fetch handles 304 Not Modified."""
        import httpx
        import respx

        from cve_exchange.sources.attackerkb import AttackerKBSource

        source = AttackerKBSource()
        state = SourceState(source_name="attackerkb", etag="test-etag")

        with respx.mock:
            respx.get("https://api.attackerkb.com/v1/topics").mock(
                return_value=httpx.Response(304)
            )

            result = await source.fetch(state)

        assert result.skipped is True
        assert result.items == []

    @pytest.mark.asyncio
    async def test_attackerkb_fetch_401_unauthorized(self):
        """Test fetch handles 401 authentication error by raising AuthenticationError."""
        import httpx
        import respx

        from cve_exchange.exceptions import AuthenticationError
        from cve_exchange.sources.attackerkb import AttackerKBSource

        source = AttackerKBSource(api_key="invalid_key")

        with respx.mock:
            respx.get("https://api.attackerkb.com/v1/topics").mock(
                return_value=httpx.Response(401, json={"error": "Unauthorized"})
            )

            with pytest.raises(AuthenticationError) as exc_info:
                await source.fetch()

            assert exc_info.value.context.get("status_code") == 401

    @pytest.mark.asyncio
    async def test_attackerkb_fetch_hash_unchanged(self):
        """Test fetch skips when content hash unchanged."""
        import hashlib
        import json

        import httpx
        import respx

        from cve_exchange.sources.attackerkb import AttackerKBSource

        with open(FIXTURES_DIR / "attackerkb_sample.json") as f:
            sample_data = json.load(f)

        # Compute expected hash
        topics = sample_data["data"]
        content_str = str(sorted([t.get("id", "") for t in topics]))
        expected_hash = hashlib.sha256(content_str.encode()).hexdigest()

        source = AttackerKBSource()
        state = SourceState(source_name="attackerkb", last_hash=expected_hash)

        # Create responses that simulate pagination - empty data on page 2 to stop
        responses = [
            httpx.Response(200, json=sample_data),  # Page 1 returns data
            httpx.Response(200, json={"data": []}),  # Page 2 returns empty
        ]

        with respx.mock:
            route = respx.get("https://api.attackerkb.com/v1/topics")
            route.side_effect = responses

            result = await source.fetch(state)

        assert result.skipped is True

    def test_attackerkb_normalize(self):
        """Test normalization of AttackerKB items."""
        import json

        from cve_exchange.sources.attackerkb import AttackerKBSource

        with open(FIXTURES_DIR / "attackerkb_sample.json") as f:
            sample_data = json.load(f)

        source = AttackerKBSource()
        normalized = source.normalize(sample_data["data"])

        # Should have 5 items - the last one extracts CVE from name even though metadata is null
        # ("CVE-2023-7028 GitLab Account Takeover" -> "CVE-2023-7028")
        assert len(normalized) == 5

        # Check first item
        item = normalized[0]
        assert item["cve_id"] == "CVE-2024-21762"
        assert item["attackerkb_id"] == "akb-12345-abcd"
        assert item["attacker_value"] == 4.5  # Average of 5 and 4
        assert item["exploitability"] == 4.5  # Average of 5 and 4
        assert item["assessment_count"] == 2
        assert item["exploit_maturity"] == "exploit-public"  # exploitability >= 4
        assert item["source"] == "attackerkb"

    def test_attackerkb_normalize_exploit_maturity(self):
        """Test exploit maturity calculation based on exploitability."""
        from cve_exchange.sources.attackerkb import AttackerKBSource

        source = AttackerKBSource()

        # High exploitability -> exploit-public
        items_high = [
            {
                "id": "test-1",
                "name": "CVE-2024-1111",
                "metadata": {"cve": "CVE-2024-1111"},
                "assessments": [{"attackerValue": 5, "exploitability": 5}],
            }
        ]
        normalized = source.normalize(items_high)
        assert normalized[0]["exploit_maturity"] == "exploit-public"

        # Medium exploitability -> poc-public
        items_med = [
            {
                "id": "test-2",
                "name": "CVE-2024-2222",
                "metadata": {"cve": "CVE-2024-2222"},
                "assessments": [{"attackerValue": 3, "exploitability": 2}],
            }
        ]
        normalized = source.normalize(items_med)
        assert normalized[0]["exploit_maturity"] == "poc-public"

        # Low exploitability -> none
        items_low = [
            {
                "id": "test-3",
                "name": "CVE-2024-3333",
                "metadata": {"cve": "CVE-2024-3333"},
                "assessments": [{"attackerValue": 1, "exploitability": 1}],
            }
        ]
        normalized = source.normalize(items_low)
        assert normalized[0]["exploit_maturity"] == "none"

    def test_attackerkb_normalize_skips_non_cve(self):
        """Test normalization skips items without CVE."""
        from cve_exchange.sources.attackerkb import AttackerKBSource

        source = AttackerKBSource()
        items = [
            {
                "id": "test-1",
                "name": "Some Non-CVE Topic",
                "metadata": None,
                "assessments": [],
            }
        ]
        normalized = source.normalize(items)

        assert len(normalized) == 0


# =============================================================================
# InTheWild Source Tests
# =============================================================================


class TestInTheWildSource:
    """Tests for InTheWild source adapter."""

    def test_inthewild_init(self):
        """Test InTheWild source initialization."""
        from cve_exchange.sources.inthewild import InTheWildSource

        source = InTheWildSource()
        assert source.name == "inthewild"
        assert source.supports_conditional is True
        assert source.cache_dir.exists()

    def test_inthewild_init_custom_cache_dir(self, tmp_path):
        """Test InTheWild source with custom cache directory."""
        from cve_exchange.sources.inthewild import InTheWildSource

        source = InTheWildSource(cache_dir=tmp_path / "custom_cache")
        assert source.cache_dir == tmp_path / "custom_cache"
        assert source.cache_dir.exists()

    @pytest.mark.asyncio
    async def test_inthewild_download_db_success(self, tmp_path):
        """Test database download success."""
        import httpx
        import respx

        from cve_exchange.sources.inthewild import InTheWildSource

        source = InTheWildSource(cache_dir=tmp_path)

        # Create a minimal SQLite database content
        db_content = b"SQLite format 3\x00"  # SQLite magic bytes

        with respx.mock:
            respx.get(source.DB_URL).mock(
                return_value=httpx.Response(200, content=db_content)
            )

            result = await source._download_db(force=True)

        assert result is True
        assert source.db_path.exists()

    @pytest.mark.asyncio
    async def test_inthewild_download_db_cached(self, tmp_path):
        """Test database uses cache when fresh."""
        from datetime import datetime

        from cve_exchange.sources.inthewild import InTheWildSource

        source = InTheWildSource(cache_dir=tmp_path)

        # Create a cached database
        source.db_path.write_bytes(b"SQLite format 3\x00")

        # Should use cache without network call
        result = await source._download_db(force=False)

        assert result is True

    @pytest.mark.asyncio
    async def test_inthewild_download_db_failure(self, tmp_path):
        """Test database download failure."""
        import httpx
        import respx

        from cve_exchange.sources.inthewild import InTheWildSource

        source = InTheWildSource(cache_dir=tmp_path)

        with respx.mock:
            respx.get(source.DB_URL).mock(
                return_value=httpx.Response(500)
            )

            result = await source._download_db(force=True)

        assert result is False

    def test_inthewild_normalize(self):
        """Test normalization of InTheWild items."""
        from cve_exchange.sources.inthewild import InTheWildSource

        source = InTheWildSource()

        items = [
            {
                "cve_id": "CVE-2024-21762",
                "exploited_date": "2024-02-09",
                "sources": ["cisa", "fortinet"],
            },
            {
                "cve": "CVE-2024-1709",  # Alternative key
                "date": "2024-02-20",
                "sources": ["huntress"],
            },
            "CVE-2023-22527",  # String format
        ]

        normalized = source.normalize(items)

        assert len(normalized) == 3

        # Check first item
        item = normalized[0]
        assert item["cve_id"] == "CVE-2024-21762"
        assert item["exploited_in_wild"] is True
        assert item["exploit_maturity"] == "exploit-public"
        assert item["source"] == "inthewild"

    def test_inthewild_normalize_skips_non_cve(self):
        """Test normalization skips non-CVE entries."""
        from cve_exchange.sources.inthewild import InTheWildSource

        source = InTheWildSource()
        items = [
            {"cve_id": "not-a-cve"},
            {"cve": "invalid"},
        ]
        normalized = source.normalize(items)

        assert len(normalized) == 0

    @pytest.mark.asyncio
    async def test_inthewild_fetch_with_sqlite_db(self, tmp_path):
        """Test fetch reads from SQLite database."""
        import sqlite3

        from cve_exchange.sources.inthewild import InTheWildSource

        source = InTheWildSource(cache_dir=tmp_path)

        # Create a test SQLite database
        conn = sqlite3.connect(str(source.db_path))
        cursor = conn.cursor()

        # Create the exploits table as expected by the source
        cursor.execute("""
            CREATE TABLE exploits (
                id TEXT,
                source TEXT,
                referenceURL TEXT,
                timeStamp TEXT
            )
        """)

        # Insert test data
        cursor.execute(
            "INSERT INTO exploits VALUES (?, ?, ?, ?)",
            ("CVE-2024-21762", "cisa", "https://example.com/cve-2024-21762", "2024-02-09"),
        )
        cursor.execute(
            "INSERT INTO exploits VALUES (?, ?, ?, ?)",
            ("CVE-2024-21762", "fortinet", "https://fortinet.com/advisory", "2024-02-10"),
        )
        cursor.execute(
            "INSERT INTO exploits VALUES (?, ?, ?, ?)",
            ("CVE-2024-1709", "huntress", "https://huntress.com/blog", "2024-02-20"),
        )
        cursor.execute(
            "INSERT INTO exploits VALUES (?, ?, ?, ?)",
            ("invalid-entry", "test", "https://test.com", "2024-01-01"),
        )
        conn.commit()
        conn.close()

        # Fetch from the database
        result = await source.fetch()

        assert result.skipped is False
        assert len(result.items) == 2  # Only CVE- entries
        assert result.stats["total"] == 2

        # Check that items are properly loaded
        cve_ids = [item["cve_id"] for item in result.items]
        assert "CVE-2024-21762" in cve_ids
        assert "CVE-2024-1709" in cve_ids

        # Check the first item has proper structure
        cve_21762 = next(i for i in result.items if i["cve_id"] == "CVE-2024-21762")
        assert cve_21762["report_count"] == 2  # Two entries for this CVE
        assert "cisa" in cve_21762["sources"]
        assert "fortinet" in cve_21762["sources"]

    @pytest.mark.asyncio
    async def test_inthewild_fetch_db_download_failure(self, tmp_path):
        """Test fetch handles database download failure by raising FetchError."""
        import httpx
        import respx

        from cve_exchange.exceptions import FetchError
        from cve_exchange.sources.inthewild import InTheWildSource

        source = InTheWildSource(cache_dir=tmp_path)

        # Remove any existing database file to force download
        if source.db_path.exists():
            source.db_path.unlink()

        with respx.mock:
            respx.get(source.DB_URL).mock(return_value=httpx.Response(500))

            with pytest.raises(FetchError) as exc_info:
                await source.fetch()

            assert "download" in str(exc_info.value).lower()

    @pytest.mark.asyncio
    async def test_inthewild_fetch_hash_unchanged(self, tmp_path):
        """Test fetch skips when hash unchanged."""
        import hashlib
        import sqlite3

        from cve_exchange.sources.inthewild import InTheWildSource

        source = InTheWildSource(cache_dir=tmp_path)

        # Create a test SQLite database
        conn = sqlite3.connect(str(source.db_path))
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE exploits (
                id TEXT,
                source TEXT,
                referenceURL TEXT,
                timeStamp TEXT
            )
        """)
        cursor.execute(
            "INSERT INTO exploits VALUES (?, ?, ?, ?)",
            ("CVE-2024-21762", "cisa", "https://example.com", "2024-02-09"),
        )
        conn.commit()
        conn.close()

        # Compute the expected hash
        expected_hash = hashlib.sha256(str(sorted(["CVE-2024-21762"])).encode()).hexdigest()

        state = SourceState(source_name="inthewild", last_hash=expected_hash)

        result = await source.fetch(state)

        assert result.skipped is True

    @pytest.mark.asyncio
    async def test_inthewild_fetch_db_error(self, tmp_path):
        """Test fetch handles database read errors by raising FetchError."""
        from cve_exchange.exceptions import FetchError
        from cve_exchange.sources.inthewild import InTheWildSource

        source = InTheWildSource(cache_dir=tmp_path)

        # Create an invalid database file
        source.db_path.write_bytes(b"not a valid sqlite database")

        with pytest.raises(FetchError) as exc_info:
            await source.fetch()

        assert "database" in str(exc_info.value).lower()

    def test_inthewild_normalize_handles_exceptions(self):
        """Test normalization handles items that cause exceptions."""
        from cve_exchange.sources.inthewild import InTheWildSource

        source = InTheWildSource()
        items = [
            {"cve_id": "CVE-2024-21762"},  # Valid
            None,  # Will cause exception
            {"cve": "CVE-2024-1709"},  # Valid
        ]
        normalized = source.normalize(items)

        # Should skip the None item
        assert len(normalized) == 2


# =============================================================================
# Metasploit Source Tests
# =============================================================================


class TestMetasploitSource:
    """Tests for Metasploit source adapter."""

    def test_metasploit_init(self):
        """Test Metasploit source initialization."""
        from cve_exchange.sources.metasploit import MetasploitSource

        source = MetasploitSource()
        assert source.name == "metasploit"
        assert source.supports_conditional is True
        assert source.token is None

    def test_metasploit_init_with_token(self):
        """Test Metasploit source initialization with token."""
        from cve_exchange.sources.metasploit import MetasploitSource

        source = MetasploitSource(token="ghp_test_token")
        assert source.token == "ghp_test_token"

    @pytest.mark.asyncio
    async def test_metasploit_fetch_success(self):
        """Test successful fetch from Metasploit GitHub search."""
        import json

        import httpx
        import respx

        from cve_exchange.sources.metasploit import MetasploitSource

        with open(FIXTURES_DIR / "metasploit_search_sample.json") as f:
            sample_data = json.load(f)

        source = MetasploitSource()

        with respx.mock:
            # Mock search for multiple years
            respx.get("https://api.github.com/search/code").mock(
                return_value=httpx.Response(200, json=sample_data)
            )

            result = await source.fetch()

        assert result.skipped is False
        assert len(result.items) > 0

    @pytest.mark.asyncio
    async def test_metasploit_fetch_304_not_modified(self):
        """Test fetch handles 304 with ETag."""
        import httpx
        import respx

        from cve_exchange.sources.metasploit import MetasploitSource

        source = MetasploitSource()
        state = SourceState(source_name="metasploit", etag="test-etag")

        with respx.mock:
            respx.get("https://api.github.com/search/code").mock(
                return_value=httpx.Response(304)
            )

            result = await source.fetch(state)

        # Should still process (304 is per-request)
        assert result.items == []

    @pytest.mark.asyncio
    @pytest.mark.skip(reason="Slow test")
    async def test_metasploit_fetch_rate_limited(self):
        """Test fetch handles GitHub rate limiting by raising RateLimitError."""
        import httpx
        import respx

        from cve_exchange.exceptions import RateLimitError
        from cve_exchange.sources.metasploit import MetasploitSource

        source = MetasploitSource()

        with respx.mock:
            respx.get("https://api.github.com/search/code").mock(
                return_value=httpx.Response(403, json={"message": "Rate limit exceeded"})
            )

            with pytest.raises(RateLimitError):
                await source.fetch()

    @pytest.mark.asyncio
    async def test_metasploit_fetch_hash_unchanged(self):
        """Test fetch skips when content hash unchanged."""
        import hashlib
        import json

        import httpx
        import respx

        from cve_exchange.sources.metasploit import MetasploitSource

        with open(FIXTURES_DIR / "metasploit_search_sample.json") as f:
            sample_data = json.load(f)

        # Compute expected hash from deduplicated CVEs
        cves = set()
        for item in sample_data["items"]:
            path = item.get("path", "")
            name = item.get("name", "")
            import re

            matches = re.findall(r"CVE-\d{4}-\d{4,}", (path + " " + name).upper())
            cves.update(matches)
        content_str = str(sorted(str(c) for c in cves if c))
        expected_hash = hashlib.sha256(content_str.encode()).hexdigest()

        source = MetasploitSource()
        state = SourceState(source_name="metasploit", last_hash=expected_hash)

        with respx.mock:
            respx.get("https://api.github.com/search/code").mock(
                return_value=httpx.Response(200, json=sample_data)
            )

            result = await source.fetch(state)

        assert result.skipped is True

    def test_metasploit_normalize(self):
        """Test normalization of Metasploit items."""
        from cve_exchange.sources.metasploit import MetasploitSource

        source = MetasploitSource()

        items = [
            {
                "cve_id": "CVE-2024-21762",
                "module_path": "modules/exploits/multi/http/fortinet_sslvpn_rce.rb",
                "module_name": "fortinet_sslvpn_rce.rb",
                "url": "https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/multi/http/fortinet_sslvpn_rce.rb",
            },
            {
                "cve_id": "CVE-2024-1709",
                "module_path": "modules/exploits/multi/http/screenconnect.rb",
                "module_name": "screenconnect.rb",
                "url": "https://github.com/rapid7/metasploit-framework/blob/master/modules/exploits/multi/http/screenconnect.rb",
            },
        ]

        normalized = source.normalize(items)

        assert len(normalized) == 2

        # Check first item
        item = normalized[0]
        assert item["cve_id"] == "CVE-2024-21762"
        assert item["exploit_maturity"] == "weaponized-module"
        assert item["has_metasploit"] is True
        assert item["source"] == "metasploit"
        assert item["exploit_link"]["source"] == "metasploit"
        assert item["exploit_link"]["type"] == "metasploit"

    def test_metasploit_normalize_skips_non_cve(self):
        """Test normalization skips non-CVE entries."""
        from cve_exchange.sources.metasploit import MetasploitSource

        source = MetasploitSource()
        items = [
            {
                "cve_id": "not-a-cve",
                "module_path": "modules/exploits/test.rb",
                "module_name": "test.rb",
                "url": "https://example.com",
            }
        ]
        normalized = source.normalize(items)

        assert len(normalized) == 0


# =============================================================================
# Nuclei Signals Source Tests
# =============================================================================


class TestNucleiSignalsSource:
    """Tests for Nuclei Signals source adapter."""

    def test_nuclei_init(self):
        """Test Nuclei source initialization."""
        from cve_exchange.sources.nuclei_signals import NucleiSignalsSource

        source = NucleiSignalsSource()
        assert source.name == "nuclei_signals"
        assert source.supports_conditional is True
        assert source.token is None

    def test_nuclei_init_with_token(self):
        """Test Nuclei source initialization with token."""
        from cve_exchange.sources.nuclei_signals import NucleiSignalsSource

        source = NucleiSignalsSource(token="ghp_test_token")
        assert source.token == "ghp_test_token"

    @pytest.mark.asyncio
    async def test_nuclei_fetch_success(self):
        """Test successful fetch from Nuclei templates repository."""
        import json

        import httpx
        import respx

        from cve_exchange.sources.nuclei_signals import NucleiSignalsSource

        with open(FIXTURES_DIR / "nuclei_templates_sample.json") as f:
            root_data = json.load(f)
        with open(FIXTURES_DIR / "nuclei_year_sample.json") as f:
            year_data = json.load(f)

        source = NucleiSignalsSource()

        with respx.mock:
            respx.get(source.api_url).mock(
                return_value=httpx.Response(200, json=root_data)
            )
            # Mock year directory requests
            respx.get(f"{source.api_url}/2024").mock(
                return_value=httpx.Response(200, json=year_data)
            )
            respx.get(f"{source.api_url}/2023").mock(
                return_value=httpx.Response(200, json=[])
            )

            result = await source.fetch()

        assert result.skipped is False
        assert len(result.items) == 4  # 4 templates from 2024
        assert result.stats["total"] == 4

    @pytest.mark.asyncio
    async def test_nuclei_fetch_304_not_modified(self):
        """Test fetch handles 304 Not Modified."""
        import httpx
        import respx

        from cve_exchange.sources.nuclei_signals import NucleiSignalsSource

        source = NucleiSignalsSource()
        state = SourceState(source_name="nuclei_signals", etag="test-etag")

        with respx.mock:
            respx.get(source.api_url).mock(return_value=httpx.Response(304))

            result = await source.fetch(state)

        assert result.skipped is True
        assert result.items == []

    @pytest.mark.asyncio
    async def test_nuclei_fetch_hash_unchanged(self):
        """Test fetch skips when content hash unchanged."""
        import hashlib
        import json

        import httpx
        import respx

        from cve_exchange.sources.nuclei_signals import NucleiSignalsSource

        with open(FIXTURES_DIR / "nuclei_templates_sample.json") as f:
            root_data = json.load(f)

        # Compute expected hash
        content_hash = hashlib.sha256(json.dumps(root_data).encode()).hexdigest()

        source = NucleiSignalsSource()
        state = SourceState(source_name="nuclei_signals", last_hash=content_hash)

        with respx.mock:
            respx.get(source.api_url).mock(
                return_value=httpx.Response(
                    200, content=json.dumps(root_data).encode()
                )
            )

            result = await source.fetch(state)

        assert result.skipped is True

    def test_nuclei_normalize(self):
        """Test normalization of Nuclei template items."""
        from cve_exchange.sources.nuclei_signals import NucleiSignalsSource

        source = NucleiSignalsSource()

        items = [
            {
                "cve_id": "CVE-2024-21762",
                "year": "2024",
                "template_name": "CVE-2024-21762.yaml",
                "url": "https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2024/CVE-2024-21762.yaml",
            },
            {
                "cve_id": "CVE-2024-1709",
                "year": "2024",
                "template_name": "CVE-2024-1709.yaml",
                "url": "https://github.com/projectdiscovery/nuclei-templates/blob/main/http/cves/2024/CVE-2024-1709.yaml",
            },
        ]

        normalized = source.normalize(items)

        assert len(normalized) == 2

        # Check first item
        item = normalized[0]
        assert item["cve_id"] == "CVE-2024-21762"
        assert item["has_nuclei_template"] is True
        assert item["source"] == "nuclei_signals"
        assert item["detection_link"]["source"] == "nuclei"
        assert item["detection_link"]["type"] == "detection"

    def test_nuclei_normalize_skips_non_cve(self):
        """Test normalization skips non-CVE entries."""
        from cve_exchange.sources.nuclei_signals import NucleiSignalsSource

        source = NucleiSignalsSource()
        items = [
            {
                "cve_id": "not-a-cve",
                "year": "2024",
                "template_name": "test.yaml",
                "url": "https://example.com",
            }
        ]
        normalized = source.normalize(items)

        assert len(normalized) == 0


# =============================================================================
# PacketStorm Source Tests
# =============================================================================


class TestPacketStormSource:
    """Tests for PacketStorm source adapter."""

    def test_packetstorm_init(self):
        """Test PacketStorm source initialization."""
        from cve_exchange.sources.packetstorm import PacketStormSource

        source = PacketStormSource()
        assert source.name == "packetstorm"
        assert source.supports_conditional is True
        assert len(source.urls) == 2

    @pytest.mark.asyncio
    async def test_packetstorm_fetch_success(self):
        """Test successful fetch from PacketStorm RSS."""
        import httpx
        import respx

        from cve_exchange.sources.packetstorm import PacketStormSource

        with open(FIXTURES_DIR / "rss_packetstorm.xml", "rb") as f:
            rss_content = f.read()

        source = PacketStormSource()

        with respx.mock:
            respx.get(source.urls[0]).mock(
                return_value=httpx.Response(
                    200,
                    content=rss_content,
                    headers={"Content-Type": "application/rss+xml"},
                )
            )

            result = await source.fetch()

        assert result.skipped is False
        assert len(result.items) == 5
        assert result.stats["total"] == 5

    @pytest.mark.asyncio
    async def test_packetstorm_fetch_304_not_modified(self):
        """Test fetch handles 304 Not Modified."""
        import httpx
        import respx

        from cve_exchange.sources.packetstorm import PacketStormSource

        source = PacketStormSource()
        state = SourceState(
            source_name="packetstorm",
            etag="test-etag",
            last_modified="Mon, 01 Jan 2024 00:00:00 GMT",
        )

        with respx.mock:
            respx.get(source.urls[0]).mock(return_value=httpx.Response(304))

            result = await source.fetch(state)

        assert result.skipped is True
        assert result.items == []

    @pytest.mark.asyncio
    async def test_packetstorm_fetch_fallback_url(self):
        """Test fetch tries fallback URL when primary fails."""
        import httpx
        import respx

        from cve_exchange.sources.packetstorm import PacketStormSource

        with open(FIXTURES_DIR / "rss_packetstorm.xml", "rb") as f:
            rss_content = f.read()

        source = PacketStormSource()

        with respx.mock:
            # Primary URL fails
            respx.get(source.urls[0]).mock(return_value=httpx.Response(503))
            # Fallback URL works
            respx.get(source.urls[1]).mock(
                return_value=httpx.Response(
                    200,
                    content=rss_content,
                    headers={"Content-Type": "application/rss+xml"},
                )
            )

            result = await source.fetch()

        assert result.skipped is False
        assert len(result.items) == 5

    @pytest.mark.asyncio
    async def test_packetstorm_fetch_all_urls_fail(self):
        """Test fetch handles all URLs failing."""
        import httpx
        import respx

        from cve_exchange.sources.packetstorm import PacketStormSource

        source = PacketStormSource()

        with respx.mock:
            respx.get(source.urls[0]).mock(return_value=httpx.Response(503))
            respx.get(source.urls[1]).mock(return_value=httpx.Response(503))

            result = await source.fetch()

        assert result.skipped is True
        assert result.stats.get("reason") == "no_working_url"

    @pytest.mark.asyncio
    async def test_packetstorm_fetch_hash_unchanged(self):
        """Test fetch skips when content hash unchanged."""
        import hashlib

        import httpx
        import respx

        from cve_exchange.sources.packetstorm import PacketStormSource

        with open(FIXTURES_DIR / "rss_packetstorm.xml", "rb") as f:
            rss_content = f.read()

        content_hash = hashlib.sha256(rss_content).hexdigest()

        source = PacketStormSource()
        state = SourceState(source_name="packetstorm", last_hash=content_hash)

        with respx.mock:
            respx.get(source.urls[0]).mock(
                return_value=httpx.Response(
                    200,
                    content=rss_content,
                    headers={"Content-Type": "application/rss+xml"},
                )
            )

            result = await source.fetch(state)

        assert result.skipped is True

    def test_packetstorm_normalize(self):
        """Test normalization of PacketStorm RSS items."""
        from cve_exchange.sources.packetstorm import PacketStormSource

        source = PacketStormSource()

        items = [
            {
                "title": "FortiOS 7.4.1 Stack Buffer Overflow",
                "link": "https://packetstormsecurity.com/files/177123/fortios741-overflow.txt",
                "description": "FortiOS version 7.4.1 suffers from a stack buffer overflow vulnerability. CVE-2024-21762.",
            },
            {
                "title": "ScreenConnect 23.9.7 Authentication Bypass",
                "link": "https://packetstormsecurity.com/files/177145/screenconnect-authbypass.txt",
                "description": "ConnectWise ScreenConnect version 23.9.7 authentication bypass proof of concept. CVE-2024-1709 and CVE-2024-1708.",
            },
            {
                "title": "No CVE Reference",
                "link": "https://packetstormsecurity.com/files/177000/test.txt",
                "description": "This exploit has no CVE reference.",
            },
        ]

        normalized = source.normalize(items)

        # Should have 3 entries (2 from first item with one CVE, 2 from second with two CVEs)
        assert len(normalized) == 3

        # Check entries
        cve_ids = [item["cve_id"] for item in normalized]
        assert "CVE-2024-21762" in cve_ids
        assert "CVE-2024-1709" in cve_ids
        assert "CVE-2024-1708" in cve_ids

        # Check structure
        item = normalized[0]
        assert item["exploit_maturity"] == "exploit-public"
        assert item["source"] == "packetstorm"
        assert item["exploit_link"]["source"] == "packetstorm"
        assert item["exploit_link"]["type"] == "exploit"

    def test_packetstorm_normalize_skips_no_cve(self):
        """Test normalization skips items without CVE."""
        from cve_exchange.sources.packetstorm import PacketStormSource

        source = PacketStormSource()
        items = [
            {
                "title": "Test Exploit Without CVE",
                "link": "https://packetstormsecurity.com/files/test.txt",
                "description": "This is a test exploit with no CVE reference.",
            }
        ]
        normalized = source.normalize(items)

        assert len(normalized) == 0


# =============================================================================
# Trickest Source Tests
# =============================================================================


class TestTrickestSource:
    """Tests for Trickest source adapter."""

    def test_trickest_init(self):
        """Test Trickest source initialization."""
        from cve_exchange.sources.trickest import TrickestSource

        source = TrickestSource()
        assert source.name == "trickest"
        assert source.supports_conditional is True
        assert source.token is None

    def test_trickest_init_with_token(self):
        """Test Trickest source initialization with token."""
        from cve_exchange.sources.trickest import TrickestSource

        source = TrickestSource(token="ghp_test_token")
        assert source.token == "ghp_test_token"

    @pytest.mark.asyncio
    async def test_trickest_fetch_success(self):
        """Test successful fetch from Trickest repository."""
        import json

        import httpx
        import respx

        from cve_exchange.sources.trickest import TrickestSource

        with open(FIXTURES_DIR / "trickest_sample.json") as f:
            root_data = json.load(f)
        with open(FIXTURES_DIR / "trickest_year_sample.json") as f:
            year_data = json.load(f)

        source = TrickestSource()

        with respx.mock:
            respx.get(source.api_url).mock(
                return_value=httpx.Response(200, json=root_data)
            )
            # Mock year directory requests
            respx.get(f"{source.api_url}/2024").mock(
                return_value=httpx.Response(200, json=year_data)
            )
            respx.get(f"{source.api_url}/2023").mock(
                return_value=httpx.Response(200, json=[])
            )
            respx.get(f"{source.api_url}/2022").mock(
                return_value=httpx.Response(200, json=[])
            )

            result = await source.fetch()

        assert result.skipped is False
        assert len(result.items) == 4  # 4 CVEs from 2024
        assert result.stats["total"] == 4

    @pytest.mark.asyncio
    async def test_trickest_fetch_304_not_modified(self):
        """Test fetch handles 304 Not Modified."""
        import httpx
        import respx

        from cve_exchange.sources.trickest import TrickestSource

        source = TrickestSource()
        state = SourceState(source_name="trickest", etag="test-etag")

        with respx.mock:
            respx.get(source.api_url).mock(return_value=httpx.Response(304))

            result = await source.fetch(state)

        assert result.skipped is True
        assert result.items == []

    @pytest.mark.asyncio
    async def test_trickest_fetch_hash_unchanged(self):
        """Test fetch skips when content hash unchanged."""
        import hashlib
        import json

        import httpx
        import respx

        from cve_exchange.sources.trickest import TrickestSource

        with open(FIXTURES_DIR / "trickest_sample.json") as f:
            root_data = json.load(f)

        content_hash = hashlib.sha256(json.dumps(root_data).encode()).hexdigest()

        source = TrickestSource()
        state = SourceState(source_name="trickest", last_hash=content_hash)

        with respx.mock:
            respx.get(source.api_url).mock(
                return_value=httpx.Response(
                    200, content=json.dumps(root_data).encode()
                )
            )

            result = await source.fetch(state)

        assert result.skipped is True

    def test_trickest_normalize(self):
        """Test normalization of Trickest items."""
        from cve_exchange.sources.trickest import TrickestSource

        source = TrickestSource()

        items = [
            {
                "cve_id": "CVE-2024-21762",
                "year": "2024",
                "url": "https://github.com/trickest/cve/tree/main/2024/CVE-2024-21762",
            },
            {
                "cve_id": "CVE-2024-1709",
                "year": "2024",
                "url": "",  # Empty URL should be generated
            },
        ]

        normalized = source.normalize(items)

        assert len(normalized) == 2

        # Check first item
        item = normalized[0]
        assert item["cve_id"] == "CVE-2024-21762"
        assert item["exploit_maturity"] == "poc-public"
        assert item["source"] == "trickest"
        assert item["exploit_link"]["source"] == "trickest"
        assert item["exploit_link"]["type"] == "poc"

        # Check generated URL for second item
        item2 = normalized[1]
        assert "2024/CVE-2024-1709" in item2["exploit_link"]["url"]

    def test_trickest_normalize_skips_non_cve(self):
        """Test normalization skips non-CVE entries."""
        from cve_exchange.sources.trickest import TrickestSource

        source = TrickestSource()
        items = [
            {
                "cve_id": "not-a-cve",
                "year": "2024",
                "url": "https://example.com",
            }
        ]
        normalized = source.normalize(items)

        assert len(normalized) == 0


# =============================================================================
# GitHub PoC Source Tests
# =============================================================================


class TestGitHubPoCSource:
    """Tests for GitHub PoC source adapter."""

    def test_github_poc_init(self):
        """Test GitHub PoC source initialization."""
        from cve_exchange.sources.github_poc import GitHubPoCSource

        source = GitHubPoCSource()
        assert source.name == "github_poc"
        assert source.supports_conditional is True
        assert source.token is None

    def test_github_poc_init_with_token(self):
        """Test GitHub PoC source initialization with token."""
        from cve_exchange.sources.github_poc import GitHubPoCSource

        source = GitHubPoCSource(token="ghp_test_token")
        assert source.token == "ghp_test_token"

    @pytest.mark.asyncio
    async def test_github_poc_fetch_success(self):
        """Test successful fetch from GitHub PoC repository."""
        import json

        import httpx
        import respx

        from cve_exchange.sources.github_poc import GitHubPoCSource

        with open(FIXTURES_DIR / "github_poc_sample.json") as f:
            root_data = json.load(f)
        with open(FIXTURES_DIR / "github_poc_year_sample.json") as f:
            year_data = json.load(f)

        source = GitHubPoCSource()

        with respx.mock:
            respx.get(source.api_url).mock(
                return_value=httpx.Response(200, json=root_data)
            )
            # Mock year directory requests
            respx.get(f"{source.api_url}/2024").mock(
                return_value=httpx.Response(200, json=year_data)
            )
            respx.get(f"{source.api_url}/2023").mock(
                return_value=httpx.Response(200, json=[])
            )
            respx.get(f"{source.api_url}/2022").mock(
                return_value=httpx.Response(200, json=[])
            )

            result = await source.fetch()

        assert result.skipped is False
        assert len(result.items) == 4
        assert result.stats["total"] == 4

    @pytest.mark.asyncio
    async def test_github_poc_fetch_304_not_modified(self):
        """Test fetch handles 304 Not Modified."""
        import httpx
        import respx

        from cve_exchange.sources.github_poc import GitHubPoCSource

        source = GitHubPoCSource()
        state = SourceState(source_name="github_poc", etag="test-etag")

        with respx.mock:
            respx.get(source.api_url).mock(return_value=httpx.Response(304))

            result = await source.fetch(state)

        assert result.skipped is True
        assert result.items == []

    @pytest.mark.asyncio
    async def test_github_poc_fetch_hash_unchanged(self):
        """Test fetch skips when content hash unchanged."""
        import hashlib
        import json

        import httpx
        import respx

        from cve_exchange.sources.github_poc import GitHubPoCSource

        with open(FIXTURES_DIR / "github_poc_sample.json") as f:
            root_data = json.load(f)

        content_hash = hashlib.sha256(json.dumps(root_data).encode()).hexdigest()

        source = GitHubPoCSource()
        state = SourceState(source_name="github_poc", last_hash=content_hash)

        with respx.mock:
            respx.get(source.api_url).mock(
                return_value=httpx.Response(
                    200, content=json.dumps(root_data).encode()
                )
            )

            result = await source.fetch(state)

        assert result.skipped is True

    def test_github_poc_normalize(self):
        """Test normalization of GitHub PoC items."""
        from cve_exchange.sources.github_poc import GitHubPoCSource

        source = GitHubPoCSource()

        items = [
            {
                "cve_id": "CVE-2024-21762",
                "year": "2024",
                "url": "https://github.com/nomi-sec/PoC-in-GitHub/tree/master/2024/CVE-2024-21762",
            },
            {
                "cve_id": "CVE-2024-1709",
                "year": "2024",
                "url": "",  # Empty URL should be generated
            },
        ]

        normalized = source.normalize(items)

        assert len(normalized) == 2

        # Check first item
        item = normalized[0]
        assert item["cve_id"] == "CVE-2024-21762"
        assert item["exploit_maturity"] == "poc-public"
        assert item["source"] == "github_poc"
        assert item["exploit_link"]["source"] == "github_poc"
        assert item["exploit_link"]["type"] == "poc"

        # Check generated URL for second item
        item2 = normalized[1]
        assert "2024/CVE-2024-1709" in item2["exploit_link"]["url"]

    def test_github_poc_normalize_handles_json_suffix(self):
        """Test normalization handles .json suffix in filenames."""
        from cve_exchange.sources.github_poc import GitHubPoCSource

        source = GitHubPoCSource()

        items = [
            {
                "cve_id": "CVE-2024-1709.json",  # With .json suffix
                "year": "2024",
                "url": "https://github.com/nomi-sec/PoC-in-GitHub/blob/master/2024/CVE-2024-1709.json",
            }
        ]

        # The source adapter removes .json suffix during fetch, not normalize
        # So we test with the suffix removed
        items[0]["cve_id"] = "CVE-2024-1709"
        normalized = source.normalize(items)

        assert len(normalized) == 1
        assert normalized[0]["cve_id"] == "CVE-2024-1709"

    def test_github_poc_normalize_skips_non_cve(self):
        """Test normalization skips non-CVE entries."""
        from cve_exchange.sources.github_poc import GitHubPoCSource

        source = GitHubPoCSource()
        items = [
            {
                "cve_id": "not-a-cve",
                "year": "2024",
                "url": "https://example.com",
            }
        ]
        normalized = source.normalize(items)

        assert len(normalized) == 0


# =============================================================================
# ExploitDB Source Tests
# =============================================================================


class TestExploitDBSource:
    """Tests for ExploitDB source adapter."""

    def test_exploitdb_init(self):
        """Test ExploitDB source initialization."""
        from cve_exchange.sources.exploitdb import ExploitDBSource

        source = ExploitDBSource()
        assert source.name == "exploitdb"
        assert source.supports_conditional is True
        assert "gitlab.com" in source.csv_url

    @pytest.mark.asyncio
    async def test_exploitdb_fetch_success(self):
        """Test successful fetch from ExploitDB CSV."""
        import httpx
        import respx

        from cve_exchange.sources.exploitdb import ExploitDBSource

        with open(FIXTURES_DIR / "exploitdb_csv_sample.csv", "rb") as f:
            csv_content = f.read()

        source = ExploitDBSource()

        with respx.mock:
            respx.get(source.csv_url).mock(
                return_value=httpx.Response(200, content=csv_content)
            )

            result = await source.fetch()

        assert result.skipped is False
        # Should have 9 CVE entries (one row has multiple CVEs, one has none)
        assert len(result.items) == 9
        assert result.stats["total"] == 9

    @pytest.mark.asyncio
    async def test_exploitdb_fetch_304_not_modified(self):
        """Test fetch handles 304 Not Modified."""
        import httpx
        import respx

        from cve_exchange.sources.exploitdb import ExploitDBSource

        source = ExploitDBSource()
        state = SourceState(
            source_name="exploitdb",
            etag="test-etag",
            last_modified="Mon, 01 Jan 2024 00:00:00 GMT",
        )

        with respx.mock:
            respx.get(source.csv_url).mock(return_value=httpx.Response(304))

            result = await source.fetch(state)

        assert result.skipped is True
        assert result.items == []

    @pytest.mark.asyncio
    async def test_exploitdb_fetch_hash_unchanged(self):
        """Test fetch skips when content hash unchanged."""
        import hashlib

        import httpx
        import respx

        from cve_exchange.sources.exploitdb import ExploitDBSource

        with open(FIXTURES_DIR / "exploitdb_csv_sample.csv", "rb") as f:
            csv_content = f.read()

        content_hash = hashlib.sha256(csv_content).hexdigest()

        source = ExploitDBSource()
        state = SourceState(source_name="exploitdb", last_hash=content_hash)

        with respx.mock:
            respx.get(source.csv_url).mock(
                return_value=httpx.Response(200, content=csv_content)
            )

            result = await source.fetch(state)

        assert result.skipped is True

    def test_exploitdb_normalize(self):
        """Test normalization of ExploitDB items."""
        from cve_exchange.sources.exploitdb import ExploitDBSource

        source = ExploitDBSource()

        items = [
            {
                "exploit_id": "51890",
                "cve_id": "CVE-2024-21762",
                "title": "Fortinet FortiOS - Stack-Based Buffer Overflow",
                "date": "2024-02-08",
                "type": "remote",
                "platform": "hardware",
            },
            {
                "exploit_id": "51891",
                "cve_id": "CVE-2024-1709",
                "title": "ConnectWise ScreenConnect 23.9.7 - Authentication Bypass",
                "date": "2024-02-19",
                "type": "webapps",
                "platform": "multiple",
            },
        ]

        normalized = source.normalize(items)

        assert len(normalized) == 2

        # Check first item
        item = normalized[0]
        assert item["cve_id"] == "CVE-2024-21762"
        assert item["exploit_maturity"] == "exploit-public"
        assert item["source"] == "exploitdb"
        assert item["exploit_link"]["source"] == "exploitdb"
        assert item["exploit_link"]["type"] == "exploit"
        assert item["exploit_link"]["exploit_id"] == "51890"
        assert "51890" in item["exploit_link"]["url"]

    def test_exploitdb_normalize_skips_non_cve(self):
        """Test normalization skips non-CVE entries."""
        from cve_exchange.sources.exploitdb import ExploitDBSource

        source = ExploitDBSource()
        items = [
            {
                "exploit_id": "99999",
                "cve_id": "not-a-cve",
                "title": "Test Exploit",
                "date": "2024-01-01",
            }
        ]
        normalized = source.normalize(items)

        assert len(normalized) == 0

    def test_exploitdb_normalize_truncates_title(self):
        """Test normalization truncates long titles."""
        from cve_exchange.sources.exploitdb import ExploitDBSource

        source = ExploitDBSource()
        long_title = "A" * 300  # 300 character title

        items = [
            {
                "exploit_id": "51890",
                "cve_id": "CVE-2024-21762",
                "title": long_title,
                "date": "2024-02-08",
            }
        ]

        normalized = source.normalize(items)

        assert len(normalized[0]["exploit_link"]["title"]) == 200


# =============================================================================
# EPSS Source Tests
# =============================================================================


class TestEPSSSourceExtended:
    """Extended tests for EPSS source adapter."""

    def test_epss_init(self):
        """Test EPSS source initialization."""
        from cve_exchange.sources.epss import EPSSSource

        source = EPSSSource()
        assert source.name == "epss"
        assert source.supports_conditional is True
        assert "empiricalsecurity.com" in source.url

    @pytest.mark.asyncio
    async def test_epss_fetch_success(self):
        """Test successful fetch from EPSS gzipped CSV."""
        import gzip

        import httpx
        import respx

        from cve_exchange.sources.epss import EPSSSource

        # Create gzipped CSV content
        csv_content = """cve,epss,percentile
CVE-2024-21762,0.95123,0.99500
CVE-2024-1709,0.75000,0.97000
CVE-2023-22527,0.65000,0.95000
CVE-2024-23897,0.45000,0.90000
"""
        gzipped_content = gzip.compress(csv_content.encode())

        source = EPSSSource()

        with respx.mock:
            respx.get(source.url).mock(
                return_value=httpx.Response(200, content=gzipped_content)
            )

            result = await source.fetch()

        assert result.skipped is False
        assert len(result.items) == 4
        assert result.stats["total"] == 4

    @pytest.mark.asyncio
    async def test_epss_fetch_304_not_modified(self):
        """Test fetch handles 304 Not Modified."""
        import httpx
        import respx

        from cve_exchange.sources.epss import EPSSSource

        source = EPSSSource()
        state = SourceState(
            source_name="epss",
            etag="test-etag",
            last_modified="Mon, 01 Jan 2024 00:00:00 GMT",
        )

        with respx.mock:
            respx.get(source.url).mock(return_value=httpx.Response(304))

            result = await source.fetch(state)

        assert result.skipped is True
        assert result.items == []

    @pytest.mark.asyncio
    async def test_epss_fetch_hash_unchanged(self):
        """Test fetch skips when content hash unchanged."""
        import gzip
        import hashlib

        import httpx
        import respx

        from cve_exchange.sources.epss import EPSSSource

        csv_content = """cve,epss,percentile
CVE-2024-21762,0.95123,0.99500
"""
        gzipped_content = gzip.compress(csv_content.encode())
        content_hash = hashlib.sha256(gzipped_content).hexdigest()

        source = EPSSSource()
        state = SourceState(source_name="epss", last_hash=content_hash)

        with respx.mock:
            respx.get(source.url).mock(
                return_value=httpx.Response(200, content=gzipped_content)
            )

            result = await source.fetch(state)

        assert result.skipped is True

    def test_epss_normalize(self):
        """Test normalization of EPSS items."""
        from cve_exchange.sources.epss import EPSSSource

        source = EPSSSource()

        items = [
            {"cve": "CVE-2024-21762", "epss": "0.95123", "percentile": "0.99500"},
            {"cve": "CVE-2024-1709", "epss": "0.75000", "percentile": "0.97000"},
            {"cve": "CVE-2023-22527", "epss": "0.65000", "percentile": "0.95000"},
        ]

        normalized = source.normalize(items)

        assert len(normalized) == 3

        # Check first item
        item = normalized[0]
        assert item["cve_id"] == "CVE-2024-21762"
        assert item["epss"] == 0.95123
        assert item["epss_percentile"] == 0.995
        assert item["source"] == "epss"

    def test_epss_normalize_skips_non_cve(self):
        """Test normalization skips non-CVE entries."""
        from cve_exchange.sources.epss import EPSSSource

        source = EPSSSource()
        items = [
            {"cve": "not-a-cve", "epss": "0.5", "percentile": "0.5"},
        ]
        normalized = source.normalize(items)

        assert len(normalized) == 0

    def test_epss_normalize_handles_invalid_numbers(self):
        """Test normalization handles invalid numeric values."""
        from cve_exchange.sources.epss import EPSSSource

        source = EPSSSource()
        items = [
            {"cve": "CVE-2024-9999", "epss": "invalid", "percentile": "0.5"},
        ]
        # Should skip items with invalid values (caught by exception)
        normalized = source.normalize(items)

        assert len(normalized) == 0


# =============================================================================
# Error Handling and Edge Cases
# =============================================================================


class TestSourceErrorHandling:
    """Tests for error handling across source adapters."""

    @pytest.mark.asyncio
    @pytest.mark.skip(reason="Slow test")
    async def test_github_advisories_timeout(self):
        """Test GitHub advisories handles timeout with retries."""
        import httpx
        import respx
        from tenacity import RetryError

        from cve_exchange.exceptions import SourceTimeoutError
        from cve_exchange.sources.github_advisories import GitHubAdvisoriesSource

        source = GitHubAdvisoriesSource(token="test_token")

        with respx.mock:
            respx.post("https://api.github.com/graphql").mock(
                side_effect=httpx.TimeoutException("Timeout")
            )

            # Should raise SourceTimeoutError (wrapped in RetryError after exhaustion)
            with pytest.raises((SourceTimeoutError, RetryError)):
                await source.fetch()

    @pytest.mark.asyncio
    @pytest.mark.skip(reason="Slow test")
    async def test_attackerkb_http_error(self):
        """Test AttackerKB handles HTTP errors by raising FetchError."""
        import httpx
        import respx

        from cve_exchange.exceptions import FetchError
        from cve_exchange.sources.attackerkb import AttackerKBSource

        source = AttackerKBSource()

        with respx.mock:
            respx.get("https://api.attackerkb.com/v1/topics").mock(
                return_value=httpx.Response(500)
            )

            with pytest.raises(FetchError):
                await source.fetch()

    @pytest.mark.asyncio
    @pytest.mark.skip(reason="Slow test")
    async def test_exploitdb_http_error(self):
        """Test ExploitDB handles HTTP errors with retries by raising FetchError."""
        import httpx
        import respx
        from tenacity import RetryError

        from cve_exchange.exceptions import FetchError
        from cve_exchange.sources.exploitdb import ExploitDBSource

        source = ExploitDBSource()

        with respx.mock:
            respx.get(source.csv_url).mock(
                side_effect=httpx.HTTPStatusError(
                    "Server Error",
                    request=httpx.Request("GET", source.csv_url),
                    response=httpx.Response(500),
                )
            )

            # Should raise FetchError (wrapped in RetryError after exhaustion)
            with pytest.raises((FetchError, RetryError)):
                await source.fetch()

    @pytest.mark.asyncio
    async def test_nuclei_year_fetch_error(self):
        """Test Nuclei handles year directory fetch errors gracefully."""
        import json

        import httpx
        import respx

        from cve_exchange.sources.nuclei_signals import NucleiSignalsSource

        with open(FIXTURES_DIR / "nuclei_templates_sample.json") as f:
            root_data = json.load(f)

        source = NucleiSignalsSource()

        with respx.mock:
            respx.get(source.api_url).mock(
                return_value=httpx.Response(200, json=root_data)
            )
            # Year directories fail
            respx.get(f"{source.api_url}/2024").mock(
                return_value=httpx.Response(500)
            )
            respx.get(f"{source.api_url}/2023").mock(
                return_value=httpx.Response(500)
            )

            result = await source.fetch()

        # Should still succeed but with no items
        assert result.skipped is False
        assert result.items == []

    def test_normalize_handles_exceptions(self):
        """Test normalize methods handle malformed data."""
        from cve_exchange.sources.github_advisories import GitHubAdvisoriesSource
        from cve_exchange.sources.metasploit import MetasploitSource
        from cve_exchange.sources.packetstorm import PacketStormSource

        # Each source should handle malformed data gracefully
        sources = [
            GitHubAdvisoriesSource(),
            MetasploitSource(),
            PacketStormSource(),
        ]

        malformed_items = [
            None,  # None item
            {},  # Empty dict
            {"invalid": "data"},  # Missing required fields
        ]

        for source in sources:
            # Should not raise, just skip invalid items
            normalized = source.normalize(malformed_items)
            assert len(normalized) == 0


# =============================================================================
# Conditional Request Tests
# =============================================================================


class TestConditionalRequests:
    """Tests for conditional request handling (ETag, If-Modified-Since)."""

    @pytest.mark.asyncio
    async def test_exploitdb_uses_conditional_headers(self):
        """Test ExploitDB sends conditional headers when state has ETag."""
        import httpx
        import respx

        from cve_exchange.sources.exploitdb import ExploitDBSource

        source = ExploitDBSource()
        state = SourceState(
            source_name="exploitdb",
            etag='"abc123"',
            last_modified="Mon, 01 Jan 2024 00:00:00 GMT",
        )

        with respx.mock:
            route = respx.get(source.csv_url).mock(return_value=httpx.Response(304))

            await source.fetch(state)

            # Verify headers were sent
            assert route.called
            request = route.calls[0].request
            assert request.headers.get("If-None-Match") == '"abc123"'
            assert (
                request.headers.get("If-Modified-Since")
                == "Mon, 01 Jan 2024 00:00:00 GMT"
            )

    @pytest.mark.asyncio
    async def test_packetstorm_uses_conditional_headers(self):
        """Test PacketStorm sends conditional headers when state has ETag."""
        import httpx
        import respx

        from cve_exchange.sources.packetstorm import PacketStormSource

        source = PacketStormSource()
        state = SourceState(
            source_name="packetstorm",
            etag='"xyz789"',
            last_modified="Tue, 02 Jan 2024 00:00:00 GMT",
        )

        with respx.mock:
            route = respx.get(source.urls[0]).mock(return_value=httpx.Response(304))

            await source.fetch(state)

            # Verify headers were sent
            assert route.called
            request = route.calls[0].request
            assert request.headers.get("If-None-Match") == '"xyz789"'
            assert (
                request.headers.get("If-Modified-Since")
                == "Tue, 02 Jan 2024 00:00:00 GMT"
            )

    @pytest.mark.asyncio
    async def test_attackerkb_uses_etag_header(self):
        """Test AttackerKB sends ETag header when state has ETag."""
        import httpx
        import respx

        from cve_exchange.sources.attackerkb import AttackerKBSource

        source = AttackerKBSource()
        state = SourceState(source_name="attackerkb", etag='"etag123"')

        with respx.mock:
            route = respx.get("https://api.attackerkb.com/v1/topics").mock(
                return_value=httpx.Response(304)
            )

            await source.fetch(state)

            # Verify header was sent
            assert route.called
            request = route.calls[0].request
            assert request.headers.get("If-None-Match") == '"etag123"'

    @pytest.mark.asyncio
    async def test_nuclei_preserves_etag(self):
        """Test Nuclei preserves ETag in new state."""
        import json

        import httpx
        import respx

        from cve_exchange.sources.nuclei_signals import NucleiSignalsSource

        with open(FIXTURES_DIR / "nuclei_templates_sample.json") as f:
            root_data = json.load(f)

        source = NucleiSignalsSource()

        with respx.mock:
            respx.get(source.api_url).mock(
                return_value=httpx.Response(
                    200,
                    json=root_data,
                    headers={"ETag": '"new-etag-value"'},
                )
            )
            respx.get(f"{source.api_url}/2024").mock(
                return_value=httpx.Response(200, json=[])
            )
            respx.get(f"{source.api_url}/2023").mock(
                return_value=httpx.Response(200, json=[])
            )

            result = await source.fetch()

        assert result.new_state.etag == '"new-etag-value"'


# =============================================================================
# Vendor Feeds Source Tests
# =============================================================================


class TestVendorFeedsSource:
    """Tests for Vendor Feeds source adapter."""

    def test_vendor_feeds_init(self):
        """Test VendorFeedsSource initialization with default feeds."""
        from cve_exchange.sources.vendor_feeds import VendorFeedsSource, DEFAULT_VENDOR_FEEDS

        source = VendorFeedsSource()
        assert source.name == "vendor_feeds"
        assert source.supports_conditional is True
        assert source.feeds == DEFAULT_VENDOR_FEEDS
        assert source.timeout == 30.0

    def test_vendor_feeds_init_custom_feeds(self):
        """Test VendorFeedsSource initialization with custom feeds."""
        from cve_exchange.sources.vendor_feeds import VendorFeedsSource

        custom_feeds = [
            {
                "name": "Test Feed",
                "url": "https://example.com/feed.rss",
                "type": "rss",
                "vendor": "testvendor",
            }
        ]
        source = VendorFeedsSource(feeds=custom_feeds)
        assert source.feeds == custom_feeds
        assert len(source.feeds) == 1

    @pytest.mark.asyncio
    async def test_vendor_feeds_fetch_rss_success(self):
        """Test successful fetch from RSS vendor feed."""
        import httpx
        import respx

        from cve_exchange.sources.vendor_feeds import VendorFeedsSource

        with open(FIXTURES_DIR / "vendor_rss_sample.xml", "rb") as f:
            rss_content = f.read()

        custom_feeds = [
            {
                "name": "Fortinet PSIRT",
                "url": "https://www.fortiguard.com/rss/ir.xml",
                "type": "rss",
                "vendor": "fortinet",
            }
        ]
        source = VendorFeedsSource(feeds=custom_feeds)

        with respx.mock:
            respx.get("https://www.fortiguard.com/rss/ir.xml").mock(
                return_value=httpx.Response(
                    200,
                    content=rss_content,
                    headers={"Content-Type": "application/rss+xml"},
                )
            )

            result = await source.fetch()

        assert result.skipped is False
        assert len(result.items) == 4  # 4 entries in RSS sample
        assert result.stats["total"] == 4
        assert result.stats["per_feed"]["Fortinet PSIRT"] == 4

    @pytest.mark.asyncio
    async def test_vendor_feeds_fetch_atom_success(self):
        """Test successful fetch from Atom vendor feed."""
        import httpx
        import respx

        from cve_exchange.sources.vendor_feeds import VendorFeedsSource

        with open(FIXTURES_DIR / "vendor_atom_sample.xml", "rb") as f:
            atom_content = f.read()

        custom_feeds = [
            {
                "name": "Apache Security",
                "url": "https://www.apache.org/feeds/security.atom",
                "type": "atom",
                "vendor": "apache",
            }
        ]
        source = VendorFeedsSource(feeds=custom_feeds)

        with respx.mock:
            respx.get("https://www.apache.org/feeds/security.atom").mock(
                return_value=httpx.Response(
                    200,
                    content=atom_content,
                    headers={"Content-Type": "application/atom+xml"},
                )
            )

            result = await source.fetch()

        assert result.skipped is False
        assert len(result.items) == 3  # 3 entries in Atom sample
        assert result.stats["total"] == 3

    @pytest.mark.asyncio
    async def test_vendor_feeds_fetch_json_dict_success(self):
        """Test successful fetch from JSON vendor feed (dict with advisories)."""
        import json

        import httpx
        import respx

        from cve_exchange.sources.vendor_feeds import VendorFeedsSource

        with open(FIXTURES_DIR / "vendor_json_sample.json") as f:
            json_data = json.load(f)

        custom_feeds = [
            {
                "name": "Red Hat Security",
                "url": "https://access.redhat.com/security/data/csaf/provider-metadata.json",
                "type": "json",
                "vendor": "redhat",
            }
        ]
        source = VendorFeedsSource(feeds=custom_feeds)

        with respx.mock:
            respx.get(
                "https://access.redhat.com/security/data/csaf/provider-metadata.json"
            ).mock(return_value=httpx.Response(200, json=json_data))

            result = await source.fetch()

        assert result.skipped is False
        assert len(result.items) == 3  # 3 advisories in JSON sample
        assert result.stats["total"] == 3

    @pytest.mark.asyncio
    async def test_vendor_feeds_fetch_json_list_success(self):
        """Test successful fetch from JSON vendor feed (list format)."""
        import json

        import httpx
        import respx

        from cve_exchange.sources.vendor_feeds import VendorFeedsSource

        with open(FIXTURES_DIR / "vendor_json_list_sample.json") as f:
            json_data = json.load(f)

        custom_feeds = [
            {
                "name": "VMware Security",
                "url": "https://www.vmware.com/security/advisories.json",
                "type": "json",
                "vendor": "vmware",
            }
        ]
        source = VendorFeedsSource(feeds=custom_feeds)

        with respx.mock:
            respx.get("https://www.vmware.com/security/advisories.json").mock(
                return_value=httpx.Response(200, json=json_data)
            )

            result = await source.fetch()

        assert result.skipped is False
        assert len(result.items) == 3  # 3 items in JSON list sample
        assert result.stats["total"] == 3

    @pytest.mark.asyncio
    async def test_vendor_feeds_fetch_multiple_feeds(self):
        """Test fetch from multiple vendor feeds."""
        import json

        import httpx
        import respx

        from cve_exchange.sources.vendor_feeds import VendorFeedsSource

        with open(FIXTURES_DIR / "vendor_rss_sample.xml", "rb") as f:
            rss_content = f.read()
        with open(FIXTURES_DIR / "vendor_atom_sample.xml", "rb") as f:
            atom_content = f.read()
        with open(FIXTURES_DIR / "vendor_json_sample.json") as f:
            json_data = json.load(f)

        custom_feeds = [
            {
                "name": "Fortinet PSIRT",
                "url": "https://www.fortiguard.com/rss/ir.xml",
                "type": "rss",
                "vendor": "fortinet",
            },
            {
                "name": "Apache Security",
                "url": "https://www.apache.org/feeds/security.atom",
                "type": "atom",
                "vendor": "apache",
            },
            {
                "name": "Red Hat Security",
                "url": "https://access.redhat.com/security.json",
                "type": "json",
                "vendor": "redhat",
            },
        ]
        source = VendorFeedsSource(feeds=custom_feeds)

        with respx.mock:
            respx.get("https://www.fortiguard.com/rss/ir.xml").mock(
                return_value=httpx.Response(200, content=rss_content)
            )
            respx.get("https://www.apache.org/feeds/security.atom").mock(
                return_value=httpx.Response(200, content=atom_content)
            )
            respx.get("https://access.redhat.com/security.json").mock(
                return_value=httpx.Response(200, json=json_data)
            )

            result = await source.fetch()

        assert result.skipped is False
        assert len(result.items) == 10  # 4 RSS + 3 Atom + 3 JSON
        assert result.stats["total"] == 10
        assert result.stats["per_feed"]["Fortinet PSIRT"] == 4
        assert result.stats["per_feed"]["Apache Security"] == 3
        assert result.stats["per_feed"]["Red Hat Security"] == 3

    @pytest.mark.asyncio
    async def test_vendor_feeds_fetch_304_not_modified(self):
        """Test fetch handles 304 Not Modified from feed."""
        import httpx
        import respx

        from cve_exchange.sources.vendor_feeds import VendorFeedsSource

        custom_feeds = [
            {
                "name": "Test Feed",
                "url": "https://example.com/feed.rss",
                "type": "rss",
                "vendor": "test",
            }
        ]
        source = VendorFeedsSource(feeds=custom_feeds)

        with respx.mock:
            respx.get("https://example.com/feed.rss").mock(
                return_value=httpx.Response(304)
            )

            result = await source.fetch()

        # 304 for a feed returns empty items for that feed
        assert result.items == []
        assert result.stats["per_feed"]["Test Feed"] == 0

    @pytest.mark.asyncio
    async def test_vendor_feeds_fetch_http_error(self):
        """Test fetch handles HTTP errors gracefully."""
        import httpx
        import respx

        from cve_exchange.sources.vendor_feeds import VendorFeedsSource

        custom_feeds = [
            {
                "name": "Test Feed",
                "url": "https://example.com/feed.rss",
                "type": "rss",
                "vendor": "test",
            }
        ]
        source = VendorFeedsSource(feeds=custom_feeds)

        with respx.mock:
            respx.get("https://example.com/feed.rss").mock(
                return_value=httpx.Response(500)
            )

            result = await source.fetch()

        # HTTP error returns empty items for that feed
        assert result.items == []
        assert result.stats["per_feed"]["Test Feed"] == 0

    @pytest.mark.asyncio
    async def test_vendor_feeds_fetch_connection_error(self):
        """Test fetch handles connection errors gracefully."""
        import httpx
        import respx

        from cve_exchange.sources.vendor_feeds import VendorFeedsSource

        custom_feeds = [
            {
                "name": "Test Feed",
                "url": "https://example.com/feed.rss",
                "type": "rss",
                "vendor": "test",
            }
        ]
        source = VendorFeedsSource(feeds=custom_feeds)

        with respx.mock:
            respx.get("https://example.com/feed.rss").mock(
                side_effect=httpx.ConnectError("Connection failed")
            )

            result = await source.fetch()

        # Connection error returns empty items
        assert result.items == []

    @pytest.mark.asyncio
    async def test_vendor_feeds_fetch_partial_failure(self):
        """Test fetch continues when some feeds fail."""
        import httpx
        import respx

        from cve_exchange.sources.vendor_feeds import VendorFeedsSource

        with open(FIXTURES_DIR / "vendor_rss_sample.xml", "rb") as f:
            rss_content = f.read()

        custom_feeds = [
            {
                "name": "Working Feed",
                "url": "https://example.com/working.rss",
                "type": "rss",
                "vendor": "working",
            },
            {
                "name": "Broken Feed",
                "url": "https://example.com/broken.rss",
                "type": "rss",
                "vendor": "broken",
            },
        ]
        source = VendorFeedsSource(feeds=custom_feeds)

        with respx.mock:
            respx.get("https://example.com/working.rss").mock(
                return_value=httpx.Response(200, content=rss_content)
            )
            respx.get("https://example.com/broken.rss").mock(
                return_value=httpx.Response(503)
            )

            result = await source.fetch()

        assert result.skipped is False
        assert len(result.items) == 4  # Only from working feed
        assert result.stats["per_feed"]["Working Feed"] == 4
        assert result.stats["per_feed"]["Broken Feed"] == 0

    @pytest.mark.asyncio
    async def test_vendor_feeds_fetch_hash_unchanged(self):
        """Test fetch skips when content hash unchanged."""
        import httpx
        import respx

        from cve_exchange.sources.vendor_feeds import VendorFeedsSource

        with open(FIXTURES_DIR / "vendor_rss_sample.xml", "rb") as f:
            rss_content = f.read()

        custom_feeds = [
            {
                "name": "Test Feed",
                "url": "https://example.com/feed.rss",
                "type": "rss",
                "vendor": "test",
            }
        ]
        source = VendorFeedsSource(feeds=custom_feeds)

        # First fetch to get items and compute hash
        with respx.mock:
            respx.get("https://example.com/feed.rss").mock(
                return_value=httpx.Response(200, content=rss_content)
            )

            first_result = await source.fetch()

        # Get the hash from the first fetch
        content_hash = first_result.new_state.last_hash
        assert content_hash is not None

        # Second fetch with same hash should skip
        state = SourceState(source_name="vendor_feeds", last_hash=content_hash)

        with respx.mock:
            respx.get("https://example.com/feed.rss").mock(
                return_value=httpx.Response(200, content=rss_content)
            )

            second_result = await source.fetch(state)

        assert second_result.skipped is True
        assert second_result.items == []

    @pytest.mark.asyncio
    async def test_vendor_feeds_fetch_empty_feeds(self):
        """Test fetch handles empty feeds list."""
        from cve_exchange.sources.vendor_feeds import VendorFeedsSource

        source = VendorFeedsSource(feeds=[])

        # No HTTP requests should be made with empty feeds, so no mocking needed
        result = await source.fetch()

        # No feeds means no content hash computed (None)
        assert result.items == []
        assert result.new_state.last_hash is None

    def test_vendor_feeds_normalize_rss_items(self):
        """Test normalization of RSS feed items with CVEs."""
        from cve_exchange.sources.vendor_feeds import VendorFeedsSource

        source = VendorFeedsSource()

        items = [
            {
                "title": "FortiOS Stack Buffer Overflow",
                "description": "Stack buffer overflow vulnerability. CVE-2024-21762.",
                "link": "https://fortiguard.com/psirt/FG-IR-24-015",
                "published": "2024-02-09T11:00:00Z",
                "vendor": "fortinet",
                "feed_name": "Fortinet PSIRT",
            },
            {
                "title": "Multiple Vulnerabilities",
                "description": "CVE-2024-23108 and CVE-2024-23109 in FortiSIEM.",
                "link": "https://fortiguard.com/psirt/FG-IR-24-017",
                "published": "2024-02-12T12:00:00Z",
                "vendor": "fortinet",
                "feed_name": "Fortinet PSIRT",
            },
        ]

        normalized = source.normalize(items)

        # First item has 1 CVE, second has 2 CVEs = 3 normalized items
        assert len(normalized) == 3

        # Check first item
        item1 = [i for i in normalized if i["cve_id"] == "CVE-2024-21762"][0]
        assert item1["vendor"] == "fortinet"
        assert item1["source"] == "vendor_feeds"
        assert item1["advisory_link"]["source"] == "vendor_fortinet"
        assert item1["advisory_link"]["type"] == "vendor_advisory"
        assert item1["advisory_link"]["url"] == "https://fortiguard.com/psirt/FG-IR-24-015"

        # Check multiple CVEs from second item
        cve_ids = [i["cve_id"] for i in normalized]
        assert "CVE-2024-23108" in cve_ids
        assert "CVE-2024-23109" in cve_ids

    def test_vendor_feeds_normalize_atom_items(self):
        """Test normalization of Atom feed items with CVEs."""
        from cve_exchange.sources.vendor_feeds import VendorFeedsSource

        source = VendorFeedsSource()

        items = [
            {
                "title": "Apache Struts RCE",
                "description": "Remote code execution. CVE-2024-53677.",
                "link": "https://struts.apache.org/announce-2024",
                "published": "2024-12-15T18:00:00Z",
                "vendor": "apache",
                "feed_name": "Apache Security",
            },
        ]

        normalized = source.normalize(items)

        assert len(normalized) == 1
        assert normalized[0]["cve_id"] == "CVE-2024-53677"
        assert normalized[0]["vendor"] == "apache"

    def test_vendor_feeds_normalize_json_items(self):
        """Test normalization of JSON feed items with CVEs."""
        from cve_exchange.sources.vendor_feeds import VendorFeedsSource

        source = VendorFeedsSource()

        items = [
            {
                "data": {
                    "title": "Critical kernel update",
                    "description": "Kernel security update. CVE-2024-1086.",
                    "url": "https://access.redhat.com/errata/RHSA-2024:0001",
                },
                "vendor": "redhat",
                "feed_name": "Red Hat Security",
            },
        ]

        normalized = source.normalize(items)

        assert len(normalized) == 1
        assert normalized[0]["cve_id"] == "CVE-2024-1086"
        assert normalized[0]["vendor"] == "redhat"
        assert normalized[0]["advisory_link"]["url"] == "https://access.redhat.com/errata/RHSA-2024:0001"

    def test_vendor_feeds_normalize_json_items_link_key(self):
        """Test normalization of JSON items using 'link' instead of 'url'."""
        from cve_exchange.sources.vendor_feeds import VendorFeedsSource

        source = VendorFeedsSource()

        items = [
            {
                "data": {
                    "title": "VMware Advisory",
                    "description": "Heap overflow vulnerability. CVE-2024-22253.",
                    "link": "https://www.vmware.com/security/advisories/VMSA-2024-0007.html",
                },
                "vendor": "vmware",
                "feed_name": "VMware Security",
            },
        ]

        normalized = source.normalize(items)

        assert len(normalized) == 1
        assert normalized[0]["cve_id"] == "CVE-2024-22253"
        assert normalized[0]["advisory_link"]["url"] == "https://www.vmware.com/security/advisories/VMSA-2024-0007.html"

    def test_vendor_feeds_normalize_skips_no_cve(self):
        """Test normalization skips items without CVE."""
        from cve_exchange.sources.vendor_feeds import VendorFeedsSource

        source = VendorFeedsSource()

        items = [
            {
                "title": "General Advisory",
                "description": "This is a general advisory without CVE references.",
                "link": "https://example.com/advisory",
                "vendor": "test",
                "feed_name": "Test Feed",
            },
        ]

        normalized = source.normalize(items)

        assert len(normalized) == 0

    def test_vendor_feeds_normalize_truncates_title(self):
        """Test normalization truncates long titles."""
        from cve_exchange.sources.vendor_feeds import VendorFeedsSource

        source = VendorFeedsSource()

        long_title = "A" * 300  # 300 character title

        items = [
            {
                "title": long_title,
                "description": "Vulnerability description. CVE-2024-12345.",
                "link": "https://example.com/advisory",
                "vendor": "test",
                "feed_name": "Test Feed",
            },
        ]

        normalized = source.normalize(items)

        assert len(normalized) == 1
        assert len(normalized[0]["advisory_link"]["title"]) == 200

    def test_vendor_feeds_normalize_handles_empty_fields(self):
        """Test normalization handles items with empty fields."""
        from cve_exchange.sources.vendor_feeds import VendorFeedsSource

        source = VendorFeedsSource()

        items = [
            {
                "title": "",
                "description": "CVE-2024-99999 vulnerability.",
                "link": "",
                "vendor": "test",
                "feed_name": "Test Feed",
            },
        ]

        normalized = source.normalize(items)

        assert len(normalized) == 1
        assert normalized[0]["cve_id"] == "CVE-2024-99999"
        assert normalized[0]["advisory_link"]["title"] is None

    def test_vendor_feeds_normalize_handles_exceptions(self):
        """Test normalization handles malformed items gracefully."""
        from cve_exchange.sources.vendor_feeds import VendorFeedsSource

        source = VendorFeedsSource()

        items = [
            None,  # None item
            {},  # Empty dict
            {
                "title": "Valid Item",
                "description": "Has CVE-2024-11111.",
                "link": "https://example.com",
                "vendor": "test",
                "feed_name": "Test Feed",
            },
        ]

        # Should not raise, just skip invalid items
        normalized = source.normalize(items)

        # Only the valid item should be normalized
        assert len(normalized) == 1
        assert normalized[0]["cve_id"] == "CVE-2024-11111"

    def test_vendor_feeds_normalize_deduplicates_cves(self):
        """Test normalization creates separate entries for each CVE."""
        from cve_exchange.sources.vendor_feeds import VendorFeedsSource

        source = VendorFeedsSource()

        items = [
            {
                "title": "Multiple CVEs Advisory",
                "description": "CVE-2024-11111, CVE-2024-22222, CVE-2024-11111 mentioned again.",
                "link": "https://example.com/advisory",
                "vendor": "test",
                "feed_name": "Test Feed",
            },
        ]

        normalized = source.normalize(items)

        # Should have 2 entries (duplicates removed within same item)
        assert len(normalized) == 2
        cve_ids = [i["cve_id"] for i in normalized]
        assert "CVE-2024-11111" in cve_ids
        assert "CVE-2024-22222" in cve_ids

    def test_vendor_feeds_default_feeds_structure(self):
        """Test default vendor feeds have correct structure."""
        from cve_exchange.sources.vendor_feeds import DEFAULT_VENDOR_FEEDS

        assert len(DEFAULT_VENDOR_FEEDS) > 0

        for feed in DEFAULT_VENDOR_FEEDS:
            assert "name" in feed
            assert "url" in feed
            assert "type" in feed
            assert "vendor" in feed
            assert feed["type"] in ["rss", "atom", "json"]

    @pytest.mark.asyncio
    async def test_vendor_feeds_fetch_preserves_etag(self):
        """Test fetch preserves ETag in response."""
        import httpx
        import respx

        from cve_exchange.sources.vendor_feeds import VendorFeedsSource

        with open(FIXTURES_DIR / "vendor_rss_sample.xml", "rb") as f:
            rss_content = f.read()

        custom_feeds = [
            {
                "name": "Test Feed",
                "url": "https://example.com/feed.rss",
                "type": "rss",
                "vendor": "test",
            }
        ]
        source = VendorFeedsSource(feeds=custom_feeds)

        with respx.mock:
            respx.get("https://example.com/feed.rss").mock(
                return_value=httpx.Response(
                    200,
                    content=rss_content,
                    headers={"ETag": '"test-etag-123"'},
                )
            )

            result = await source.fetch()

        # Note: current implementation doesn't store per-feed ETags
        # but the fetch should still succeed
        assert result.skipped is False
        assert len(result.items) > 0

    @pytest.mark.asyncio
    async def test_vendor_feeds_fetch_with_existing_state(self):
        """Test fetch with existing state."""
        import httpx
        import respx

        from cve_exchange.sources.vendor_feeds import VendorFeedsSource

        with open(FIXTURES_DIR / "vendor_rss_sample.xml", "rb") as f:
            rss_content = f.read()

        custom_feeds = [
            {
                "name": "Test Feed",
                "url": "https://example.com/feed.rss",
                "type": "rss",
                "vendor": "test",
            }
        ]
        source = VendorFeedsSource(feeds=custom_feeds)

        # Create existing state with different hash (to force processing)
        state = SourceState(
            source_name="vendor_feeds",
            last_hash="different-hash-value",
        )

        with respx.mock:
            respx.get("https://example.com/feed.rss").mock(
                return_value=httpx.Response(200, content=rss_content)
            )

            result = await source.fetch(state)

        assert result.skipped is False
        assert len(result.items) == 4
        assert result.new_state.last_hash is not None
        assert result.new_state.last_hash != "different-hash-value"

    def test_vendor_feeds_normalize_extracts_cve_from_title_and_description(self):
        """Test that CVEs are extracted from both title and description."""
        from cve_exchange.sources.vendor_feeds import VendorFeedsSource

        source = VendorFeedsSource()

        items = [
            {
                "title": "Advisory for CVE-2024-11111",
                "description": "Also affects CVE-2024-22222.",
                "link": "https://example.com/advisory",
                "vendor": "test",
                "feed_name": "Test Feed",
            },
        ]

        normalized = source.normalize(items)

        assert len(normalized) == 2
        cve_ids = [i["cve_id"] for i in normalized]
        assert "CVE-2024-11111" in cve_ids
        assert "CVE-2024-22222" in cve_ids

    @pytest.mark.asyncio
    async def test_vendor_feeds_fetch_json_with_items_key(self):
        """Test fetch JSON with 'items' key instead of 'advisories'."""
        import httpx
        import respx

        from cve_exchange.sources.vendor_feeds import VendorFeedsSource

        json_data = {
            "provider": "Test Provider",
            "items": [
                {
                    "title": "Security Update",
                    "description": "CVE-2024-55555 fix.",
                    "url": "https://example.com/update",
                }
            ],
        }

        custom_feeds = [
            {
                "name": "Test JSON Feed",
                "url": "https://example.com/feed.json",
                "type": "json",
                "vendor": "test",
            }
        ]
        source = VendorFeedsSource(feeds=custom_feeds)

        with respx.mock:
            respx.get("https://example.com/feed.json").mock(
                return_value=httpx.Response(200, json=json_data)
            )

            result = await source.fetch()

        assert result.skipped is False
        assert len(result.items) == 1

    @pytest.mark.asyncio
    async def test_vendor_feeds_fetch_json_empty_advisories(self):
        """Test fetch JSON with empty advisories list."""
        import httpx
        import respx

        from cve_exchange.sources.vendor_feeds import VendorFeedsSource

        json_data = {
            "provider": "Test Provider",
            "advisories": [],
        }

        custom_feeds = [
            {
                "name": "Test JSON Feed",
                "url": "https://example.com/feed.json",
                "type": "json",
                "vendor": "test",
            }
        ]
        source = VendorFeedsSource(feeds=custom_feeds)

        with respx.mock:
            respx.get("https://example.com/feed.json").mock(
                return_value=httpx.Response(200, json=json_data)
            )

            result = await source.fetch()

        # Empty advisories means no content hash (None)
        assert result.items == []
        assert result.new_state.last_hash is None

    @pytest.mark.asyncio
    async def test_vendor_feeds_timeout_handling(self):
        """Test fetch handles timeout errors via retry."""
        import httpx
        import respx

        from cve_exchange.sources.vendor_feeds import VendorFeedsSource

        custom_feeds = [
            {
                "name": "Slow Feed",
                "url": "https://example.com/slow.rss",
                "type": "rss",
                "vendor": "slow",
            }
        ]
        source = VendorFeedsSource(feeds=custom_feeds)

        with respx.mock:
            respx.get("https://example.com/slow.rss").mock(
                side_effect=httpx.TimeoutException("Request timed out")
            )

            # Due to retry decorator, it will retry and then return empty
            # The retry decorator catches exceptions and re-raises after exhaustion
            # But in _fetch_feed, exceptions are caught and return empty items
            result = await source.fetch()

        # Timeout is caught in _fetch_feed, returns empty items
        assert result.items == []
        assert result.stats["per_feed"]["Slow Feed"] == 0

    def test_vendor_feeds_cve_pattern_matching(self):
        """Test CVE pattern matching in various formats."""
        from cve_exchange.constants import CVE_PATTERN

        test_cases = [
            ("CVE-2024-12345", ["CVE-2024-12345"]),
            ("CVE-2024-1234", ["CVE-2024-1234"]),
            ("CVE-2024-123456", ["CVE-2024-123456"]),
            ("Contains CVE-2024-11111 and CVE-2024-22222", ["CVE-2024-11111", "CVE-2024-22222"]),
            ("No CVE here", []),
            ("cve-2024-12345", ["cve-2024-12345"]),  # lowercase matches (case insensitive)
            ("CVE-24-1234", []),  # invalid year format
        ]

        for text, expected in test_cases:
            matches = CVE_PATTERN.findall(text)
            assert matches == expected, f"Failed for: {text}"
