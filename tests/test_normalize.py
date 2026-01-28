"""Tests for data normalization across source adapters.

These tests verify that data from various sources is correctly normalized
to a standard format including timestamps, vendors, products, references, etc.
"""

from __future__ import annotations

import pytest

from cve_exchange.sources.cisa_kev import CISAKEVSource
from cve_exchange.sources.nvd import NVDSource

# =============================================================================
# Test Fixtures
# =============================================================================


@pytest.fixture
def nvd_source():
    """Create an NVD source instance."""
    return NVDSource()


@pytest.fixture
def kev_source():
    """Create a CISA KEV source instance."""
    return CISAKEVSource()


@pytest.fixture
def sample_nvd_item():
    """Sample NVD CVE item."""
    return {
        "cve": {
            "id": "CVE-2024-21762",
            "descriptions": [
                {
                    "lang": "en",
                    "value": "A stack-based buffer overflow in FortiOS allows remote code execution via crafted HTTP requests.",
                },
                {
                    "lang": "fr",
                    "value": "Un débordement de tampon basé sur la pile dans FortiOS permet l'exécution de code à distance.",
                },
            ],
            "published": "2024-02-08T17:15:00.123",
            "lastModified": "2024-02-10T09:30:00.456",
            "metrics": {
                "cvssMetricV31": [
                    {
                        "cvssData": {
                            "baseScore": 9.8,
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        }
                    }
                ]
            },
            "weaknesses": [
                {
                    "description": [
                        {"lang": "en", "value": "CWE-787"},
                        {"lang": "es", "value": "CWE-787"},
                    ]
                }
            ],
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {"criteria": "cpe:2.3:o:fortinet:fortios:7.4.0:*:*:*:*:*:*:*"},
                                {"criteria": "cpe:2.3:o:fortinet:fortios:7.4.1:*:*:*:*:*:*:*"},
                            ]
                        }
                    ]
                }
            ],
            "references": [
                {
                    "url": "https://fortiguard.com/psirt/FG-IR-24-015",
                    "source": "psirt@fortinet.com",
                    "tags": ["Vendor Advisory"],
                },
                {
                    "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-21762",
                    "source": "nvd@nist.gov",
                    "tags": ["Third Party Advisory"],
                },
            ],
        }
    }


@pytest.fixture
def sample_kev_item():
    """Sample CISA KEV item."""
    return {
        "cveID": "CVE-2024-21762",
        "vendorProject": "Fortinet",
        "product": "FortiOS",
        "vulnerabilityName": "Fortinet FortiOS Out-of-bounds Write Vulnerability",
        "dateAdded": "2024-02-09",
        "shortDescription": "A stack-based buffer overflow vulnerability in FortiOS allows RCE.",
        "requiredAction": "Apply mitigations per vendor instructions.",
        "dueDate": "2024-02-16",
        "knownRansomwareCampaignUse": "Known",
        "notes": "Additional mitigation steps recommended.",
    }


# =============================================================================
# Test NVD Normalization
# =============================================================================


class TestNVDNormalization:
    """Test NVD source normalization."""

    def test_basic_normalization(self, nvd_source, sample_nvd_item):
        """Test basic NVD item normalization."""
        result = nvd_source.normalize([sample_nvd_item])

        assert len(result) == 1
        item = result[0]

        assert item["cve_id"] == "CVE-2024-21762"
        assert item["source"] == "nvd"
        assert "buffer overflow" in item["description"].lower()

    def test_timestamp_normalization(self, nvd_source, sample_nvd_item):
        """Test that timestamps are extracted correctly."""
        result = nvd_source.normalize([sample_nvd_item])
        item = result[0]

        # Timestamps should be ISO format strings
        assert item["published_at"] == "2024-02-08T17:15:00.123"
        assert item["last_modified_at"] == "2024-02-10T09:30:00.456"

    def test_cvss_v3_extraction(self, nvd_source, sample_nvd_item):
        """Test CVSS v3.x score extraction."""
        result = nvd_source.normalize([sample_nvd_item])
        item = result[0]

        assert item["cvss_v3_score"] == 9.8
        assert "CVSS:3.1" in item["cvss_v3_vector"]
        assert "AV:N" in item["cvss_v3_vector"]

    def test_cvss_v4_extraction(self, nvd_source):
        """Test CVSS v4.0 score extraction."""
        item_with_v4 = {
            "cve": {
                "id": "CVE-2024-99999",
                "descriptions": [{"lang": "en", "value": "Test vulnerability"}],
                "published": "2024-01-01T00:00:00.000",
                "lastModified": "2024-01-01T00:00:00.000",
                "metrics": {
                    "cvssMetricV40": [
                        {
                            "cvssData": {
                                "baseScore": 9.2,
                                "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
                            }
                        }
                    ]
                },
                "weaknesses": [],
                "configurations": [],
                "references": [],
            }
        }

        result = nvd_source.normalize([item_with_v4])
        item = result[0]

        assert item["cvss_v4_score"] == 9.2
        assert "CVSS:4.0" in item["cvss_v4_vector"]

    def test_cwe_extraction(self, nvd_source, sample_nvd_item):
        """Test CWE extraction from weaknesses."""
        result = nvd_source.normalize([sample_nvd_item])
        item = result[0]

        assert "CWE-787" in item["cwe"]

    def test_vendor_product_from_cpe(self, nvd_source, sample_nvd_item):
        """Test vendor/product extraction from CPE."""
        result = nvd_source.normalize([sample_nvd_item])
        item = result[0]

        assert "fortinet" in item["vendors"]
        assert "fortios" in item["products"]

    def test_references_normalization(self, nvd_source, sample_nvd_item):
        """Test references are properly normalized."""
        result = nvd_source.normalize([sample_nvd_item])
        item = result[0]

        assert len(item["references"]) == 2
        ref = item["references"][0]
        assert "url" in ref
        assert "source" in ref
        assert "tags" in ref
        assert "https://fortiguard.com" in ref["url"]

    def test_english_description_preferred(self, nvd_source, sample_nvd_item):
        """Test that English description is preferred over other languages."""
        result = nvd_source.normalize([sample_nvd_item])
        item = result[0]

        # English description should be selected
        assert "FortiOS" in item["description"]
        assert "débordement" not in item["description"]  # French not selected


class TestNVDEdgeCases:
    """Test NVD normalization edge cases."""

    def test_empty_items_list(self, nvd_source):
        """Test normalization of empty list."""
        result = nvd_source.normalize([])
        assert result == []

    def test_missing_cve_field(self, nvd_source):
        """Test handling of item without cve field."""
        result = nvd_source.normalize([{"other_field": "value"}])
        assert result == []

    def test_invalid_cve_id(self, nvd_source):
        """Test handling of invalid CVE ID."""
        item = {
            "cve": {
                "id": "INVALID-123",
                "descriptions": [{"lang": "en", "value": "Test"}],
            }
        }
        result = nvd_source.normalize([item])
        assert result == []

    def test_missing_description(self, nvd_source):
        """Test handling of missing description."""
        item = {
            "cve": {
                "id": "CVE-2024-12345",
                "descriptions": [],
                "published": "2024-01-01T00:00:00.000",
                "lastModified": "2024-01-01T00:00:00.000",
                "metrics": {},
                "weaknesses": [],
                "configurations": [],
                "references": [],
            }
        }
        result = nvd_source.normalize([item])
        assert len(result) == 1
        assert result[0]["description"] == ""

    def test_missing_cvss_scores(self, nvd_source):
        """Test handling of missing CVSS scores."""
        item = {
            "cve": {
                "id": "CVE-2024-12345",
                "descriptions": [{"lang": "en", "value": "Test"}],
                "published": "2024-01-01T00:00:00.000",
                "lastModified": "2024-01-01T00:00:00.000",
                "metrics": {},
                "weaknesses": [],
                "configurations": [],
                "references": [],
            }
        }
        result = nvd_source.normalize([item])
        assert result[0]["cvss_v3_score"] is None
        assert result[0]["cvss_v3_vector"] is None

    def test_malformed_cpe(self, nvd_source):
        """Test handling of malformed CPE strings."""
        item = {
            "cve": {
                "id": "CVE-2024-12345",
                "descriptions": [{"lang": "en", "value": "Test"}],
                "published": "2024-01-01T00:00:00.000",
                "lastModified": "2024-01-01T00:00:00.000",
                "metrics": {},
                "weaknesses": [],
                "configurations": [
                    {
                        "nodes": [
                            {
                                "cpeMatch": [
                                    {"criteria": "invalid_cpe"},
                                    {"criteria": "cpe:2.3:a"},  # Too short
                                ]
                            }
                        ]
                    }
                ],
                "references": [],
            }
        }
        result = nvd_source.normalize([item])
        # Should still normalize without crashing
        assert len(result) == 1
        assert result[0]["vendors"] == []
        assert result[0]["products"] == []


# =============================================================================
# Test KEV Normalization
# =============================================================================


class TestKEVNormalization:
    """Test CISA KEV source normalization."""

    def test_basic_kev_normalization(self, kev_source, sample_kev_item):
        """Test basic KEV item normalization."""
        result = kev_source.normalize([sample_kev_item])

        assert len(result) == 1
        item = result[0]

        assert item["cve_id"] == "CVE-2024-21762"
        assert item["kev"] is True
        assert item["source"] == "cisa_kev"

    def test_kev_date_parsing(self, kev_source, sample_kev_item):
        """Test KEV date added parsing."""
        result = kev_source.normalize([sample_kev_item])
        item = result[0]

        assert item["kev_date_added"] is not None
        assert item["kev_date_added"].year == 2024
        assert item["kev_date_added"].month == 2
        assert item["kev_date_added"].day == 9

    def test_kev_vendor_product(self, kev_source, sample_kev_item):
        """Test KEV vendor/product extraction."""
        result = kev_source.normalize([sample_kev_item])
        item = result[0]

        assert item["vendor"] == "Fortinet"
        assert item["product"] == "FortiOS"

    def test_kev_ransomware_flag(self, kev_source, sample_kev_item):
        """Test KEV ransomware flag extraction."""
        result = kev_source.normalize([sample_kev_item])
        item = result[0]

        assert item["known_ransomware"] is True

    def test_kev_ransomware_unknown(self, kev_source):
        """Test KEV ransomware flag when unknown."""
        item = {
            "cveID": "CVE-2024-12345",
            "vendorProject": "Test",
            "product": "Product",
            "vulnerabilityName": "Test Vuln",
            "dateAdded": "2024-01-01",
            "shortDescription": "Test description",
            "requiredAction": "Test action",
            "dueDate": "2024-01-08",
            "knownRansomwareCampaignUse": "Unknown",
        }
        result = kev_source.normalize([item])
        assert result[0]["known_ransomware"] is False


class TestKEVEdgeCases:
    """Test KEV normalization edge cases."""

    def test_invalid_cve_id(self, kev_source):
        """Test handling of invalid CVE ID in KEV."""
        item = {
            "cveID": "INVALID-123",
            "vendorProject": "Test",
            "product": "Product",
            "vulnerabilityName": "Test",
            "dateAdded": "2024-01-01",
        }
        result = kev_source.normalize([item])
        assert result == []

    def test_missing_date_added(self, kev_source):
        """Test handling of missing date added."""
        item = {
            "cveID": "CVE-2024-12345",
            "vendorProject": "Test",
            "product": "Product",
            "vulnerabilityName": "Test",
            "shortDescription": "Test description",
        }
        result = kev_source.normalize([item])
        assert len(result) == 1
        assert result[0]["kev_date_added"] is None


# =============================================================================
# Test Title Extraction
# =============================================================================


class TestTitleExtraction:
    """Test title extraction from descriptions."""

    def test_short_description_as_title(self, nvd_source):
        """Test that short description becomes title (first sentence)."""
        item = {
            "cve": {
                "id": "CVE-2024-12345",
                "descriptions": [
                    {"lang": "en", "value": "Short description here. Second sentence."}
                ],
                "published": "2024-01-01T00:00:00.000",
                "lastModified": "2024-01-01T00:00:00.000",
                "metrics": {},
                "weaknesses": [],
                "configurations": [],
                "references": [],
            }
        }
        result = nvd_source.normalize([item])
        # Title is first sentence (split by ". ")
        assert result[0]["title"] == "Short description here"

    def test_long_description_truncated(self, nvd_source):
        """Test that long first sentence is truncated for title."""
        long_description = "A" * 200 + ". Second sentence here."
        item = {
            "cve": {
                "id": "CVE-2024-12345",
                "descriptions": [{"lang": "en", "value": long_description}],
                "published": "2024-01-01T00:00:00.000",
                "lastModified": "2024-01-01T00:00:00.000",
                "metrics": {},
                "weaknesses": [],
                "configurations": [],
                "references": [],
            }
        }
        result = nvd_source.normalize([item])
        title = result[0]["title"]
        assert len(title) <= 150
        assert title.endswith("...")


# =============================================================================
# Test CPE Parsing
# =============================================================================


class TestCPEParsing:
    """Test CPE string parsing."""

    def test_parse_valid_cpe(self, nvd_source):
        """Test parsing of valid CPE string."""
        vendor, product = nvd_source._parse_cpe("cpe:2.3:o:microsoft:windows_10:1903:*:*:*:*:*:*:*")
        assert vendor == "microsoft"
        assert product == "windows_10"

    def test_parse_cpe_with_wildcards(self, nvd_source):
        """Test parsing CPE with wildcards returns None."""
        vendor, product = nvd_source._parse_cpe("cpe:2.3:*:*:*:*:*:*:*:*:*:*")
        assert vendor is None
        assert product is None

    def test_parse_short_cpe(self, nvd_source):
        """Test parsing of too-short CPE string."""
        vendor, product = nvd_source._parse_cpe("cpe:2.3:a")
        assert vendor is None
        assert product is None

    def test_parse_application_cpe(self, nvd_source):
        """Test parsing application CPE."""
        vendor, product = nvd_source._parse_cpe("cpe:2.3:a:apache:tomcat:9.0.0:*:*:*:*:*:*:*")
        assert vendor == "apache"
        assert product == "tomcat"
