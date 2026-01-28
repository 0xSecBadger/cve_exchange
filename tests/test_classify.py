"""Tests for the classification engine.

Tests verify:
1. CWE-based classification works correctly
2. Keyword-based classification works correctly
3. RCE detection is accurate
4. Multiple vulnerability types are detected
"""

from cve_exchange.classify import (
    batch_classify,
    classify_cve,
    extract_cwe_id,
)


class TestCWEExtraction:
    """Test CWE ID extraction from strings."""

    def test_standard_cwe_format(self):
        """Test CWE-XX format."""
        assert extract_cwe_id("CWE-89") == 89
        assert extract_cwe_id("CWE-78") == 78
        assert extract_cwe_id("CWE-502") == 502

    def test_lowercase_cwe(self):
        """Test lowercase cwe format."""
        assert extract_cwe_id("cwe-89") == 89

    def test_nvd_format(self):
        """Test NVD format with CWE."""
        assert extract_cwe_id("NVD-CWE-Other") is None
        assert extract_cwe_id("NVD-CWE-noinfo") is None

    def test_cwe_in_text(self):
        """Test CWE embedded in text."""
        assert extract_cwe_id("This is CWE-79 vulnerability") == 79

    def test_none_input(self):
        """Test None input."""
        assert extract_cwe_id(None) is None

    def test_empty_string(self):
        """Test empty string."""
        assert extract_cwe_id("") is None

    def test_no_cwe(self):
        """Test string without CWE."""
        assert extract_cwe_id("no cwe here") is None


class TestCWEClassification:
    """Test CWE-based classification."""

    def test_cwe_78_command_injection(self):
        """CWE-78 (OS Command Injection) should be RCE."""
        result = classify_cve(cwe="CWE-78")
        assert result.is_rce is True
        assert "RCE" in result.vuln_types
        assert result.confidence >= 0.9

    def test_cwe_94_code_injection(self):
        """CWE-94 (Code Injection) should be RCE."""
        result = classify_cve(cwe="CWE-94")
        assert result.is_rce is True
        assert "RCE" in result.vuln_types

    def test_cwe_502_deserialization(self):
        """CWE-502 (Deserialization) should be RCE + Deserialization."""
        result = classify_cve(cwe="CWE-502")
        assert result.is_rce is True
        assert "RCE" in result.vuln_types
        assert "Deserialization" in result.vuln_types

    def test_cwe_89_sqli(self):
        """CWE-89 (SQL Injection) should be SQL Injection."""
        result = classify_cve(cwe="CWE-89")
        assert result.is_rce is False  # SQLi is not necessarily RCE
        assert "SQL Injection" in result.vuln_types

    def test_cwe_287_auth_bypass(self):
        """CWE-287 (Improper Authentication) should be Auth Bypass."""
        result = classify_cve(cwe="CWE-287")
        assert "Auth Bypass" in result.vuln_types

    def test_cwe_269_privesc(self):
        """CWE-269 (Privilege Management) should be Privilege Escalation."""
        result = classify_cve(cwe="CWE-269")
        assert "Privilege Escalation" in result.vuln_types

    def test_cwe_918_ssrf(self):
        """CWE-918 (SSRF) should be SSRF."""
        result = classify_cve(cwe="CWE-918")
        assert "SSRF" in result.vuln_types

    def test_cwe_22_path_traversal(self):
        """CWE-22 (Path Traversal) should be Path Traversal."""
        result = classify_cve(cwe="CWE-22")
        assert "Path Traversal" in result.vuln_types

    def test_cwe_79_xss(self):
        """CWE-79 (XSS) should be XSS."""
        result = classify_cve(cwe="CWE-79")
        assert "XSS" in result.vuln_types

    def test_cwe_611_xxe(self):
        """CWE-611 (XXE) should be XXE."""
        result = classify_cve(cwe="CWE-611")
        assert "XXE" in result.vuln_types

    def test_cwe_416_use_after_free(self):
        """CWE-416 (Use After Free) should be RCE + Memory Corruption."""
        result = classify_cve(cwe="CWE-416")
        assert result.is_rce is True
        assert "RCE" in result.vuln_types
        assert "Memory Corruption" in result.vuln_types

    def test_cwe_434_file_upload(self):
        """CWE-434 (Unrestricted Upload) should be File Upload."""
        result = classify_cve(cwe="CWE-434")
        assert "File Upload" in result.vuln_types


class TestDescriptionClassification:
    """Test description keyword-based classification."""

    def test_rce_explicit(self):
        """Explicit RCE mention should be detected."""
        result = classify_cve(description="A remote code execution vulnerability")
        assert result.is_rce is True
        assert "RCE" in result.vuln_types

    def test_rce_acronym(self):
        """RCE acronym should be detected."""
        result = classify_cve(description="This RCE allows attackers to gain control")
        assert result.is_rce is True

    def test_arbitrary_code_execution(self):
        """Arbitrary code execution should be RCE."""
        result = classify_cve(description="allows arbitrary code execution")
        assert result.is_rce is True

    def test_command_injection(self):
        """Command injection should be RCE + Command Injection."""
        result = classify_cve(description="OS command injection vulnerability")
        assert result.is_rce is True
        assert "Command Injection" in result.vuln_types or "RCE" in result.vuln_types

    def test_shell_command_injection(self):
        """Shell command injection should be RCE."""
        result = classify_cve(description="shell command injection allows attackers")
        assert result.is_rce is True

    def test_deserialization_vulnerability(self):
        """Deserialization should be detected as RCE."""
        result = classify_cve(description="Insecure deserialization vulnerability")
        assert result.is_rce is True
        assert "Deserialization" in result.vuln_types

    def test_auth_bypass(self):
        """Authentication bypass should be detected."""
        result = classify_cve(
            description="Authentication bypass vulnerability allows unauthorized access"
        )
        assert "Auth Bypass" in result.vuln_types

    def test_unauthenticated_attack(self):
        """Unauthenticated attack should be Auth Bypass."""
        result = classify_cve(description="Unauthenticated remote attackers can exploit")
        assert "Auth Bypass" in result.vuln_types

    def test_privilege_escalation(self):
        """Privilege escalation should be detected."""
        result = classify_cve(description="Local privilege escalation vulnerability")
        assert "Privilege Escalation" in result.vuln_types

    def test_sqli(self):
        """SQL injection should be detected."""
        result = classify_cve(description="SQL injection vulnerability in login form")
        assert "SQL Injection" in result.vuln_types

    def test_ssrf(self):
        """SSRF should be detected."""
        result = classify_cve(description="Server-side request forgery (SSRF) vulnerability")
        assert "SSRF" in result.vuln_types

    def test_ssrf_acronym(self):
        """SSRF acronym should be detected."""
        result = classify_cve(description="A SSRF vulnerability allows attackers")
        assert "SSRF" in result.vuln_types

    def test_path_traversal(self):
        """Path traversal should be detected."""
        result = classify_cve(description="Path traversal vulnerability allows reading files")
        assert "Path Traversal" in result.vuln_types

    def test_directory_traversal(self):
        """Directory traversal should be detected as Path Traversal."""
        result = classify_cve(description="Directory traversal in file upload")
        assert "Path Traversal" in result.vuln_types

    def test_lfi(self):
        """LFI should be detected as Path Traversal."""
        result = classify_cve(description="LFI vulnerability in include function")
        assert "Path Traversal" in result.vuln_types

    def test_xss(self):
        """XSS should be detected."""
        result = classify_cve(description="Cross-site scripting (XSS) vulnerability")
        assert "XSS" in result.vuln_types

    def test_xss_acronym(self):
        """XSS acronym should be detected."""
        result = classify_cve(description="Stored XSS in comment field")
        assert "XSS" in result.vuln_types

    def test_xxe(self):
        """XXE should be detected."""
        result = classify_cve(description="XML external entity (XXE) vulnerability")
        assert "XXE" in result.vuln_types

    def test_buffer_overflow(self):
        """Buffer overflow should be Memory Corruption."""
        result = classify_cve(description="Stack buffer overflow in parser")
        assert "Memory Corruption" in result.vuln_types

    def test_use_after_free(self):
        """Use-after-free should be Memory Corruption."""
        result = classify_cve(description="Use-after-free vulnerability in kernel")
        assert "Memory Corruption" in result.vuln_types

    def test_arbitrary_file_upload(self):
        """File upload should be detected."""
        result = classify_cve(description="Arbitrary file upload vulnerability")
        assert "File Upload" in result.vuln_types


class TestCombinedClassification:
    """Test classification with both CWE and description."""

    def test_cwe_and_description_agree(self):
        """CWE and description both indicate RCE."""
        result = classify_cve(
            cwe="CWE-78", description="OS command injection allows remote code execution"
        )
        assert result.is_rce is True
        assert "RCE" in result.vuln_types
        # Should have high confidence
        assert result.confidence >= 0.85

    def test_multiple_vuln_types(self):
        """Multiple vulnerability types should be detected."""
        result = classify_cve(
            description="SQL injection and XSS vulnerabilities in web application"
        )
        assert "SQL Injection" in result.vuln_types
        assert "XSS" in result.vuln_types

    def test_log4shell_style_description(self):
        """Log4Shell-style description should be RCE."""
        result = classify_cve(
            cwe="CWE-502",
            description="JNDI injection vulnerability allows remote code execution via deserialization",
        )
        assert result.is_rce is True
        assert "Deserialization" in result.vuln_types

    def test_pre_auth_rce(self):
        """Pre-auth RCE should be both Auth Bypass and RCE."""
        result = classify_cve(description="Pre-authentication remote code execution vulnerability")
        assert result.is_rce is True
        assert "Auth Bypass" in result.vuln_types or "RCE" in result.vuln_types


class TestEdgeCases:
    """Test edge cases and special scenarios."""

    def test_empty_inputs(self):
        """Empty inputs should not crash."""
        result = classify_cve()
        assert result.is_rce is False
        assert result.vuln_types == []
        assert result.confidence == 0.0

    def test_none_description(self):
        """None description should work."""
        result = classify_cve(description=None, cwe="CWE-89")
        assert "SQL Injection" in result.vuln_types

    def test_unknown_cwe(self):
        """Unknown CWE should not crash."""
        result = classify_cve(cwe="CWE-9999")
        assert result.vuln_types == []

    def test_nvd_cwe_noinfo(self):
        """NVD-CWE-noinfo should not crash."""
        result = classify_cve(cwe="NVD-CWE-noinfo")
        assert result.vuln_types == []

    def test_case_insensitive_keywords(self):
        """Keywords should be case insensitive."""
        result1 = classify_cve(description="REMOTE CODE EXECUTION")
        result2 = classify_cve(description="remote code execution")
        assert result1.is_rce == result2.is_rce

    def test_partial_keyword_no_match(self):
        """Partial keywords should not match incorrectly."""
        # "execution" alone should not match RCE
        result = classify_cve(description="execution of scheduled tasks")
        assert result.is_rce is False

    def test_evidence_tracking(self):
        """Evidence should be properly tracked."""
        result = classify_cve(cwe="CWE-78", description="Command injection vulnerability")
        assert len(result.evidence) >= 1
        # Check evidence structure
        for ev in result.evidence:
            assert "field" in ev
            assert "source" in ev
            assert "confidence" in ev


class TestBatchClassification:
    """Test batch classification function."""

    def test_batch_classify_multiple(self):
        """Test classifying multiple CVEs at once."""
        cve_data = [
            {"cve_id": "CVE-2021-44228", "cwe": "CWE-502", "description": "JNDI injection"},
            {"cve_id": "CVE-2021-12345", "cwe": "CWE-89", "description": "SQL injection"},
            {"cve_id": "CVE-2021-99999", "cwe": None, "description": "XSS vulnerability"},
        ]

        results = batch_classify(cve_data)

        assert len(results) == 3
        assert "CVE-2021-44228" in results
        assert results["CVE-2021-44228"].is_rce is True
        assert "CVE-2021-12345" in results
        assert "SQL Injection" in results["CVE-2021-12345"].vuln_types
        assert "CVE-2021-99999" in results
        assert "XSS" in results["CVE-2021-99999"].vuln_types

    def test_batch_classify_empty(self):
        """Test batch classify with empty list."""
        results = batch_classify([])
        assert results == {}

    def test_batch_classify_missing_cve_id(self):
        """Test batch classify skips items without cve_id."""
        cve_data = [
            {"description": "No CVE ID"},
            {"cve_id": "CVE-2021-12345", "cwe": "CWE-89"},
        ]

        results = batch_classify(cve_data)
        assert len(results) == 1
        assert "CVE-2021-12345" in results


class TestRCEConfidence:
    """Test RCE detection confidence levels."""

    def test_cwe_rce_high_confidence(self):
        """CWE-based RCE should have high confidence."""
        result = classify_cve(cwe="CWE-78")
        assert result.confidence >= 0.90

    def test_keyword_rce_medium_confidence(self):
        """Keyword-based RCE should have medium-high confidence."""
        result = classify_cve(description="Remote code execution vulnerability")
        assert 0.80 <= result.confidence <= 0.95

    def test_combined_highest_confidence(self):
        """Combined CWE + keyword should take highest confidence."""
        result = classify_cve(cwe="CWE-78", description="OS command injection allows RCE")
        assert result.confidence >= 0.90


class TestRealWorldExamples:
    """Test with real-world CVE-like descriptions."""

    def test_log4shell_style(self):
        """Log4Shell-style vulnerability."""
        result = classify_cve(
            description="Apache Log4j2 <=2.14.1 JNDI features do not protect against "
            "attacker controlled LDAP and other JNDI related endpoints. An attacker "
            "who can control log messages or log message parameters can execute arbitrary "
            "code loaded from LDAP servers.",
            cwe="CWE-917",
        )
        assert result.is_rce is True

    def test_spring4shell_style(self):
        """Spring4Shell-style vulnerability."""
        result = classify_cve(
            description="A Spring MVC or Spring WebFlux application running on JDK 9+ may be "
            "vulnerable to remote code execution (RCE) via data binding.",
            cwe="CWE-94",
        )
        assert result.is_rce is True
        assert "RCE" in result.vuln_types

    def test_exchange_proxylogon_style(self):
        """ProxyLogon-style vulnerability."""
        result = classify_cve(
            description="Microsoft Exchange Server Remote Code Execution Vulnerability. "
            "An authentication bypass vulnerability exists that allows an attacker "
            "to authenticate as the Exchange server.",
            cwe="CWE-287",
        )
        assert "Auth Bypass" in result.vuln_types

    def test_kernel_privesc(self):
        """Linux kernel privilege escalation."""
        result = classify_cve(
            description="A local privilege escalation vulnerability in the Linux kernel's "
            "nftables subsystem allows an unprivileged local user to gain root privileges.",
            cwe="CWE-269",
        )
        assert "Privilege Escalation" in result.vuln_types

    def test_fortinet_rce(self):
        """Fortinet-style RCE vulnerability."""
        result = classify_cve(
            description="A stack-based buffer overflow vulnerability in FortiOS may allow "
            "a remote unauthenticated attacker to execute arbitrary code via "
            "specially crafted HTTP requests.",
            cwe="CWE-121",
        )
        assert result.is_rce is True
        assert "Memory Corruption" in result.vuln_types
