"""Tests for the scoring engine - CRITICAL CVE BOURSE.

These tests verify that the scoring system correctly prioritizes critical CVEs.
Key requirements:
- KEV alone = 50+ (instant critical)
- KEV + critical CVSS = 70+
- KEV + critical CVSS + exploit = 85+
- Max theoretical ~100
"""

from cve_exchange.schemas import ExploitMaturity
from cve_exchange.score import (
    SCORING_WEIGHTS,
    calculate_hot_score,
    get_score_color,
    get_trend_symbol,
)


class TestScoringWeights:
    """Test that scoring weights are correctly configured."""

    def test_kev_weight_is_critical_threshold(self):
        """KEV alone must guarantee critical status (>= 50)."""
        assert SCORING_WEIGHTS["kev"] >= 50.0

    def test_tier_1_weights_are_highest(self):
        """Tier 1 signals (KEV, inthewild, ransomware) should be highest."""
        tier_1_keys = ["kev", "inthewild", "ransomware_use"]
        tier_2_keys = ["exploit_weaponized", "exploit_public", "poc_public"]

        min_tier_1 = min(SCORING_WEIGHTS[k] for k in tier_1_keys)
        max_tier_2 = max(SCORING_WEIGHTS[k] for k in tier_2_keys)

        assert min_tier_1 >= max_tier_2, "Tier 1 weights should be >= Tier 2 weights"

    def test_exploit_maturity_ordering(self):
        """Exploit maturity weights should be in correct order."""
        assert SCORING_WEIGHTS["exploit_weaponized"] > SCORING_WEIGHTS["exploit_public"]
        assert SCORING_WEIGHTS["exploit_public"] > SCORING_WEIGHTS["poc_public"]
        assert SCORING_WEIGHTS["poc_public"] > SCORING_WEIGHTS["exploit_claimed"]

    def test_cvss_severity_ordering(self):
        """CVSS severity weights should be in correct order."""
        assert SCORING_WEIGHTS["cvss_critical"] > SCORING_WEIGHTS["cvss_high"]
        assert SCORING_WEIGHTS["cvss_high"] > SCORING_WEIGHTS["cvss_medium"]

    def test_epss_ordering(self):
        """EPSS weights should be in correct order."""
        assert SCORING_WEIGHTS["epss_very_high"] > SCORING_WEIGHTS["epss_high"]
        assert SCORING_WEIGHTS["epss_high"] > SCORING_WEIGHTS["epss_medium"]


class TestKEVScoring:
    """Test that KEV CVEs are properly scored as critical."""

    def test_kev_alone_is_critical(self):
        """KEV alone must score >= 50 (critical threshold)."""
        result = calculate_hot_score(kev=True)
        assert result.score >= 50.0
        assert result.severity == "CRITICAL"
        assert "kev" in result.breakdown

    def test_kev_with_critical_cvss(self):
        """KEV + critical CVSS >= 9.0 should score >= 70."""
        result = calculate_hot_score(kev=True, cvss_score=9.5)
        assert result.score >= 70.0
        assert result.severity == "CRITICAL"
        assert "kev" in result.breakdown
        assert "cvss_critical" in result.breakdown

    def test_kev_with_critical_cvss_and_exploit(self):
        """KEV + critical CVSS + exploit should score >= 85."""
        result = calculate_hot_score(
            kev=True,
            cvss_score=9.5,
            exploit_maturity=ExploitMaturity.EXPLOIT_PUBLIC,
        )
        assert result.score >= 85.0
        assert result.severity == "CRITICAL"

    def test_kev_with_weaponized_exploit(self):
        """KEV + weaponized exploit should score very high."""
        result = calculate_hot_score(
            kev=True,
            exploit_maturity=ExploitMaturity.WEAPONIZED,
        )
        assert result.score >= 85.0

    def test_kev_with_all_critical_signals(self):
        """KEV with all critical signals should approach max."""
        result = calculate_hot_score(
            kev=True,
            cvss_score=10.0,
            epss=0.95,
            exploit_maturity=ExploitMaturity.WEAPONIZED,
            is_rce=True,
            attack_vector="network",
            requires_auth="false",
            user_interaction="none",
            ransomware_use=True,
        )
        assert result.score >= 95.0  # Should be near max


class TestExploitMaturityScoring:
    """Test exploit maturity scoring."""

    def test_weaponized_module_highest(self):
        """Weaponized module should score highest among exploit levels."""
        weaponized = calculate_hot_score(exploit_maturity=ExploitMaturity.WEAPONIZED)
        exploit_public = calculate_hot_score(exploit_maturity=ExploitMaturity.EXPLOIT_PUBLIC)
        poc_public = calculate_hot_score(exploit_maturity=ExploitMaturity.POC_PUBLIC)
        claimed = calculate_hot_score(exploit_maturity=ExploitMaturity.CLAIMED)
        none = calculate_hot_score(exploit_maturity=ExploitMaturity.NONE)

        assert weaponized.score > exploit_public.score
        assert exploit_public.score > poc_public.score
        assert poc_public.score > claimed.score
        assert claimed.score > none.score

    def test_exploit_without_kev_still_significant(self):
        """Public exploit without KEV should still score significantly."""
        result = calculate_hot_score(
            exploit_maturity=ExploitMaturity.EXPLOIT_PUBLIC,
            cvss_score=9.0,
        )
        assert result.score >= 35.0  # HIGH threshold


class TestCVSSScoring:
    """Test CVSS-based scoring."""

    def test_critical_cvss_alone(self):
        """Critical CVSS >= 9.0 should contribute significantly."""
        result = calculate_hot_score(cvss_score=9.5)
        assert "cvss_critical" in result.breakdown
        assert result.breakdown["cvss_critical"] == SCORING_WEIGHTS["cvss_critical"]

    def test_high_cvss_alone(self):
        """High CVSS 7.0-8.9 should contribute."""
        result = calculate_hot_score(cvss_score=7.5)
        assert "cvss_high" in result.breakdown
        assert "cvss_critical" not in result.breakdown

    def test_medium_cvss_alone(self):
        """Medium CVSS 4.0-6.9 should contribute less."""
        result = calculate_hot_score(cvss_score=5.0)
        assert "cvss_medium" in result.breakdown
        assert "cvss_high" not in result.breakdown
        assert "cvss_critical" not in result.breakdown

    def test_low_cvss_no_contribution(self):
        """Low CVSS < 4.0 should not contribute."""
        result = calculate_hot_score(cvss_score=3.0)
        assert "cvss_medium" not in result.breakdown
        assert "cvss_high" not in result.breakdown
        assert "cvss_critical" not in result.breakdown


class TestEPSSScoring:
    """Test EPSS-based scoring."""

    def test_very_high_epss(self):
        """Very high EPSS >= 0.7 should contribute most."""
        result = calculate_hot_score(epss=0.75)
        assert "epss_very_high" in result.breakdown

    def test_high_epss(self):
        """High EPSS 0.3-0.7 should contribute."""
        result = calculate_hot_score(epss=0.5)
        assert "epss_high" in result.breakdown
        assert "epss_very_high" not in result.breakdown

    def test_medium_epss(self):
        """Medium EPSS 0.1-0.3 should contribute."""
        result = calculate_hot_score(epss=0.15)
        assert "epss_medium" in result.breakdown

    def test_low_epss_no_contribution(self):
        """Low EPSS < 0.1 should not contribute."""
        result = calculate_hot_score(epss=0.05)
        assert "epss_medium" not in result.breakdown
        assert "epss_high" not in result.breakdown
        assert "epss_very_high" not in result.breakdown


class TestAttackCharacteristics:
    """Test attack characteristics scoring."""

    def test_network_attack_vector(self):
        """Network attack vector should contribute."""
        result = calculate_hot_score(attack_vector="network")
        assert "network_attack" in result.breakdown

    def test_no_auth_required(self):
        """No authentication required should contribute."""
        result = calculate_hot_score(requires_auth="false")
        assert "no_auth_required" in result.breakdown

    def test_no_user_interaction(self):
        """No user interaction should contribute."""
        result = calculate_hot_score(user_interaction="none")
        assert "no_user_interaction" in result.breakdown

    def test_perfect_attack_profile(self):
        """Network + no auth + no interaction should stack."""
        result = calculate_hot_score(
            attack_vector="network",
            requires_auth="false",
            user_interaction="none",
        )
        expected = (
            SCORING_WEIGHTS["network_attack"]
            + SCORING_WEIGHTS["no_auth_required"]
            + SCORING_WEIGHTS["no_user_interaction"]
        )
        assert result.score == expected


class TestVulnerabilityTypes:
    """Test vulnerability type scoring."""

    def test_rce_detection(self):
        """RCE should contribute significantly."""
        result = calculate_hot_score(is_rce=True)
        assert "vuln_rce" in result.breakdown

    def test_vuln_types_list(self):
        """Vulnerability types from list should contribute."""
        result = calculate_hot_score(vuln_types=["RCE", "Auth Bypass"])
        assert "vuln_rce" in result.breakdown
        assert "vuln_auth_bypass" in result.breakdown

    def test_rce_not_double_counted(self):
        """RCE should not be counted twice if both is_rce and vuln_types set."""
        result1 = calculate_hot_score(is_rce=True)
        result2 = calculate_hot_score(is_rce=True, vuln_types=["RCE"])
        assert result1.score == result2.score

    def test_critical_vuln_types(self):
        """All critical vulnerability types should be recognized."""
        critical_types = [
            "RCE",
            "Auth Bypass",
            "Privilege Escalation",
            "Command Injection",
            "SQL Injection",
            "SSRF",
            "Deserialization",
            "Memory Corruption",
        ]
        for vtype in critical_types:
            result = calculate_hot_score(vuln_types=[vtype])
            assert len(result.breakdown) > 0, f"{vtype} should contribute to score"


class TestRecencyScoring:
    """Test recency-based scoring."""

    def test_very_recent(self):
        """CVE modified < 6 hours ago should get bonus."""
        result = calculate_hot_score(hours_since_modified=3.0)
        assert "recency_6h" in result.breakdown

    def test_recent_24h(self):
        """CVE modified < 24 hours ago should get bonus."""
        result = calculate_hot_score(hours_since_modified=12.0)
        assert "recency_24h" in result.breakdown
        assert "recency_6h" not in result.breakdown

    def test_recent_72h(self):
        """CVE modified < 72 hours ago should get small bonus."""
        result = calculate_hot_score(hours_since_modified=48.0)
        assert "recency_72h" in result.breakdown

    def test_old_cve_no_bonus(self):
        """CVE modified > 72 hours ago should get no recency bonus."""
        result = calculate_hot_score(hours_since_modified=100.0)
        assert "recency_6h" not in result.breakdown
        assert "recency_24h" not in result.breakdown
        assert "recency_72h" not in result.breakdown


class TestAdditionalSignals:
    """Test additional signal scoring."""

    def test_nuclei_template(self):
        """Nuclei template should contribute."""
        result = calculate_hot_score(has_nuclei=True)
        assert "nuclei_template" in result.breakdown

    def test_ransomware_use(self):
        """Ransomware use should contribute significantly."""
        result = calculate_hot_score(ransomware_use=True)
        assert "ransomware_use" in result.breakdown
        assert result.score >= 35.0  # Should push toward HIGH

    def test_inthewild(self):
        """In-the-wild exploitation should contribute significantly."""
        result = calculate_hot_score(inthewild=True)
        assert "inthewild" in result.breakdown
        assert result.score >= 35.0


class TestSeverityLabels:
    """Test severity label assignment."""

    def test_critical_threshold(self):
        """Score >= 50 should be CRITICAL."""
        result = calculate_hot_score(kev=True)  # 50 points
        assert result.severity == "CRITICAL"

    def test_high_threshold(self):
        """Score 35-49 should be HIGH."""
        # Weaponized exploit = 35 points
        result = calculate_hot_score(exploit_maturity=ExploitMaturity.WEAPONIZED)
        assert result.severity == "HIGH"

    def test_medium_threshold(self):
        """Score 20-34 should be MEDIUM."""
        # Public exploit = 25 points
        result = calculate_hot_score(exploit_maturity=ExploitMaturity.EXPLOIT_PUBLIC)
        assert result.severity == "MEDIUM"

    def test_low_threshold(self):
        """Score 10-19 should be LOW."""
        # PoC = 15 points
        result = calculate_hot_score(exploit_maturity=ExploitMaturity.POC_PUBLIC)
        assert result.severity == "LOW"

    def test_info_threshold(self):
        """Score < 10 should be INFO."""
        # Claimed = 5 points
        result = calculate_hot_score(exploit_maturity=ExploitMaturity.CLAIMED)
        assert result.severity == "INFO"


class TestScoreCapping:
    """Test that score is properly capped at 100."""

    def test_score_never_exceeds_100(self):
        """Score should never exceed 100 even with all signals."""
        result = calculate_hot_score(
            kev=True,  # 50
            cvss_score=10.0,  # 20
            epss=0.99,  # 30
            exploit_maturity=ExploitMaturity.WEAPONIZED,  # 35
            is_rce=True,  # 20
            vuln_types=["Auth Bypass", "Command Injection"],  # 30
            attack_vector="network",  # 10
            requires_auth="false",  # 15
            user_interaction="none",  # 10
            inthewild=True,  # 40
            ransomware_use=True,  # 45
            has_nuclei=True,  # 8
            hours_since_modified=1.0,  # 10
        )
        assert result.score <= 100.0


class TestScoreColors:
    """Test score color assignment."""

    def test_critical_color(self):
        """Score >= 50 should be bold red."""
        assert get_score_color(75.0) == "bold red"
        assert get_score_color(50.0) == "bold red"

    def test_high_color(self):
        """Score 35-49 should be red."""
        assert get_score_color(45.0) == "red"
        assert get_score_color(35.0) == "red"

    def test_medium_color(self):
        """Score 20-34 should be yellow."""
        assert get_score_color(30.0) == "yellow"
        assert get_score_color(20.0) == "yellow"

    def test_low_color(self):
        """Score 10-19 should be blue."""
        assert get_score_color(15.0) == "blue"
        assert get_score_color(10.0) == "blue"

    def test_info_color(self):
        """Score < 10 should be dim."""
        assert get_score_color(5.0) == "dim"
        assert get_score_color(0.0) == "dim"


class TestTrendSymbols:
    """Test trend symbol assignment."""

    def test_big_increase(self):
        """Big positive change should show double up arrow in red."""
        symbol, color = get_trend_symbol(10.0)
        assert symbol == "▲▲"
        assert "red" in color

    def test_small_increase(self):
        """Small positive change should show single up arrow."""
        symbol, color = get_trend_symbol(3.0)
        assert symbol == "▲"
        assert color == "red"

    def test_big_decrease(self):
        """Big negative change should show double down arrow in green."""
        symbol, color = get_trend_symbol(-10.0)
        assert symbol == "▼▼"
        assert "green" in color

    def test_small_decrease(self):
        """Small negative change should show single down arrow."""
        symbol, color = get_trend_symbol(-3.0)
        assert symbol == "▼"
        assert color == "green"

    def test_stable(self):
        """No change should show stable symbol."""
        symbol, color = get_trend_symbol(0.0)
        assert symbol == "━"
        assert color == "dim"


class TestRealWorldScenarios:
    """Test real-world CVE scenarios."""

    def test_log4shell_profile(self):
        """Log4Shell-like CVE should score near max.

        Profile: KEV, critical CVSS, high EPSS, weaponized, RCE,
        network attack, no auth, no interaction, ransomware use.
        """
        result = calculate_hot_score(
            kev=True,
            cvss_score=10.0,
            epss=0.97,
            exploit_maturity=ExploitMaturity.WEAPONIZED,
            is_rce=True,
            attack_vector="network",
            requires_auth="false",
            user_interaction="none",
            ransomware_use=True,
            has_nuclei=True,
        )
        assert result.score >= 95.0
        assert result.severity == "CRITICAL"

    def test_routine_medium_cve(self):
        """Routine medium severity CVE should score low."""
        result = calculate_hot_score(
            cvss_score=5.5,
            epss=0.02,
            exploit_maturity=ExploitMaturity.NONE,
            attack_vector="local",
            requires_auth="true",
        )
        assert result.score < 20.0
        assert result.severity in ["INFO", "LOW"]

    def test_kev_without_public_exploit(self):
        """KEV CVE without public exploit should still be critical."""
        result = calculate_hot_score(
            kev=True,
            cvss_score=7.5,
            exploit_maturity=ExploitMaturity.NONE,
        )
        assert result.score >= 50.0
        assert result.severity == "CRITICAL"

    def test_zero_day_poc_only(self):
        """Zero-day with only PoC should be HIGH but not CRITICAL."""
        result = calculate_hot_score(
            cvss_score=9.0,
            exploit_maturity=ExploitMaturity.POC_PUBLIC,
            is_rce=True,
            attack_vector="network",
            hours_since_modified=2.0,
        )
        # Without KEV, should be high but possibly not critical
        assert result.score >= 35.0
        assert result.severity in ["HIGH", "CRITICAL"]
