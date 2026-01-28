"""Scoring engine for CVE Exchange - calculates the "price" (hot score).

CRITICAL CVE BOURSE - Only truly critical vulnerabilities should score high.
The scoring is designed so that:
- KEV alone = 50+ (government confirmed exploitation)
- KEV + critical CVSS = 70+
- KEV + critical CVSS + exploit = 85+
- Theoretical max ~100
"""

from __future__ import annotations

from dataclasses import dataclass

from .schemas import ExploitMaturity

# =============================================================================
# SCORING WEIGHTS - CRITICAL CVE BOURSE
# =============================================================================
# These weights are calibrated so that:
# - KEV alone guarantees "CRITICAL" status (>= 50)
# - Multiple critical signals can reach 100
# - No normalization needed - scores are direct
#
# Philosophy: This is a STOCK EXCHANGE for CRITICAL CVEs only.
# If it's not dangerous, it shouldn't score high.
# =============================================================================

SCORING_WEIGHTS = {
    # === TIER 1: Government/Industry Confirmation (instant critical) ===
    "kev": 50.0,  # CISA KEV = guaranteed critical
    "inthewild": 40.0,  # Confirmed in-the-wild exploitation
    "ransomware_use": 45.0,  # Used by ransomware = extremely critical
    # === TIER 2: Exploit Availability (market signals) ===
    "exploit_weaponized": 35.0,  # Metasploit/exploit kit = weaponized
    "exploit_public": 25.0,  # Public working exploit
    "poc_public": 15.0,  # Proof of concept available
    "exploit_claimed": 5.0,  # Claimed but not verified
    # === TIER 3: EPSS (probability of exploitation) ===
    "epss_very_high": 30.0,  # >= 0.7 (70% probability)
    "epss_high": 20.0,  # 0.3 - 0.7
    "epss_medium": 10.0,  # 0.1 - 0.3
    # === TIER 4: Severity (CVSS) ===
    "cvss_critical": 20.0,  # >= 9.0
    "cvss_high": 12.0,  # >= 7.0
    "cvss_medium": 5.0,  # >= 4.0
    # === TIER 5: Attack Characteristics ===
    "network_attack": 10.0,  # Network vector (remotely exploitable)
    "no_auth_required": 15.0,  # No authentication needed
    "no_user_interaction": 10.0,  # No user interaction needed
    # === TIER 6: Vulnerability Types (critical types) ===
    "vuln_rce": 20.0,  # Remote Code Execution
    "vuln_auth_bypass": 15.0,  # Authentication Bypass
    "vuln_privesc": 12.0,  # Privilege Escalation
    "vuln_command_injection": 15.0,  # Command Injection
    "vuln_sqli": 12.0,  # SQL Injection
    "vuln_ssrf": 10.0,  # Server-Side Request Forgery
    "vuln_deserialization": 15.0,  # Insecure Deserialization
    "vuln_memory_corruption": 12.0,  # Memory Corruption
    # === TIER 7: Recency Bonus ===
    "recency_6h": 10.0,  # Very recent
    "recency_24h": 7.0,  # Last day
    "recency_72h": 3.0,  # Last 3 days
    # === TIER 8: Additional Signals ===
    "nuclei_template": 8.0,  # Has Nuclei detection template
}


@dataclass
class ScoreResult:
    """Result of scoring calculation."""

    score: float
    breakdown: dict[str, float]
    severity: str


def calculate_hot_score(
    cvss_score: float | None = None,
    epss: float | None = None,
    kev: bool = False,
    exploit_maturity: ExploitMaturity = ExploitMaturity.NONE,
    is_rce: bool = False,
    vuln_types: list[str] | None = None,
    requires_auth: str = "unknown",
    attack_vector: str = "unknown",
    user_interaction: str = "unknown",
    inthewild: bool = False,
    ransomware_use: bool = False,
    has_nuclei: bool = False,
    hours_since_modified: float | None = None,
) -> ScoreResult:
    """
    Calculate the hot score (price) for a CVE.

    Returns a score from 0-100 with breakdown of factors.
    """
    breakdown: dict[str, float] = {}
    total = 0.0

    # === Input validation and normalization ===
    # Clamp CVSS to valid range (0-10)
    if cvss_score is not None:
        cvss_score = max(0.0, min(10.0, cvss_score))

    # Clamp EPSS to valid range (0-1)
    if epss is not None:
        epss = max(0.0, min(1.0, epss))

    # Reject negative hours (invalid state)
    if hours_since_modified is not None and hours_since_modified < 0:
        hours_since_modified = None

    # Normalize string inputs to lowercase for case-insensitive matching
    requires_auth = requires_auth.lower() if requires_auth else "unknown"
    attack_vector = attack_vector.lower() if attack_vector else "unknown"
    user_interaction = user_interaction.lower() if user_interaction else "unknown"

    # KEV - government confirmed exploitation
    if kev:
        breakdown["kev"] = SCORING_WEIGHTS["kev"]
        total += SCORING_WEIGHTS["kev"]

    # EPSS scoring
    if epss is not None:
        if epss >= 0.7:
            breakdown["epss_very_high"] = SCORING_WEIGHTS["epss_very_high"]
            total += SCORING_WEIGHTS["epss_very_high"]
        elif epss >= 0.3:
            breakdown["epss_high"] = SCORING_WEIGHTS["epss_high"]
            total += SCORING_WEIGHTS["epss_high"]
        elif epss >= 0.1:
            breakdown["epss_medium"] = SCORING_WEIGHTS["epss_medium"]
            total += SCORING_WEIGHTS["epss_medium"]

    # Exploit maturity
    if exploit_maturity == ExploitMaturity.WEAPONIZED:
        breakdown["exploit_weaponized"] = SCORING_WEIGHTS["exploit_weaponized"]
        total += SCORING_WEIGHTS["exploit_weaponized"]
    elif exploit_maturity == ExploitMaturity.EXPLOIT_PUBLIC:
        breakdown["exploit_public"] = SCORING_WEIGHTS["exploit_public"]
        total += SCORING_WEIGHTS["exploit_public"]
    elif exploit_maturity == ExploitMaturity.POC_PUBLIC:
        breakdown["poc_public"] = SCORING_WEIGHTS["poc_public"]
        total += SCORING_WEIGHTS["poc_public"]
    elif exploit_maturity == ExploitMaturity.CLAIMED:
        breakdown["exploit_claimed"] = SCORING_WEIGHTS["exploit_claimed"]
        total += SCORING_WEIGHTS["exploit_claimed"]

    # CVSS severity
    if cvss_score is not None:
        if cvss_score >= 9.0:
            breakdown["cvss_critical"] = SCORING_WEIGHTS["cvss_critical"]
            total += SCORING_WEIGHTS["cvss_critical"]
        elif cvss_score >= 7.0:
            breakdown["cvss_high"] = SCORING_WEIGHTS["cvss_high"]
            total += SCORING_WEIGHTS["cvss_high"]
        elif cvss_score >= 4.0:
            breakdown["cvss_medium"] = SCORING_WEIGHTS["cvss_medium"]
            total += SCORING_WEIGHTS["cvss_medium"]

    # Attack vector
    if attack_vector == "network":
        breakdown["network_attack"] = SCORING_WEIGHTS["network_attack"]
        total += SCORING_WEIGHTS["network_attack"]

    # Authentication
    if requires_auth == "false":
        breakdown["no_auth_required"] = SCORING_WEIGHTS["no_auth_required"]
        total += SCORING_WEIGHTS["no_auth_required"]

    # User interaction
    if user_interaction == "none":
        breakdown["no_user_interaction"] = SCORING_WEIGHTS["no_user_interaction"]
        total += SCORING_WEIGHTS["no_user_interaction"]

    # Vulnerability types
    vuln_types = vuln_types or []
    vuln_type_weights = {
        "RCE": "vuln_rce",
        "Auth Bypass": "vuln_auth_bypass",
        "Privilege Escalation": "vuln_privesc",
        "SQL Injection": "vuln_sqli",
        "Command Injection": "vuln_command_injection",
        "SSRF": "vuln_ssrf",
        "Deserialization": "vuln_deserialization",
        "Memory Corruption": "vuln_memory_corruption",
    }

    for vtype in vuln_types:
        if vtype in vuln_type_weights:
            key = vuln_type_weights[vtype]
            if key in SCORING_WEIGHTS and key not in breakdown:
                breakdown[key] = SCORING_WEIGHTS[key]
                total += SCORING_WEIGHTS[key]

    # RCE bonus (explicit)
    if is_rce and "vuln_rce" not in breakdown:
        breakdown["vuln_rce"] = SCORING_WEIGHTS["vuln_rce"]
        total += SCORING_WEIGHTS["vuln_rce"]

    # Recency
    if hours_since_modified is not None:
        if hours_since_modified <= 6:
            breakdown["recency_6h"] = SCORING_WEIGHTS["recency_6h"]
            total += SCORING_WEIGHTS["recency_6h"]
        elif hours_since_modified <= 24:
            breakdown["recency_24h"] = SCORING_WEIGHTS["recency_24h"]
            total += SCORING_WEIGHTS["recency_24h"]
        elif hours_since_modified <= 72:
            breakdown["recency_72h"] = SCORING_WEIGHTS["recency_72h"]
            total += SCORING_WEIGHTS["recency_72h"]

    # Additional signals
    if has_nuclei:
        breakdown["nuclei_template"] = SCORING_WEIGHTS["nuclei_template"]
        total += SCORING_WEIGHTS["nuclei_template"]

    if ransomware_use:
        breakdown["ransomware_use"] = SCORING_WEIGHTS["ransomware_use"]
        total += SCORING_WEIGHTS["ransomware_use"]

    if inthewild:
        breakdown["inthewild"] = SCORING_WEIGHTS["inthewild"]
        total += SCORING_WEIGHTS["inthewild"]

    # Cap at 100 - NO normalization needed with new weights
    # KEV alone = 50, KEV + critical CVSS + exploit can reach 100
    final_score = min(100.0, total)

    # Determine severity label based on new thresholds
    # Critical = 50+ (KEV alone qualifies)
    # High = 35-49
    # Medium = 20-34
    # Low = 10-19
    # Info = <10
    if final_score >= 50:
        severity = "CRITICAL"
    elif final_score >= 35:
        severity = "HIGH"
    elif final_score >= 20:
        severity = "MEDIUM"
    elif final_score >= 10:
        severity = "LOW"
    else:
        severity = "INFO"

    return ScoreResult(
        score=round(final_score, 1),
        breakdown=breakdown,
        severity=severity,
    )


def get_score_color(score: float) -> str:
    """Get Rich color for a score - matches new severity thresholds."""
    if score >= 50:
        return "bold red"  # CRITICAL
    elif score >= 35:
        return "red"  # HIGH
    elif score >= 20:
        return "yellow"  # MEDIUM
    elif score >= 10:
        return "blue"  # LOW
    else:
        return "dim"  # INFO


def get_trend_symbol(change: float) -> tuple[str, str]:
    """Get trend symbol and color for score change."""
    if change > 5:
        return "▲▲", "bold red"  # Big increase (worse)
    elif change > 0:
        return "▲", "red"
    elif change < -5:
        return "▼▼", "bold green"  # Big decrease (better)
    elif change < 0:
        return "▼", "green"
    else:
        return "━", "dim"
