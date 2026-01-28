"""Utility functions for selector widgets."""

from __future__ import annotations

from datetime import UTC, datetime

from ....schemas import CVEStock, ExploitMaturity
from ..panels import BOUNTY_VENDORS


def calculate_opportunity_score(cve: CVEStock) -> tuple[float, str, str]:
    """Calculate opportunity score for a CVE.

    This function scores CVEs based on time-sensitive factors that indicate
    a high-value hunting opportunity.

    Args:
        cve: The CVE to score

    Returns:
        tuple of (score, opportunity_type, reason)
        - score: 0-100 opportunity score
        - opportunity_type: Category of opportunity
        - reason: Human-readable explanation
    """
    score = 0.0
    opp_type = "standard"
    reasons: list[str] = []

    now = datetime.now(UTC)

    # Calculate hours since modification (with fallback)
    if cve.last_modified_at:
        mod_time = cve.last_modified_at
        # Ensure timezone-aware comparison
        if mod_time.tzinfo is None:
            mod_time = mod_time.replace(tzinfo=UTC)
        hours_since_modified = (now - mod_time).total_seconds() / 3600
    else:
        hours_since_modified = 999  # Treat as old if no timestamp

    # 1. GOLDEN WINDOW (30 points max)
    # Exploit available + patch recent = targets not yet patched
    if (
        cve.exploit_maturity
        in (
            ExploitMaturity.POC_PUBLIC,
            ExploitMaturity.EXPLOIT_PUBLIC,
            ExploitMaturity.WEAPONIZED,
        )
        and hours_since_modified < 168
    ):  # 7 days
        window_score = max(0, 30 - (hours_since_modified / 168 * 30))
        score += window_score
        opp_type = "golden_window"
        days_left = max(1, int((168 - hours_since_modified) / 24))
        reasons.append(f"Golden window: {days_left}d left")

    # 2. PRE-AUTH NETWORK RCE (25 points)
    if cve.is_rce and cve.requires_auth == "false":
        score += 25
        if opp_type == "standard":
            opp_type = "preauth_rce"
        reasons.append("Pre-auth RCE")

    # 3. KEV FRESH (20 points max)
    if cve.kev and hours_since_modified < 168:  # 7 days
        kev_score = max(0, 20 - (hours_since_modified / 168 * 20))
        score += kev_score
        if opp_type == "standard":
            opp_type = "kev_fresh"
        reasons.append("Fresh KEV addition")

    # 4. EXPLOIT JUST DROPPED (20 points)
    if cve.exploit_maturity in (ExploitMaturity.POC_PUBLIC, ExploitMaturity.EXPLOIT_PUBLIC):
        if hours_since_modified < 48:  # 2 days
            score += 20
            if opp_type == "standard":
                opp_type = "race"
            reasons.append(f"Exploit dropped {int(hours_since_modified)}h ago")

    # 5. HIGH EPSS (15 points max)
    if cve.epss and cve.epss > 0.3:
        epss_score = min(15, cve.epss * 30)
        score += epss_score
        if cve.epss > 0.7:
            reasons.append(f"Very high EPSS ({cve.epss:.0%})")

    # 6. BOUNTY VENDOR BONUS (10 points)
    vendor = (cve.vendors[0] if cve.vendors else "").lower()
    if any(bv in vendor for bv in BOUNTY_VENDORS):
        score += 10
        reasons.append("Bounty vendor")

    # 7. HIGH CVSS BASE SCORE (15 points max)
    cvss = cve.cvss_v4_score or cve.cvss_v3_score or 0
    if cvss >= 9.0:
        score += 15
        reasons.append(f"Critical CVSS {cvss:.1f}")
    elif cvss >= 7.5:
        score += 10
        reasons.append(f"High CVSS {cvss:.1f}")
    elif cvss >= 6.0:
        score += 5

    # 8. HOT SCORE BONUS (10 points max)
    if cve.hot_score >= 70:
        score += 10
        reasons.append(f"Hot score {cve.hot_score:.0f}")
    elif cve.hot_score >= 50:
        score += 5

    reason = " + ".join(reasons) if reasons else "Standard priority"
    return (min(100, score), opp_type, reason)


