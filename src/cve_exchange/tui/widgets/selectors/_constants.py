"""Constants for selector widgets."""

from __future__ import annotations


class HuntingMode:
    """Hunting mode constants for the left sidebar command center."""

    SNIPER = "sniper"  # Focus high-value single targets (RCE, Auth Bypass)
    SPRINTER = "sprinter"  # Quick wins, volume (Low complexity)
    RESEARCHER = "researcher"  # Deep dive on specific tech/vendor
    SCOUT = "scout"  # Broad reconnaissance, pattern hunting


HUNTING_MODE_CONFIG: dict[str, dict] = {
    HuntingMode.SNIPER: {
        "emoji": "🎯",
        "label": "SNIPER",
        "description": "Critical CVSS 9+, 72h window",
        "color": "red",
        "filters": {"critical_only": True, "time_window": "72h"},
    },
    HuntingMode.SPRINTER: {
        "emoji": "⚡",
        "label": "SPRINTER",
        "description": "Exploits/PoC ready, 48h window",
        "color": "orange",
        "filters": {"has_poc": True, "time_window": "48h"},
    },
    HuntingMode.RESEARCHER: {
        "emoji": "🔬",
        "label": "RESEARCHER",
        "description": "All CVEs, 7d window",
        "color": "blue",
        "filters": {"time_window": "168h"},
    },
    HuntingMode.SCOUT: {
        "emoji": "🌐",
        "label": "SCOUT",
        "description": "Full recon, 30d, 1000 CVEs",
        "color": "cyan",
        "filters": {"time_window": "720h", "limit": 1000},
    },
}


BOUNTY_PROGRAMS: dict[str, dict] = {
    # Tier 1 - Big Tech ($10K-$100K+)
    "microsoft": {"range": "$500-$100K", "response": "fast", "tier": 1},
    "google": {"range": "$500-$31K", "response": "fast", "tier": 1},
    "apple": {"range": "$5K-$1M", "response": "medium", "tier": 1},
    "meta": {"range": "$500-$50K", "response": "fast", "tier": 1},
    "facebook": {"range": "$500-$50K", "response": "fast", "tier": 1},
    "amazon": {"range": "$100-$25K", "response": "medium", "tier": 1},
    "aws": {"range": "$100-$25K", "response": "medium", "tier": 1},
    # Tier 2 - Enterprise ($5K-$50K)
    "cisco": {"range": "$100-$25K", "response": "slow", "tier": 2},
    "oracle": {"range": "$1K-$30K", "response": "slow", "tier": 2},
    "vmware": {"range": "$500-$20K", "response": "medium", "tier": 2},
    "salesforce": {"range": "$250-$15K", "response": "medium", "tier": 2},
    "adobe": {"range": "$500-$10K", "response": "medium", "tier": 2},
    "intel": {"range": "$500-$100K", "response": "medium", "tier": 2},
    "ibm": {"range": "$500-$15K", "response": "slow", "tier": 2},
    "sap": {"range": "$500-$50K", "response": "slow", "tier": 2},
    "dell": {"range": "$100-$10K", "response": "slow", "tier": 2},
    "hp": {"range": "$100-$10K", "response": "slow", "tier": 2},
    "hewlett packard": {"range": "$100-$10K", "response": "slow", "tier": 2},
    "lenovo": {"range": "$100-$5K", "response": "slow", "tier": 2},
    "juniper": {"range": "$500-$15K", "response": "medium", "tier": 2},
    "palo alto": {"range": "$500-$15K", "response": "medium", "tier": 2},
    "fortinet": {"range": "$250-$10K", "response": "medium", "tier": 2},
    # Tier 3 - Standard ($1K-$10K)
    "atlassian": {"range": "$250-$10K", "response": "fast", "tier": 3},
    "github": {"range": "$617-$30K", "response": "fast", "tier": 3},
    "gitlab": {"range": "$1K-$20K", "response": "fast", "tier": 3},
    "dropbox": {"range": "$216-$32K", "response": "medium", "tier": 3},
    "shopify": {"range": "$500-$50K", "response": "fast", "tier": 3},
    "paypal": {"range": "$100-$30K", "response": "medium", "tier": 3},
    "uber": {"range": "$500-$15K", "response": "medium", "tier": 3},
    "airbnb": {"range": "$500-$15K", "response": "medium", "tier": 3},
    "slack": {"range": "$100-$1.5K", "response": "fast", "tier": 3},
    "zoom": {"range": "$250-$50K", "response": "medium", "tier": 3},
    "cloudflare": {"range": "$200-$3K", "response": "fast", "tier": 3},
    "twitter": {"range": "$140-$15K", "response": "medium", "tier": 3},
    "x": {"range": "$140-$15K", "response": "medium", "tier": 3},
    "snap": {"range": "$250-$15K", "response": "medium", "tier": 3},
    "snapchat": {"range": "$250-$15K", "response": "medium", "tier": 3},
    "linkedin": {"range": "$200-$15K", "response": "medium", "tier": 3},
    "netflix": {"range": "$500-$20K", "response": "medium", "tier": 3},
    "spotify": {"range": "$200-$5K", "response": "fast", "tier": 3},
    "twitch": {"range": "$100-$5K", "response": "fast", "tier": 3},
    "pinterest": {"range": "$100-$5K", "response": "medium", "tier": 3},
    "yelp": {"range": "$100-$15K", "response": "medium", "tier": 3},
    "mozilla": {"range": "$500-$10K", "response": "fast", "tier": 3},
    "wordpress": {"range": "$150-$25K", "response": "medium", "tier": 3},
    "automattic": {"range": "$150-$25K", "response": "medium", "tier": 3},
    # Tier 3 - Fintech/Crypto
    "coinbase": {"range": "$200-$50K", "response": "fast", "tier": 3},
    "crypto.com": {"range": "$100-$50K", "response": "medium", "tier": 3},
    "binance": {"range": "$100-$100K", "response": "medium", "tier": 3},
    "kraken": {"range": "$100-$100K", "response": "medium", "tier": 3},
    "square": {"range": "$250-$15K", "response": "medium", "tier": 3},
    "stripe": {"range": "$500-$10K", "response": "fast", "tier": 3},
    "plaid": {"range": "$100-$25K", "response": "medium", "tier": 3},
    "robinhood": {"range": "$100-$10K", "response": "medium", "tier": 3},
}

