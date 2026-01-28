"""Centralized constants for CVE Exchange.

This module provides shared constants used across the codebase.
Import from here to avoid duplication.
"""

from __future__ import annotations

import re

# CVE ID pattern - matches CVE-YYYY-NNNNN format (case insensitive)
CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)

# Known bug bounty vendors for bounty relevance scoring
# Comprehensive list of major vendors with public bounty programs
BOUNTY_VENDORS: frozenset[str] = frozenset({
    # Big Tech
    "microsoft",
    "google",
    "apple",
    "meta",
    "facebook",
    "amazon",
    "adobe",
    # Enterprise
    "cisco",
    "oracle",
    "intel",
    "samsung",
    "vmware",
    "salesforce",
    "ibm",
    "dell",
    "hp",
    # SaaS / Cloud
    "paypal",
    "uber",
    "airbnb",
    "spotify",
    "dropbox",
    "github",
    "gitlab",
    "atlassian",
    "cloudflare",
    "slack",
    "zoom",
    "shopify",
    # Social
    "twitter",
    "linkedin",
    # Security Vendors
    "fortinet",
    "paloalto",
    # Hardware
    "nvidia",
    "amd",
    # Other
    "mozilla",
})
