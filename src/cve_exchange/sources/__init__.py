"""CVE Exchange data source adapters.

This module provides adapters for various CVE and exploit intelligence sources:

Primary CVE Sources:
- NVD (National Vulnerability Database) - Base CVE data
- CISA KEV (Known Exploited Vulnerabilities) - Actively exploited CVEs
- GitHub Advisories - Security advisories with CVE mappings

Scoring & Prediction:
- EPSS (Exploit Prediction Scoring System) - Exploitation probability scores

Exploit Intelligence:
- Exploit-DB - Public exploits database
- Packet Storm - Security exploits and tools
- Metasploit - Weaponized exploit modules
- GitHub PoC - Proof of concept repositories
- Trickest - CVE PoC collection
- InTheWild - Actively exploited in the wild

Detection & Assessment:
- Nuclei Signals - Detection template presence
- AttackerKB - Community vulnerability assessments

Vendor Sources:
- Vendor Feeds - Aggregated vendor security advisories
"""

from .attackerkb import AttackerKBSource
from .base import BaseSource, FetchResult, SourceState
from .cisa_kev import CISAKEVSource
from .epss import EPSSSource
from .exploitdb import ExploitDBSource
from .github_advisories import GitHubAdvisoriesSource
from .github_poc import GitHubPoCSource
from .inthewild import InTheWildSource
from .metasploit import MetasploitSource
from .nuclei_signals import NucleiSignalsSource
from .nvd import NVDSource
from .packetstorm import PacketStormSource
from .trickest import TrickestSource
from .vendor_feeds import VendorFeedsSource

# All available sources
ALL_SOURCES = {
    "nvd": NVDSource,
    "cisa_kev": CISAKEVSource,
    "epss": EPSSSource,
    "exploitdb": ExploitDBSource,
    "packetstorm": PacketStormSource,
    "github_poc": GitHubPoCSource,
    "nuclei_signals": NucleiSignalsSource,
    "inthewild": InTheWildSource,
    "attackerkb": AttackerKBSource,
    "trickest": TrickestSource,
    "metasploit": MetasploitSource,
    "github_advisories": GitHubAdvisoriesSource,
    "vendor_feeds": VendorFeedsSource,
}

# Default enabled sources (those that don't require API keys)
# Note: github_poc works without token (just slower rate limits)
DEFAULT_SOURCES = [
    "nvd",
    "cisa_kev",
    "epss",
    "exploitdb",
    # "packetstorm" - disabled: RSS feeds currently unreliable
    "inthewild",
    "vendor_feeds",
    "github_poc",  # PoC repositories - works without token
    "trickest",  # CVE PoC collection - works without token
]

# Sources requiring GitHub token
GITHUB_TOKEN_SOURCES = [
    "github_poc",
    "nuclei_signals",
    "trickest",
    "metasploit",
    "github_advisories",
]

# Sources requiring specific API keys
API_KEY_SOURCES = {
    "attackerkb": "ATTACKERKB_API_KEY",
    "nvd": "NVD_API_KEY",  # Optional but recommended
}


def get_source(name: str, **kwargs) -> BaseSource:
    """Get a source instance by name.

    Args:
        name: Source name (e.g., 'nvd', 'cisa_kev')
        **kwargs: Additional arguments passed to source constructor

    Returns:
        Instantiated source adapter

    Raises:
        ValueError: If source name is unknown
    """
    if name not in ALL_SOURCES:
        raise ValueError(f"Unknown source: {name}. Available: {list(ALL_SOURCES.keys())}")

    source_class = ALL_SOURCES[name]
    return source_class(**kwargs)


def get_all_sources(
    github_token: str | None = None,
    nvd_api_key: str | None = None,
    attackerkb_api_key: str | None = None,
) -> dict[str, BaseSource]:
    """Get all source instances with appropriate credentials.

    Args:
        github_token: GitHub personal access token
        nvd_api_key: NVD API key
        attackerkb_api_key: AttackerKB API key

    Returns:
        Dictionary of source name to source instance
    """
    sources: dict[str, BaseSource] = {}

    # Sources without special requirements
    sources["cisa_kev"] = CISAKEVSource()
    sources["epss"] = EPSSSource()
    sources["exploitdb"] = ExploitDBSource()
    sources["packetstorm"] = PacketStormSource()
    sources["inthewild"] = InTheWildSource()
    sources["vendor_feeds"] = VendorFeedsSource()

    # NVD (optional API key)
    sources["nvd"] = NVDSource(api_key=nvd_api_key)

    # GitHub-based sources
    sources["github_poc"] = GitHubPoCSource(token=github_token)
    sources["nuclei_signals"] = NucleiSignalsSource(token=github_token)
    sources["trickest"] = TrickestSource(token=github_token)
    sources["metasploit"] = MetasploitSource(token=github_token)
    sources["github_advisories"] = GitHubAdvisoriesSource(token=github_token)

    # AttackerKB (requires API key)
    sources["attackerkb"] = AttackerKBSource(api_key=attackerkb_api_key)

    return sources


__all__ = [
    # Base classes
    "BaseSource",
    "FetchResult",
    "SourceState",
    # Source classes
    "NVDSource",
    "CISAKEVSource",
    "EPSSSource",
    "ExploitDBSource",
    "PacketStormSource",
    "GitHubPoCSource",
    "NucleiSignalsSource",
    "InTheWildSource",
    "AttackerKBSource",
    "TrickestSource",
    "MetasploitSource",
    "GitHubAdvisoriesSource",
    "VendorFeedsSource",
    # Helper functions
    "get_source",
    "get_all_sources",
    # Constants
    "ALL_SOURCES",
    "DEFAULT_SOURCES",
    "GITHUB_TOKEN_SOURCES",
    "API_KEY_SOURCES",
]
