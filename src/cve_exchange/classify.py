"""Classification engine for CVE Exchange - detects vulnerability types.

This module classifies CVEs by:
1. CWE codes (most reliable)
2. Description keywords
3. CVSS vector analysis

Key outputs:
- is_rce: bool - Remote Code Execution
- vuln_types: list[str] - List of vulnerability types
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

# =============================================================================
# CWE TO VULNERABILITY TYPE MAPPING
# =============================================================================
# Based on MITRE CWE classification
# Grouped by vulnerability category
# =============================================================================

# RCE-related CWEs (Remote Code Execution)
RCE_CWES: set[int] = {
    # Code Injection family
    94,  # CWE-94: Improper Control of Generation of Code ('Code Injection')
    95,  # CWE-95: Improper Neutralization of Directives in Dynamically Evaluated Code
    96,  # CWE-96: Improper Neutralization of Directives in Statically Saved Code
    470,  # CWE-470: Use of Externally-Controlled Input to Select Classes/Code
    # Command Injection family
    77,  # CWE-77: Improper Neutralization of Special Elements used in a Command
    78,  # CWE-78: OS Command Injection
    88,  # CWE-88: Improper Neutralization of Argument Delimiters in a Command
    # Deserialization
    502,  # CWE-502: Deserialization of Untrusted Data
    # Expression Language Injection
    917,  # CWE-917: Improper Neutralization of Special Elements used in Expression Language Statement
    # Template Injection
    1336,  # CWE-1336: Improper Neutralization of Special Elements in Template Engine
    # Memory corruption leading to RCE
    119,  # CWE-119: Buffer Overflow
    120,  # CWE-120: Buffer Copy without Checking Size of Input
    121,  # CWE-121: Stack-based Buffer Overflow
    122,  # CWE-122: Heap-based Buffer Overflow
    123,  # CWE-123: Write-what-where Condition
    124,  # CWE-124: Buffer Underwrite
    125,  # CWE-125: Out-of-bounds Read (can lead to info leak + RCE)
    126,  # CWE-126: Buffer Over-read
    127,  # CWE-127: Buffer Under-read
    131,  # CWE-131: Incorrect Calculation of Buffer Size
    134,  # CWE-134: Use of Externally-Controlled Format String
    170,  # CWE-170: Improper Null Termination
    415,  # CWE-415: Double Free
    416,  # CWE-416: Use After Free
    787,  # CWE-787: Out-of-bounds Write
    788,  # CWE-788: Access of Memory Location After End of Buffer
    # Type confusion
    843,  # CWE-470: Unsafe Reflection
}

# Authentication Bypass CWEs
AUTH_BYPASS_CWES: set[int] = {
    287,  # CWE-287: Improper Authentication
    288,  # CWE-288: Authentication Bypass Using an Alternate Path or Channel
    290,  # CWE-290: Authentication Bypass by Spoofing
    294,  # CWE-294: Authentication Bypass by Capture-replay
    295,  # CWE-295: Improper Certificate Validation
    302,  # CWE-302: Authentication Bypass by Assumed-Immutable Data
    303,  # CWE-303: Incorrect Implementation of Authentication Algorithm
    304,  # CWE-304: Missing Critical Step in Authentication
    305,  # CWE-305: Authentication Bypass by Primary Weakness
    306,  # CWE-306: Missing Authentication for Critical Function
    307,  # CWE-307: Improper Restriction of Excessive Authentication Attempts
    521,  # CWE-521: Weak Password Requirements
    522,  # CWE-522: Insufficiently Protected Credentials
    592,  # CWE-592: Authentication Bypass Issues
    613,  # CWE-613: Insufficient Session Expiration
    640,  # CWE-640: Weak Password Recovery Mechanism
    798,  # CWE-798: Use of Hard-coded Credentials
    1390,  # CWE-1390: Weak Authentication
    1391,  # CWE-1391: Use of Weak Credentials
}

# Privilege Escalation CWEs
PRIVESC_CWES: set[int] = {
    250,  # CWE-250: Execution with Unnecessary Privileges
    266,  # CWE-266: Incorrect Privilege Assignment
    267,  # CWE-267: Privilege Defined With Unsafe Actions
    268,  # CWE-268: Privilege Chaining
    269,  # CWE-269: Improper Privilege Management
    270,  # CWE-270: Privilege Context Switching Error
    271,  # CWE-271: Privilege Dropping / Lowering Errors
    272,  # CWE-272: Least Privilege Violation
    273,  # CWE-273: Improper Check for Dropped Privileges
    274,  # CWE-274: Improper Handling of Insufficient Privileges
    276,  # CWE-276: Incorrect Default Permissions
    277,  # CWE-277: Insecure Inherited Permissions
    278,  # CWE-278: Insecure Preserved Inherited Permissions
    279,  # CWE-279: Incorrect Execution-Assigned Permissions
    280,  # CWE-280: Improper Handling of Insufficient Permissions or Privileges
    732,  # CWE-732: Incorrect Permission Assignment for Critical Resource
    863,  # CWE-863: Incorrect Authorization
}

# SQL Injection CWEs
SQLI_CWES: set[int] = {
    89,  # CWE-89: SQL Injection
    564,  # CWE-564: SQL Injection: Hibernate
    943,  # CWE-943: Improper Neutralization of Special Elements in Data Query Logic
}

# SSRF CWEs
SSRF_CWES: set[int] = {
    918,  # CWE-918: Server-Side Request Forgery (SSRF)
}

# Path Traversal CWEs
PATH_TRAVERSAL_CWES: set[int] = {
    22,  # CWE-22: Path Traversal
    23,  # CWE-23: Relative Path Traversal
    24,  # CWE-24: Path Traversal: '../filedir'
    25,  # CWE-25: Path Traversal: '/../filedir'
    26,  # CWE-26: Path Traversal: '/dir/../filename'
    27,  # CWE-27: Path Traversal: 'dir/../../filename'
    28,  # CWE-28: Path Traversal: '..\filedir'
    29,  # CWE-29: Path Traversal: '\..\filename'
    30,  # CWE-30: Path Traversal: '\dir\..\filename'
    31,  # CWE-31: Path Traversal: 'dir\..\..\filename'
    32,  # CWE-32: Path Traversal: '...' (Triple Dot)
    33,  # CWE-33: Path Traversal: '....' (Multiple Dot)
    34,  # CWE-34: Path Traversal: '....//'
    35,  # CWE-35: Path Traversal: '.../...//'
    36,  # CWE-36: Absolute Path Traversal
    37,  # CWE-37: Path Traversal: '/absolute/pathname/here'
    38,  # CWE-38: Path Traversal: '\absolute\pathname\here'
    39,  # CWE-39: Path Traversal: 'C:dirname'
    40,  # CWE-40: Path Traversal: '\\UNC\share\name\' (Windows UNC Share)
}

# XSS CWEs
XSS_CWES: set[int] = {
    79,  # CWE-79: Cross-site Scripting (XSS)
    80,  # CWE-80: Improper Neutralization of Script-Related HTML Tags
    81,  # CWE-81: Improper Neutralization of Script in an Error Message
    82,  # CWE-82: Improper Neutralization of Script in Attributes
    83,  # CWE-83: Improper Neutralization of Script in Attributes in a Web Page
    84,  # CWE-84: Improper Neutralization of Encoded URI Schemes
    85,  # CWE-85: Doubled Character XSS Manipulations
    86,  # CWE-86: Improper Neutralization of Invalid Characters in Identifiers
    87,  # CWE-87: Improper Neutralization of Alternate XSS Syntax
}

# XXE CWEs
XXE_CWES: set[int] = {
    611,  # CWE-611: Improper Restriction of XML External Entity Reference
    776,  # CWE-776: Improper Restriction of Recursive Entity References in DTDs
    827,  # CWE-827: Improper Control of Document Type Definition
}

# File Upload CWEs
FILE_UPLOAD_CWES: set[int] = {
    434,  # CWE-434: Unrestricted Upload of File with Dangerous Type
    436,  # CWE-436: Interpretation Conflict
    646,  # CWE-646: Reliance on File Name or Extension of Externally-Supplied File
}

# Memory Corruption CWEs (not necessarily RCE)
MEMORY_CORRUPTION_CWES: set[int] = {
    119,  # CWE-119: Buffer Overflow
    120,  # CWE-120: Buffer Copy without Checking Size of Input
    121,  # CWE-121: Stack-based Buffer Overflow
    122,  # CWE-122: Heap-based Buffer Overflow
    125,  # CWE-125: Out-of-bounds Read
    131,  # CWE-131: Incorrect Calculation of Buffer Size
    134,  # CWE-134: Format String
    170,  # CWE-170: Improper Null Termination
    190,  # CWE-190: Integer Overflow
    191,  # CWE-191: Integer Underflow
    415,  # CWE-415: Double Free
    416,  # CWE-416: Use After Free
    476,  # CWE-476: NULL Pointer Dereference
    681,  # CWE-681: Incorrect Conversion between Numeric Types
    704,  # CWE-704: Incorrect Type Conversion or Cast
    787,  # CWE-787: Out-of-bounds Write
    788,  # CWE-788: Access of Memory Location After End of Buffer
    824,  # CWE-824: Access of Uninitialized Pointer
    843,  # CWE-843: Type Confusion
}

# Information Disclosure CWEs
INFO_DISCLOSURE_CWES: set[int] = {
    200,  # CWE-200: Exposure of Sensitive Information
    201,  # CWE-201: Insertion of Sensitive Information Into Sent Data
    209,  # CWE-209: Generation of Error Message Containing Sensitive Information
    215,  # CWE-215: Insertion of Sensitive Information Into Debugging Code
    312,  # CWE-312: Cleartext Storage of Sensitive Information
    319,  # CWE-319: Cleartext Transmission of Sensitive Information
    327,  # CWE-327: Use of a Broken or Risky Cryptographic Algorithm
    359,  # CWE-359: Exposure of Private Personal Information
    532,  # CWE-532: Insertion of Sensitive Information into Log File
    538,  # CWE-538: Insertion of Sensitive Information into Externally-Accessible File
    922,  # CWE-922: Insecure Storage of Sensitive Information
}


# =============================================================================
# KEYWORD PATTERNS FOR DETECTION
# =============================================================================

RCE_KEYWORDS: list[re.Pattern[str]] = [
    re.compile(r"\bremote\s+code\s+execution\b", re.IGNORECASE),
    re.compile(r"\b(?:RCE)\b", re.IGNORECASE),  # Exact match for RCE acronym
    re.compile(r"\barbitrary\s+code\s+execution\b", re.IGNORECASE),
    re.compile(r"\bexecute\s+arbitrary\s+code\b", re.IGNORECASE),
    re.compile(r"\bcode\s+execution\s+vulnerabilit", re.IGNORECASE),
    re.compile(r"\bcommand\s+injection\b", re.IGNORECASE),
    re.compile(r"\bos\s+command\s+injection\b", re.IGNORECASE),
    re.compile(r"\bshell\s+command\s+injection\b", re.IGNORECASE),
    re.compile(r"\bexecute\s+arbitrary\s+commands?\b", re.IGNORECASE),
    re.compile(r"\bexecute\s+(?:system|shell|os)\s+commands?\b", re.IGNORECASE),
    re.compile(r"\bexecute\s+commands?\s+(?:on|with|as)\b", re.IGNORECASE),
    re.compile(r"\bruns?\s+arbitrary\s+code\b", re.IGNORECASE),
    re.compile(r"\bdeserialization\s+(?:attack|vulnerabilit|leading)\b", re.IGNORECASE),
    re.compile(r"\bunsafe\s+deserialization\b", re.IGNORECASE),
    re.compile(r"\bserver.?side\s+template\s+injection\b", re.IGNORECASE),
    re.compile(r"\bexpression\s+language\s+injection\b", re.IGNORECASE),
    re.compile(r"\bEL\s+injection\b", re.IGNORECASE),
    re.compile(r"\bJNDI\s+injection\b", re.IGNORECASE),
    re.compile(r"\bLDAP\s+injection\b", re.IGNORECASE),
    re.compile(r"\beval\s+injection\b", re.IGNORECASE),
]

AUTH_BYPASS_KEYWORDS: list[re.Pattern[str]] = [
    re.compile(r"\bauthentication\s+bypass\b", re.IGNORECASE),
    re.compile(r"\bbypass(?:es|ing)?\s+authentication\b", re.IGNORECASE),
    re.compile(r"\bbypass\s+(?:the\s+)?(?:login|auth)\b", re.IGNORECASE),
    re.compile(
        r"\bpre-?auth(?:entication)?\s+(?:vulnerabilit|attack|RCE|command|code)\b", re.IGNORECASE
    ),
    re.compile(r"\bunauthenticated\s+(?:attack|access|user|remote)\b", re.IGNORECASE),
    re.compile(r"\bwithout\s+authentication\b", re.IGNORECASE),
    re.compile(r"\bno\s+authentication\s+required\b", re.IGNORECASE),
    re.compile(r"\bimproper\s+authentication\b", re.IGNORECASE),
    re.compile(r"\bmissing\s+authentication\b", re.IGNORECASE),
]

PRIVESC_KEYWORDS: list[re.Pattern[str]] = [
    re.compile(r"\bprivilege\s+escalation\b", re.IGNORECASE),
    re.compile(r"\belevat(?:e|ion\s+of)\s+privilege", re.IGNORECASE),
    re.compile(r"\blocal\s+privilege\s+escalation\b", re.IGNORECASE),
    re.compile(
        r"\bgain\s+(?:elevated|root|admin|system)\s+(?:privileges?|access)\b", re.IGNORECASE
    ),
    re.compile(r"\bobtain\s+root\b", re.IGNORECASE),
    re.compile(r"\broot\s+access\b", re.IGNORECASE),
    re.compile(r"\bescalate\s+(?:to\s+)?(?:root|admin|system)\b", re.IGNORECASE),
    re.compile(r"\bkernel\s+privilege\b", re.IGNORECASE),
]

SQLI_KEYWORDS: list[re.Pattern[str]] = [
    re.compile(r"\bSQL\s+injection\b", re.IGNORECASE),
    re.compile(r"\bSQLi\b", re.IGNORECASE),
    re.compile(r"\bblind\s+SQL\b", re.IGNORECASE),
    re.compile(r"\btime.?based\s+SQL\b", re.IGNORECASE),
    re.compile(r"\bunion.?based\s+SQL\b", re.IGNORECASE),
    re.compile(r"\bSQL\s+query\s+(?:manipulation|injection)\b", re.IGNORECASE),
]

SSRF_KEYWORDS: list[re.Pattern[str]] = [
    re.compile(r"\bserver.?side\s+request\s+forgery\b", re.IGNORECASE),
    re.compile(r"\bSSRF\b", re.IGNORECASE),
    re.compile(r"\bblind\s+SSRF\b", re.IGNORECASE),
]

PATH_TRAVERSAL_KEYWORDS: list[re.Pattern[str]] = [
    re.compile(r"\bpath\s+traversal\b", re.IGNORECASE),
    re.compile(r"\bdirectory\s+traversal\b", re.IGNORECASE),
    re.compile(r"\bfile\s+inclusion\b", re.IGNORECASE),
    re.compile(r"\bLFI\b", re.IGNORECASE),  # Local File Inclusion
    re.compile(r"\bRFI\b", re.IGNORECASE),  # Remote File Inclusion
    re.compile(r"\bremote\s+file\s+inclusion\b", re.IGNORECASE),
    re.compile(r"\blocal\s+file\s+inclusion\b", re.IGNORECASE),
    re.compile(r"\b\.\./\b"),  # ../
    re.compile(r"\b\.\.\\b"),  # ..\
    re.compile(r"\barbitrary\s+file\s+(?:read|access|disclosure)\b", re.IGNORECASE),
]

XSS_KEYWORDS: list[re.Pattern[str]] = [
    re.compile(r"\bcross.?site\s+scripting\b", re.IGNORECASE),
    re.compile(r"\bXSS\b", re.IGNORECASE),
    re.compile(r"\breflected\s+XSS\b", re.IGNORECASE),
    re.compile(r"\bstored\s+XSS\b", re.IGNORECASE),
    re.compile(r"\bDOM.?based\s+XSS\b", re.IGNORECASE),
]

XXE_KEYWORDS: list[re.Pattern[str]] = [
    re.compile(r"\bXML\s+external\s+entity\b", re.IGNORECASE),
    re.compile(r"\bXXE\b", re.IGNORECASE),
    re.compile(r"\bexternal\s+entity\s+injection\b", re.IGNORECASE),
]

FILE_UPLOAD_KEYWORDS: list[re.Pattern[str]] = [
    re.compile(r"\bunrestricted\s+(?:file\s+)?upload\b", re.IGNORECASE),
    re.compile(r"\barbitrary\s+file\s+upload\b", re.IGNORECASE),
    re.compile(r"\bmalicious\s+file\s+upload\b", re.IGNORECASE),
    re.compile(r"\bdangerous\s+file\s+(?:type\s+)?upload\b", re.IGNORECASE),
    re.compile(r"\bupload\s+(?:malicious|arbitrary|dangerous)\s+files?\b", re.IGNORECASE),
]

MEMORY_CORRUPTION_KEYWORDS: list[re.Pattern[str]] = [
    re.compile(r"\bbuffer\s+overflow\b", re.IGNORECASE),
    re.compile(r"\bstack\s+(?:buffer\s+)?overflow\b", re.IGNORECASE),
    re.compile(r"\bheap\s+(?:buffer\s+)?overflow\b", re.IGNORECASE),
    re.compile(r"\buse.?after.?free\b", re.IGNORECASE),
    re.compile(r"\bUAF\b"),
    re.compile(r"\bdouble\s+free\b", re.IGNORECASE),
    re.compile(r"\bmemory\s+corruption\b", re.IGNORECASE),
    re.compile(r"\bout.?of.?bounds\s+(?:read|write|access)\b", re.IGNORECASE),
    re.compile(r"\bOOB\s+(?:read|write)\b", re.IGNORECASE),
    re.compile(r"\binteger\s+overflow\b", re.IGNORECASE),
    re.compile(r"\bformat\s+string\b", re.IGNORECASE),
    re.compile(r"\btype\s+confusion\b", re.IGNORECASE),
    re.compile(r"\bnull\s+pointer\s+dereference\b", re.IGNORECASE),
]

DESERIALIZATION_KEYWORDS: list[re.Pattern[str]] = [
    re.compile(r"\binsecure\s+deserialization\b", re.IGNORECASE),
    re.compile(r"\bunsafe\s+deserialization\b", re.IGNORECASE),
    re.compile(r"\bdeserialization\s+(?:of\s+)?untrusted\b", re.IGNORECASE),
    re.compile(r"\bdeserialization\s+vulnerabilit", re.IGNORECASE),
    re.compile(r"\bpickle\s+(?:injection|deserialization)\b", re.IGNORECASE),
    re.compile(r"\bJava\s+deserialization\b", re.IGNORECASE),
    re.compile(r"\bPHP\s+(?:object\s+)?(?:injection|deserialization)\b", re.IGNORECASE),
    re.compile(r"\b\.NET\s+deserialization\b", re.IGNORECASE),
]

# =============================================================================
# CLASSIFICATION MAPPINGS (Refactored for DRY)
# =============================================================================

# CWE to vulnerability type mapping: (cwe_set, vuln_type, is_rce, description)
CWE_CLASSIFICATION_MAP: list[tuple[set[int], str, bool, str]] = [
    (RCE_CWES, "RCE", True, "RCE-related"),
    (AUTH_BYPASS_CWES, "Auth Bypass", False, "authentication bypass"),
    (PRIVESC_CWES, "Privilege Escalation", False, "privilege escalation"),
    (SQLI_CWES, "SQL Injection", False, "SQL injection"),
    (SSRF_CWES, "SSRF", False, "SSRF"),
    (PATH_TRAVERSAL_CWES, "Path Traversal", False, "path traversal"),
    (XSS_CWES, "XSS", False, "XSS"),
    (XXE_CWES, "XXE", False, "XXE"),
    (FILE_UPLOAD_CWES, "File Upload", False, "dangerous file upload"),
    (MEMORY_CORRUPTION_CWES, "Memory Corruption", False, "memory corruption"),
    (INFO_DISCLOSURE_CWES, "Info Disclosure", False, "information disclosure"),
]

# Keyword patterns to vulnerability type: (patterns, vuln_type, is_rce, confidence)
KEYWORD_CLASSIFICATION_MAP: list[tuple[list[re.Pattern[str]], str, bool, float]] = [
    (RCE_KEYWORDS, "RCE", True, 0.90),
    (AUTH_BYPASS_KEYWORDS, "Auth Bypass", False, 0.85),
    (PRIVESC_KEYWORDS, "Privilege Escalation", False, 0.85),
    (SQLI_KEYWORDS, "SQL Injection", False, 0.85),
    (SSRF_KEYWORDS, "SSRF", False, 0.85),
    (PATH_TRAVERSAL_KEYWORDS, "Path Traversal", False, 0.85),
    (XSS_KEYWORDS, "XSS", False, 0.85),
    (XXE_KEYWORDS, "XXE", False, 0.85),
    (FILE_UPLOAD_KEYWORDS, "File Upload", False, 0.85),
    (MEMORY_CORRUPTION_KEYWORDS, "Memory Corruption", False, 0.80),
    (DESERIALIZATION_KEYWORDS, "Deserialization", True, 0.85),
]


@dataclass
class ClassificationResult:
    """Result of classification analysis."""

    is_rce: bool = False
    vuln_types: list[str] = field(default_factory=list)
    confidence: float = 0.0
    evidence: list[dict[str, Any]] = field(default_factory=list)


def extract_cwe_id(cwe_str: str | None) -> int | None:
    """Extract numeric CWE ID from string like 'CWE-89' or 'NVD-CWE-noinfo'."""
    if not cwe_str:
        return None

    match = re.search(r"CWE-(\d+)", cwe_str, re.IGNORECASE)
    if match:
        return int(match.group(1))
    return None


@dataclass
class CVSSParsedData:
    """Parsed data from CVSS vector string (supports v3.x and v4.0)."""

    # Attack path
    attack_vector: str = "unknown"  # network, adjacent, local, physical
    requires_auth: str = "unknown"  # true, false, unknown
    user_interaction: str = "unknown"  # none, required, passive, active, unknown
    attack_complexity: str = "unknown"  # low, high, unknown
    attack_requirements: str = "unknown"  # none, present, unknown (v4.0)

    # Scope (v3.x) / Subsequent System (v4.0)
    scope: str = "unknown"  # unchanged, changed, unknown

    # Vulnerable System Impact (v3.x: C/I/A, v4.0: VC/VI/VA)
    confidentiality_impact: str = "unknown"  # none, low, high
    integrity_impact: str = "unknown"  # none, low, high
    availability_impact: str = "unknown"  # none, low, high

    # Subsequent System Impact (v4.0 only: SC/SI/SA)
    subsequent_confidentiality: str = "unknown"  # none, low, high
    subsequent_integrity: str = "unknown"  # none, low, high
    subsequent_availability: str = "unknown"  # none, low, high

    # CVSS version detected
    version: str = "unknown"  # 3.0, 3.1, 4.0


def parse_cvss_vector(cvss_vector: str | None) -> CVSSParsedData:
    """Parse CVSS v3.x or v4.0 vector string to extract attack characteristics.

    CVSS v3.1 format: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
    CVSS v4.0 format: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N

    CVSS v4.0 changes:
    - AT (Attack Requirements): N (None), P (Present)
    - UI: N (None), P (Passive), A (Active)
    - Impact split into Vulnerable System (VC/VI/VA) and Subsequent System (SC/SI/SA)
    - Scope (S) replaced by Subsequent System metrics

    Args:
        cvss_vector: CVSS vector string

    Returns:
        CVSSParsedData with extracted values
    """
    result = CVSSParsedData()

    if not cvss_vector:
        return result

    # Parse vector components
    parts = cvss_vector.upper().split("/")

    # Detect version from first part
    for part in parts:
        if part.startswith("CVSS:"):
            version = part.replace("CVSS:", "")
            result.version = version
            break

    # Impact mapping (common for v3.x and v4.0)
    impact_map = {"N": "none", "L": "low", "H": "high"}

    for part in parts:
        if ":" not in part:
            continue

        key, value = part.split(":", 1)

        # Attack Vector (AV) - same for v3.x and v4.0
        if key == "AV":
            av_map = {
                "N": "network",
                "A": "adjacent",
                "L": "local",
                "P": "physical",
            }
            result.attack_vector = av_map.get(value, "unknown")

        # Privileges Required (PR) -> requires_auth
        elif key == "PR":
            # N = None (no privileges required = no auth)
            # L = Low, H = High (privileges required = auth required)
            if value == "N":
                result.requires_auth = "false"
            elif value in ("L", "H"):
                result.requires_auth = "true"

        # User Interaction (UI)
        elif key == "UI":
            # v3.x: N (None), R (Required)
            # v4.0: N (None), P (Passive), A (Active)
            if value == "N":
                result.user_interaction = "none"
            elif value == "R":
                result.user_interaction = "required"
            elif value == "P":
                result.user_interaction = "passive"  # v4.0 - interaction but low effort
            elif value == "A":
                result.user_interaction = "active"  # v4.0 - active interaction needed

        # Attack Complexity (AC)
        elif key == "AC":
            ac_map = {"L": "low", "H": "high"}
            result.attack_complexity = ac_map.get(value, "unknown")

        # Attack Requirements (AT) - v4.0 only
        elif key == "AT":
            at_map = {"N": "none", "P": "present"}
            result.attack_requirements = at_map.get(value, "unknown")

        # Scope (S) - v3.x only
        elif key == "S":
            scope_map = {"U": "unchanged", "C": "changed"}
            result.scope = scope_map.get(value, "unknown")

        # Vulnerable System Confidentiality (VC) - v4.0
        # or Confidentiality Impact (C) - v3.x
        elif key == "VC":
            result.confidentiality_impact = impact_map.get(value, "unknown")
        elif key == "C" and result.version.startswith("3"):
            result.confidentiality_impact = impact_map.get(value, "unknown")

        # Vulnerable System Integrity (VI) - v4.0
        # or Integrity Impact (I) - v3.x
        elif key == "VI":
            result.integrity_impact = impact_map.get(value, "unknown")
        elif key == "I" and result.version.startswith("3"):
            result.integrity_impact = impact_map.get(value, "unknown")

        # Vulnerable System Availability (VA) - v4.0
        # or Availability Impact (A) - v3.x
        elif key == "VA":
            result.availability_impact = impact_map.get(value, "unknown")
        elif key == "A" and result.version.startswith("3"):
            result.availability_impact = impact_map.get(value, "unknown")

        # Subsequent System metrics - v4.0 only
        elif key == "SC":
            result.subsequent_confidentiality = impact_map.get(value, "unknown")
            # If subsequent system has high impact, consider scope as "changed"
            if value == "H":
                result.scope = "changed"
        elif key == "SI":
            result.subsequent_integrity = impact_map.get(value, "unknown")
            if value == "H":
                result.scope = "changed"
        elif key == "SA":
            result.subsequent_availability = impact_map.get(value, "unknown")
            if value == "H":
                result.scope = "changed"

    return result


# =============================================================================
# HELPER FUNCTIONS FOR CLASSIFICATION (Refactored)
# =============================================================================


def _classify_by_cwe(
    cwe_id: int,
    result: ClassificationResult,
    vuln_types_set: set[str],
) -> None:
    """Classify CVE based on CWE ID using mapping table.

    Args:
        cwe_id: Numeric CWE ID
        result: ClassificationResult to update
        vuln_types_set: Set of vulnerability types to update
    """
    for cwe_set, vuln_type, is_rce, description in CWE_CLASSIFICATION_MAP:
        if cwe_id in cwe_set:
            vuln_types_set.add(vuln_type)
            if is_rce:
                result.is_rce = True
                vuln_types_set.add("RCE")
            result.evidence.append({
                "field": "cwe",
                "source": "CWE database",
                "excerpt": f"CWE-{cwe_id} indicates {description}",
                "confidence": 0.95,
            })


def _classify_by_keywords(
    description: str,
    result: ClassificationResult,
    vuln_types_set: set[str],
) -> None:
    """Classify CVE based on description keywords using mapping table.

    Args:
        description: CVE description text
        result: ClassificationResult to update
        vuln_types_set: Set of vulnerability types to update
    """
    desc_lower = description.lower()

    for patterns, vuln_type, is_rce, confidence in KEYWORD_CLASSIFICATION_MAP:
        # Skip if already detected via CWE (higher confidence)
        if vuln_type in vuln_types_set:
            continue

        for pattern in patterns:
            match = pattern.search(desc_lower)
            if match:
                vuln_types_set.add(vuln_type)
                if is_rce:
                    result.is_rce = True
                    vuln_types_set.add("RCE")
                result.evidence.append({
                    "field": "description",
                    "source": "keyword match",
                    "excerpt": match.group(0)[:100],
                    "confidence": confidence,
                })
                break  # Found match for this category, move to next


def _classify_by_cvss(
    cvss_data: CVSSParsedData,
    result: ClassificationResult,
    vuln_types_set: set[str],
) -> None:
    """Infer vulnerability characteristics from CVSS vector.

    Args:
        cvss_data: Parsed CVSS data
        result: ClassificationResult to update
        vuln_types_set: Set of vulnerability types to update
    """
    # Network attack vector with high impact suggests remote exploitation
    if cvss_data.attack_vector == "network":
        if cvss_data.integrity_impact == "high" and cvss_data.confidentiality_impact == "high":
            if not result.is_rce:
                result.evidence.append({
                    "field": "cvss",
                    "source": "CVSS vector analysis",
                    "excerpt": "Network vector with high C/I impact suggests potential RCE",
                    "confidence": 0.60,
                })


def classify_cve(
    description: str | None = None,
    cwe: str | None = None,
    cvss_vector: str | None = None,
    cvss_score: float | None = None,
) -> ClassificationResult:
    """Classify a CVE and determine its vulnerability types.

    Uses a three-phase approach:
    1. CWE-based classification (highest confidence, 0.95)
    2. Description keyword matching (medium confidence, 0.80-0.90)
    3. CVSS vector analysis (lower confidence, 0.60)

    Args:
        description: CVE description text
        cwe: CWE identifier (e.g., 'CWE-89')
        cvss_vector: CVSS vector string
        cvss_score: CVSS score

    Returns:
        ClassificationResult with is_rce, vuln_types, and evidence
    """
    result = ClassificationResult()
    vuln_types_set: set[str] = set()

    # Phase 1: CWE-based classification (highest confidence)
    cwe_id = extract_cwe_id(cwe)
    if cwe_id:
        _classify_by_cwe(cwe_id, result, vuln_types_set)
        # Special case: CWE-502 is also Deserialization
        if cwe_id == 502:
            vuln_types_set.add("Deserialization")

    # Phase 2: Description keyword matching (medium confidence)
    if description:
        _classify_by_keywords(description, result, vuln_types_set)

    # Phase 3: CVSS vector analysis (lower confidence)
    if cvss_vector:
        cvss_data = parse_cvss_vector(cvss_vector)
        _classify_by_cvss(cvss_data, result, vuln_types_set)

    # Finalize results
    result.vuln_types = sorted(vuln_types_set)
    if result.evidence:
        result.confidence = max(e.get("confidence", 0.5) for e in result.evidence)

    return result


def batch_classify(
    cve_data: list[dict[str, Any]],
) -> dict[str, ClassificationResult]:
    """Classify multiple CVEs at once.

    Args:
        cve_data: List of dicts with keys: cve_id, description, cwe, cvss_vector, cvss_score

    Returns:
        Dict mapping cve_id to ClassificationResult
    """
    results = {}
    for cve in cve_data:
        cve_id = cve.get("cve_id")
        if cve_id:
            results[cve_id] = classify_cve(
                description=cve.get("description"),
                cwe=cve.get("cwe"),
                cvss_vector=cve.get("cvss_vector"),
                cvss_score=cve.get("cvss_score"),
            )
    return results
