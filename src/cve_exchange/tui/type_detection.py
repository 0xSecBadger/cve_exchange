"""Type detection for CVE vulnerabilities.

Maps CWE codes to vulnerability types and provides keyword-based fallback detection.
Performance optimized with module-level constants and LRU-style caching.
"""

from __future__ import annotations

import json
import threading
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..schemas import CVEStock

# =============================================================================
# PERFORMANCE OPTIMIZATION: Module-level constants (created once, reused always)
# =============================================================================

# CWE to vulnerability type mapping - most reliable source
# Comprehensive mapping for 100% type recognition
CWE_TYPE_MAP: dict[str, str] = {
    # RCE / Code Execution
    "CWE-94": "RCE",
    "CWE-95": "RCE",
    "CWE-96": "RCE",  # Code injection
    "CWE-502": "DESR",  # Deserialization
    "CWE-917": "RCE",  # Expression Language Injection
    "CWE-1321": "RCE",  # Prototype Pollution
    "CWE-470": "RCE",  # Use of Externally-Controlled Input
    "CWE-913": "RCE",  # Improper Control of Dynamically-Managed Code Resources
    "CWE-74": "RCE",  # Improper Neutralization of Special Elements
    # Command Injection
    "CWE-77": "CMDI",
    "CWE-78": "CMDI",
    "CWE-88": "CMDI",
    "CWE-76": "CMDI",  # Improper Neutralization of Equivalent Special Elements
    # SQL Injection
    "CWE-89": "SQLI",
    "CWE-564": "SQLI",
    # XSS
    "CWE-79": "XSS",
    "CWE-80": "XSS",
    "CWE-81": "XSS",
    "CWE-83": "XSS",
    "CWE-84": "XSS",
    "CWE-85": "XSS",
    "CWE-86": "XSS",
    "CWE-87": "XSS",
    # Path Traversal / File Access
    "CWE-22": "PATH",
    "CWE-23": "PATH",
    "CWE-24": "PATH",
    "CWE-25": "PATH",
    "CWE-36": "PATH",
    "CWE-37": "PATH",
    "CWE-73": "PATH",
    "CWE-26": "PATH",
    "CWE-27": "PATH",
    "CWE-28": "PATH",
    "CWE-29": "PATH",
    "CWE-30": "PATH",
    "CWE-31": "PATH",
    "CWE-32": "PATH",
    "CWE-33": "PATH",
    "CWE-34": "PATH",
    "CWE-35": "PATH",
    "CWE-38": "PATH",
    "CWE-39": "PATH",
    "CWE-40": "PATH",
    # File Upload / Write
    "CWE-434": "UPLD",
    "CWE-59": "UPLD",
    "CWE-65": "UPLD",
    # SSRF
    "CWE-918": "SSRF",
    # XXE
    "CWE-611": "XXE",
    "CWE-776": "XXE",
    "CWE-91": "XXE",  # XML Injection (related)
    # Authentication Bypass
    "CWE-287": "AUTH",
    "CWE-288": "AUTH",
    "CWE-290": "AUTH",
    "CWE-294": "AUTH",
    "CWE-303": "AUTH",
    "CWE-304": "AUTH",
    "CWE-305": "AUTH",
    "CWE-306": "AUTH",
    "CWE-307": "AUTH",
    "CWE-308": "AUTH",
    "CWE-521": "AUTH",
    "CWE-522": "AUTH",
    "CWE-798": "AUTH",
    "CWE-863": "AUTH",
    "CWE-862": "AUTH",
    "CWE-640": "AUTH",  # Weak Password Recovery
    "CWE-620": "AUTH",  # Unverified Password Change
    "CWE-592": "AUTH",  # Authentication Bypass Issues
    "CWE-289": "AUTH",  # Authentication Bypass by Alternate Name
    "CWE-1390": "AUTH",  # Weak Authentication
    # Privilege Escalation
    "CWE-269": "PRIV",
    "CWE-250": "PRIV",
    "CWE-266": "PRIV",
    "CWE-267": "PRIV",
    "CWE-268": "PRIV",
    "CWE-270": "PRIV",
    "CWE-271": "PRIV",
    "CWE-264": "PRIV",  # Permissions, Privileges, and Access Controls (deprecated but common)
    "CWE-732": "PRIV",  # Incorrect Permission Assignment
    "CWE-276": "PRIV",  # Incorrect Default Permissions
    "CWE-281": "PRIV",  # Improper Preservation of Permissions
    # Memory Corruption
    "CWE-119": "MEM",
    "CWE-120": "MEM",
    "CWE-121": "MEM",
    "CWE-122": "MEM",
    "CWE-123": "MEM",
    "CWE-124": "MEM",
    "CWE-125": "MEM",
    "CWE-126": "MEM",
    "CWE-127": "MEM",
    "CWE-131": "MEM",
    "CWE-134": "MEM",
    "CWE-190": "MEM",
    "CWE-191": "MEM",
    "CWE-193": "MEM",
    "CWE-415": "MEM",
    "CWE-416": "MEM",
    "CWE-476": "MEM",
    "CWE-787": "MEM",
    "CWE-788": "MEM",
    "CWE-805": "MEM",
    "CWE-822": "MEM",
    "CWE-823": "MEM",
    "CWE-824": "MEM",
    "CWE-825": "MEM",
    "CWE-129": "MEM",  # Improper Validation of Array Index
    "CWE-680": "MEM",  # Integer Overflow to Buffer Overflow
    "CWE-170": "MEM",  # Improper Null Termination
    "CWE-188": "MEM",  # Reliance on Data/Memory Layout
    "CWE-364": "MEM",  # Signal Handler Race Condition
    "CWE-366": "MEM",  # Race Condition within Thread
    "CWE-367": "MEM",  # Time-of-check Time-of-use (TOCTOU) Race Condition
    "CWE-401": "MEM",  # Memory Leak
    "CWE-457": "MEM",  # Use of Uninitialized Variable
    # Information Disclosure
    "CWE-200": "INFO",
    "CWE-201": "INFO",
    "CWE-209": "INFO",
    "CWE-532": "INFO",
    "CWE-538": "INFO",
    "CWE-548": "INFO",
    "CWE-497": "INFO",
    "CWE-203": "INFO",  # Observable Discrepancy
    "CWE-208": "INFO",  # Observable Timing Discrepancy
    "CWE-212": "INFO",  # Improper Removal of Sensitive Information
    "CWE-214": "INFO",  # Invocation of Process Using Visible Sensitive Information
    "CWE-215": "INFO",  # Insertion of Sensitive Information Into Debugging Code
    "CWE-319": "INFO",  # Cleartext Transmission of Sensitive Information
    "CWE-312": "INFO",  # Cleartext Storage of Sensitive Information
    "CWE-359": "INFO",  # Exposure of Private Personal Information
    "CWE-402": "INFO",  # Transmission of Private Resources
    "CWE-526": "INFO",  # Sensitive Information in Environment Variables
    "CWE-527": "INFO",  # Exposure of Version-Control Repository
    "CWE-668": "INFO",  # Exposure of Resource to Wrong Sphere
    # Denial of Service
    "CWE-400": "DOS",
    "CWE-770": "DOS",
    "CWE-771": "DOS",
    "CWE-674": "DOS",
    "CWE-835": "DOS",
    "CWE-1050": "DOS",
    "CWE-405": "DOS",  # Asymmetric Resource Consumption
    "CWE-410": "DOS",  # Insufficient Resource Pool
    "CWE-772": "DOS",  # Missing Release of Resource
    "CWE-834": "DOS",  # Excessive Iteration
    "CWE-789": "DOS",  # Memory Allocation with Excessive Size Value
    # Note: CWE-776 is XXE but can also cause DOS via Billion Laughs
    # SSTI / Template Injection
    "CWE-1336": "SSTI",
    # LDAP Injection
    "CWE-90": "LDAP",
    # CSRF
    "CWE-352": "CSRF",
    # Open Redirect
    "CWE-601": "REDIR",
    # Crypto / Certificate issues
    "CWE-295": "CRYPT",  # Improper Certificate Validation
    "CWE-296": "CRYPT",  # Improper Following of Chain of Trust for Certificate
    "CWE-297": "CRYPT",  # Improper Validation of Certificate with Host Mismatch
    "CWE-298": "CRYPT",  # Improper Validation of Certificate Expiration
    "CWE-299": "CRYPT",  # Improper Check for Certificate Revocation
    "CWE-326": "CRYPT",
    "CWE-327": "CRYPT",
    "CWE-328": "CRYPT",
    "CWE-330": "CRYPT",
    "CWE-331": "CRYPT",
    "CWE-338": "CRYPT",
    "CWE-320": "CRYPT",  # Key Management Errors
    "CWE-321": "CRYPT",  # Use of Hard-coded Cryptographic Key
    "CWE-322": "CRYPT",  # Key Exchange without Entity Authentication
    "CWE-323": "CRYPT",  # Reusing a Nonce, Key Pair
    "CWE-324": "CRYPT",  # Use of Key Past its Expiration Date
    "CWE-325": "CRYPT",  # Missing Cryptographic Step
    "CWE-329": "CRYPT",  # Not Using Random IV with CBC Mode
    "CWE-332": "CRYPT",  # Insufficient Entropy in PRNG
    "CWE-334": "CRYPT",  # Small Space of Random Values
    "CWE-335": "CRYPT",  # Incorrect Usage of Seeds in PRNG
    "CWE-336": "CRYPT",  # Same Seed in PRNG
    "CWE-337": "CRYPT",  # Predictable Seed in PRNG
    "CWE-339": "CRYPT",  # Small Seed Space in PRNG
    "CWE-340": "CRYPT",  # Generation of Predictable Numbers
    "CWE-347": "CRYPT",  # Improper Verification of Cryptographic Signature
    "CWE-757": "CRYPT",  # Selection of Less-Secure Algorithm During Negotiation
    "CWE-760": "CRYPT",  # Use of a One-Way Hash with a Predictable Salt
    "CWE-916": "CRYPT",  # Use of Password Hash With Insufficient Computational Effort
    # Input Validation (map to most likely type based on severity)
    "CWE-20": "VULN",  # Improper Input Validation (generic)
    "CWE-116": "VULN",  # Improper Encoding or Escaping
    "CWE-138": "VULN",  # Improper Neutralization of Special Elements
    # Race Conditions
    "CWE-362": "MEM",  # Concurrent Execution using Shared Resource
    # Configuration issues
    "CWE-16": "CONF",  # Configuration
    "CWE-1188": "CONF",  # Insecure Default Initialization
    # Data/Trust issues
    "CWE-345": "AUTH",  # Insufficient Verification of Data Authenticity
    "CWE-346": "AUTH",  # Origin Validation Error
    "CWE-350": "AUTH",  # Reliance on Reverse DNS Resolution for Security-Critical Action
    "CWE-354": "AUTH",  # Improper Validation of Integrity Check Value
    "CWE-669": "INFO",  # Incorrect Resource Transfer Between Spheres
    "CWE-506": "RCE",  # Embedded Malicious Code (supply chain)
    "CWE-507": "RCE",  # Trojan Horse
    "CWE-508": "RCE",  # Non-Replicating Malicious Code
    "CWE-509": "RCE",  # Replicating Malicious Code
    "CWE-510": "RCE",  # Trapdoor
    "CWE-511": "RCE",  # Logic/Time Bomb
    "CWE-130": "MEM",  # Improper Handling of Length Parameter
    "CWE-444": "VULN",  # HTTP Request Smuggling
    "CWE-113": "VULN",  # HTTP Response Splitting
    "CWE-99": "PATH",  # Improper Control of Resource Identifiers (Resource Injection)
    # Deprecated/Legacy CWEs - map to most appropriate type
    "CWE-17": "VULN",  # DEPRECATED: Code
    "CWE-18": "VULN",  # DEPRECATED: Source Code
    "CWE-19": "VULN",  # Data Processing Errors
    "CWE-189": "MEM",  # Numeric Errors
    "CWE-254": "AUTH",  # 7PK - Security Features
    "CWE-255": "AUTH",  # Credentials Management Errors
    "CWE-310": "CRYPT",  # Cryptographic Issues
    "CWE-311": "INFO",  # Missing Encryption of Sensitive Data
    "CWE-388": "DOS",  # 7PK - Errors
    "CWE-399": "DOS",  # Resource Management Errors
    # Additional common CWEs (added for comprehensive coverage)
    "CWE-284": "PRIV",  # Improper Access Control
    "CWE-285": "AUTH",  # Improper Authorization
    "CWE-639": "AUTH",  # Authorization Bypass Through User-Controlled Key (IDOR)
    "CWE-942": "INFO",  # Permissive Cross-domain Policy (CORS)
    "CWE-441": "SSRF",  # Unintended Proxy or Intermediary
    "CWE-915": "RCE",  # Improperly Controlled Modification of Dynamically-Determined Object Attributes
    "CWE-1035": "VULN",  # OWASP Top Ten 2017 Category A6
    "CWE-1104": "INFO",  # Use of Unmaintained Third Party Components
    "CWE-1395": "PRIV",  # Dependency on Vulnerable Third-Party Component
    "CWE-937": "RCE",  # Using Components with Known Vulnerabilities
    "CWE-1333": "DOS",  # Inefficient Regular Expression Complexity (ReDoS)
    "CWE-1327": "CMDI",  # Binding to an Unrestricted IP Address
    "CWE-943": "SQLI",  # Improper Neutralization of Special Elements in Data Query Logic
    "CWE-610": "PATH",  # Externally Controlled Reference to a Resource in Another Sphere
    "CWE-472": "AUTH",  # External Control of Assumed-Immutable Web Parameter
    "CWE-706": "PATH",  # Use of Incorrectly-Resolved Name or Reference
    "CWE-829": "VULN",  # Inclusion of Functionality from Untrusted Control Sphere
    "CWE-912": "RCE",  # Hidden Functionality (backdoor)
    "CWE-1386": "AUTH",  # Insecure Operation on Windows Junction / Mount Point
    # Additional CWEs for complete coverage (iteration 2)
    "CWE-117": "INFO",  # Improper Output Neutralization for Logs (Log Injection)
    "CWE-1220": "PRIV",  # Insufficient Granularity of Access Control
    "CWE-384": "AUTH",  # Session Fixation
    "CWE-425": "AUTH",  # Direct Request (Forced Browsing)
    "CWE-426": "RCE",  # Untrusted Search Path (DLL hijacking)
    "CWE-427": "RCE",  # Uncontrolled Search Path Element (DLL hijacking)
    "CWE-428": "RCE",  # Unquoted Search Path or Element
    "CWE-565": "AUTH",  # Reliance on Cookies without Validation
    "CWE-613": "AUTH",  # Insufficient Session Expiration
    "CWE-614": "INFO",  # Sensitive Cookie without 'Secure' Attribute
    "CWE-759": "CRYPT",  # Use of a One-Way Hash without a Salt
}

# Type display info: (label, rich_color)
TYPE_STYLES: dict[str, tuple[str, str]] = {
    # Critical - Remote Code Execution (bright red background)
    "RCE": ("RCE", "bold white on red"),
    "CMDI": ("CMDI", "bold white on red"),
    # High - Memory/Deserialization (dark red background)
    "DESR": ("DESR", "bold white on dark_red"),
    "MEM": ("MEM", "bold white on dark_red"),
    # High - Authentication/Authorization (magenta background)
    "AUTH": ("AUTH", "bold white on magenta"),
    "PRIV": ("PRIV", "bold white on dark_orange"),
    # High - Injection attacks (yellow/orange backgrounds)
    "SQLI": ("SQLI", "bold black on yellow"),
    "SSRF": ("SSRF", "bold black on cyan"),
    "XXE": ("XXE", "bold black on bright_yellow"),
    "LDAP": ("LDAP", "bold black on bright_yellow"),
    "SSTI": ("SSTI", "bold white on orange3"),
    # High - File access vulnerabilities (orange backgrounds)
    "PATH": ("PATH", "bold white on dark_orange3"),
    "UPLD": ("UPLD", "bold white on red3"),
    "LFI": ("LFI", "bold white on dark_orange3"),
    "RFI": ("RFI", "bold white on indian_red"),
    # Medium - Client-side attacks (blue/purple backgrounds)
    "XSS": ("XSS", "bold white on blue"),
    "CSRF": ("CSRF", "bold white on purple"),
    "REDIR": ("REDIR", "bold white on purple4"),
    # Low - Informational/DoS/Crypto (gray/dim backgrounds)
    "INFO": ("INFO", "bold white on grey35"),
    "DOS": ("DOS", "bold white on grey42"),
    "CRYPT": ("CRYPT", "bold white on grey50"),
    "CONF": ("CONF", "bold white on grey46"),  # Misconfiguration
    "VULN": ("VULN", "bold white on blue3"),  # Generic vulnerability
}

# Keyword patterns for type detection (ordered by severity)
# This is created once at module level for performance
KEYWORD_PATTERNS: list[tuple[list[str], str]] = [
    # Critical - RCE/Code Execution (including expression language injection)
    (
        [
            "remote code execution",
            "execute arbitrary code",
            "code execution vulnerability",
            "allows remote attackers to execute",
            "rce vulnerability",
            "execute code remotely",
            "ognl injection",
            "ognl expression",
            "expression language injection",
            "el injection",
            "spel injection",
            "spring expression",
            "mvel injection",
            "jexl injection",
            "java expression injection",
            "eval injection",
            "arbitrary code execution",
            "execute arbitrary",
            "code injection",
            "script evaluation",
            "execute script",
            "invoke arbitrary",
            "call arbitrary",
        ],
        "RCE",
    ),
    # Command Injection
    (
        [
            "command injection",
            "os command injection",
            "shell command injection",
            "arbitrary command",
            "execute commands",
            "inject commands",
            "system command",
            "shell execution",
            "execute shell",
            "subprocess injection",
        ],
        "CMDI",
    ),
    # Deserialization
    (
        [
            "deserialization",
            "deserialize",
            "insecure deserialization",
            "unsafe deserialization",
            "object injection",
            "pickle",
            "unserialize",
            "java serialization",
            "serialized object",
            "marshal",
            "yaml.load",
            "yaml.unsafe_load",
            "readobject",
            "gadget chain",
        ],
        "DESR",
    ),
    # Memory Corruption
    (
        [
            "buffer overflow",
            "stack overflow",
            "heap overflow",
            "memory corruption",
            "use-after-free",
            "use after free",
            "double free",
            "out-of-bounds write",
            "out-of-bounds read",
            "null pointer dereference",
            "integer overflow",
            "format string",
            "type confusion",
            "heap corruption",
            "stack buffer",
            "heap buffer",
            "memory safety",
            "bounds check",
            "array index",
            "off-by-one",
        ],
        "MEM",
    ),
    # Authentication Bypass
    (
        [
            "authentication bypass",
            "auth bypass",
            "bypass authentication",
            "improper authentication",
            "broken authentication",
            "authentication vulnerability",
            "credential bypass",
            "login bypass",
            "unauthorized access",
            "missing authentication",
            "weak authentication",
            "session fixation",
            "session hijack",
            "jwt",
            "oauth bypass",
            "sso bypass",
            "saml bypass",
            "kerberos",
            "ntlm relay",
        ],
        "AUTH",
    ),
    # Privilege Escalation
    (
        [
            "privilege escalation",
            "privesc",
            "elevation of privilege",
            "gain elevated",
            "escalate privileges",
            "local privilege",
            "root access",
            "admin access",
            "sudo",
            "setuid",
            "capability",
            "kernel privilege",
            "container escape",
            "sandbox escape",
            "gain root",
            "become root",
            "escalate to admin",
        ],
        "PRIV",
    ),
    # SQL Injection
    (
        [
            "sql injection",
            "sqli",
            "blind sql",
            "union-based sql",
            "error-based sql",
            "time-based sql",
            "boolean-based sql",
            "second-order sql",
            "nosql injection",
            "orm injection",
            "hibernate injection",
            "database injection",
        ],
        "SQLI",
    ),
    # SSRF
    (
        [
            "ssrf",
            "server-side request forgery",
            "server side request forgery",
            "internal request",
            "blind ssrf",
            "url fetch",
            "fetch url",
        ],
        "SSRF",
    ),
    # XXE
    (
        [
            "xxe",
            "xml external entity",
            "xml injection",
            "xml parser",
            "dtd injection",
            "xml entity",
            "external dtd",
            "billion laughs",
        ],
        "XXE",
    ),
    # Path Traversal
    (
        [
            "path traversal",
            "directory traversal",
            "dot dot slash",
            "../",
            "traverse directory",
            "arbitrary file read",
            "file path manipulation",
            "absolute path",
            "relative path",
            "path manipulation",
            "zip slip",
            "symlink attack",
            "file read vulnerability",
        ],
        "PATH",
    ),
    # File Upload
    (
        [
            "file upload",
            "arbitrary file upload",
            "unrestricted file",
            "malicious file upload",
            "arbitrary file write",
            "write arbitrary file",
            "upload vulnerability",
            "webshell upload",
            "shell upload",
            "dangerous file type",
        ],
        "UPLD",
    ),
    # SSTI
    (
        [
            "template injection",
            "ssti",
            "server-side template injection",
            "jinja injection",
            "twig injection",
            "freemarker injection",
            "velocity injection",
            "pebble injection",
            "smarty injection",
            "thymeleaf injection",
        ],
        "SSTI",
    ),
    # LFI/RFI
    (["local file inclusion", "lfi vulnerability", "file inclusion vulnerability"], "LFI"),
    (["remote file inclusion", "rfi vulnerability"], "RFI"),
    # XSS
    (
        [
            "cross-site scripting",
            "xss vulnerability",
            "reflected xss",
            "stored xss",
            "dom-based xss",
            "script injection",
            "html injection",
            "self-xss",
            "persistent xss",
            "non-persistent xss",
        ],
        "XSS",
    ),
    # CSRF
    (["cross-site request forgery", "csrf", "request forgery", "csrf token"], "CSRF"),
    # Open Redirect
    (
        [
            "open redirect",
            "url redirect",
            "redirect vulnerability",
            "url redirection",
            "redirect injection",
        ],
        "REDIR",
    ),
    # LDAP Injection
    (["ldap injection", "ldap query injection"], "LDAP"),
    # Information Disclosure
    (
        [
            "information disclosure",
            "sensitive information",
            "data exposure",
            "information leak",
            "expose sensitive",
            "credential exposure",
            "data leak",
            "sensitive data",
            "information exposure",
            "secrets exposure",
            "api key exposure",
        ],
        "INFO",
    ),
    # Denial of Service
    (
        [
            "denial of service",
            "dos vulnerability",
            "resource exhaustion",
            "crash the service",
            "infinite loop",
            "excessive resource",
            "memory exhaustion",
            "cpu exhaustion",
            "amplification attack",
            "zip bomb",
            "billion laughs",
            "algorithmic complexity",
            "regex dos",
            "redos",
        ],
        "DOS",
    ),
    # Cryptographic Issues
    (
        [
            "weak encryption",
            "cryptographic weakness",
            "weak cipher",
            "predictable random",
            "hardcoded key",
            "weak hash",
            "certificate validation",
            "improper certificate",
            "ssl bypass",
            "tls bypass",
            "certificate pinning",
            "insecure ssl",
            "insecure tls",
            "weak ssl",
            "weak tls",
            "cryptographic",
            "md5",
            "sha1",
            "des ",
            "rc4",
            "padding oracle",
        ],
        "CRYPT",
    ),
    # Supply Chain / Dependency Confusion
    (
        [
            "supply chain",
            "dependency confusion",
            "typosquatting",
            "malicious package",
            "package hijacking",
            "compromised dependency",
            "backdoor in",
            "trojanized",
            "malicious npm",
            "malicious pypi",
            "malicious gem",
            "poisoned package",
        ],
        "RCE",
    ),
    # DLL/Library Hijacking (leads to RCE)
    (
        [
            "dll hijacking",
            "dll injection",
            "library hijacking",
            "dll search order",
            "dll side-loading",
            "dll preloading",
            "dylib hijacking",
            "so hijacking",
            "binary planting",
            "insecure library loading",
        ],
        "RCE",
    ),
    # IDOR / Broken Access Control
    (
        [
            "idor",
            "insecure direct object",
            "broken access control",
            "horizontal privilege",
            "vertical privilege",
            "object reference",
            "parameter tampering",
            "forced browsing",
            "access control bypass",
            "broken object level authorization",
            "bola",
        ],
        "AUTH",
    ),
    # GraphQL Security
    (
        [
            "graphql injection",
            "graphql introspection",
            "graphql dos",
            "graphql batching",
            "graphql depth limit",
            "graphql query complexity",
        ],
        "VULN",
    ),
    # WebSocket Security
    (["websocket hijacking", "websocket injection", "cswsh", "cross-site websocket"], "VULN"),
    # Container/K8s Security
    (
        [
            "kubernetes vulnerability",
            "k8s vulnerability",
            "pod escape",
            "node takeover",
            "kubelet",
            "etcd exposure",
            "container breakout",
            "docker escape",
            "cgroup escape",
            "namespace escape",
        ],
        "PRIV",
    ),
    # Server-Side Prototype Pollution
    (["prototype pollution", "__proto__", "constructor pollution", "object prototype"], "RCE"),
]

# vuln_types mapping for fast lookup
VULN_TYPE_MAPPING: dict[str, str] = {
    # Code Execution
    "RCE": "RCE",
    "Remote Code Execution": "RCE",
    "Code Execution": "RCE",
    "Arbitrary Code Execution": "RCE",
    "Code Injection": "RCE",
    # Command Injection
    "Command Injection": "CMDI",
    "OS Command Injection": "CMDI",
    "Shell Injection": "CMDI",
    "CMDI": "CMDI",
    # Authentication
    "Auth Bypass": "AUTH",
    "Authentication Bypass": "AUTH",
    "Broken Authentication": "AUTH",
    "IDOR": "AUTH",
    "Insecure Direct Object Reference": "AUTH",
    "Authorization Bypass": "AUTH",
    "Session Fixation": "AUTH",
    "Session Hijacking": "AUTH",
    # Privilege
    "Privilege Escalation": "PRIV",
    "PrivEsc": "PRIV",
    "EoP": "PRIV",
    "Elevation of Privilege": "PRIV",
    "Local Privilege Escalation": "PRIV",
    # SQL Injection
    "SQL Injection": "SQLI",
    "SQLi": "SQLI",
    "NoSQL Injection": "SQLI",
    # Server-Side Request Forgery
    "SSRF": "SSRF",
    "Server-Side Request Forgery": "SSRF",
    # Deserialization
    "Deserialization": "DESR",
    "Insecure Deserialization": "DESR",
    "Object Injection": "DESR",
    # Memory Corruption
    "Memory Corruption": "MEM",
    "Buffer Overflow": "MEM",
    "Heap Overflow": "MEM",
    "Stack Overflow": "MEM",
    "Use-After-Free": "MEM",
    "Double Free": "MEM",
    "Out-of-Bounds Write": "MEM",
    "Out-of-Bounds Read": "MEM",
    "Integer Overflow": "MEM",
    "Type Confusion": "MEM",
    # Path Traversal
    "Path Traversal": "PATH",
    "Directory Traversal": "PATH",
    "Arbitrary File Read": "PATH",
    "File Path Manipulation": "PATH",
    # XXE
    "XXE": "XXE",
    "XML External Entity": "XXE",
    "XML Injection": "XXE",
    # XSS
    "XSS": "XSS",
    "Cross-Site Scripting": "XSS",
    "Reflected XSS": "XSS",
    "Stored XSS": "XSS",
    "DOM XSS": "XSS",
    # File Upload
    "File Upload": "UPLD",
    "Arbitrary File Upload": "UPLD",
    "Unrestricted File Upload": "UPLD",
    # File Inclusion
    "LFI": "LFI",
    "Local File Inclusion": "LFI",
    "RFI": "RFI",
    "Remote File Inclusion": "RFI",
    # Template Injection
    "SSTI": "SSTI",
    "Template Injection": "SSTI",
    "Server-Side Template Injection": "SSTI",
    # Information Disclosure
    "Info Leak": "INFO",
    "Information Disclosure": "INFO",
    "Information Leak": "INFO",
    "Data Exposure": "INFO",
    "Sensitive Data Exposure": "INFO",
    # Denial of Service
    "DoS": "DOS",
    "Denial of Service": "DOS",
    "Resource Exhaustion": "DOS",
    "ReDoS": "DOS",
    "Regex DoS": "DOS",
    # Cryptographic
    "Crypto": "CRYPT",
    "Cryptographic": "CRYPT",
    "Weak Encryption": "CRYPT",
    # CSRF
    "CSRF": "CSRF",
    "Cross-Site Request Forgery": "CSRF",
    # Open Redirect
    "Open Redirect": "REDIR",
    "URL Redirect": "REDIR",
    # LDAP
    "LDAP Injection": "LDAP",
    # Supply Chain
    "Supply Chain": "RCE",
    "Malicious Package": "RCE",
    # Container/K8s
    "Container Escape": "PRIV",
    "Sandbox Escape": "PRIV",
}

# =============================================================================
# CACHING AND UTILITY FUNCTIONS
# =============================================================================

# PERFORMANCE: Type result cache - stores computed (formatted, raw) tuples by CVE ID
# LRU-style cache with max size to prevent unbounded memory growth
# Thread-safe with lock to prevent race conditions in async/threaded contexts
_TYPE_CACHE: dict[str, tuple[str, str]] = {}
_TYPE_CACHE_LOCK = threading.Lock()
_TYPE_CACHE_MAX_SIZE = 5000  # Max entries in cache


def _format_vuln_type(type_code: str) -> tuple[str, str]:
    """Format a type code with color. Uses module-level TYPE_STYLES."""
    if type_code in TYPE_STYLES:
        label, color = TYPE_STYLES[type_code]
        return f"[{color}]{label}[/]", label
    return f"[blue]{type_code}[/]", type_code


def clear_type_cache() -> None:
    """Clear the type cache. Call when data is reloaded.

    Thread-safe: uses lock to prevent race conditions.
    """
    with _TYPE_CACHE_LOCK:
        _TYPE_CACHE.clear()


def _cache_type_result(cve_id: str, result: tuple[str, str]) -> None:
    """Cache a type result with LRU-style eviction.

    Thread-safe: uses lock to prevent race conditions during cache operations.
    """
    with _TYPE_CACHE_LOCK:
        # Evict oldest entries if cache is full (simple FIFO eviction)
        if len(_TYPE_CACHE) >= _TYPE_CACHE_MAX_SIZE:
            # Remove first 100 entries (oldest)
            keys_to_remove = list(_TYPE_CACHE.keys())[:100]
            for key in keys_to_remove:
                del _TYPE_CACHE[key]
        _TYPE_CACHE[cve_id] = result


def _compute_vuln_type(cve: CVEStock) -> str:
    """Compute the vulnerability type code for a CVE.

    This is the core detection logic - returns raw type code.
    Uses module-level constants for performance.
    """
    # 1. Check CWE first - most reliable
    if cve.cwe:
        cwe_list = []
        # Handle JSON array format: ["CWE-22", "CWE-79"]
        if cve.cwe.startswith("["):
            try:
                cwe_list = json.loads(cve.cwe)
            except json.JSONDecodeError:
                cwe_list = [cve.cwe]
        else:
            # Handle comma-separated format: "CWE-22, CWE-79"
            cwe_list = cve.cwe.replace(" ", "").split(",")

        for cwe_item in cwe_list:
            cwe_clean = cwe_item.strip().upper().replace('"', "").replace("'", "")
            if cwe_clean in CWE_TYPE_MAP:
                return CWE_TYPE_MAP[cwe_clean]

    # 2. Check vuln_types list (uses module-level VULN_TYPE_MAPPING)
    if cve.vuln_types:
        for vtype in cve.vuln_types:
            if vtype in VULN_TYPE_MAPPING:
                return VULN_TYPE_MAPPING[vtype]

    # 3. Check is_rce flag
    if cve.is_rce:
        return "RCE"

    # 4. Keyword detection from description/title (uses module-level KEYWORD_PATTERNS)
    desc = (cve.description or "").lower()
    title = (cve.title or "").lower()
    text = f"{desc} {title}"

    for keywords, vuln_type in KEYWORD_PATTERNS:
        for kw in keywords:
            if kw in text:
                return vuln_type

    # 5. Smart fallback based on context clues
    if any(x in text for x in ["arbitrary", "execute", "inject", "exploit"]):
        if "file" in text:
            return "UPLD"
        if "script" in text:
            return "XSS"
        return "VULN"

    if any(x in text for x in ["bypass", "circumvent", "evade"]):
        return "AUTH"

    if any(x in text for x in ["overflow", "corrupt", "crash"]):
        return "MEM"

    if any(x in text for x in ["disclose", "leak", "expose", "sensitive"]):
        return "INFO"

    if any(x in text for x in ["denial", "unavailable", "exhaust"]):
        return "DOS"

    # 6. CVSS-based fallback (if high severity with network vector)
    if cve.cvss_v3_score:
        if cve.cvss_v3_score >= 9.0:
            if cve.attack_vector == "network" and cve.requires_auth == "false":
                return "RCE"  # Critical + Network + NoAuth = likely RCE
            return "VULN"
        elif cve.cvss_v3_score >= 7.0:
            return "VULN"

    # 7. Final fallback - always return something meaningful
    if cve.attack_vector == "network":
        return "VULN"  # Network vulnerability
    if cve.attack_vector == "local":
        return "PRIV"  # Local = likely privilege related

    # Absolute final fallback - NEVER return ???
    return "CONF"  # Configuration/Other issue


def get_vuln_type_display(cve: CVEStock) -> tuple[str, str]:
    """Get primary vulnerability type and color for display.

    Returns (formatted_label, raw_label) - makes it immediately clear what the CVE does.
    NEVER returns ??? - always identifies a type using CWE, keywords, or smart fallback.

    PERFORMANCE:
    - Uses module-level constants (CWE_TYPE_MAP, TYPE_STYLES, KEYWORD_PATTERNS)
    - Results cached per CVE ID to avoid recalculation when displayed in multiple places

    Thread-safe: cache operations are protected by lock.
    """
    # PERF: Check cache first (thread-safe read)
    with _TYPE_CACHE_LOCK:
        cached = _TYPE_CACHE.get(cve.cve_id)
        if cached is not None:
            return cached

    # Compute the type and format it (outside lock for performance)
    type_code = _compute_vuln_type(cve)
    result = _format_vuln_type(type_code)

    # Cache with LRU-style eviction and return
    _cache_type_result(cve.cve_id, result)
    return result
