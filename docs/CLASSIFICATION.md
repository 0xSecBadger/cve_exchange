# Classification Engine - CVE Exchange

## Overview

The classification engine automatically detects vulnerability types from multiple sources:

1. **CWE (95% confidence)** - Direct CWE → Type mapping
2. **Keywords (85% confidence)** - Regex patterns in descriptions
3. **Context (70% confidence)** - Inference from CVSS and other metadata

```
┌─────────────────────────────────────────────────────────────────┐
│                    Classification Pipeline                       │
├─────────────────────────────────────────────────────────────────┤
│                                                                  │
│  CVE Input                                                       │
│      │                                                           │
│      ├──► CWE Mapping ──────► 95% confidence ──┐                │
│      │                                          │                │
│      ├──► Keyword Detection ──► 85% confidence ─┼──► vuln_types │
│      │                                          │                │
│      └──► Context Analysis ──► 70% confidence ──┘                │
│                                                                  │
└─────────────────────────────────────────────────────────────────┘
```

---

## Detected Vulnerability Types

| Code | Type | Description |
|------|------|-------------|
| **RCE** | Remote Code Execution | Remote code execution |
| **CMDI** | Command Injection | OS command injection |
| **SQLI** | SQL Injection | SQL injection |
| **XSS** | Cross-Site Scripting | Cross-site scripting |
| **PATH** | Path Traversal | Directory traversal |
| **UPLD** | File Upload | Dangerous file upload |
| **SSRF** | Server-Side Request Forgery | Server-side request forgery |
| **XXE** | XML External Entity | XML external entities |
| **AUTH** | Auth Bypass | Authentication bypass |
| **PRIV** | Privilege Escalation | Privilege elevation |
| **MEM** | Memory Corruption | Memory corruption |
| **DESR** | Deserialization | Insecure deserialization |
| **INFO** | Information Disclosure | Information disclosure |
| **DOS** | Denial of Service | Denial of service |
| **CRYPT** | Cryptographic Issues | Cryptographic problems |
| **CSRF** | Cross-Site Request Forgery | Request forgery |
| **REDIR** | Open Redirect | Open redirect |
| **LDAP** | LDAP Injection | LDAP injection |
| **SSTI** | Template Injection | Template injection |
| **CONF** | Configuration Issue | Configuration problem |
| **VULN** | Generic Vulnerability | Generic vulnerability |

---

## CWE Mappings

### RCE (Remote Code Execution)

```python
RCE_CWES = {
    # Code Injection
    94,   # Code Injection
    95,   # Dynamically Evaluated Code
    96,   # Statically Saved Code
    470,  # Externally-Controlled Class Selection

    # Command Injection
    77,   # Command Injection
    78,   # OS Command Injection
    88,   # Argument Injection

    # Deserialization
    502,  # Deserialization of Untrusted Data

    # Expression Language
    917,  # EL Injection
    1336, # Template Injection

    # Memory Corruption
    119, 120, 121, 122, 123, 124, 125, 126, 127,
    131, 134, 170, 415, 416, 787, 788, 843,
}
```

### Authentication Bypass

```python
AUTH_BYPASS_CWES = {
    287,  # Improper Authentication
    288,  # Authentication Bypass via Alternate Path
    290,  # Authentication Bypass by Spoofing
    294,  # Authentication Bypass by Capture-replay
    295,  # Improper Certificate Validation
    302,  # Auth Bypass by Assumed-Immutable Data
    306,  # Missing Authentication for Critical Function
    798,  # Use of Hard-coded Credentials
    # ... 20+ CWEs
}
```

### Privilege Escalation

```python
PRIVESC_CWES = {
    250,  # Execution with Unnecessary Privileges
    266,  # Incorrect Privilege Assignment
    269,  # Improper Privilege Management
    272,  # Least Privilege Violation
    276,  # Incorrect Default Permissions
    732,  # Incorrect Permission Assignment
    863,  # Incorrect Authorization
    # ... 15+ CWEs
}
```

### SQL Injection

```python
SQLI_CWES = {
    89,   # SQL Injection
    564,  # SQL Injection: Hibernate
    943,  # Improper Neutralization in Data Query Logic
}
```

### SSRF

```python
SSRF_CWES = {
    918,  # Server-Side Request Forgery
}
```

### Path Traversal

```python
PATH_TRAVERSAL_CWES = {
    22,   # Path Traversal
    23,   # Relative Path Traversal
    24,   # '../filedir'
    25,   # '/../filedir'
    26,   # '/dir/../filename'
    27,   # 'dir/../../filename'
    36,   # Absolute Path Traversal
    # ... 20+ variants
}
```

### XSS

```python
XSS_CWES = {
    79,   # Cross-site Scripting
    80,   # Script-Related HTML Tags
    81,   # Script in Error Message
    82,   # Script in Attributes
    83,   # Script in Attributes in Web Page
    84,   # Encoded URI Schemes
    85,   # Doubled Character XSS
    86,   # Invalid Characters in Identifiers
    87,   # Alternate XSS Syntax
}
```

### XXE

```python
XXE_CWES = {
    611,  # XML External Entity Reference
    776,  # Recursive Entity References in DTDs
    827,  # Document Type Definition Control
}
```

### File Upload

```python
FILE_UPLOAD_CWES = {
    434,  # Unrestricted Upload of Dangerous File Type
    436,  # Interpretation Conflict
    646,  # Reliance on File Name/Extension
}
```

### Memory Corruption

```python
MEMORY_CORRUPTION_CWES = {
    119,  # Buffer Overflow
    120,  # Buffer Copy without Size Check
    121,  # Stack-based Buffer Overflow
    122,  # Heap-based Buffer Overflow
    125,  # Out-of-bounds Read
    190,  # Integer Overflow
    191,  # Integer Underflow
    415,  # Double Free
    416,  # Use After Free
    476,  # NULL Pointer Dereference
    787,  # Out-of-bounds Write
    843,  # Type Confusion
    # ... 20+ CWEs
}
```

### Information Disclosure

```python
INFO_DISCLOSURE_CWES = {
    200,  # Exposure of Sensitive Information
    209,  # Error Message Information Exposure
    312,  # Cleartext Storage
    319,  # Cleartext Transmission
    532,  # Information in Log File
    # ... 15+ CWEs
}
```

---

## Keyword Patterns

### RCE Keywords

```python
RCE_KEYWORDS = [
    r'\bremote\s+code\s+execution\b',
    r'\b(?:RCE)\b',
    r'\barbitrary\s+code\s+execution\b',
    r'\bexecute\s+arbitrary\s+code\b',
    r'\bcommand\s+injection\b',
    r'\bos\s+command\s+injection\b',
    r'\bshell\s+command\s+injection\b',
    r'\bdeserialization\s+(?:attack|vulnerabilit)\b',
    r'\bserver.?side\s+template\s+injection\b',
    r'\bJNDI\s+injection\b',
    # ... 20+ patterns
]
```

### Authentication Bypass Keywords

```python
AUTH_BYPASS_KEYWORDS = [
    r'\bauthentication\s+bypass\b',
    r'\bbypass(?:es|ing)?\s+authentication\b',
    r'\bpre-?auth(?:entication)?\s+(?:vulnerabilit|RCE)\b',
    r'\bunauthenticated\s+(?:attack|access|remote)\b',
    r'\bwithout\s+authentication\b',
    r'\bmissing\s+authentication\b',
]
```

### Privilege Escalation Keywords

```python
PRIVESC_KEYWORDS = [
    r'\bprivilege\s+escalation\b',
    r'\belevat(?:e|ion\s+of)\s+privilege',
    r'\blocal\s+privilege\s+escalation\b',
    r'\bgain\s+(?:elevated|root|admin)\s+(?:privileges?|access)\b',
    r'\bescalate\s+(?:to\s+)?(?:root|admin|system)\b',
]
```

### SQL Injection Keywords

```python
SQLI_KEYWORDS = [
    r'\bSQL\s+injection\b',
    r'\bSQLi\b',
    r'\bblind\s+SQL\b',
    r'\btime.?based\s+SQL\b',
    r'\bunion.?based\s+SQL\b',
]
```

### SSRF Keywords

```python
SSRF_KEYWORDS = [
    r'\bserver.?side\s+request\s+forgery\b',
    r'\bSSRF\b',
    r'\bblind\s+SSRF\b',
]
```

### Memory Corruption Keywords

```python
MEMORY_CORRUPTION_KEYWORDS = [
    r'\bbuffer\s+overflow\b',
    r'\bstack\s+(?:buffer\s+)?overflow\b',
    r'\bheap\s+(?:buffer\s+)?overflow\b',
    r'\buse.?after.?free\b',
    r'\bUAF\b',
    r'\bdouble\s+free\b',
    r'\bmemory\s+corruption\b',
    r'\bout.?of.?bounds\s+(?:read|write)\b',
    r'\btype\s+confusion\b',
]
```

### Deserialization Keywords

```python
DESERIALIZATION_KEYWORDS = [
    r'\binsecure\s+deserialization\b',
    r'\bdeserialization\s+(?:of\s+)?untrusted\b',
    r'\bpickle\s+(?:injection|deserialization)\b',
    r'\bJava\s+deserialization\b',
    r'\bPHP\s+(?:object\s+)?(?:injection|deserialization)\b',
]
```

---

## Classification API

### Main Function

```python
def classify_cve(
    description: str | None = None,
    cwe: str | None = None,
    cvss_vector: str | None = None,
    cvss_score: float | None = None,
) -> ClassificationResult:
    """
    Classifies a CVE and determines its vulnerability types.

    Returns:
        ClassificationResult:
            - is_rce: bool
            - vuln_types: list[str]
            - confidence: float (0.0-1.0)
            - evidence: list[dict]
    """
```

### ClassificationResult

```python
@dataclass
class ClassificationResult:
    is_rce: bool = False
    vuln_types: list[str] = field(default_factory=list)
    confidence: float = 0.0
    evidence: list[dict[str, Any]] = field(default_factory=list)
```

### Evidence Format

```python
{
    "field": "cwe",           # or "description"
    "source": "CWE database", # or "keyword match"
    "excerpt": "CWE-78 is classified as RCE-related",
    "confidence": 0.95,
}
```

### Batch Classification

```python
def batch_classify(
    cve_data: list[dict[str, Any]],
) -> dict[str, ClassificationResult]:
    """
    Classifies multiple CVEs at once.

    Args:
        cve_data: List of dicts with cve_id, description, cwe, cvss_vector

    Returns:
        Dict {cve_id: ClassificationResult}
    """
```

---

## Confidence Levels

| Source | Confidence | Justification |
|--------|------------|---------------|
| **CWE Mapping** | 0.95 | Official MITRE classification |
| **Keyword RCE** | 0.85 | Explicit pattern but description may be ambiguous |
| **Keyword Auth** | 0.85 | Explicit pattern |
| **Keyword SQLi** | 0.85 | Very specific pattern |
| **Keyword Memory** | 0.80 | May be DoS rather than RCE |
| **Context Fallback** | 0.70 | Indirect inference |

---

## Execution Pipeline

### In the Sync Engine

```python
# sync.py - _calculate_scores()
from .classify import classify_cve

for cve in cves_to_process:
    # Get data
    description = cve.description
    cwe = cve.cwe
    cvss_vector = cve.cvss_v3_vector

    # Classify
    result = classify_cve(
        description=description,
        cwe=cwe,
        cvss_vector=cvss_vector,
    )

    # Update Intel
    intel.is_rce = result.is_rce
    intel.vuln_types = json.dumps(result.vuln_types)
```

### In the TUI

The TUI uses additional local detection to guarantee 100% recognition:

```python
# tui/app.py - _compute_vuln_type()
def _compute_vuln_type(self, stock: CVEStock) -> str:
    """
    Guarantees a type is ALWAYS returned (never ???).

    Fallback chain:
    1. CWE mapping
    2. vuln_types from Intel
    3. is_rce flag
    4. Keyword detection
    5. Context inference
    6. "CONF" (configuration issue)
    """
```

---

## Classification Example

### Input

```python
classify_cve(
    description="A buffer overflow in libfoo allows remote code execution",
    cwe="CWE-121",
    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
)
```

### Output

```python
ClassificationResult(
    is_rce=True,
    vuln_types=["Memory Corruption", "RCE"],
    confidence=0.95,
    evidence=[
        {
            "field": "cwe",
            "source": "CWE database",
            "excerpt": "CWE-121 is classified as RCE-related",
            "confidence": 0.95,
        },
        {
            "field": "cwe",
            "source": "CWE database",
            "excerpt": "CWE-121 indicates memory corruption",
            "confidence": 0.90,
        },
        {
            "field": "description",
            "source": "keyword match",
            "excerpt": "remote code execution",
            "confidence": 0.85,
        },
    ]
)
```

---

## System Guarantees

1. **100% Recognition** - The TUI never shows "???" for a type
2. **Evidence-based** - Every classification has documented evidence
3. **Conservative** - When in doubt, don't over-classify
4. **Deterministic** - Same inputs = same outputs
5. **Extensible** - Easy to add new types and patterns
