"""
Compliance Framework Crosswalk for Nyxel.

Maps each CWE Nyxel can actually detect to the specific controls/requirements
in the frameworks clients most commonly need audit evidence against: OWASP
Top 10 (2021), PCI-DSS v4.0, SOC 2 (Trust Services Criteria), ISO/IEC
27001:2022 Annex A, and NIST SP 800-53 Rev 5.

Scoped deliberately to the CWEs Nyxel's own CVSS_DATABASE actually uses
(core/cvss_scorer.py) rather than attempting a generic, exhaustive
CWE-to-everything crosswalk — the value here is "here is compliance
evidence for what this scan actually tested," not a copy of a public
mapping table Nyxel can't back up with real findings.

This is presentation/reporting data, not a certification: passing Nyxel's
scan against these controls is evidence that contributes to an audit, not
a substitute for a certified assessor's sign-off. Framed that way
deliberately in how it's surfaced in reports (see report_manager.py's
compliance section), since overstating "Nyxel certifies you as PCI
compliant" would be the kind of claim that gets a vendor's report
challenged by a client's actual auditor.
"""

# framework_name -> {control_id: control_title}, used only to pretty-print
# a control ID that appears in COMPLIANCE_MAP without repeating the title
# at every mapping site.
FRAMEWORK_LABELS = {
    "owasp_top10_2021": "OWASP Top 10 (2021)",
    "pci_dss_v4": "PCI-DSS v4.0",
    "soc2": "SOC 2 (Trust Services Criteria)",
    "iso27001_2022": "ISO/IEC 27001:2022 Annex A",
    "nist_800_53": "NIST SP 800-53 Rev 5",
}

COMPLIANCE_MAP = {
    "CWE-22": {  # Path Traversal
        "owasp_top10_2021": ["A01:2021 - Broken Access Control"],
        "pci_dss_v4": ["6.2.4 - Software engineering techniques for public-facing web apps"],
        "soc2": ["CC6.1 - Logical Access Security"],
        "iso27001_2022": ["A.8.26 - Application Security Requirements"],
        "nist_800_53": ["AC-3 Access Enforcement", "SI-10 Information Input Validation"],
    },
    "CWE-78": {  # OS Command Injection
        "owasp_top10_2021": ["A03:2021 - Injection"],
        "pci_dss_v4": ["6.2.4 - Software engineering techniques for public-facing web apps"],
        "soc2": ["CC6.1 - Logical Access Security", "CC7.1 - System Operations"],
        "iso27001_2022": ["A.8.28 - Secure Coding"],
        "nist_800_53": ["SI-10 Information Input Validation"],
    },
    "CWE-79": {  # XSS
        "owasp_top10_2021": ["A03:2021 - Injection"],
        "pci_dss_v4": ["6.2.4 - Software engineering techniques for public-facing web apps"],
        "soc2": ["CC6.1 - Logical Access Security"],
        "iso27001_2022": ["A.8.28 - Secure Coding"],
        "nist_800_53": ["SI-10 Information Input Validation"],
    },
    "CWE-89": {  # SQL Injection
        "owasp_top10_2021": ["A03:2021 - Injection"],
        "pci_dss_v4": ["6.2.4 - Software engineering techniques for public-facing web apps"],
        "soc2": ["CC6.1 - Logical Access Security"],
        "iso27001_2022": ["A.8.28 - Secure Coding"],
        "nist_800_53": ["SI-10 Information Input Validation"],
    },
    "CWE-200": {  # Information Exposure
        "owasp_top10_2021": ["A01:2021 - Broken Access Control", "A04:2021 - Insecure Design"],
        "pci_dss_v4": ["6.2.4 - Software engineering techniques for public-facing web apps"],
        "soc2": ["CC6.1 - Logical Access Security"],
        "iso27001_2022": ["A.5.34 - Privacy and Protection of PII", "A.8.10 - Information Deletion"],
        "nist_800_53": ["SI-11 Error Handling"],
    },
    "CWE-307": {  # Excessive Authentication Attempts / Credential Stuffing
        "owasp_top10_2021": ["A07:2021 - Identification and Authentication Failures"],
        "pci_dss_v4": ["8.3.4 - Invalid authentication attempt lockout"],
        "soc2": ["CC6.1 - Logical Access Security"],
        "iso27001_2022": ["A.8.5 - Secure Authentication"],
        "nist_800_53": ["AC-7 Unsuccessful Logon Attempts", "IA-5 Authenticator Management"],
    },
    "CWE-311": {  # Missing Encryption of Sensitive Data
        "owasp_top10_2021": ["A02:2021 - Cryptographic Failures"],
        "pci_dss_v4": ["3.5 - Primary account number protection", "4.2 - Strong cryptography for transmission"],
        "soc2": ["CC6.1 - Logical Access Security", "CC6.7 - Data Transmission and Disposal"],
        "iso27001_2022": ["A.8.24 - Use of Cryptography"],
        "nist_800_53": ["SC-13 Cryptographic Protection"],
    },
    "CWE-347": {  # Improper Verification of Cryptographic Signature
        "owasp_top10_2021": ["A02:2021 - Cryptographic Failures"],
        "pci_dss_v4": ["6.2.4 - Software engineering techniques for public-facing web apps"],
        "soc2": ["CC6.1 - Logical Access Security"],
        "iso27001_2022": ["A.8.24 - Use of Cryptography"],
        "nist_800_53": ["IA-5 Authenticator Management", "SC-13 Cryptographic Protection"],
    },
    "CWE-384": {  # Session Fixation
        "owasp_top10_2021": ["A07:2021 - Identification and Authentication Failures"],
        "pci_dss_v4": ["8.2.1 - Unique user identification", "6.2.4 - Software engineering techniques"],
        "soc2": ["CC6.1 - Logical Access Security"],
        "iso27001_2022": ["A.8.5 - Secure Authentication"],
        "nist_800_53": ["SC-23 Session Authenticity"],
    },
    "CWE-434": {  # Unrestricted File Upload
        "owasp_top10_2021": ["A04:2021 - Insecure Design"],
        "pci_dss_v4": ["6.2.4 - Software engineering techniques for public-facing web apps"],
        "soc2": ["CC6.1 - Logical Access Security"],
        "iso27001_2022": ["A.8.28 - Secure Coding"],
        "nist_800_53": ["SI-10 Information Input Validation"],
    },
    "CWE-444": {  # HTTP Request Smuggling
        "owasp_top10_2021": ["A05:2021 - Security Misconfiguration"],
        "pci_dss_v4": ["6.2.4 - Software engineering techniques for public-facing web apps"],
        "soc2": ["CC6.1 - Logical Access Security", "CC7.1 - System Operations"],
        "iso27001_2022": ["A.8.20 - Networks Security"],
        "nist_800_53": ["SC-7 Boundary Protection"],
    },
    "CWE-489": {  # Debug Mode Enabled
        "owasp_top10_2021": ["A05:2021 - Security Misconfiguration"],
        "pci_dss_v4": ["2.2.5 - Vendor default accounts/settings hardened"],
        "soc2": ["CC7.1 - System Operations"],
        "iso27001_2022": ["A.8.9 - Configuration Management"],
        "nist_800_53": ["CM-7 Least Functionality"],
    },
    "CWE-502": {  # Insecure Deserialization
        "owasp_top10_2021": ["A08:2021 - Software and Data Integrity Failures"],
        "pci_dss_v4": ["6.2.4 - Software engineering techniques for public-facing web apps"],
        "soc2": ["CC6.1 - Logical Access Security"],
        "iso27001_2022": ["A.8.28 - Secure Coding"],
        "nist_800_53": ["SI-10 Information Input Validation"],
    },
    "CWE-521": {  # Weak Password Requirements
        "owasp_top10_2021": ["A07:2021 - Identification and Authentication Failures"],
        "pci_dss_v4": ["8.3.6 - Minimum password complexity/length"],
        "soc2": ["CC6.1 - Logical Access Security"],
        "iso27001_2022": ["A.8.5 - Secure Authentication"],
        "nist_800_53": ["IA-5 Authenticator Management"],
    },
    "CWE-540": {  # Inclusion of Sensitive Information in Source Code
        "owasp_top10_2021": ["A02:2021 - Cryptographic Failures", "A05:2021 - Security Misconfiguration"],
        "pci_dss_v4": ["6.2.4 - Software engineering techniques for public-facing web apps"],
        "soc2": ["CC6.1 - Logical Access Security"],
        "iso27001_2022": ["A.8.9 - Configuration Management"],
        "nist_800_53": ["CM-7 Least Functionality"],
    },
    "CWE-601": {  # Open Redirect
        "owasp_top10_2021": ["A01:2021 - Broken Access Control"],
        "pci_dss_v4": ["6.2.4 - Software engineering techniques for public-facing web apps"],
        "soc2": ["CC6.1 - Logical Access Security"],
        "iso27001_2022": ["A.8.28 - Secure Coding"],
        "nist_800_53": ["SI-10 Information Input Validation"],
    },
    "CWE-613": {  # Insufficient Session Expiration
        "owasp_top10_2021": ["A07:2021 - Identification and Authentication Failures"],
        "pci_dss_v4": ["8.2.8 - Idle session timeout (≤ 15 minutes)"],
        "soc2": ["CC6.1 - Logical Access Security"],
        "iso27001_2022": ["A.8.5 - Secure Authentication"],
        "nist_800_53": ["AC-12 Session Termination"],
    },
    "CWE-639": {  # IDOR / Authorization Bypass Through User-Controlled Key
        "owasp_top10_2021": ["A01:2021 - Broken Access Control"],
        "pci_dss_v4": ["7.2 - Access control system defined and configured"],
        "soc2": ["CC6.1 - Logical Access Security", "CC6.3 - Access Removal/Modification"],
        "iso27001_2022": ["A.8.3 - Information Access Restriction"],
        "nist_800_53": ["AC-3 Access Enforcement", "AC-6 Least Privilege"],
    },
    "CWE-693": {  # Protection Mechanism Failure (missing security headers)
        "owasp_top10_2021": ["A05:2021 - Security Misconfiguration"],
        "pci_dss_v4": ["6.2.4 - Software engineering techniques for public-facing web apps"],
        "soc2": ["CC7.1 - System Operations"],
        "iso27001_2022": ["A.8.9 - Configuration Management"],
        "nist_800_53": ["CM-6 Configuration Settings"],
    },
    "CWE-770": {  # Allocation of Resources Without Limits (rate limiting)
        "owasp_top10_2021": ["A04:2021 - Insecure Design"],
        "pci_dss_v4": ["6.2.4 - Software engineering techniques for public-facing web apps"],
        "soc2": ["CC7.1 - System Operations"],
        "iso27001_2022": ["A.8.6 - Capacity Management"],
        "nist_800_53": ["SC-5 Denial of Service Protection"],
    },
    "CWE-798": {  # Hardcoded Credentials
        "owasp_top10_2021": ["A02:2021 - Cryptographic Failures", "A07:2021 - Identification and Authentication Failures"],
        "pci_dss_v4": ["8.6.1 - Application/system accounts managed", "6.2.4 - Software engineering techniques"],
        "soc2": ["CC6.1 - Logical Access Security"],
        "iso27001_2022": ["A.8.24 - Use of Cryptography", "A.5.17 - Authentication Information"],
        "nist_800_53": ["IA-5 Authenticator Management"],
    },
    "CWE-799": {  # Improper Control of Interaction Frequency (bot/scraping)
        "owasp_top10_2021": ["A04:2021 - Insecure Design"],
        "pci_dss_v4": ["6.2.4 - Software engineering techniques for public-facing web apps"],
        "soc2": ["CC7.1 - System Operations"],
        "iso27001_2022": ["A.8.6 - Capacity Management"],
        "nist_800_53": ["SC-5 Denial of Service Protection"],
    },
    "CWE-916": {  # Insufficient Computational Effort (weak hashing / pass-the-hash)
        "owasp_top10_2021": ["A02:2021 - Cryptographic Failures"],
        "pci_dss_v4": ["3.5.1 - PAN rendered unreadable", "8.3.2 - Strong cryptography for authentication"],
        "soc2": ["CC6.1 - Logical Access Security"],
        "iso27001_2022": ["A.8.24 - Use of Cryptography"],
        "nist_800_53": ["IA-5 Authenticator Management"],
    },
    "CWE-918": {  # SSRF
        "owasp_top10_2021": ["A10:2021 - Server-Side Request Forgery"],
        "pci_dss_v4": ["6.2.4 - Software engineering techniques for public-facing web apps"],
        "soc2": ["CC6.1 - Logical Access Security", "CC7.1 - System Operations"],
        "iso27001_2022": ["A.8.20 - Networks Security", "A.8.28 - Secure Coding"],
        "nist_800_53": ["SC-7 Boundary Protection", "SI-10 Information Input Validation"],
    },
    "CWE-942": {  # Permissive CORS
        "owasp_top10_2021": ["A05:2021 - Security Misconfiguration"],
        "pci_dss_v4": ["6.2.4 - Software engineering techniques for public-facing web apps"],
        "soc2": ["CC6.1 - Logical Access Security"],
        "iso27001_2022": ["A.8.9 - Configuration Management", "A.8.20 - Networks Security"],
        "nist_800_53": ["SC-7 Boundary Protection", "CM-6 Configuration Settings"],
    },
    "CWE-863": {  # Incorrect Authorization (used for compounded exploit-chain findings)
        "owasp_top10_2021": ["A01:2021 - Broken Access Control"],
        "pci_dss_v4": ["7.2 - Access control system defined and configured"],
        "soc2": ["CC6.1 - Logical Access Security", "CC6.3 - Access Removal/Modification"],
        "iso27001_2022": ["A.8.3 - Information Access Restriction"],
        "nist_800_53": ["AC-3 Access Enforcement", "AC-6 Least Privilege"],
    },
    "CWE-611": {  # XML External Entity
        "owasp_top10_2021": ["A05:2021 - Security Misconfiguration"],
        "pci_dss_v4": ["6.2.4 - Software engineering techniques for public-facing web apps"],
        "soc2": ["CC6.1 - Logical Access Security"],
        "iso27001_2022": ["A.8.28 - Secure Coding"],
        "nist_800_53": ["SI-10 Information Input Validation", "CM-7 Least Functionality"],
    },
    "CWE-776": {  # XML entity expansion (billion laughs)
        "owasp_top10_2021": ["A05:2021 - Security Misconfiguration"],
        "pci_dss_v4": ["6.2.4 - Software engineering techniques for public-facing web apps"],
        "soc2": ["A1.2 - Availability Protections"],
        "iso27001_2022": ["A.8.28 - Secure Coding"],
        "nist_800_53": ["SC-5 Denial-of-Service Protection", "SI-10 Information Input Validation"],
    },
    "CWE-943": {  # NoSQL Injection
        "owasp_top10_2021": ["A03:2021 - Injection"],
        "pci_dss_v4": ["6.2.4 - Software engineering techniques for public-facing web apps"],
        "soc2": ["CC6.1 - Logical Access Security"],
        "iso27001_2022": ["A.8.28 - Secure Coding"],
        "nist_800_53": ["SI-10 Information Input Validation"],
    },
    "CWE-1336": {  # Server-Side Template Injection
        "owasp_top10_2021": ["A03:2021 - Injection"],
        "pci_dss_v4": ["6.2.4 - Software engineering techniques for public-facing web apps"],
        "soc2": ["CC6.1 - Logical Access Security", "CC7.1 - System Operations"],
        "iso27001_2022": ["A.8.28 - Secure Coding"],
        "nist_800_53": ["SI-10 Information Input Validation"],
    },
    "CWE-1104": {  # Use of Unmaintained Third-Party Components
        "owasp_top10_2021": ["A06:2021 - Vulnerable and Outdated Components"],
        "pci_dss_v4": ["6.3.2 - Inventory of bespoke/custom/third-party software", "6.3.3 - Vulnerability patching"],
        "soc2": ["CC7.1 - System Operations"],
        "iso27001_2022": ["A.8.8 - Management of Technical Vulnerabilities"],
        "nist_800_53": ["SI-2 Flaw Remediation", "RA-5 Vulnerability Monitoring and Scanning"],
    },
}

_SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}


def get_compliance_mappings(cwe: str) -> dict:
    """
    Returns {framework_key: [control_id, ...]} for the given CWE, or {} if
    this CWE isn't in the crosswalk (e.g. the "CWE-000" unknown-finding
    default — deliberately unmapped rather than guessed).
    """
    return COMPLIANCE_MAP.get(cwe, {})


def summarize_compliance_coverage(flat_findings: list) -> dict:
    """
    Aggregates a scan's findings into per-framework control coverage:

        {
          "pci_dss_v4": {
            "label": "PCI-DSS v4.0",
            "controls": {
              "6.2.4 - ...": {"finding_count": 3, "max_severity": "Critical", "finding_names": [...]},
              ...
            }
          },
          ...
        }

    This is the "what did this scan actually test against your compliance
    obligations" view — built strictly from findings Nyxel produced this
    run, not a static claim of blanket coverage.
    """
    frameworks: dict = {}

    for finding in flat_findings:
        cwe = (finding.get("cvss") or {}).get("cwe")
        if not cwe:
            continue
        mapping = get_compliance_mappings(cwe)
        if not mapping:
            continue
        severity = finding.get("severity", "Info")
        if severity not in _SEVERITY_RANK:
            severity = "Info"

        for framework_key, control_ids in mapping.items():
            fw_bucket = frameworks.setdefault(framework_key, {
                "label": FRAMEWORK_LABELS.get(framework_key, framework_key),
                "controls": {},
            })
            for control_id in control_ids:
                control_bucket = fw_bucket["controls"].setdefault(control_id, {
                    "finding_count": 0, "max_severity": "Info", "finding_names": [],
                })
                control_bucket["finding_count"] += 1
                if finding.get("name") not in control_bucket["finding_names"]:
                    control_bucket["finding_names"].append(finding.get("name"))
                if _SEVERITY_RANK[severity] > _SEVERITY_RANK[control_bucket["max_severity"]]:
                    control_bucket["max_severity"] = severity

    return frameworks
