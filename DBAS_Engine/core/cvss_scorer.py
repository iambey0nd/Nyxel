"""
CVSS 3.1 Severity Scoring Utility for Nyxel.

Maps vulnerability names to standardized CVSS 3.1 scores, severity labels,
and vector strings. Used by ReportManager and POCGenerator to attach
industry-standard severity ratings to findings.
"""

# CVSS 3.1 Severity Thresholds:
#   Critical: 9.0 - 10.0
#   High:     7.0 - 8.9
#   Medium:   4.0 - 6.9
#   Low:      0.1 - 3.9
#   Info:     0.0

CVSS_DATABASE = {
    # Authentication & Credential Attacks
    "Credential_Stuffing": {
        "score": 9.8,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe": "CWE-307",
        "description": "Valid credentials discovered via credential stuffing attack"
    },
    "Dictionary_Attack": {
        "score": 9.1,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "cwe": "CWE-521",
        "description": "Valid password found via dictionary/brute-force attack"
    },
    "Rainbow_Pass_The_Hash": {
        "score": 8.6,
        "severity": "High",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "cwe": "CWE-916",
        "description": "Endpoint accepted hashed password instead of plaintext"
    },

    # Session Management
    "Token_Replay": {
        "score": 8.1,
        "severity": "High",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "cwe": "CWE-613",
        "description": "Session token remains valid after user logout"
    },
    "Session_Fixation": {
        "score": 7.5,
        "severity": "High",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cwe": "CWE-384",
        "description": "Session ID not regenerated after authentication"
    },
    "Cookie_Missing_HttpOnly": {
        "score": 5.3,
        "severity": "Medium",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "cwe": "CWE-1004",
        "description": "Session cookie set without the HttpOnly flag — readable by client-side JavaScript"
    },
    "Cookie_Missing_Secure": {
        "score": 5.3,
        "severity": "Medium",
        "vector": "CVSS:3.1/AV:A/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "cwe": "CWE-614",
        "description": "Cookie set without the Secure flag on an HTTPS site — can be sent in the clear if a page ever loads over HTTP"
    },
    "Cookie_Missing_SameSite": {
        "score": 3.1,
        "severity": "Low",
        "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:N/I:L/A:N",
        "cwe": "CWE-352",
        "description": "Cookie set without an explicit SameSite attribute — relies on the browser's default rather than the application stating its own policy"
    },
    "Concurrent_Session_Abuse": {
        "score": 5.4,
        "severity": "Medium",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:N",
        "cwe": "CWE-613",
        "description": "No limit on concurrent sessions per account"
    },
    "Session_No_Client_Expiry": {
        "score": 3.1,
        "severity": "Low",
        "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "cwe": "CWE-613",
        "description": "Session cookie has no Max-Age/Expires attribute"
    },
    "Session_Timeout_Not_Enforced": {
        "score": 6.5,
        "severity": "Medium",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        "cwe": "CWE-613",
        "description": "Idle session remains valid indefinitely with no server-side timeout"
    },

    # Distributed / Multi-IP Load
    "Distributed_Attack_No_IP_Defense": {
        "score": 6.5,
        "severity": "Medium",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H",
        "cwe": "CWE-770",
        "description": "No defense activated against genuinely distributed (multi-IP) request load"
    },
    "Distributed_Attack_Breaking_Point": {
        "score": 0.0,
        "severity": "Info",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
        "cwe": "CWE-770",
        "description": "Informational: defense activation point measured under distributed multi-IP load"
    },

    # Rate Limiting & API Abuse
    "Rate_Limit_Bypass": {
        "score": 5.3,
        "severity": "Medium",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
        "cwe": "CWE-770",
        "description": "No rate limiting enforced on API endpoint"
    },
    "Excessive_Data_Exposure": {
        "score": 5.3,
        "severity": "Medium",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "cwe": "CWE-213",
        "description": "API response includes sensitive fields beyond what the client needs"
    },
    "Mass_Assignment": {
        "score": 7.3,
        "severity": "High",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N",
        "cwe": "CWE-915",
        "description": "Endpoint accepts and processes an unexpected privileged field from client input"
    },

    # Bot Detection
    "Playwright_Headless_Bypass": {
        "score": 6.5,
        "severity": "Medium",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "cwe": "CWE-799",
        "description": "Bot detection bypassed using headless browser evasion"
    },
    "Scraper_Bypass": {
        "score": 5.0,
        "severity": "Medium",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "cwe": "CWE-799",
        "description": "Web scraping defenses bypassed"
    },

    # Fairness Issues
    "False_Positive_Block": {
        "score": 3.7,
        "severity": "Low",
        "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L",
        "cwe": "CWE-693",
        "description": "Legitimate user blocked by security controls (false positive)"
    },
    "False_Negative_Bypass": {
        "score": 4.3,
        "severity": "Medium",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "cwe": "CWE-693",
        "description": "Attacker traffic not detected by security controls (false negative)"
    },

    # Injection Attacks (New modules)
    "SQL_Injection": {
        "score": 9.8,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe": "CWE-89",
        "description": "SQL injection vulnerability detected"
    },
    "SQL_Injection_Boolean": {
        "score": 8.6,
        "severity": "High",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cwe": "CWE-89",
        "description": "Boolean-based blind SQL injection detected"
    },
    "SQL_Injection_Time": {
        "score": 8.6,
        "severity": "High",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cwe": "CWE-89",
        "description": "Time-based blind SQL injection detected"
    },
    "Command_Injection": {
        "score": 9.8,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe": "CWE-78",
        "description": "OS command injection confirmed — injected marker command was executed "
                       "and its output reflected in the response"
    },
    "Command_Injection_Time": {
        "score": 8.6,
        "severity": "High",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cwe": "CWE-78",
        "description": "Time-based blind OS command injection detected"
    },
    "Server_Side_Template_Injection": {
        "score": 9.8,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe": "CWE-1336",
        "description": "User input is evaluated by a server-side template engine -- in most engines "
                       "this leads directly to remote code execution"
    },
    "XXE_File_Read": {
        "score": 9.1,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:H",
        "cwe": "CWE-611",
        "description": "XML external entity read a server file and returned its content"
    },
    "XXE_External_Entity": {
        "score": 7.5,
        "severity": "High",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cwe": "CWE-611",
        "description": "XML parser resolves external entities (shown by its load error)"
    },
    "XML_Entity_Expansion": {
        "score": 5.3,
        "severity": "Medium",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L",
        "cwe": "CWE-776",
        "description": "XML parser processes DTD entities, allowing entity-expansion denial of service"
    },
    "NoSQL_Injection": {
        "score": 9.1,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "cwe": "CWE-943",
        "description": "Query operators from user input reach the database (database error disclosed)"
    },
    "NoSQL_Injection_Boolean": {
        "score": 8.2,
        "severity": "High",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N",
        "cwe": "CWE-943",
        "description": "Query operators from user input change query results (e.g. login bypass with $ne)"
    },
    "LDAP_Injection": {
        "score": 9.1,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "cwe": "CWE-90",
        "description": "LDAP injection detected via directory-library error disclosure — unsanitized "
                       "input reaching an LDAP filter"
    },
    "LDAP_Injection_Boolean": {
        "score": 7.5,
        "severity": "High",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cwe": "CWE-90",
        "description": "Boolean-based blind LDAP injection detected"
    },
    "XPath_Injection": {
        "score": 9.1,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "cwe": "CWE-643",
        "description": "XPath injection detected via XML-library error disclosure — unsanitized "
                       "input reaching an XPath query"
    },
    "XPath_Injection_Boolean": {
        "score": 7.5,
        "severity": "High",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cwe": "CWE-643",
        "description": "Boolean-based blind XPath injection detected"
    },
    "Weak_Randomness_Duplicate": {
        "score": 9.1,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "cwe": "CWE-330",
        "description": "Session/CSRF token reused an identical value across independent, unrelated requests"
    },
    "Weak_Randomness_Sequential": {
        "score": 8.6,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cwe": "CWE-330",
        "description": "Session/CSRF token values increment sequentially like a counter rather than a PRNG"
    },
    "Weak_Randomness_Timestamp": {
        "score": 7.5,
        "severity": "High",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cwe": "CWE-330",
        "description": "Session/CSRF token appears seeded from wall-clock time, narrowing the brute-force search space"
    },
    "Weak_Randomness_Low_Entropy": {
        "score": 6.5,
        "severity": "Medium",
        "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cwe": "CWE-330",
        "description": "Session/CSRF token shows low observed entropy across sampled values relative to the sample-size ceiling"
    },

    # XSS Attacks
    "Reflected_XSS": {
        "score": 6.1,
        "severity": "Medium",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "cwe": "CWE-79",
        "description": "Reflected cross-site scripting vulnerability detected"
    },
    # Added for xss_scanner.py's schema-aware JSON-body fuzzing
    # (_test_json_body_reflection): deliberately a distinct, lower-severity
    # entry from Reflected_XSS above, not a duplicate -- a JSON API response
    # reflecting an unescaped <script> payload is real evidence of missing
    # output sanitization, but is NOT itself confirmed DOM execution (a JSON
    # response isn't parsed as HTML by the caller), unlike Reflected_XSS
    # which requires the browser to have actually rendered/executed the
    # payload. Previously unregistered here, which silently fell back to
    # _DEFAULT_CVSS (score 0.0, CWE-000, "Informational finding") --
    # confirmed in practice generating a PoC script/report page for this
    # finding with a placeholder CWE and a 0.0 score next to a "LOW"
    # severity label, an internally inconsistent read for a report meant to
    # demonstrate rigor.
    "XSS_JSON_Body_Reflection_Suggestive": {
        "score": 2.0,
        "severity": "Low",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
        "cwe": "CWE-79",
        "description": "A JSON API response reflects an injected script-tag payload verbatim, unescaped — "
                       "not confirmed DOM execution on its own, but real evidence of missing output "
                       "sanitization that becomes exploitable XSS if this value is later rendered "
                       "elsewhere (e.g. a stored/second-order path) without escaping"
    },

    # Access Control
    "IDOR": {
        "score": 7.5,
        "severity": "High",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        "cwe": "CWE-639",
        "description": "Insecure Direct Object Reference — unauthorized resource access"
    },
    "Unauthenticated_Privileged_Access": {
        "score": 9.1,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "cwe": "CWE-306",
        "description": "Admin/management functionality reachable with no authentication at all"
    },
    "Possible_Broken_Function_Level_Auth": {
        "score": 6.5,
        "severity": "Medium",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N",
        "cwe": "CWE-285",
        "description": "Admin/management functionality reachable using a non-admin session — needs manual confirmation of the account's actual role"
    },

    # Open Redirect
    "Open_Redirect": {
        "score": 4.7,
        "severity": "Medium",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:N/I:L/A:N",
        "cwe": "CWE-601",
        "description": "Open redirect allowing redirection to external domains"
    },
    
    # SAST / Codebase Vulnerability Mapping
    "Hardcoded_Secret": {
        "score": 8.9,
        "severity": "High",
        "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:N",
        "cwe": "CWE-798",
        "description": "Hardcoded secret, API key, password, or credentials found in source code"
    },
    "Command_Injection_Pattern": {
        "score": 8.8,
        "severity": "High",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "cwe": "CWE-78",
        "description": "Potential command injection sink identified in dynamic shell execution call"
    },
    "Insecure_Deserialization_Pattern": {
        "score": 8.8,
        "severity": "High",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H",
        "cwe": "CWE-502",
        "description": "Insecure deserialization library sink used (e.g. pickle, yaml)"
    },
    "SQL_Concatenation_Pattern": {
        "score": 8.6,
        "severity": "High",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
        "cwe": "CWE-89",
        "description": "Insecure SQL query concatenation/string construction pattern found"
    },
    "Debug_Mode_Enabled": {
        "score": 5.3,
        "severity": "Medium",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "cwe": "CWE-489",
        "description": "Debug mode or verbose logging configurations enabled in source settings"
    },
    "XSS_InnerHTML_Pattern": {
        "score": 6.1,
        "severity": "Medium",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        "cwe": "CWE-79",
        "description": "Unescaped DOM writing node (e.g., innerHTML, dangerouslySetInnerHTML) found in frontend"
    },
    "Static_Security_Issue": {
        "score": 5.0,
        "severity": "Medium",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
        "cwe": "CWE-200",
        "description": "Static codebase analysis finding"
    },
    "SCA_Vulnerability": {
        "score": 7.5,
        "severity": "High",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe": "CWE-1104",
        "description": "Use of unmaintained or vulnerable third-party components"
    },
    "Container_OS_Package_Vulnerability": {
        "score": 7.5,
        "severity": "High",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe": "CWE-1104",
        "description": "Known-vulnerable OS package baked into a container image"
    },
    "Container_App_Dependency_Vulnerability": {
        "score": 7.5,
        "severity": "High",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe": "CWE-1104",
        "description": "Known-vulnerable application dependency found already baked into a container image layer, not caught by an OS package manager"
    },
    "Network_Exposed_Service": {
        "score": 8.1,
        "severity": "High",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "cwe": "CWE-306",
        "description": "A service that carries no authentication by default, transmits credentials in plaintext, or grants remote administrative access is directly reachable"
    },

    # CORS
    "CORS_Misconfiguration": {
        "score": 7.5,
        "severity": "High",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cwe": "CWE-942",
        "description": "Overly permissive CORS policy — Access-Control-Allow-Origin reflects an "
                       "untrusted origin (severity escalates to Critical when combined with "
                       "Access-Control-Allow-Credentials: true)"
    },

    # SSRF
    "SSRF_Confirmed": {
        "score": 9.1,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
        "cwe": "CWE-918",
        "description": "Server-side request forgery confirmed via reflected cloud metadata / "
                       "internal service content"
    },
    "SSRF_Suggestive": {
        "score": 3.7,
        "severity": "Low",
        "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "cwe": "CWE-918",
        "description": "Response behavior differs for internal-looking targets vs. an unreachable "
                       "external host — needs manual confirmation, not an auto-confirmed SSRF"
    },

    # LFI / Path Traversal
    "LFI_File_Disclosure": {
        "score": 9.1,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cwe": "CWE-22",
        "description": "Local file inclusion / path traversal — arbitrary server file content disclosed"
    },
    "LFI_PHP_Source_Disclosure": {
        "score": 8.6,
        "severity": "High",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cwe": "CWE-540",
        "description": "Application source code disclosed via php://filter wrapper LFI — commonly "
                       "reveals further hardcoded secrets/credentials"
    },
    "LFI_Existence_Oracle": {
        "score": 7.5,
        "severity": "High",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cwe": "CWE-22",
        "description": "Boolean-based blind path traversal — response differs based on whether the "
                       "traversal-controlled target path exists, though no file content was disclosed"
    },

    # JWT
    "JWT_Weak_Secret": {
        "score": 9.8,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe": "CWE-798",
        "description": "JWT signed with a common/default secret — attacker can forge arbitrary "
                       "valid tokens"
    },
    "JWT_Alg_None_Bypass": {
        "score": 9.8,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe": "CWE-347",
        "description": "Server accepts a JWT with alg=none and no signature — complete "
                       "authentication bypass"
    },
    "JWT_Kid_Null_Byte_Bypass": {
        "score": 9.1,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "cwe": "CWE-347",
        "description": "JWT 'kid' header is trusted as a raw verification-key file path, allowing "
                       "an attacker to redirect it to a known-empty file and forge a valid signature"
    },
    "JWT_Expired_Token_Accepted": {
        "score": 7.5,
        "severity": "High",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "cwe": "CWE-613",
        "description": "Server accepts a JWT past its own 'exp' claim — token expiry not enforced"
    },
    "JWT_Sensitive_Payload_Data": {
        "score": 3.1,
        "severity": "Low",
        "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "cwe": "CWE-311",
        "description": "JWT payload contains sensitive-looking claims — JWTs are base64-encoded, "
                       "NOT encrypted, and readable by anyone holding the token"
    },
    "JWT_No_Expiry": {
        "score": 3.1,
        "severity": "Low",
        "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "cwe": "CWE-613",
        "description": "JWT has no 'exp' claim — a single leaked token remains valid indefinitely"
    },

    # File Upload
    "File_Upload_RCE": {
        "score": 10.0,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "cwe": "CWE-434",
        "description": "Unrestricted file upload led to confirmed remote code execution"
    },
    "File_Upload_Unrestricted_Type": {
        "score": 7.5,
        "severity": "High",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:N/I:H/A:N",
        "cwe": "CWE-434",
        "description": "Dangerous file type accepted and stored (served as static content, not "
                       "executed) — enables stored content attacks (e.g. HTML/SVG stored XSS) and "
                       "storage abuse"
    },

    # HTTP Request Smuggling
    "HTTP_Request_Smuggling_Signal": {
        "score": 7.5,
        "severity": "High",
        "vector": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "cwe": "CWE-444",
        "description": "Timing signal suggesting Content-Length/Transfer-Encoding desync — needs "
                       "manual confirmation with a differential technique before treating as confirmed"
    },

    # Access Control (cross-session confirmation)
    "IDOR_Cross_Session": {
        "score": 9.1,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        "cwe": "CWE-639",
        "description": "A second, independently authenticated account accessed data belonging to "
                       "a different account — confirmed horizontal privilege escalation"
    },

    # Security Headers
    "Missing_Security_Header": {
        "score": 5.3,
        "severity": "Medium",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N",
        "cwe": "CWE-693",
        "description": "Site-wide security header missing (HSTS/CSP/X-Frame-Options/etc.) — "
                       "specific risk and severity vary by which header"
    },

    # Session Management (new checks)
    "No_Concurrent_Session_Limit": {
        "score": 3.1,
        "severity": "Low",
        "vector": "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N",
        "cwe": "CWE-613",
        "description": "No limit observed on simultaneous active sessions per account — policy "
                       "observation, not inherently a vulnerability depending on the application's "
                       "own concurrent-session requirements"
    },
    "No_Session_Timeout": {
        "score": 3.1,
        "severity": "Low",
        "vector": "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N",
        "cwe": "CWE-613",
        "description": "Session remains valid after a period of client inactivity with no "
                       "server-side idle timeout enforced"
    },

    # Exploit Chains (core/exploit_chain_analyzer.py) — each combines two or
    # more of this scan's OWN findings into a compounded attack path. Score
    # is deliberately at or above the highest-scoring individual component,
    # since the whole point is that the combination is more severe than
    # either finding reported alone.
    "ExploitChain_jwt_forgery_idor": {
        "score": 10.0,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "cwe": "CWE-863",
        "description": "Exploit chain: JWT forgery combined with broken object-level authorization "
                       "enables full account takeover of any user"
    },
    "ExploitChain_sqli_credential_cracking": {
        "score": 9.9,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N",
        "cwe": "CWE-89",
        "description": "Exploit chain: SQL injection combined with weak credential hashing enables "
                       "mass credential compromise"
    },
    "ExploitChain_lfi_upload_rce": {
        "score": 10.0,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "cwe": "CWE-434",
        "description": "Exploit chain: local file inclusion combined with unrestricted file upload "
                       "enables remote code execution, even though neither finding achieved execution "
                       "in isolation"
    },
    "ExploitChain_cors_data_exfil": {
        "score": 9.5,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:N/A:N",
        "cwe": "CWE-942",
        "description": "Exploit chain: permissive CORS combined with a sensitive-data-exposing finding "
                       "enables silent cross-origin exfiltration of authenticated data"
    },
    "ExploitChain_session_idor_pivot": {
        "score": 9.1,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N",
        "cwe": "CWE-639",
        "description": "Exploit chain: session-management weakness combined with broken object-level "
                       "authorization enables horizontal privilege escalation via a captured session"
    },
    "ExploitChain_bruteforce_to_authenticated_vuln": {
        "score": 9.3,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "cwe": "CWE-307",
        "description": "Exploit chain: weak login brute-force protection provides the authenticated "
                       "foothold needed to reach an otherwise-unreachable post-authentication vulnerability"
    },
    "ExploitChain_stored_xss_no_csp": {
        "score": 9.4,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N",
        "cwe": "CWE-79",
        "description": "Exploit chain: stored XSS combined with a missing Content-Security-Policy "
                       "removes the browser-level control that would have partially mitigated the payload"
    },
    "ExploitChain_ssrf_rce_pivot": {
        "score": 9.8,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
        "cwe": "CWE-918",
        "description": "Exploit chain: SSRF pivot to internal services/cloud metadata combined with "
                       "confirmed code execution on the same host turns an isolated compromise into a "
                       "credential-holding pivot point"
    },

    # XSS (stored)
    "Stored_XSS": {
        "score": 9.0,
        "severity": "Critical",
        "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N",
        "cwe": "CWE-79",
        "description": "Stored cross-site scripting — payload persists and executes for every "
                       "subsequent visitor, not just the submitting session"
    },
}

# How confident Nyxel actually is that a finding is real, as a percentage --
# NOT a flat constant across every finding (a prior version hardcoded
# "conf": 95 on every single DAST finding in server.py regardless of
# module or evidence, which collapses the moment anyone compares two
# findings of obviously different certainty side by side). Tiered by HOW
# the finding was established, not hand-tuned per vuln_name -- 65+
# individually-chosen magic numbers would just trade one unauditable
# number for sixty-five, with no more real grounding than the single one
# it replaced.
#
# Tiers, highest to lowest certainty:
#   AUTHORITATIVE (95): matched against an external, versioned vulnerability
#     database (OSV.dev, trivy's own DB) using the database's own
#     range-matching logic, not a Nyxel heuristic.
#   CONFIRMED (90): the default. Nyxel observed the actual exploit outcome
#     or a deterministic fact (a login that succeeded, a payload that
#     executed, a header that is absent, a redirect that was followed) --
#     this is the bulk of Nyxel's findings.
#   PROBABILISTIC (72): the underlying signal is inherently noisy even when
#     Nyxel's own logic is correct -- nmap's service-fingerprinting can
#     misidentify a service (confirmed in practice: macOS AirPlay/
#     ControlCenter ports 5000/7000 fingerprinted as "rtsp"), and a timing
#     side-channel (SQLi time-based) has statistical noise error-based/
#     boolean-based confirmation doesn't.
#   HEURISTIC (60): a static pattern match with no dynamic confirmation at
#     all -- semgrep/regex-class detection (the "_Pattern"/"_Suggestive"/
#     "_Signal" suffix and "Possible_" prefix are this codebase's own
#     naming convention for exactly this category), which carries a real,
#     well-known false-positive rate industry-wide.
AUTHORITATIVE_CONFIDENCE = 95
CONFIRMED_CONFIDENCE = 90
PROBABILISTIC_CONFIDENCE = 72
HEURISTIC_CONFIDENCE = 60

_AUTHORITATIVE_SOURCE_NAMES = {
    "SCA_Vulnerability", "Container_OS_Package_Vulnerability", "Container_App_Dependency_Vulnerability",
}
_PROBABILISTIC_NAMES = {
    "Network_Exposed_Service", "SQL_Injection_Time", "Command_Injection_Time",
    "Weak_Randomness_Timestamp", "Weak_Randomness_Low_Entropy",
}
_HEURISTIC_NAMES = {"Static_Security_Issue", "Hardcoded_Secret"}
_HEURISTIC_SUFFIXES = ("_Pattern", "_Suggestive", "_Signal")
_HEURISTIC_PREFIXES = ("Possible_",)


def _default_confidence(vuln_name: str) -> int:
    if vuln_name in _AUTHORITATIVE_SOURCE_NAMES:
        return AUTHORITATIVE_CONFIDENCE
    if vuln_name in _PROBABILISTIC_NAMES:
        return PROBABILISTIC_CONFIDENCE
    if (vuln_name in _HEURISTIC_NAMES
            or vuln_name.endswith(_HEURISTIC_SUFFIXES)
            or vuln_name.startswith(_HEURISTIC_PREFIXES)):
        return HEURISTIC_CONFIDENCE
    return CONFIRMED_CONFIDENCE

# Default entry for unknown vulnerability types
_DEFAULT_CVSS = {
    "score": 0.0,
    "severity": "Info",
    "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
    "cwe": "CWE-000",
    "description": "Informational finding"
}


# Representative score for each severity band -- used to correct the
# static CVSS_DATABASE score when a module reports a DIFFERENT severity
# for a specific instance than the table's single default. Several modules
# log multiple distinct severities under the same vuln_name (e.g.
# cors_checker.py's CORS_Misconfiguration is Critical/High/Medium depending
# on the specific origin-validation flaw and whether credentials are
# allowed; apex_collector_wrapper.py's Missing_Security_Header varies by
# which header is missing) -- CVSS_DATABASE has room for only one static
# score per name, so without this a finding's displayed severity label and
# its CVSS score can silently disagree (confirmed: "MEDIUM (7.5)" -- 7.5 is
# within the High band per the thresholds above, not Medium).
_SEVERITY_BAND_SCORE = {
    "critical": 9.5,
    "high": 7.5,
    "medium": 5.5,
    "low": 2.0,
    "info": 0.0,
}


def get_cvss(vuln_name: str, severity_override: str = None) -> dict:
    """
    Look up the CVSS data for a vulnerability name.
    Returns a dict with: score, severity, vector, cwe, description.
    Falls back to a default Info-level entry for unknown names.

    severity_override: the ACTUAL severity this specific finding instance
    was reported at (e.g. from log_poc_event's severity= argument), which
    can legitimately differ from CVSS_DATABASE's single default entry for
    this vuln_name -- see _SEVERITY_BAND_SCORE's docstring above. When
    given and it disagrees with the table's severity, the score is
    replaced with that band's representative value (and the severity label
    with the override) so the two always stay consistent; the vector/cwe/
    description (which describe the vulnerability class, not the specific
    instance's severity) are left as the table's own values.
    """
    is_known = vuln_name in CVSS_DATABASE
    data = CVSS_DATABASE.get(vuln_name, _DEFAULT_CVSS).copy()
    if severity_override and isinstance(severity_override, str):
        override_key = severity_override.strip().lower()
        if override_key in _SEVERITY_BAND_SCORE and override_key != data.get("severity", "").lower():
            data["severity"] = severity_override.strip().capitalize()
            data["score"] = _SEVERITY_BAND_SCORE[override_key]
    # An unrecognized vuln_name hit the generic Info-level fallback above --
    # "we don't know what category this is" is its own, lower confidence
    # tier, not the same 90 a genuinely confirmed finding gets.
    data.setdefault("confidence", _default_confidence(vuln_name) if is_known else 50)
    return data


def get_severity_label(vuln_name: str) -> str:
    """Return just the severity label (Critical/High/Medium/Low/Info)."""
    return CVSS_DATABASE.get(vuln_name, _DEFAULT_CVSS).get("severity", "Info")


def get_cvss_score(vuln_name: str) -> float:
    """Return just the numeric CVSS score."""
    return CVSS_DATABASE.get(vuln_name, _DEFAULT_CVSS).get("score", 0.0)


def classify_score(score: float) -> str:
    """Classify a numeric CVSS score into a severity label."""
    if score >= 9.0:
        return "Critical"
    elif score >= 7.0:
        return "High"
    elif score >= 4.0:
        return "Medium"
    elif score > 0.0:
        return "Low"
    return "Info"
