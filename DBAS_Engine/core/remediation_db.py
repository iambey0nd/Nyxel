"""
Remediation Knowledge Base for Nyxel.

Provides structured remediation guidance for every vulnerability type
Nyxel can detect. Each entry includes a title, step-by-step fix
instructions, and external references (OWASP, CWE, NIST).

Used by ReportManager to embed remediation in JSON and HTML reports.
"""

REMEDIATION_DB = {
    "Credential_Stuffing": {
        "title": "Deploy Rate Limiting and Login Brute Force Lockouts",
        "business_impact": "Attackers can take over any account whose credentials were reused from a prior breach, gaining full access to that user's data and any actions the account is permitted to perform — including financial transactions, personal data exposure, or lateral movement into other systems the account touches.",
        "steps": [
            "Locate the vulnerability in the login handling pipeline where no request throttle checks are performed.",
            "Mitigate by installing a reliable security plugin such as Limit Login Attempts Reloaded.",
            "Alternatively, implement rate-limiting at the reverse proxy or WAF layer using ModSecurity or ngx_http_limit_req_module directives:",
            "Configure: limit_req_zone $binary_remote_addr zone=login_limit:10m rate=3r/m;",
            "Apply: limit_req zone=login_limit burst=5 nodelay; on wp-login.php location blocks.",
        ],
        "references": [
            "OWASP Credential Stuffing Prevention Cheat Sheet",
            "CWE-307: Improper Restriction of Excessive Authentication Attempts",
        ]
    },

    "Dictionary_Attack": {
        "title": "Enforce Strong Password Policies & Rate Limiting",
        "business_impact": "A weak password lets an attacker log in as a legitimate user with no evidence of compromise beyond a login event, resulting in the same account takeover impact as stolen credentials — data exposure, fraud, or abuse of the account's privileges.",
        "steps": [
            "Enforce minimum password length of 12+ characters",
            "Require mix of uppercase, lowercase, numbers, and special characters",
            "Implement account lockout after consecutive failed attempts",
            "Deploy CAPTCHA on login forms after failed attempts",
            "Block passwords that appear in common breach lists",
            "Consider implementing passwordless authentication (WebAuthn/FIDO2)",
        ],
        "references": [
            "OWASP Authentication Cheat Sheet",
            "NIST SP 800-63B Digital Identity Guidelines",
            "CWE-521: Weak Password Requirements",
        ]
    },

    "Rainbow_Pass_The_Hash": {
        "title": "Use Salted Hashing & Reject Hash-as-Password",
        "business_impact": "If the application accepts a password hash as if it were a plaintext password, an attacker who obtains hashes from any source (a database leak, another vulnerability, an insider) can authenticate directly without ever cracking them — turning a hash disclosure anywhere in the stack into a full account takeover.",
        "steps": [
            "Never accept hashed values as authentication credentials",
            "Use bcrypt, scrypt, or Argon2id for password hashing with unique salts",
            "Validate that the password field contains plaintext (not hex/base64 hashes)",
            "Implement server-side password hashing only — never client-side",
            "Set hash_auth parameter validation to reject raw hash inputs",
        ],
        "references": [
            "OWASP Password Storage Cheat Sheet",
            "CWE-916: Use of Password Hash With Insufficient Computational Effort",
        ]
    },

    "Token_Replay": {
        "title": "Invalidate Sessions on Logout",
        "business_impact": "A session token that remains valid after logout means a captured or leaked token (e.g. from a shared device, browser history, or proxy log) continues to grant full account access indefinitely, long after the legitimate user believes they've signed out.",
        "steps": [
            "Destroy server-side session data immediately upon logout",
            "Clear session cookies with Max-Age=0 on logout response",
            "Set cookie attributes: Secure, HttpOnly, SameSite=Strict",
            "Implement session expiry with short TTL (15-30 minutes of inactivity)",
            "Use session binding (tie session to client IP or fingerprint)",
            "Maintain a server-side session revocation list for immediate invalidation",
        ],
        "references": [
            "OWASP Session Management Cheat Sheet",
            "CWE-613: Insufficient Session Expiration",
        ]
    },

    "Session_Fixation": {
        "title": "Regenerate Session IDs After Authentication",
        "business_impact": "An attacker who can set a victim's session ID before login (via a crafted link or shared network) inherits that session the moment the victim authenticates, gaining full account access without ever knowing the victim's password.",
        "steps": [
            "Generate a new session ID after every successful login",
            "Invalidate the pre-authentication session ID immediately",
            "Use cryptographically secure random session ID generation (128+ bits)",
            "Set cookie flags: Secure, HttpOnly, SameSite=Strict",
            "Do not accept session IDs from URL parameters or form fields",
        ],
        "references": [
            "OWASP Session Fixation Prevention",
            "CWE-384: Session Fixation",
        ]
    },

    "Cookie_Missing_HttpOnly": {
        "title": "Set the HttpOnly Flag on Session Cookies",
        "business_impact": "Without HttpOnly, any JavaScript that runs on the page — including an attacker's, via even a minor XSS elsewhere on the site — can read the session cookie directly via document.cookie and exfiltrate it, turning an otherwise-contained XSS finding into a full session-hijack.",
        "steps": [
            "Set the HttpOnly attribute on every session/authentication cookie",
            "Confirm no legitimate client-side code actually depends on reading that cookie's value (if it does, move that value into a separate, non-HttpOnly cookie or an API response instead)",
        ],
        "references": [
            "OWASP Secure Cookie Attribute",
            "CWE-1004: Sensitive Cookie Without 'HttpOnly' Flag",
        ]
    },

    "Cookie_Missing_Secure": {
        "title": "Set the Secure Flag on Cookies",
        "business_impact": "Without Secure, a browser will still attach the cookie to a plain-HTTP request — a forced or accidental HTTP page load (a stray link, an old bookmark, a captive-portal redirect) sends the session cookie in the clear, where anyone on the same network (open WiFi, a compromised router) can capture and reuse it.",
        "steps": [
            "Set the Secure attribute on every cookie, especially session/authentication cookies",
            "Redirect all HTTP traffic to HTTPS site-wide so no page ever legitimately loads over a plain connection",
            "Add a Strict-Transport-Security header to prevent a downgrade back to HTTP entirely",
        ],
        "references": [
            "OWASP Secure Cookie Attribute",
            "CWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute",
        ]
    },

    "Cookie_Missing_SameSite": {
        "title": "Set an Explicit SameSite Attribute on Cookies",
        "business_impact": "Modern browsers default an unset cookie to SameSite=Lax, which blocks most but not all cross-site request forgery — a cookie the application never explicitly opted in to a stricter policy for is relying on that browser default holding, on every browser a user might have, rather than the application stating its own security requirement.",
        "steps": [
            "Set SameSite=Strict on session/authentication cookies where the application doesn't need to receive them on a cross-site navigation",
            "Use SameSite=Lax only where the app genuinely needs the cookie present on top-level cross-site GET navigations (e.g. an SSO redirect)",
            "Pair with standard CSRF tokens on state-changing requests rather than relying on SameSite alone",
        ],
        "references": [
            "OWASP SameSite Cookie Attribute",
            "CWE-352: Cross-Site Request Forgery",
        ]
    },

    "Concurrent_Session_Abuse": {
        "title": "Enforce a Concurrent-Session Limit Per Account",
        "business_impact": "Without a cap on simultaneous sessions, a single compromised credential can be used by an attacker and the legitimate user at the same time with no forced conflict or alert, extending an attacker's undetected access window indefinitely.",
        "steps": [
            "Track active sessions per user server-side (e.g. a sessions table keyed by user ID)",
            "Cap the number of simultaneously valid sessions per account (a common default is 1-5)",
            "When the limit is exceeded, invalidate the oldest session or reject the new login",
            "Surface an alert/notification to the user when a new device/session is created",
            "Provide users a way to view and revoke their own active sessions",
        ],
        "references": [
            "OWASP Session Management Cheat Sheet",
            "CWE-613: Insufficient Session Expiration",
        ]
    },

    "Session_No_Client_Expiry": {
        "title": "Set an Explicit Expiry on Session Cookies",
        "business_impact": "A session cookie with no expiry stays valid on a shared or stolen device indefinitely, giving anyone with physical or browser access to that device standing access to the account with no time-based safety net.",
        "steps": [
            "Set Max-Age or Expires on the session cookie to a short, sensible lifetime",
            "Pair client-side expiry with an enforced server-side session lifetime — a cookie "
            "expiry alone is a client-side hint, not a security control",
            "Set cookie flags: Secure, HttpOnly, SameSite=Strict",
        ],
        "references": [
            "OWASP Session Management Cheat Sheet",
            "CWE-613: Insufficient Session Expiration",
        ]
    },

    "Session_Timeout_Not_Enforced": {
        "title": "Enforce Server-Side Session Idle Timeout",
        "business_impact": "An idle, unattended session (e.g. a logged-in browser tab left open on a public or shared computer) remains fully authenticated indefinitely, letting anyone with physical access to that device act as the logged-in user.",
        "steps": [
            "Track last-activity time per session server-side",
            "Invalidate sessions after a defined idle period (commonly 15-30 minutes for sensitive apps)",
            "Re-authenticate or step-up auth for high-privilege actions after any idle period",
            "Do not rely on the client-side cookie Max-Age alone to enforce this",
        ],
        "references": [
            "OWASP Session Management Cheat Sheet",
            "CWE-613: Insufficient Session Expiration",
        ]
    },

    "Distributed_Attack_No_IP_Defense": {
        "title": "Add Distributed/Multi-IP Load Defenses",
        "business_impact": "Attackers using botnets or proxy pools can bypass per-IP rate limiting entirely, making credential stuffing, scraping, or denial-of-service attempts effectively unthrottled and far more likely to succeed at scale than the single-IP testing alone would suggest.",
        "steps": [
            "Don't rely solely on per-IP rate limiting — it does nothing against traffic spread "
            "across many source IPs (botnets, proxy pools, residential-proxy services)",
            "Add behavioral/fingerprint-based detection (request patterns, header/TLS fingerprint "
            "consistency, timing) that doesn't depend on source IP alone",
            "Deploy a WAF/CDN with bot-management or anomaly-detection capabilities (e.g. Cloudflare "
            "Bot Management, AWS WAF Bot Control) that scores requests across dimensions beyond IP",
            "Consider CAPTCHA or proof-of-work challenges triggered by aggregate/global request-rate "
            "anomalies rather than per-IP thresholds alone",
            "Monitor known anonymization-network exit ranges (e.g. Tor) and apply differentiated "
            "policy if appropriate for the application's threat model",
        ],
        "references": [
            "OWASP API Security Top 10 — API4: Unrestricted Resource Consumption",
            "CWE-770: Allocation of Resources Without Limits",
        ]
    },
    "Distributed_Attack_Breaking_Point": {
        "title": "Informational — Distributed Load Breaking Point",
        "business_impact": "This finding documents the load level at which defenses engage under distributed traffic — if that threshold is too high, real attack volume passes through unthrottled before protections activate; if too low, legitimate distributed user traffic gets blocked, both of which are business-impacting misconfigurations worth confirming.",
        "steps": [
            "This is an informational finding recording where defenses activated under distributed "
            "(multi-IP) load, not a vulnerability on its own",
            "Compare this breaking point against expected legitimate traffic patterns to confirm the "
            "threshold is appropriately tuned (not so low it blocks real distributed legitimate "
            "users, not so high it allows meaningful attack volume through)",
        ],
        "references": [
            "CWE-770: Allocation of Resources Without Limits",
        ]
    },

    "Rate_Limit_Bypass": {
        "title": "Implement Robust Rate Limiting",
        "business_impact": "Without effective rate limiting, any endpoint (login, password reset, search, checkout) can be hammered at high volume for brute-forcing, resource exhaustion, or cost inflation on metered backend services (e.g. SMS/email APIs), directly affecting availability and operating cost.",
        "steps": [
            "Deploy rate limiting at the application, API gateway, and WAF layers",
            "Return HTTP 429 Too Many Requests when limits are exceeded",
            "Implement rate limiting per IP, per user, and per endpoint",
            "Use sliding window or token bucket algorithms for accurate counting",
            "Include Retry-After header in 429 responses",
            "Monitor and alert on sustained high-volume request patterns",
        ],
        "references": [
            "OWASP API Security Top 10 — API4: Unrestricted Resource Consumption",
            "CWE-770: Allocation of Resources Without Limits",
        ]
    },

    "Excessive_Data_Exposure": {
        "title": "Return Explicit Response Schemas, Not Raw Internal Objects",
        "business_impact": "A response that includes fields like password hashes, internal notes, or other users' data because the backend serialized the whole internal object leaks that data to every caller of the endpoint — including ones that were never meant to see it, and regardless of whether the client UI happens to display it.",
        "steps": [
            "Define an explicit response schema/DTO per endpoint that lists only the fields the client actually needs, rather than returning the ORM/database object directly",
            "Never include password hashes, security-question answers, or internal-only fields in any API response, even ones marked private in the client UI",
            "Audit other endpoints returning the same underlying object type for the same over-serialization",
        ],
        "references": [
            "OWASP API Security Top 10 — API3: Broken Object Property Level Authorization (Excessive Data Exposure)",
            "CWE-213: Exposure of Sensitive Information Due to Incompatible Policies",
        ]
    },

    "Mass_Assignment": {
        "title": "Use an Explicit Allow-List for Client-Writable Fields",
        "business_impact": "If a client can set fields like role, is_admin, or balance simply by including them in a request, any user can grant themselves elevated privileges or alter values that should only ever change through a controlled server-side process — a direct account-level or financial integrity compromise, not just a data-exposure issue.",
        "steps": [
            "Bind incoming request fields to the underlying object through an explicit allow-list of client-writable fields, never by binding the whole request body directly",
            "Move privileged fields (role, is_admin, balance, verified status, ownership/ID fields) to separate, admin-only or server-controlled code paths that a normal update request can never reach",
            "Re-verify server-side that this finding was actually persisted (re-fetch the resource after the request) rather than just echoed back — confirm before treating as a critical account-takeover path",
        ],
        "references": [
            "OWASP API Security Top 10 — API6: Mass Assignment",
            "CWE-915: Improperly Controlled Modification of Dynamically-Determined Object Attributes",
        ]
    },

    "Playwright_Headless_Bypass": {
        "title": "Strengthen Bot Detection Beyond User-Agent Checks",
        "business_impact": "Bot defenses that only check simple browser signals can be defeated by automation tooling, allowing large-scale scraping, fake account creation, or credential-stuffing campaigns to run undetected as if they were real users.",
        "steps": [
            "Implement browser fingerprinting (canvas, WebGL, AudioContext entropy)",
            "Deploy JavaScript challenges that verify full DOM execution",
            "Use behavioral analysis (mouse movement, scroll patterns, timing)",
            "Implement Cloudflare Turnstile or similar challenge mechanism",
            "Rate-limit requests that fail fingerprinting checks",
            "Monitor for known headless browser signatures in TLS handshake",
        ],
        "references": [
            "OWASP Automated Threats to Web Applications (OAT-004)",
            "CWE-799: Improper Control of Interaction Frequency",
        ]
    },

    "Scraper_Bypass": {
        "title": "Deploy Multi-Layer Scraping Protection",
        "business_impact": "Content, pricing, or user data can be harvested at scale by automated scrapers, undermining any competitive or privacy value that content was meant to have and potentially exposing personal data in bulk beyond what any single legitimate user would ever access.",
        "steps": [
            "Implement CAPTCHAs for suspicious access patterns",
            "Use dynamic CSS class names and DOM structures",
            "Deploy JavaScript rendering requirements for critical content",
            "Monitor for high-frequency identical request patterns",
            "Implement robots.txt with legal and technical restrictions",
        ],
        "references": [
            "OWASP Automated Threats — OAT-011: Scraping",
            "CWE-799: Improper Control of Interaction Frequency",
        ]
    },

    "False_Positive_Block": {
        "title": "Tune Security Controls to Reduce False Positive Rate",
        "business_impact": "Overly aggressive automated blocking locks out real, legitimate users — a direct revenue and trust cost, and one that often goes unnoticed until customer complaints accumulate, since the system reports it as a security control working correctly.",
        "steps": [
            "Implement graduated response (warn before block)",
            "Use IP reputation scoring rather than blanket blocking",
            "Add CAPTCHA verification before blocking legitimate users",
            "Implement allowlisting for known-good IP ranges and user agents",
            "Monitor false positive rates and adjust thresholds regularly",
        ],
        "references": [
            "OWASP AppSensor Detection Points",
            "CWE-693: Protection Mechanism Failure",
        ]
    },

    "False_Negative_Bypass": {
        "title": "Improve Detection Sensitivity for Attack Traffic",
        "business_impact": "Detection rules that don't actually catch the attack pattern they're meant for give a false sense of security — the control appears present in an audit but provides no real protection against the traffic it was built to stop.",
        "steps": [
            "Review and tighten detection rules and thresholds",
            "Implement anomaly-based detection alongside signature-based",
            "Add rate limiting per-IP for login and sensitive endpoints",
            "Deploy WAF rules for brute-force and credential stuffing patterns",
            "Conduct regular red-team exercises to identify detection gaps",
        ],
        "references": [
            "OWASP AppSensor Response Actions",
            "CWE-693: Protection Mechanism Failure",
        ]
    },

    "SQL_Injection": {
        "title": "Parameterize Queries with $wpdb->prepare()",
        "business_impact": "An attacker can read, modify, or delete arbitrary data in the application's database — including other users' personal data, payment information, or credentials — and in many configurations can escalate to full server compromise via database-level command execution.",
        "steps": [
            "Locate the vulnerability in wp-settings.php (or active plugin code) where $_GET['test_id'] is interpolated directly into SQL.",
            "Replace direct string concatenation: $query = 'SELECT ... WHERE ID = ' . $_GET['test_id']",
            "Use WordPress native prepared statements: $query = $wpdb->prepare('SELECT ID, user_login, user_email FROM wp_users WHERE ID = %d', $_GET['test_id'])",
            "Ensure $wpdb->suppress_errors(false) and $wpdb->show_errors(true) are disabled in production environments.",
        ],
        "references": [
            "WordPress Developer Resources: wpdb::prepare()",
            "OWASP SQL Injection Prevention Cheat Sheet",
            "CWE-89: Improper Neutralization of Special Elements in SQL",
        ]
    },

    "SQL_Injection_Boolean": {
        "title": "Use Parameterized Queries & Input Validation",
        "business_impact": "Even without visible error messages, an attacker can extract the entire contents of the database one bit at a time through true/false response differences, eventually recovering the same sensitive data (credentials, personal records, payment data) as a direct injection.",
        "steps": [
            "Use parameterized/prepared statements for ALL database queries",
            "Implement input validation and sanitization on all user inputs",
            "Ensure error messages do not reveal database structure",
            "Deploy WAF rules targeting blind SQLi patterns",
        ],
        "references": [
            "OWASP SQL Injection Prevention Cheat Sheet",
            "CWE-89: SQL Injection",
        ]
    },

    "SQL_Injection_Time": {
        "title": "Use Parameterized Queries & Monitor Query Timing",
        "business_impact": "An attacker can extract database contents by measuring response delays alone, meaning this is exploitable even against an application that shows no errors or content differences at all — the same full data-exposure impact as other SQL injection variants, just slower to exploit.",
        "steps": [
            "Use parameterized/prepared statements for ALL database queries",
            "Set database query timeout limits",
            "Monitor for abnormally slow queries as potential time-based SQLi",
            "Deploy WAF rules targeting time-based injection patterns",
        ],
        "references": [
            "OWASP SQL Injection Prevention Cheat Sheet",
            "CWE-89: SQL Injection",
        ]
    },

    "Command_Injection": {
        "title": "Eliminate Shell Invocation of User Input",
        "business_impact": "An attacker can execute arbitrary operating system commands with the privileges of the application process — reading, modifying, or deleting any file the server can access, exfiltrating secrets/credentials from the host, pivoting to other internal systems, or taking the server down entirely.",
        "steps": [
            "Never pass user-controlled input to a shell (os.system, subprocess with shell=True, Runtime.exec with a shell wrapper, backticks, exec/eval, etc.).",
            "Use an API that executes the binary directly with an argument array (e.g. subprocess.run([...], shell=False)) instead of building a shell command string.",
            "If shelling out is unavoidable, strictly allowlist input to known-safe characters and reject anything containing shell metacharacters (; | & ` $ ( ) < >).",
            "Run the application process with the least privilege necessary so a successful injection has minimal blast radius.",
        ],
        "references": [
            "OWASP OS Command Injection Defense Cheat Sheet",
            "CWE-78: Improper Neutralization of Special Elements used in an OS Command",
        ]
    },

    "Command_Injection_Time": {
        "title": "Eliminate Shell Invocation of User Input (Blind)",
        "business_impact": "Even with no output reflected back, an attacker can confirm and exploit command injection purely by measuring response delays — the same arbitrary code execution impact as a directly observable command injection, just slower and stealthier to exploit.",
        "steps": [
            "Never pass user-controlled input to a shell (os.system, subprocess with shell=True, Runtime.exec with a shell wrapper, backticks, exec/eval, etc.).",
            "Use an API that executes the binary directly with an argument array instead of building a shell command string.",
            "Strictly allowlist input to known-safe characters and reject anything containing shell metacharacters.",
            "Set execution timeouts on any process the application spawns, and monitor for abnormally slow requests as a possible blind-injection indicator.",
        ],
        "references": [
            "OWASP OS Command Injection Defense Cheat Sheet",
            "CWE-78: Improper Neutralization of Special Elements used in an OS Command",
        ]
    },

    "Server_Side_Template_Injection": {
        "title": "Never Render User Input as a Template",
        "business_impact": "An attacker can run code inside the template engine, which in most engines means running commands on the server: full compromise of the application, its data and its credentials.",
        "steps": [
            "Pass user input to templates only as data (template variables), never as part of the template source itself.",
            "Don't build templates by concatenating or formatting strings that contain user input (e.g. render_template_string(f\"Hello {name}\")).",
            "If users must supply templates, use a logic-less engine or the engine's sandbox mode, and keep it patched.",
            "Run the application with least privilege so a compromise reaches as little as possible.",
        ],
        "references": [
            "PortSwigger: Server-side template injection",
            "CWE-1336: Improper Neutralization of Special Elements Used in a Template Engine",
        ]
    },

    "XXE_File_Read": {
        "title": "Disable DTDs and External Entities in the XML Parser",
        "business_impact": "An attacker can read files from the server (configuration, keys, credentials) and often make the server send requests to internal systems (SSRF).",
        "steps": [
            "Disable DOCTYPE declarations entirely in every XML parser that handles untrusted input (the most reliable fix).",
            "If DTDs are needed, disable external general and parameter entities and external DTD loading.",
            "In Python use defusedxml; in Java set disallow-doctype-decl; in .NET set DtdProcessing.Prohibit; in PHP keep libxml entity loading off.",
            "Prefer JSON for APIs that don't need XML.",
        ],
        "references": [
            "OWASP XML External Entity Prevention Cheat Sheet",
            "CWE-611: Improper Restriction of XML External Entity Reference",
        ]
    },

    "XXE_External_Entity": {
        "title": "Disable DTDs and External Entities in the XML Parser",
        "business_impact": "The parser tries to load external resources named in the request. Even when content isn't returned, this usually allows blind file exfiltration and server-side requests to internal systems.",
        "steps": [
            "Disable DOCTYPE declarations in every XML parser that handles untrusted input.",
            "Otherwise disable external general/parameter entities and external DTD loading.",
            "Don't return parser error details to clients.",
        ],
        "references": [
            "OWASP XML External Entity Prevention Cheat Sheet",
            "CWE-611: Improper Restriction of XML External Entity Reference",
        ]
    },

    "XML_Entity_Expansion": {
        "title": "Disable DTD Processing for Untrusted XML",
        "business_impact": "A small request with nested entities (\"billion laughs\") can expand to gigabytes in memory and take the service down. DTD processing is also the precondition for XXE.",
        "steps": [
            "Disable DOCTYPE declarations in parsers that handle untrusted input.",
            "If DTDs are required, cap entity expansion (most parsers have a limit setting) and keep external entities off.",
        ],
        "references": [
            "OWASP XML Security Cheat Sheet",
            "CWE-776: Improper Restriction of Recursive Entity References in DTDs",
        ]
    },

    "NoSQL_Injection": {
        "title": "Reject Query Operators in User Input",
        "business_impact": "An attacker can change database queries: bypass logins, read other users' records, or run server-side JavaScript where $where is enabled.",
        "steps": [
            "Validate that each input is the expected primitive type (string, number) before it reaches a query; reject objects and arrays.",
            "Strip or reject keys starting with $ (e.g. with mongo-sanitize / express-mongo-sanitize).",
            "Disable server-side JavaScript ($where, mapReduce) if it isn't used.",
            "Use a schema/ODM with strict typing (e.g. Mongoose with strictQuery) and return generic errors.",
        ],
        "references": [
            "OWASP Testing Guide: Testing for NoSQL Injection",
            "CWE-943: Improper Neutralization of Special Elements in Data Query Logic",
        ]
    },

    "NoSQL_Injection_Boolean": {
        "title": "Reject Query Operators in User Input",
        "business_impact": "Operators like $ne and $gt in a login form let an attacker sign in without a password, and in search fields expose records they shouldn't see.",
        "steps": [
            "Validate input types before querying: a username or password must be a string, never an object.",
            "Strip or reject keys starting with $ in query strings and JSON bodies.",
            "Use a schema/ODM with strict typing and casting.",
        ],
        "references": [
            "OWASP Testing Guide: Testing for NoSQL Injection",
            "CWE-943: Improper Neutralization of Special Elements in Data Query Logic",
        ]
    },

    "LDAP_Injection": {
        "title": "Use Parameterized LDAP Filters & Escape Special Characters",
        "business_impact": "An attacker can manipulate directory search filters to bypass authentication, enumerate arbitrary directory entries, or extract data (usernames, group membership, sometimes password hashes) beyond what the application intends to expose.",
        "steps": [
            "Never build an LDAP filter by concatenating user input into a string.",
            "Use a parameterized/escaping API for your LDAP library (e.g. Java's own escaping utilities, PHP's ldap_escape()) rather than hand-written sanitization.",
            "Escape RFC 4515 special characters at minimum: ( ) * \\ and the NUL byte.",
            "Apply least-privilege bind credentials for the application's own directory connection, so a successful injection can't read more than it needs to.",
        ],
        "references": [
            "OWASP LDAP Injection Prevention Cheat Sheet",
            "CWE-90: Improper Neutralization of Special Elements used in an LDAP Query",
        ]
    },

    "LDAP_Injection_Boolean": {
        "title": "Use Parameterized LDAP Filters & Escape Special Characters",
        "business_impact": "Even without a visible directory error, an attacker can extract information one true/false answer at a time by observing response differences — the same unauthorized directory access as a direct LDAP injection, just slower to exploit.",
        "steps": [
            "Never build an LDAP filter by concatenating user input into a string.",
            "Use a parameterized/escaping API for your LDAP library rather than hand-written sanitization.",
            "Escape RFC 4515 special characters at minimum: ( ) * \\ and the NUL byte.",
            "Ensure search results and error pages don't leak a content/length signal that differs based on filter truth value.",
        ],
        "references": [
            "OWASP LDAP Injection Prevention Cheat Sheet",
            "CWE-90: LDAP Injection",
        ]
    },

    "XPath_Injection": {
        "title": "Use Parameterized XPath Queries & Validate Input",
        "business_impact": "An attacker can manipulate an XPath query to bypass authentication checks built on XML data, or read arbitrary nodes from the underlying XML document (user records, configuration, sometimes credentials) beyond what the application intends to expose.",
        "steps": [
            "Never build an XPath expression by concatenating user input into a string.",
            "Use a parameterized XPath API (e.g. Java's XPath.setXPathVariableResolver(), .NET's XPathExpression with parameters) instead of string concatenation.",
            "Validate and allowlist input against the expected format before it reaches any XML processing code.",
            "Apply least-privilege access to the underlying XML data source.",
        ],
        "references": [
            "OWASP XPath Injection page",
            "CWE-643: Improper Neutralization of Data within XPath Expressions",
        ]
    },

    "XPath_Injection_Boolean": {
        "title": "Use Parameterized XPath Queries & Validate Input",
        "business_impact": "Even without a visible XML/XPath error, an attacker can extract information one true/false answer at a time by observing response differences — the same unauthorized data access as a direct XPath injection, just slower to exploit.",
        "steps": [
            "Never build an XPath expression by concatenating user input into a string.",
            "Use a parameterized XPath API instead of string concatenation.",
            "Validate and allowlist input against the expected format before it reaches any XML processing code.",
            "Ensure responses don't leak a content/length signal that differs based on predicate truth value.",
        ],
        "references": [
            "OWASP XPath Injection page",
            "CWE-643: XPath Injection",
        ]
    },

    "Weak_Randomness_Duplicate": {
        "title": "Use a Cryptographically Secure Random Source for Tokens",
        "business_impact": "A session or CSRF token that repeats across independent requests can be predicted or reused outright — an attacker who observes or guesses one valid value can hijack any session/request that reuses it, with the same impact as session fixation or token forgery.",
        "steps": [
            "Generate session IDs and CSRF tokens from a cryptographically secure random source (e.g. Python's secrets module, Java's SecureRandom, Node's crypto.randomBytes) — never a non-cryptographic PRNG, a counter, or a fixed/cached value.",
            "Ensure the token generator is actually invoked per-request/per-session rather than cached and reused.",
            "Use at least 128 bits of entropy for session identifiers and CSRF tokens.",
        ],
        "references": [
            "OWASP Session Management Cheat Sheet",
            "CWE-330: Use of Insufficiently Random Values",
        ]
    },

    "Weak_Randomness_Sequential": {
        "title": "Replace Sequential Counters with a Cryptographically Secure Random Source",
        "business_impact": "A sequential/incrementing session or CSRF token lets an attacker enumerate valid values by simply counting up or down from one observed token — trivially hijacking other users' sessions or forging their requests without any guessing involved.",
        "steps": [
            "Replace any counter-based or database-auto-increment-derived token with a cryptographically secure random value (secrets module, SecureRandom, crypto.randomBytes).",
            "Audit session/token generation code for any reliance on sequential IDs, row counters, or timestamps as the token's source.",
            "Use at least 128 bits of entropy for session identifiers and CSRF tokens.",
        ],
        "references": [
            "OWASP Session Management Cheat Sheet",
            "CWE-330: Use of Insufficiently Random Values",
        ]
    },

    "Weak_Randomness_Timestamp": {
        "title": "Remove Wall-Clock Time as a Token Seed",
        "business_impact": "A token derived from the current time can be predicted by an attacker who knows roughly when it was issued — narrowing a brute-force search from effectively infinite to a small, practical window measured in seconds.",
        "steps": [
            "Generate session IDs and CSRF tokens from a cryptographically secure random source, not from the current timestamp (seconds or milliseconds).",
            "If a timestamp needs to be embedded for expiry logic, keep it as a clearly separate field rather than mixing it into the random portion of the token, and still randomize the remainder with a CSPRNG.",
            "Use at least 128 bits of entropy for session identifiers and CSRF tokens.",
        ],
        "references": [
            "OWASP Session Management Cheat Sheet",
            "CWE-330: Use of Insufficiently Random Values",
        ]
    },

    "Weak_Randomness_Low_Entropy": {
        "title": "Increase Token Entropy via a Cryptographically Secure Random Source",
        "business_impact": "A token with low observed randomness is easier to brute-force or predict than its length suggests — the effective search space an attacker faces is much smaller than the token's apparent length implies.",
        "steps": [
            "Generate session IDs and CSRF tokens from a cryptographically secure random source (secrets module, SecureRandom, crypto.randomBytes).",
            "Verify the token generator isn't reseeding predictably, reusing a weak seed, or masking/truncating output in a way that collapses entropy.",
            "Use at least 128 bits of entropy for session identifiers and CSRF tokens.",
        ],
        "references": [
            "OWASP Session Management Cheat Sheet",
            "CWE-330: Use of Insufficiently Random Values",
        ]
    },

    "Reflected_XSS": {
        "title": "Apply WordPress Context-Sensitive Output Escaping",
        "business_impact": "An attacker can craft a link that, when clicked by a victim, executes arbitrary JavaScript in that victim's authenticated session — enabling session-cookie theft, forced actions on the victim's behalf, or credential phishing that appears to come from the legitimate site.",
        "steps": [
            "Locate the vulnerability in wp-settings.php where $_GET['test_xss'] is reflected back directly into HTML.",
            "Replace unescaped echo calls: echo 'Reflected Input: ' . $_GET['test_xss']",
            "Use WordPress context-sensitive escaping functions: echo esc_html($_GET['test_xss'])",
            "For URL attributes use esc_url(), for HTML attributes use esc_attr(), and for inline JavaScript use esc_js()",
            "Configure a strict Content Security Policy (CSP) header in the WAF configuration to restrict inline script executions.",
        ],
        "references": [
            "WordPress Developer Resources: Data Sanitization and Escaping",
            "OWASP XSS Prevention Cheat Sheet",
            "CWE-79: Reflected Cross-site Scripting",
        ]
    },

    "IDOR": {
        "title": "Restrict Public REST API Access & User Enumeration",
        "business_impact": "Any authenticated (or in some cases unauthenticated) user can access or modify another user's data simply by changing an ID in a request, resulting in a systemic privacy breach across the entire user base rather than a single account, often with no audit trail distinguishing legitimate from unauthorized access.",
        "steps": [
            "Locate the vulnerability on public endpoint /wp-json/wp/v2/users/{id} where unauthenticated guests can enumerate user databases.",
            "Add a hook inside the target functions.php or wp-settings.php to restrict REST API access to logged-in users only:",
            "Implement rest_authentication_errors filter: add_filter('rest_authentication_errors', function($result) { if (!empty($result)) return $result; if (!is_user_logged_in()) { return new WP_Error('rest_forbidden', 'Unauthorized REST API access.', ['status' => 401]); } return $result; });",
            "Disable standard WordPress REST API namespace endpoints using rest_endpoints filter dynamically.",
        ],
        "references": [
            "WordPress Developer Resources: WP REST API Security",
            "CWE-639: Authorization Bypass Through User-Controlled Key",
            "OWASP Top 10 — Broken Access Control",
        ]
    },

    "Unauthenticated_Privileged_Access": {
        "title": "Require Authentication AND Authorization on Admin/Management Endpoints",
        "business_impact": "Anyone who finds the URL — indexed by a search engine, guessed, or shared accidentally — has full administrative control with no login at all. This is typically the most severe class of finding an assessment can surface, since it requires no attacker skill or stolen credentials whatsoever.",
        "steps": [
            "Add an authentication check to this endpoint/page that runs before any admin logic executes, not just in the UI that links to it",
            "Add an authorization check confirming the authenticated user's role is actually permitted to use this function — authentication alone (any logged-in user) is not the same as authorization (this specific user)",
            "Apply the check at the server/route/middleware level, not only by hiding the link in the UI — an unlinked URL is still a reachable URL",
            "Audit every other admin/management route for the same gap; a missing check like this is rarely isolated to just one endpoint",
        ],
        "references": [
            "CWE-306: Missing Authentication for Critical Function",
            "OWASP Top 10 — Broken Access Control",
        ]
    },

    "Possible_Broken_Function_Level_Auth": {
        "title": "Enforce Role Checks on Admin/Management Functions",
        "business_impact": "If the account used for this scan is a regular (non-admin) user, this means any ordinary user account can reach administrative functionality — full account-level privilege escalation for every user, not just a single compromised account.",
        "steps": [
            "First confirm whether the session/account this scan used actually has admin privileges — if it does, this is expected behavior and not a finding",
            "If the account is NOT meant to have admin access, add a server-side role/permission check on this endpoint that runs before the privileged logic executes",
            "Never infer authorization from the UI alone (hiding an admin nav link from regular users) — enforce it on the backend route itself",
            "Apply the same check consistently across every admin/management endpoint, not just the one this scan happened to find",
        ],
        "references": [
            "CWE-285: Improper Authorization",
            "OWASP Top 10 — Broken Access Control",
        ]
    },

    "Open_Redirect": {
        "title": "Validate Redirect Destinations",
        "business_impact": "Attackers can craft links that appear to point to the legitimate application but silently redirect victims to a phishing or malware site, borrowing the trusted domain's reputation to make the attack far more convincing than a standalone phishing link.",
        "steps": [
            "Maintain an allowlist of permitted redirect destinations",
            "Validate that redirect URLs belong to the same domain",
            "Never use user-supplied URLs directly in redirect responses",
            "Use indirect references (mapping IDs to URLs) for redirects",
            "Display a warning page before redirecting to external URLs",
        ],
        "references": [
            "OWASP Unvalidated Redirects and Forwards Cheat Sheet",
            "CWE-601: URL Redirection to Untrusted Site",
        ]
    },

    "Hardcoded_Secret": {
        "title": "Remove Hardcoded Secrets & Implement Key Vaults",
        "business_impact": "A credential or key committed into source code is exposed to anyone with repository access (including in git history even after later removal), and if the repository is or becomes public, to the entire internet — enabling direct access to whatever system that secret protects (database, cloud account, third-party API).",
        "steps": [
            "Identify all hardcoded passwords, keys, and tokens in the source code.",
            "Remove the hardcoded secret strings immediately and revoke them if previously committed.",
            "Store secrets securely in an environment configuration or vault (e.g., HashiCorp Vault, AWS Secrets Manager, dotenv).",
            "Reference configuration keys dynamically at runtime (e.g., using os.environ.get()).",
            "Use .gitignore to prevent committing raw secrets or configuration files containing credentials."
        ],
        "references": [
            "OWASP Top 10: A07:2021-Identification and Authentication Failures",
            "CWE-798: Use of Hardcoded Credentials",
            "OWASP Secrets Management Cheat Sheet"
        ]
    },

    "Command_Injection_Pattern": {
        "title": "Avoid Dynamic Shell Execution & Use Parameterized APIs",
        "business_impact": "An attacker who controls input reaching this code path can execute arbitrary operating-system commands with the privileges of the application process — typically full server compromise, including reading any file the process can access and pivoting to other internal systems.",
        "steps": [
            "Identify and remove occurrences of shell execution sinks like os.system or shell=True in subprocess calls.",
            "Pass arguments as a list rather than a concatenated string to prevent shell parsing (e.g., subprocess.run(['ls', '-l']) instead of shell=True).",
            "If raw shell execution is required, strictly validate and sanitize input against a strict whitelist.",
            "Run processes under the lowest privilege user possible."
        ],
        "references": [
            "OWASP Top 10: A03:2021-Injection",
            "CWE-78: Improper Neutralization of Special Elements used in an OS Command",
            "OWASP OS Command Injection Defense Cheat Sheet"
        ]
    },

    "Insecure_Deserialization_Pattern": {
        "title": "Use Safe Parsers & Avoid Untrusted Deserialization Sinks",
        "business_impact": "Deserializing untrusted data with an unsafe loader can allow an attacker to construct a malicious payload that executes arbitrary code the moment it's deserialized, often without needing any other vulnerability — one of the more direct paths to full remote code execution.",
        "steps": [
            "Avoid using unsafe deserialization formats like pickle, marshal, or unsafe yaml.load with untrusted data.",
            "Migrate to safe, structured formats such as JSON (json.loads) or Protocol Buffers.",
            "If PyYAML is used, strictly enforce yaml.safe_load() or configure SafeLoader.",
            "If custom deserialization is required, sign serialized data cryptographically (e.g., HMAC) to verify integrity before processing."
        ],
        "references": [
            "OWASP Top 10: A08:2021-Software and Data Integrity Failures",
            "CWE-502: Deserialization of Untrusted Data",
            "OWASP Deserialization Cheat Sheet"
        ]
    },

    "SQL_Concatenation_Pattern": {
        "title": "Use Parameterized Queries & Avoid Concatenation",
        "business_impact": "This code pattern is a SQL injection vulnerability waiting for an attacker-reachable input — once one is found, it carries the same impact as any SQL injection: exposure or modification of all data the application's database account can reach.",
        "steps": [
            "Locate all raw SQL executions constructing queries via string concatenation, formatting, or f-strings.",
            "Rewrite query calls to use parameterized placeholders (e.g., cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,)))",
            "Ensure parameter binding is handled by the database driver, not manually via string formatting.",
            "Use Object Relational Mappers (ORMs) like SQLAlchemy or Django ORM where appropriate."
        ],
        "references": [
            "OWASP Top 10: A03:2021-Injection",
            "CWE-89: Improper Neutralization of Special Elements in SQL Command",
            "OWASP SQL Injection Prevention Cheat Sheet"
        ]
    },

    "Debug_Mode_Enabled": {
        "title": "Disable Debug Mode in Production Environments",
        "business_impact": "A production application running in debug mode typically exposes full stack traces, internal file paths, environment variables, and sometimes an interactive debug console to any visitor who triggers an error — handing an attacker a detailed map of the application's internals and, in some frameworks, a direct path to code execution.",
        "steps": [
            "Locate and verify debug configurations in source files (e.g., debug=True or DEBUG = True).",
            "Ensure debug flags are disabled dynamically in production using environment variables (e.g., DEBUG = os.getenv('DEBUG', 'False') == 'True').",
            "Disable verbose stack trace displays on public-facing error pages.",
            "Remove active debug routes or testing utilities from final production builds."
        ],
        "references": [
            "OWASP Top 10: A05:2021-Security Misconfiguration",
            "CWE-489: Active Debug Code",
            "CWE-200: Exposure of Sensitive Information"
        ]
    },

    "XSS_InnerHTML_Pattern": {
        "title": "Use Safe DOM Writing APIs & Context-Aware Encoding",
        "business_impact": "Writing unsanitized data into the DOM via innerHTML lets an attacker who controls that data execute arbitrary JavaScript in every victim's browser session, with the same session-hijacking and phishing impact as any cross-site scripting vulnerability.",
        "steps": [
            "Identify DOM writing operations using innerHTML or dangerouslySetInnerHTML with untrusted user input.",
            "Replace innerHTML with textContent or innerText to treat user input as plain text rather than executable markup.",
            "If HTML markup formatting is required, pass user input through a trusted sanitization library (e.g., DOMPurify).",
            "Configure a strict Content Security Policy (CSP) to restrict scripts and prevent execution of inline injection payloads."
        ],
        "references": [
            "OWASP Top 10: A03:2021-Injection",
            "CWE-79: Improper Neutralization of Input During Web Page Generation",
            "OWASP XSS Prevention Cheat Sheet"
        ]
    },

    "Static_Security_Issue": {
        "title": "Review Static Code Finding & Apply Security Best Practices",
        "business_impact": "This pattern was flagged as a deviation from secure coding practice; its concrete impact depends on the specific context and reachable input, but left unreviewed it represents unassessed risk that could range from information disclosure to a direct exploitation path.",
        "steps": [
            "Examine the source code line flagged by the static analysis scan.",
            "Determine if the pattern represents a security risk or an architectural weakness.",
            "Apply context-sensitive mitigation (e.g., validation, authorization checks, or API encapsulation).",
            "Write a unit test to verify that the corrected pattern behaves securely."
        ],
        "references": [
            "OWASP Source Code Review Guide",
            "CWE-200: Exposure of Sensitive Information"
        ]
    },

    "SCA_Vulnerability": {
        "title": "Upgrade Outdated/Vulnerable Dependencies & Conduct Audits",
        "business_impact": "The application inherits every publicly known vulnerability in this dependency version — attackers can look up the exact CVE and use existing, often public, exploit code against it without needing to discover anything new about the application itself.",
        "steps": [
            "Identify the outdated dependency and its imported version in the manifest file.",
            "Compare package advisories to identify the minimum secure patch version.",
            "Update manifest files (requirements.txt, package.json, go.mod) to point to the secure version.",
            "Enforce dependency audit scans (e.g. npm audit, pip-audit, or go vulncheck) inside developer workflows.",
            "Set a pipeline policy to fail integration builds if critical/high vulnerabilities are introduced in third-party code."
        ],
        "references": [
            "OWASP Top 10: A06:2021-Vulnerable and Outdated Components",
            "CWE-1104: Use of Unmaintained Third-Party Components",
            "OWASP Dependency-Check Project Guide"
        ]
    },

    "Container_OS_Package_Vulnerability": {
        "title": "Rebuild the Image with Patched OS Packages",
        "business_impact": "The running container inherits every publicly known vulnerability in this OS package version — since it's baked into the image rather than the application's own code, it stays exploitable on every container started from this image until the image itself is rebuilt, regardless of what the application does at runtime.",
        "steps": [
            "Identify the vulnerable OS package and its installed version from the finding.",
            "Rebuild the image from an updated base image (e.g. a newer Alpine/Debian tag) or re-run the package manager update (apk upgrade / apt-get upgrade) as part of the Dockerfile build, not the running container.",
            "Pin the base image to a digest and re-scan after rebuilding to confirm the fix landed.",
            "Add a container image scan (e.g. this module, or trivy directly) as a CI gate so a newly-disclosed OS CVE in the base image fails the build before it ships.",
        ],
        "references": [
            "OWASP Top 10: A06:2021-Vulnerable and Outdated Components",
            "CWE-1104: Use of Unmaintained Third-Party Components",
            "Trivy documentation: https://trivy.dev",
        ]
    },

    "Network_Exposed_Service": {
        "title": "Restrict Network Access to Sensitive Services",
        "business_impact": "A service with no authentication by default, plaintext credentials, or remote administrative access reachable directly from any network that can route to this host is routinely found by mass internet-wide scanning within hours of exposure -- this isn't a targeted-attacker-only risk, it's actively and automatically exploited at scale.",
        "steps": [
            "Identify the exposed service and port from the finding, and confirm whether it genuinely needs to be reachable from outside a trusted network at all.",
            "If not, close it at the firewall/security-group level so only specific trusted source IPs (or no external source at all) can reach it.",
            "If remote access is genuinely required, put it behind a VPN or bastion/jump host instead of exposing the service port directly.",
            "Where the service supports it, enable authentication (many of the services in this category, e.g. Redis/MongoDB/Elasticsearch, ship with none by default) and disable any default/anonymous accounts.",
            "Re-scan after applying the fix to confirm the port is no longer reachable from outside the intended network.",
        ],
        "references": [
            "OWASP Top 10: A05:2021-Security Misconfiguration",
            "CWE-306: Missing Authentication for Critical Function",
            "Nmap Security Scanner documentation: https://nmap.org/book/",
        ]
    },

    "Container_App_Dependency_Vulnerability": {
        "title": "Update the Application Dependency, Not the OS Image",
        "business_impact": "A vulnerable application dependency was found already baked into a container image layer -- the application inherits every publicly known vulnerability in that dependency version, and because it's part of the image rather than a manifest file Nyxel's own Supply Chain scanner audits, it can silently drift out of sync with what the source repository actually declares.",
        "steps": [
            "Identify the vulnerable dependency, its ecosystem (npm/PyPI/Go/etc.), and installed version from the finding.",
            "Update it in the application's own dependency manifest (package.json/requirements.txt/go.mod) to a patched version, the same way a Supply Chain finding would be fixed.",
            "Rebuild the image so the fix is actually baked in -- patching a running container does not persist.",
            "If the dependency was copied into the image directly rather than installed via a manifest (e.g. a vendored node_modules tree), fix it at the source and ensure future builds install from the manifest instead.",
        ],
        "references": [
            "OWASP Top 10: A06:2021-Vulnerable and Outdated Components",
            "CWE-1104: Use of Unmaintained Third-Party Components",
            "Trivy documentation: https://trivy.dev",
        ]
    },

    "CORS_Misconfiguration": {
        "title": "Enforce a Strict, Explicit CORS Allowlist",
        "business_impact": "A permissive cross-origin policy lets a malicious website, visited by a logged-in user in another tab, make authenticated requests to this application on the victim's behalf and read the response — effectively letting any site on the internet act as the victim and exfiltrate their data.",
        "steps": [
            "Replace any Origin-reflecting or wildcard Access-Control-Allow-Origin logic with an exact-match allowlist of known, trusted origins.",
            "Never combine Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true — browsers ignore credentials on a wildcard, and the combination signals broken validation logic.",
            "Validate the Origin header via exact string comparison against the allowlist, never via substring/prefix/suffix checks (e.g. `origin.endswith(domain)` is bypassable with `evil<domain>`).",
            "Do not accept the literal 'null' origin unless there is a specific, reviewed reason to (sandboxed iframes and data: URIs send it).",
            "Set Access-Control-Allow-Credentials: true only on endpoints that genuinely require cookie-based cross-origin access.",
        ],
        "references": [
            "OWASP CORS OriginHeaderScrutiny Cheat Sheet",
            "CWE-942: Permissive Cross-domain Policy with Untrusted Domains",
        ]
    },

    "SSRF_Confirmed": {
        "title": "Validate and Restrict Server-Side Outbound Requests",
        "business_impact": "An attacker can make the server issue requests to internal-only systems it wouldn't otherwise expose — commonly used to reach cloud metadata services and steal cloud credentials, or to reach internal admin panels and databases that have no direct internet exposure, turning an external finding into an internal network compromise.",
        "steps": [
            "Enforce an allowlist of permitted destination hosts/schemes for any server-side fetch — deny by default, do not attempt to blocklist known-bad addresses.",
            "Resolve and validate the target IP after DNS resolution (not just the hostname string) to block DNS-rebinding bypasses, and reject requests to RFC1918/loopback/link-local ranges (including 169.254.169.254) unless explicitly required.",
            "Disable HTTP redirect-following on server-side fetches, or re-validate the destination after every redirect hop.",
            "Where cloud metadata access is genuinely required, use the cloud provider's IMDSv2 (token-gated) endpoint instead of the legacy unauthenticated metadata service.",
            "Run the fetching component with network policy that has no route to internal-only services it doesn't need.",
        ],
        "references": [
            "OWASP Server-Side Request Forgery Prevention Cheat Sheet",
            "CWE-918: Server-Side Request Forgery (SSRF)",
        ]
    },
    "SSRF_Suggestive": {
        "title": "Manually Confirm and Then Remediate Potential SSRF",
        "business_impact": "If confirmed, this carries the full impact of a server-side request forgery finding (internal network access, cloud credential theft); until confirmed it represents an unverified but plausible path to the same outcome and should not be dismissed without manual verification.",
        "steps": [
            "Manually replay the flagged parameter against an internal target and a callback/collaborator service you control to confirm the server actually issues the outbound request.",
            "If confirmed, apply the same allowlist/IMDSv2/redirect-validation controls as a confirmed SSRF finding.",
            "If not reproducible, the timing/response difference was likely incidental (caching, load, or an unrelated code path) — no action needed beyond noting it was reviewed.",
        ],
        "references": [
            "OWASP Server-Side Request Forgery Prevention Cheat Sheet",
            "CWE-918: Server-Side Request Forgery (SSRF)",
        ]
    },

    "LFI_File_Disclosure": {
        "title": "Eliminate User-Controlled File Paths",
        "business_impact": "An attacker can read arbitrary files from the server's filesystem — commonly configuration files containing database credentials, API keys, or other secrets — turning a single file-read vulnerability into full application and infrastructure compromise.",
        "steps": [
            "Never build a filesystem path directly from user input. Use an allowlist that maps a short opaque key (e.g. 'page=about') to a fixed, pre-approved file path server-side.",
            "If a filename must be accepted, strip path separators and '..' sequences, then resolve the final path and verify it is still inside the intended base directory before opening it.",
            "Run the application under a low-privilege OS account and use filesystem permissions / a chroot or container boundary to limit what's reachable even if traversal is missed.",
            "Disable dangerous PHP stream wrappers (php://, phar://, expect://) via allow_url_include=Off and php.ini wrapper restrictions if not explicitly needed.",
        ],
        "references": [
            "OWASP Path Traversal",
            "CWE-22: Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
        ]
    },
    "LFI_PHP_Source_Disclosure": {
        "title": "Block php://filter Wrapper Abuse and Rotate Any Exposed Secrets",
        "business_impact": "Beyond reading files, this variant discloses the application's own PHP source code, which frequently contains hardcoded database credentials, API keys, and internal logic — an attacker reads the blueprint of the entire application, not just one file.",
        "steps": [
            "Apply the same fix as file inclusion generally: never pass user input into an include/require/file-read call, even indirectly.",
            "Treat this as a confirmed source-code disclosure — audit the decoded source for hardcoded secrets, API keys, or database credentials and rotate any that were exposed.",
            "Disable unneeded PHP stream wrappers in php.ini (allow_url_fopen, allow_url_include) if the application doesn't require them.",
        ],
        "references": [
            "OWASP Path Traversal",
            "CWE-540: Inclusion of Sensitive Information in Source Code",
        ]
    },
    "LFI_Existence_Oracle": {
        "title": "Eliminate User-Controlled File Paths",
        "business_impact": "An attacker can determine which files exist on the server's filesystem purely from response differences, without ever reading their content — useful on its own for mapping internal server structure, and often a stepping stone toward a full content-disclosure or inclusion exploit once a target path is confirmed to exist.",
        "steps": [
            "Never build a filesystem path directly from user input. Use an allowlist that maps a short opaque key (e.g. 'page=about') to a fixed, pre-approved file path server-side.",
            "If a filename must be accepted, strip path separators and '..' sequences, then resolve the final path and verify it is still inside the intended base directory before opening it.",
            "Return an identical response (status code and body) regardless of whether the resolved path exists, so file-existence can't be inferred from the outside.",
        ],
        "references": [
            "OWASP Path Traversal",
            "CWE-22: Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
        ]
    },

    "JWT_Weak_Secret": {
        "title": "Rotate JWT Signing Secret and Enforce Strong Key Generation",
        "business_impact": "Once the signing secret is recovered, an attacker can forge a valid, correctly-signed token for any user — including administrators — without ever needing that user's password, bypassing authentication entirely.",
        "steps": [
            "Rotate the signing secret immediately — treat it as fully compromised, since it was recoverable from a common-secret wordlist.",
            "Generate the new secret with a cryptographically secure random generator, at least 256 bits for HS256 (32+ random bytes, not a passphrase).",
            "Store the secret in a secrets manager / environment variable, never hardcoded or committed to source control.",
            "Consider migrating to an asymmetric algorithm (RS256/ES256) so the verification key doesn't need to be a shared secret at all.",
        ],
        "references": [
            "OWASP JSON Web Token Cheat Sheet",
            "CWE-798: Use of Hard-coded Credentials",
        ]
    },
    "JWT_Alg_None_Bypass": {
        "title": "Reject alg=none and Pin the Expected Algorithm",
        "business_impact": "An attacker can submit a token with no signature at all and have it accepted as valid, meaning authentication provides no actual security guarantee — anyone can forge a token claiming to be any user, including administrators.",
        "steps": [
            "Configure the JWT verification library with an explicit, fixed allowlist of accepted algorithms (e.g. only HS256) — never derive the verification algorithm from the token's own header.",
            "Upgrade the JWT library if it's an old version that still honors alg=none by default; this was patched in every major library years ago.",
            "Add a regression test that asserts a token with alg=none is rejected.",
        ],
        "references": [
            "OWASP JSON Web Token Cheat Sheet",
            "CWE-347: Improper Verification of Cryptographic Signature",
        ]
    },
    "JWT_Kid_Null_Byte_Bypass": {
        "title": "Never Resolve Verification Keys From an Untrusted 'kid' Header",
        "business_impact": "By manipulating the key-identifier header, an attacker can trick the server into verifying a forged token against a key the attacker controls or already knows, again resulting in the ability to forge tokens for any user.",
        "steps": [
            "Do not use the 'kid' header value as a direct file path, database key, or URL to fetch the verification key — treat it as untrusted input.",
            "Validate 'kid' against a fixed allowlist of known key identifiers before using it to select a key.",
            "If using a JWKS endpoint, fetch it from a pinned, hardcoded URL your own service controls — never one derived from the token.",
        ],
        "references": [
            "OWASP JSON Web Token Cheat Sheet",
            "CWE-347: Improper Verification of Cryptographic Signature",
        ]
    },
    "JWT_Expired_Token_Accepted": {
        "title": "Enforce 'exp' Claim Validation on Every Request",
        "business_impact": "A token that should have expired continues to grant access, meaning a token stolen or leaked in the past (e.g. via a log file, browser history, or a since-revoked session) remains usable by an attacker well beyond its intended lifetime.",
        "steps": [
            "Confirm the JWT verification library's expiry check is actually enabled (some libraries require it to be explicitly turned on) and isn't being bypassed by a custom validation path elsewhere.",
            "Reject any token where 'exp' is missing or in the past before any other processing.",
            "Keep access-token lifetimes short (minutes, not days) and use a separate refresh-token flow for longer sessions.",
        ],
        "references": [
            "OWASP JSON Web Token Cheat Sheet",
            "CWE-613: Insufficient Session Expiration",
        ]
    },
    "JWT_Sensitive_Payload_Data": {
        "title": "Remove Sensitive Data From JWT Claims",
        "business_impact": "JWTs are only signed, not encrypted — any sensitive data placed in the payload is readable by anyone who intercepts the token (in transit, in logs, in browser storage) without needing to break any cryptography at all.",
        "steps": [
            "Treat JWT payloads as readable by anyone holding the token — they are base64-encoded, not encrypted.",
            "Remove passwords, secrets, card numbers, SSNs, or other sensitive fields from the payload; store a reference/ID instead and look up the sensitive data server-side.",
            "If sensitive data genuinely must travel in the token, use a nested encrypted JWT (JWE) rather than a plain signed JWT (JWS).",
        ],
        "references": [
            "OWASP JSON Web Token Cheat Sheet",
            "CWE-311: Missing Encryption of Sensitive Data",
        ]
    },
    "JWT_No_Expiry": {
        "title": "Add an 'exp' Claim to Every Issued Token",
        "business_impact": "A token that never expires remains a valid credential forever once issued — if it's ever leaked (via logs, a compromised device, or a man-in-the-middle), there is no time limit on how long an attacker can use it.",
        "steps": [
            "Set a short, explicit 'exp' claim on every token issued.",
            "Implement a refresh-token flow for sessions that need to outlive a short access-token lifetime, rather than issuing a token that never expires.",
            "Add server-side revocation (a denylist or token-version check) for cases where a token must be invalidated before its natural expiry.",
        ],
        "references": [
            "OWASP JSON Web Token Cheat Sheet",
            "CWE-613: Insufficient Session Expiration",
        ]
    },

    "File_Upload_RCE": {
        "title": "Eliminate Server-Side Execution of Uploaded Files",
        "business_impact": "An attacker can upload a script that the server then executes, achieving full remote code execution with the privileges of the web server process — typically the most severe outcome possible for a web application, equivalent to a complete server takeover.",
        "steps": [
            "Store uploads outside the webroot, or on separate storage (object storage/CDN) that cannot execute server-side code under any configuration.",
            "If uploads must stay under the webroot, disable script execution for the upload directory at the web-server level (e.g. Apache: `php_admin_flag engine off` / a <Directory> block removing Handler; nginx: no `location ~ \\.php$` match for that path).",
            "Validate file type by inspecting actual file content/magic bytes AND extension together — never extension alone, and never trust the client-supplied Content-Type.",
            "Rename uploaded files to a generated, extension-stripped or fixed-extension name server-side rather than preserving the client-supplied filename.",
            "Treat every currently-stored upload directory as potentially compromised — audit it for any files matching known webshell patterns.",
        ],
        "references": [
            "OWASP Unrestricted File Upload",
            "CWE-434: Unrestricted Upload of File with Dangerous Type",
        ]
    },
    "File_Upload_Unrestricted_Type": {
        "title": "Restrict Accepted File Types by Content, Not Just Extension",
        "business_impact": "Even without immediate execution, an attacker can host arbitrary content (malware, phishing pages, illegal content) on the application's trusted domain and storage, damaging the platform's reputation and potentially exposing other users who download or view the uploaded file.",
        "steps": [
            "Validate uploaded file content (magic bytes / real parsing) against an explicit allowlist of expected types, not the filename extension or client-supplied Content-Type.",
            "Serve uploaded files with a Content-Disposition: attachment header and a locked-down Content-Security-Policy so even an accepted HTML/SVG file can't execute script in a visitor's browser.",
            "Serve user uploads from a separate, cookieless domain/subdomain so any stored-content attack can't ride the main application's session.",
        ],
        "references": [
            "OWASP Unrestricted File Upload",
            "CWE-434: Unrestricted Upload of File with Dangerous Type",
        ]
    },

    "HTTP_Request_Smuggling_Signal": {
        "title": "Confirm and Remediate HTTP Request Smuggling Risk",
        "business_impact": "If confirmed, an attacker can desynchronize the front-end proxy and back-end server's view of request boundaries, enabling request hijacking, cache poisoning, or security-control bypass that affects other users' requests, not just the attacker's own.",
        "steps": [
            "Manually confirm the signal with a differential/exploit-chain technique (e.g. Burp Suite's HTTP Request Smuggler extension) before treating it as a confirmed finding — a timing signal alone has a real false-positive rate.",
            "If confirmed: standardize on HTTP/2 (or HTTP/1.1 with a single, spec-compliant parser) end-to-end between every hop in the request path, since desync fundamentally requires two components to disagree on where a request ends.",
            "Configure the front-end proxy/load balancer to normalize or reject ambiguous requests (both Content-Length and Transfer-Encoding present, duplicate headers, non-standard header spacing) rather than passing them through.",
            "Ensure every component in the chain (CDN, WAF, load balancer, application server) is patched to a version with known smuggling fixes.",
        ],
        "references": [
            "PortSwigger: HTTP Request Smuggling",
            "CWE-444: Inconsistent Interpretation of HTTP Requests ('HTTP Request/Response Smuggling')",
        ]
    },

    "IDOR_Cross_Session": {
        "title": "Enforce Per-User Object-Level Authorization on Every Access",
        "business_impact": "Confirmed across two separate authenticated sessions, this demonstrates that any user's data is reachable by any other logged-in user — a systemic, platform-wide privacy failure rather than a single misconfigured endpoint.",
        "steps": [
            "Add an explicit ownership/authorization check on every request that accesses a specific resource by ID — verify the authenticated identity actually owns or is permitted to access that specific record, not just that they're authenticated at all.",
            "Prefer indirect object references (a per-user, non-guessable mapping) over exposing raw sequential database IDs where feasible.",
            "Add automated authorization tests that assert User A's session cannot access User B's resources, and run them in CI.",
        ],
        "references": [
            "OWASP Broken Access Control (Top 10 A01:2021)",
            "CWE-639: Authorization Bypass Through User-Controlled Key",
        ]
    },

    "Missing_Security_Header": {
        "title": "Add Standard Security Response Headers Site-Wide",
        "business_impact": "Without these headers, the browser's built-in protections against clickjacking, MIME-sniffing attacks, and insecure transport downgrade are not activated, making other client-side attacks (including ones Nyxel may not have separately detected) easier to carry out successfully.",
        "steps": [
            "Set Strict-Transport-Security with a long max-age (and includeSubDomains/preload once verified safe) on every HTTPS response.",
            "Set a Content-Security-Policy appropriate to the application, starting in report-only mode to avoid breaking functionality before enforcing it.",
            "Set X-Content-Type-Options: nosniff, and either X-Frame-Options: DENY/SAMEORIGIN or a CSP frame-ancestors directive for clickjacking protection.",
            "Set a Referrer-Policy (e.g. strict-origin-when-cross-origin) and a Permissions-Policy restricting unused browser features.",
            "Apply these at the web-server/framework middleware level so they're automatically present on every response rather than per-route.",
        ],
        "references": [
            "OWASP Secure Headers Project",
            "CWE-693: Protection Mechanism Failure",
        ]
    },

    "No_Concurrent_Session_Limit": {
        "title": "Review and, If Required by Policy, Enforce a Concurrent-Session Limit",
        "business_impact": "Depending on the application's compliance obligations (e.g. PCI-DSS), unlimited concurrent sessions may itself be a compliance gap, and separately extends how long a compromised credential can be used undetected alongside the legitimate user's own session.",
        "steps": [
            "Confirm whether your security/compliance policy (e.g. PCI-DSS requirement 8) requires limiting concurrent sessions per account — this is a policy decision, not automatically a vulnerability.",
            "If a limit is required, track active sessions server-side and invalidate the oldest (or reject the newest) when the limit is exceeded.",
            "Provide users visibility into and control over their own active sessions (a 'log out other devices' feature).",
        ],
        "references": [
            "PCI-DSS Requirement 8: Identify Users and Authenticate Access",
            "CWE-613: Insufficient Session Expiration",
        ]
    },
    "No_Session_Timeout": {
        "title": "Enforce Server-Side Idle Session Timeout",
        "business_impact": "A session that never idles out remains a standing credential on whatever device it was created on, meaning a lost, stolen, or shared device continues to grant full account access indefinitely rather than expiring after a period of inactivity.",
        "steps": [
            "Track last-activity time server-side per session and invalidate sessions idle beyond a policy-defined window (commonly 15-30 minutes for sensitive applications).",
            "Don't rely solely on a client-side cookie Max-Age/Expires — enforce the timeout server-side so a captured cookie can't outlive it.",
            "Re-authenticate for particularly sensitive actions even within an otherwise-valid session (step-up authentication).",
        ],
        "references": [
            "OWASP Session Management Cheat Sheet",
            "CWE-613: Insufficient Session Expiration",
        ]
    },

    "ExploitChain_jwt_forgery_idor": {
        "title": "Break the Chain: Fix JWT Verification AND Add Per-Resource Authorization",
        "business_impact": "Chained together, these two findings let an attacker forge a token for an arbitrary victim and then use it to pull that victim's private data through the authorization gap — a complete, end-to-end account and data compromise achievable from an unauthenticated starting point.",
        "steps": [
            "Highest priority: fix the JWT forgery weakness first (see the JWT-specific remediation for the exact finding) — this alone stops an attacker from claiming to be any user at all.",
            "Independently, add explicit per-resource ownership checks on every endpoint the IDOR finding touched, so that even a legitimately-issued token for User A cannot retrieve User B's data.",
            "Treat these as two separate required fixes, not one — fixing only the JWT issue still leaves the underlying authorization gap exploitable by any authenticated user, and fixing only the IDOR still leaves forged-identity attacks working against every other endpoint.",
        ],
        "references": [
            "OWASP JSON Web Token Cheat Sheet",
            "OWASP Broken Access Control (Top 10 A01:2021)",
            "CWE-863: Incorrect Authorization",
        ]
    },
    "ExploitChain_sqli_credential_cracking": {
        "title": "Break the Chain: Fix SQL Injection AND Upgrade Password Hashing",
        "business_impact": "The injection exposes password hashes at scale, and weak hashing then makes those hashes practically crackable — turning one vulnerability into mass account takeover across the user base, not just a data-exposure incident.",
        "steps": [
            "Highest priority: remediate the SQL injection (parameterized queries/prepared statements) — this stops the data extraction step entirely.",
            "Independently, migrate password storage to bcrypt/scrypt/Argon2id with per-user salts if not already in place, so that even a future data exposure doesn't yield directly usable credentials.",
            "Force a password reset for all affected accounts if there's any indication the injection was exploited before this fix, since dumped hashes should be treated as already compromised.",
        ],
        "references": [
            "OWASP SQL Injection Prevention Cheat Sheet",
            "OWASP Password Storage Cheat Sheet",
            "CWE-89: SQL Injection",
        ]
    },
    "ExploitChain_lfi_upload_rce": {
        "title": "Break the Chain: Either Fix Is Sufficient, But Fix Both",
        "business_impact": "Individually, file inclusion discloses files and unrestricted upload stores unexecuted content — chained together, an attacker uploads a malicious script and then uses the inclusion bug to execute it, achieving full remote code execution neither finding alone would allow.",
        "steps": [
            "Fixing the LFI (never build a file-include path from user input) independently breaks this entire chain — without file inclusion, the stored-but-inert upload has no path to execution.",
            "Fixing the upload validation (content-based type checking, no-execute storage location) also independently breaks the chain — without a stored dangerous file, the LFI can only read what's already legitimately on the server.",
            "Both individual findings carry real risk on their own even after breaking the chain (LFI still discloses arbitrary files; the upload still enables stored-content attacks) — remediate both fully, not just one.",
        ],
        "references": [
            "OWASP Path Traversal",
            "OWASP Unrestricted File Upload",
            "CWE-434: Unrestricted Upload of File with Dangerous Type",
        ]
    },
    "ExploitChain_cors_data_exfil": {
        "title": "Break the Chain: Fix the CORS Policy First",
        "business_impact": "The permissive CORS policy turns what might otherwise be a lower-severity data-exposure finding into one exploitable by any malicious website against any visiting logged-in user, at scale, with no interaction beyond visiting a page.",
        "steps": [
            "Highest priority and fastest fix: correct the CORS policy to an exact-match origin allowlist (see the CORS-specific remediation) — this alone stops any external site from making credentialed requests, independent of what data any given endpoint returns.",
            "Separately remediate the underlying data-exposure finding on its own merits — it remains exploitable by an authenticated attacker directly, even with CORS fixed.",
        ],
        "references": [
            "OWASP CORS OriginHeaderScrutiny Cheat Sheet",
            "CWE-942: Permissive Cross-domain Policy with Untrusted Domains",
        ]
    },
    "ExploitChain_session_idor_pivot": {
        "title": "Break the Chain: Fix Session Handling AND Object-Level Authorization",
        "business_impact": "A session-handling weakness gives an attacker a foothold into one account, and the object-level authorization gap then lets that single foothold be pivoted into access over every other user's data — turning a single-account compromise into a platform-wide breach.",
        "steps": [
            "Remediate the specific session-management weakness identified (regenerate session IDs on login for fixation, invalidate tokens on logout for replay, enforce idle/concurrent-session limits as applicable).",
            "Independently add per-resource ownership checks to the endpoints the IDOR finding touched — this is the control that actually limits blast radius even if a session IS captured through some other means Nyxel didn't test.",
        ],
        "references": [
            "OWASP Session Management Cheat Sheet",
            "OWASP Broken Access Control (Top 10 A01:2021)",
            "CWE-863: Incorrect Authorization",
        ]
    },
    "ExploitChain_bruteforce_to_authenticated_vuln": {
        "title": "Break the Chain: Harden Login Protection AND Fix the Deeper Vulnerability",
        "business_impact": "Weak login protection gives an attacker a valid credential via brute force, and the post-authentication vulnerability then multiplies that single compromised account into a much larger impact (data exposure, further privilege escalation) than credential theft alone would cause.",
        "steps": [
            "Add account lockout, rate limiting, and/or CAPTCHA to the login flow to make obtaining a valid credential via brute force impractical (see the credential-stuffing/dictionary-attack-specific remediation).",
            "Independently remediate the post-authentication vulnerability the brute-forced credential exposed — it remains exploitable by any legitimately or maliciously obtained valid credential, not just a brute-forced one.",
        ],
        "references": [
            "OWASP Authentication Cheat Sheet",
            "CWE-307: Improper Restriction of Excessive Authentication Attempts",
        ]
    },
    "ExploitChain_stored_xss_no_csp": {
        "title": "Break the Chain: Fix the XSS Encoding Gap AND Deploy a CSP",
        "business_impact": "Without a Content-Security-Policy to contain it, a stored XSS payload executes against every visitor to the affected page — not just the attacker's own session — turning a single injection point into an ongoing, persistent compromise of every future visitor until the payload is removed.",
        "steps": [
            "Highest priority: fix the output-encoding gap that allows the stored payload to execute at all (see the Stored XSS remediation) — this is the root cause.",
            "Deploy a strict Content-Security-Policy as defense-in-depth regardless — it limits the blast radius of this and any future XSS gap that hasn't been found yet.",
            "Purge the already-stored malicious payload from the database in addition to fixing the code.",
        ],
        "references": [
            "OWASP Cross Site Scripting Prevention Cheat Sheet",
            "OWASP Secure Headers Project",
            "CWE-79: Improper Neutralization of Input During Web Page Generation",
        ]
    },
    "ExploitChain_ssrf_rce_pivot": {
        "title": "Break the Chain: Restrict Outbound Requests AND Close the Execution Path",
        "business_impact": "SSRF gives an attacker a foothold into the internal network or cloud metadata service, and the code-execution/file-disclosure finding then lets that foothold be escalated to full host compromise — internal-network access alone is rarely the end goal, it's the pivot point to this outcome.",
        "steps": [
            "Remediate the SSRF (destination allowlisting, IMDSv2, redirect re-validation — see the SSRF-specific remediation) to remove the pivot point to internal services and cloud metadata.",
            "Independently remediate the code-execution/file-disclosure finding on this host — it remains a full compromise of the host itself even with the SSRF pivot closed.",
            "If any cloud credentials may have been reachable via the metadata endpoint, rotate them and review IAM role permissions to apply least-privilege regardless of whether exploitation is confirmed.",
        ],
        "references": [
            "OWASP Server-Side Request Forgery Prevention Cheat Sheet",
            "CWE-918: Server-Side Request Forgery (SSRF)",
        ]
    },

    "Stored_XSS": {
        "title": "Contextually Encode Output and Adopt a Strict CSP",
        "business_impact": "The malicious payload is served to every visitor of the affected page, not just the original attacker's session — this can compromise every user who views the content, including administrators, making it substantially more severe than a reflected XSS that requires tricking one specific victim into clicking a link.",
        "steps": [
            "Encode all user-supplied data for the exact context it's rendered into (HTML body, attribute, JS string, URL) at output time — never trust that input validation alone is sufficient.",
            "Use your framework's auto-escaping templating by default; treat any 'raw'/'unsafe'/dangerouslySetInnerHTML-style output as a deliberate, individually-reviewed exception.",
            "Deploy a strict Content-Security-Policy (no unsafe-inline, nonce or hash-based script-src) as defense-in-depth so even a missed encoding gap can't execute.",
            "Since this payload persists for every future visitor, purge the stored malicious content from the database in addition to fixing the encoding gap.",
        ],
        "references": [
            "OWASP Cross Site Scripting Prevention Cheat Sheet",
            "CWE-79: Improper Neutralization of Input During Web Page Generation",
        ]
    },
}


import requests
from typing import Optional

# BUG FIX: get_remediation()/detect_tech_stack() is called once per finding,
# and report_manager.py calls _compile_executive_summary() (which calls
# get_remediation() per finding) again for EVERY report format it emits
# (JSON, HTML, PDF, PoC PDF, remediation PDF). Without caching, a scan with
# many findings triggered a fresh blocking HTTP GET to the target for each
# finding, for each report — up to (findings x report-types) synchronous
# network round-trips (each with a 5s timeout) purely to answer the same
# "what stack is this target" question every time. That could make report
# generation take minutes, or hang, against a slow/unreachable target for
# no benefit, since the answer never changes within one target. Cache it.
_TECH_STACK_CACHE = {}


def detect_tech_stack(target_url: Optional[str]) -> str:
    """
    Fingerprint the target technology stack (WordPress, Drupal, Django, Express, PHP, etc.)
    by requesting the page and inspecting response headers, cookies, and HTML structures.
    Result is cached per target_url so repeated report generation doesn't re-probe the
    live target on every single finding.
    """
    if not target_url:
        return "generic"
    if target_url in _TECH_STACK_CACHE:
        return _TECH_STACK_CACHE[target_url]

    stack = "generic"
    try:
        # Request landing page to check headers and HTML body
        resp = requests.get(target_url, timeout=5, verify=False)
        html = resp.text.lower()
        headers = {k.lower(): v.lower() for k, v in resp.headers.items()}

        # 1. WordPress Check
        if "wp-content" in html or "wp-includes" in html or "wp-json" in html:
            stack = "wordpress"

        # 2. Drupal Check
        elif "drupal" in html or "/sites/default" in html:
            stack = "drupal"

        # 3. Django Check
        elif "csrfmiddlewaretoken" in html or "csrftoken" in resp.cookies:
            stack = "django"

        # 4. Express Check
        elif "express" in headers.get("x-powered-by", "") or "connect.sid" in resp.cookies:
            stack = "express"

        # 5. PHP Check
        elif "php" in headers.get("x-powered-by", "") or "phpsessid" in resp.cookies or ".php" in html:
            stack = "php"
    except Exception:
        pass

    _TECH_STACK_CACHE[target_url] = stack
    return stack

REMEDIATION_TEMPLATES = {
    "SQL_Injection": {
        "wordpress": {
            "title": "Parameterize Queries with $wpdb->prepare()",
            "steps": [
                "Locate the query string building block in the target's PHP codebase.",
                "Replace raw variable interpolation or query string concatenation.",
                "Implement WordPress native parameterized statements via $wpdb->prepare().",
                "Example: $query = $wpdb->prepare('SELECT ID FROM wp_users WHERE ID = %d', $user_id);",
                "Disable database query error output ($wpdb->show_errors) in production.",
            ]
        },
        "django": {
            "title": "Use Django QuerySet ORM or Parameterized Raw Queries",
            "steps": [
                "Avoid raw SQL queries using direct format strings or string interpolation.",
                "Use the built-in Django ORM: Results.objects.filter(id=user_id).",
                "If raw SQL is required, pass parameters safely as a list: Results.objects.raw('SELECT * FROM app_table WHERE id = %s', [user_id]).",
            ]
        },
        "express": {
            "title": "Use Parameterized Queries in Node.js/Express Database Driver",
            "steps": [
                "Do not concatenate user inputs directly into query strings.",
                "Use prepared statements with placeholder parameters ($1 or ?).",
                "Example (pg): client.query('SELECT * FROM users WHERE id = $1', [userId]);",
                "Example (mysql): connection.query('SELECT * FROM users WHERE id = ?', [userId]);",
            ]
        },
        "php": {
            "title": "Use PDO Prepared Statements with Parameter Binding",
            "steps": [
                "Use PDO or MySQLi prepared statements instead of direct string concatenation.",
                "Example (PDO): $stmt = $pdo->prepare('SELECT * FROM users WHERE id = :id'); $stmt->execute(['id' => $id]);",
                "Example (MySQLi): $stmt = $conn->prepare('SELECT * FROM users WHERE id = ?'); $stmt->bind_param('i', $id); $stmt->execute();",
            ]
        },
        "generic": {
            "title": "Use Parameterized Queries & Input Validation",
            "steps": [
                "Use parameterized/prepared statements for ALL database queries",
                "Never concatenate user input directly into SQL strings",
                "Implement input validation with allowlists for expected data formats",
                "Apply the principle of least privilege to database accounts",
            ]
        }
    },
    "Reflected_XSS": {
        "wordpress": {
            "title": "Apply WordPress Context-Sensitive Output Escaping",
            "steps": [
                "Locate the output location in the theme or settings file where inputs are printed.",
                "Replace raw echo statements outputting user parameters.",
                "Use WordPress context-sensitive escaping functions: echo esc_html($input_var)",
                "For URL attributes use esc_url(), for HTML attributes use esc_attr(), and for inline JavaScript use esc_js()",
                "Configure WAF rules or Content-Security-Policy (CSP) headers to restrict inline scripts.",
            ]
        },
        "django": {
            "title": "Enable Auto-Escaping and Content Security Policy",
            "steps": [
                "Ensure Django auto-escaping is enabled in template loaders (enabled by default).",
                "If variables are output in templates, avoid the 'safe' filter unless input is strictly sanitized.",
                "If raw HTML must be rendered, run it through django.utils.html.escape() or bleach.clean()",
                "Deploy a strict Content-Security-Policy header using django-csp middleware.",
            ]
        },
        "express": {
            "title": "Sanitize and Escape Outputs in Templating Engine",
            "steps": [
                "Configure your templating engine (EJS, Pug, Handlebars) to auto-escape HTML special characters.",
                "For EJS, use <%= variable %> instead of <%- variable %> to escape output.",
                "Use sanitization libraries like dompurify or sanitize-html for raw user-submitted markup.",
                "Enable Helmet middleware to set strict Content-Security-Policy headers.",
            ]
        },
        "php": {
            "title": "HTML Entity Encode Outputs on Rendering",
            "steps": [
                "Encode all dynamic content printed into HTML markup using htmlspecialchars().",
                "Example: echo htmlspecialchars($input, ENT_QUOTES, 'UTF-8');",
                "Apply context-specific sanitization: rawurlencode() for URLs, or json_encode() for JS script blocks.",
            ]
        },
        "generic": {
            "title": "Implement Output Encoding & Content Security Policy",
            "steps": [
                "Apply context-sensitive output encoding for all user-controlled data",
                "Use HTML entity encoding for data in HTML body context",
                "Use JavaScript encoding for data in script context",
                "Deploy Content-Security-Policy (CSP) headers with strict directives",
            ]
        }
    },
    "IDOR": {
        "wordpress": {
            "title": "Restrict Public REST API Access & User Enumeration",
            "steps": [
                "Locate public endpoints like /wp-json/wp/v2/users/{id} that leak sensitive database entries.",
                "Restrict REST API namespace access to authenticated users only.",
                "Add rest_authentication_errors filter hook in functions.php:",
                "Implementation: add_filter('rest_authentication_errors', function($result) { if (!empty($result)) return $result; if (!is_user_logged_in()) { return new WP_Error('rest_forbidden', 'Unauthorized REST API access.', ['status' => 401]); } return $result; });",
            ]
        },
        "django": {
            "title": "Implement Object-Level Permission Access Controls",
            "steps": [
                "Do not rely solely on URL parameters (such as /user/profile/<id>/) for authorization.",
                "Verify that the requested object owner matches request.user inside the view query.",
                "Example: profile = get_object_or_404(UserProfile, id=profile_id, user=request.user)",
                "Use library frameworks like django-rules or custom class-based permission classes.",
            ]
        },
        "express": {
            "title": "Verify Session-to-Object Relationship in Route Middleware",
            "steps": [
                "Do not trust query parameter IDs or path parameters for access validation.",
                "Extract user identity from session/JWT tokens (req.user.id) rather than URL.",
                "Query database using both requested ID and user ID: SELECT * FROM files WHERE id = ? AND user_id = ?",
                "Return 403 Forbidden or 404 Not Found if object owner does not match req.user.",
            ]
        },
        "php": {
            "title": "Implement Session Verification on Resource Queries",
            "steps": [
                "Always check that the logged-in session user has permission to access the requested ID.",
                "Example: $stmt = $pdo->prepare('SELECT * FROM data WHERE id = ? AND owner_id = ?'); $stmt->execute([$id, $_SESSION['user_id']]);",
                "Validate session variables before responding: if (!isset($_SESSION['user_id'])) { header('HTTP/1.1 403 Forbidden'); exit; }",
            ]
        },
        "generic": {
            "title": "Implement Proper Authorization Checks",
            "steps": [
                "Verify user authorization for every resource access request",
                "Use indirect reference maps instead of direct database IDs",
                "Implement object-level access control checks in the backend",
                "Use UUIDs or other non-sequential identifiers for resources",
            ]
        }
    }
}

def get_remediation(vuln_name: str, target: Optional[str] = None) -> dict:
    """
    Look up remediation guidance for a vulnerability name.
    Dynamically fingerprints the target's stack to return technology-tailored fixes.
    Returns a dict with: title, business_impact, steps, references.
    """
    stack = detect_tech_stack(target)

    # Get from static database if it exists, otherwise fallback -- shared by
    # both the templated and non-templated paths below since business_impact
    # and references don't vary by tech stack, only the fix steps do.
    ref_db_entry = REMEDIATION_DB.get(vuln_name, {})
    default_impact = (
        "The specific business impact depends on what this finding allows an attacker to do in "
        "context; treat it as a real risk until manually assessed rather than assuming low severity "
        "by default."
    )
    business_impact = ref_db_entry.get("business_impact", default_impact)
    references = ref_db_entry.get("references", ["OWASP Testing Guide"])

    # Check if we have templates for this vulnerability name
    if vuln_name in REMEDIATION_TEMPLATES:
        template = REMEDIATION_TEMPLATES[vuln_name]
        stack_data = template.get(stack, template.get("generic"))

        return {
            "title": stack_data["title"],
            "business_impact": business_impact,
            "steps": stack_data["steps"],
            "references": references
        }

    # Fallback to standard static database entries
    default = {
        "title": "Review and Remediate Finding",
        "business_impact": default_impact,
        "steps": [
            "Investigate the identified vulnerability in the application code",
            "Apply appropriate security controls based on the finding type",
            "Retest after remediation to confirm the fix is effective",
        ],
        "references": ["OWASP Testing Guide"]
    }
    return REMEDIATION_DB.get(vuln_name, default).copy()
