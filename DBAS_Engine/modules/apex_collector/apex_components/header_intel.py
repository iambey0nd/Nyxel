"""
HeaderIntel (v1.0)
Analyzes HTTP response headers for server fingerprinting,
security posture scoring, and infrastructure disclosure.
"""

import re


class HeaderIntel:
    """
    Extracts intelligence from HTTP response headers.
    Works on the headers dict returned by HTTPDriver or BrowserDriver.
    """

    SECURITY_HEADERS = [
        'strict-transport-security',
        'content-security-policy',
        'x-frame-options',
        'x-content-type-options',
        'referrer-policy',
        'permissions-policy',
        'cross-origin-opener-policy',
        'cross-origin-embedder-policy',
    ]

    def analyze(self, headers: dict) -> dict:
        """Full header analysis pipeline."""
        if not headers:
            return {'error': 'No headers provided'}

        # Normalize to lowercase keys
        h = {k.lower(): v for k, v in headers.items()}

        return {
            'server_fingerprint': self._fingerprint_server(h),
            'security_posture':   self._analyze_security(h),
            'infrastructure':     self._extract_infrastructure(h),
            'csp_domains':        self._parse_csp(h),
            'raw_interesting':    self._extract_interesting(h),
        }

    # ------------------------------------------------------------------ #
    #  SERVER FINGERPRINTING
    # ------------------------------------------------------------------ #

    def _fingerprint_server(self, h: dict) -> dict:
        """Extracts server software, language, and framework."""
        fingerprint = {}

        # Direct disclosure headers
        if 'server' in h:
            fingerprint['web_server'] = h['server']

        if 'x-powered-by' in h:
            fingerprint['backend'] = h['x-powered-by']

        if 'x-aspnet-version' in h:
            fingerprint['aspnet_version'] = h['x-aspnet-version']

        if 'x-generator' in h:
            fingerprint['generator'] = h['x-generator']

        # PHP session cookie reveals PHP
        if 'phpsessid' in h.get('set-cookie', '').lower():
            fingerprint['language'] = 'PHP'

        # ASP.NET session
        if 'asp.net_sessionid' in h.get('set-cookie', '').lower():
            fingerprint['language'] = 'ASP.NET'

        # Laravel/Symfony cookie patterns
        if 'laravel_session' in h.get('set-cookie', '').lower():
            fingerprint['framework'] = 'Laravel'
        elif 'symfony' in h.get('set-cookie', '').lower():
            fingerprint['framework'] = 'Symfony'

        return fingerprint

    # ------------------------------------------------------------------ #
    #  SECURITY POSTURE SCORING
    # ------------------------------------------------------------------ #

    def _analyze_security(self, h: dict) -> dict:
        """Scores the security header implementation."""
        present = []
        missing = []

        for header in self.SECURITY_HEADERS:
            if header in h:
                present.append(header)
            else:
                missing.append(header)

        # CSP's frame-ancestors directive is the modern replacement for
        # X-Frame-Options and provides the same clickjacking protection (with
        # finer-grained control) — flagging X-Frame-Options as "missing" when
        # a site has correctly migrated to frame-ancestors would be a
        # spurious finding a client's security team would immediately push
        # back on.
        csp = h.get('content-security-policy', '')
        if 'x-frame-options' in missing and 'frame-ancestors' in csp.lower():
            missing.remove('x-frame-options')
            present.append('x-frame-options (via CSP frame-ancestors)')

        score = int((len(present) / len(self.SECURITY_HEADERS)) * 100)

        grade = 'A' if score >= 87 else \
                'B' if score >= 75 else \
                'C' if score >= 62 else \
                'D' if score >= 50 else 'F'

        detail = {}

        # HSTS details
        hsts = h.get('strict-transport-security', '')
        if hsts:
            detail['hsts_max_age'] = re.search(r'max-age=(\d+)', hsts)
            detail['hsts_max_age'] = detail['hsts_max_age'].group(1) if detail['hsts_max_age'] else None
            detail['hsts_includesubdomains'] = 'includesubdomains' in hsts.lower()
            detail['hsts_preload'] = 'preload' in hsts.lower()

        # X-Frame-Options (or CSP frame-ancestors as its modern equivalent)
        if h.get('x-frame-options'):
            detail['clickjacking_protection'] = h['x-frame-options']
        elif 'frame-ancestors' in csp.lower():
            detail['clickjacking_protection'] = 'CSP frame-ancestors'
        else:
            detail['clickjacking_protection'] = 'MISSING'

        # MIME sniffing
        detail['mime_sniff_protection'] = h.get('x-content-type-options', 'MISSING')

        return {
            'score_percent': score,
            'grade': grade,
            'present': present,
            'missing': missing,
            'detail': detail,
        }

    # ------------------------------------------------------------------ #
    #  INFRASTRUCTURE INTEL
    # ------------------------------------------------------------------ #

    def _extract_infrastructure(self, h: dict) -> dict:
        """Identifies CDN, cache layer, and load balancer."""
        infra = {}

        # CDN identification
        if 'cf-ray' in h:
            infra['cdn'] = 'Cloudflare'
            infra['cf_ray'] = h['cf-ray']
            infra['cf_cache'] = h.get('cf-cache-status')
        elif 'x-amz-cf-id' in h or 'x-amz-request-id' in h:
            infra['cdn'] = 'AWS CloudFront'
        elif 'x-fastly-request-id' in h:
            infra['cdn'] = 'Fastly'
        elif 'x-akamai-transformed' in h:
            infra['cdn'] = 'Akamai'
        elif 'x-served-by' in h and 'cache' in h.get('x-served-by', '').lower():
            infra['cdn'] = 'Varnish/Custom'

        # Cache status
        for cache_header in ('cache-control', 'x-cache', 'age', 'surrogate-control'):
            if cache_header in h:
                infra[cache_header] = h[cache_header]

        # Load balancer hints
        if 'x-request-id' in h:
            infra['request_id'] = h['x-request-id']
        if 'x-correlation-id' in h:
            infra['correlation_id'] = h['x-correlation-id']

        # Origin server hints (often leaked even behind CDN)
        if 'x-origin-server' in h:
            infra['origin_server'] = h['x-origin-server']

        return infra

    # ------------------------------------------------------------------ #
    #  CSP PARSING
    # ------------------------------------------------------------------ #

    def _parse_csp(self, h: dict) -> list:
        """
        Parses Content-Security-Policy to extract all trusted domains.
        CSP is essentially a free map of the site's infrastructure.
        """
        csp = h.get('content-security-policy', '')
        if not csp:
            return []

        domains = set()
        # Match URLs and hostnames in CSP directives
        found = re.findall(r'https?://[^\s;\'\"]+', csp)
        for f in found:
            # Clean trailing punctuation
            domain = f.rstrip('/')
            domains.add(domain)

        # Also grab bare hostnames like *.example.com
        bare = re.findall(r'\*\.[\w.-]+\.[\w]{2,}', csp)
        domains.update(bare)

        return sorted(domains)

    # ------------------------------------------------------------------ #
    #  INTERESTING HEADERS
    # ------------------------------------------------------------------ #

    def _extract_interesting(self, h: dict) -> dict:
        """Collects any headers that reveal operational or technical detail."""
        interesting_keys = [
            'via', 'x-runtime', 'x-response-time', 'x-request-start',
            'x-powered-by', 'x-backend', 'x-app-version', 'x-api-version',
            'x-envoy-upstream-service-time', 'x-kong-upstream-latency',
        ]
        return {k: h[k] for k in interesting_keys if k in h}
