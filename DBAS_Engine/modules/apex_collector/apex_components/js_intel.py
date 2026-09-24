"""
JSIntel (v1.0)
Fetches and analyzes external JavaScript files for:
- API endpoint routes
- Hardcoded secrets / API keys
- Webpack chunk manifests (route maps)
- window.__INITIAL_STATE__ / __NEXT_DATA__ JSON blobs
- Internal domain references
"""

import asyncio
import re
import json
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
from curl_cffi.requests import AsyncSession

JS_CONCURRENCY = 5
JS_SIZE_LIMIT = 5 * 1024 * 1024  # 5 MB per file


class JSIntel:
    """Analyzes JavaScript — both inline and external — for intelligence."""

    # Patterns for secrets (flag for manual review, not exfiltration)
    SECRET_PATTERNS = {
        'generic_api_key':   r'(?:api[_-]?key|apikey)\s*[=:]\s*["\']([A-Za-z0-9_\-]{20,})["\']',
        'generic_secret':    r'(?:secret|client_secret)\s*[=:]\s*["\']([A-Za-z0-9_\-]{20,})["\']',
        'generic_token':     r'(?:token|access_token|auth_token)\s*[=:]\s*["\']([A-Za-z0-9_\-]{20,})["\']',
        'aws_access_key':    r'AKIA[0-9A-Z]{16}',
        'google_api_key':    r'AIza[0-9A-Za-z\-_]{35}',
        'stripe_key':        r'(?:sk|pk)_(?:live|test)_[0-9a-zA-Z]{24,}',
        'github_token':      r'gh[pousr]_[A-Za-z0-9_]{36,}',
        'firebase_key':      r'AIza[0-9A-Za-z\-_]{35}',
        'sendgrid_key':      r'SG\.[A-Za-z0-9\-_]{22,}\.[A-Za-z0-9\-_]{43,}',
        'jwt':               r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}',
    }

    API_ENDPOINT_PATTERN = re.compile(
        r'["\'](?P<path>/(?:api|v\d+|graphql|auth|oauth|rest|gql|internal|admin)'
        r'/[^\s"\'<>]{2,80})["\']',
        re.IGNORECASE
    )

    def __init__(self, base_url: str, fetched_cache: set = None):
        self.base_url  = base_url
        self.semaphore = asyncio.Semaphore(JS_CONCURRENCY)
        # Optional shared cache: when provided by the engine, the same JS file
        # is never downloaded more than once across the entire crawl session.
        self._fetched  = fetched_cache if fetched_cache is not None else set()

    def discover_js_urls(self, html: str) -> list:
        """Finds all external <script src> URLs on the page."""
        soup = BeautifulSoup(html, 'lxml')
        urls = []
        for tag in soup.find_all('script', src=True):
            src = tag['src']
            full = urljoin(self.base_url, src)
            # Only same-origin or CDN JS (skip analytics, ads)
            skip_domains = ['google-analytics', 'googletagmanager', 'doubleclick',
                            'facebook.net', 'hotjar', 'intercom', 'zendesk']
            if not any(skip in full for skip in skip_domains):
                urls.append(full)
        return list(set(urls))

    async def analyze(self, html: str) -> dict:
        """Full JS analysis pipeline: inline + external files."""
        soup = BeautifulSoup(html, 'lxml')

        # 1. Inline scripts
        inline_scripts = [
            tag.string for tag in soup.find_all('script')
            if tag.string and not tag.get('src')
        ]
        inline_blob = '\n'.join(s for s in inline_scripts if s)

        # 2. External JS files
        js_urls = self.discover_js_urls(html)
        print(f"[JSIntel] Found {len(js_urls)} external JS files. Fetching...")

        tasks = [self._fetch_js(url) for url in js_urls[:20]]  # Cap at 20 files
        fetched_contents = await asyncio.gather(*tasks, return_exceptions=True)
        external_blob = '\n'.join(c for c in fetched_contents if isinstance(c, str) and c)

        full_blob = inline_blob + '\n' + external_blob

        # 3. Extract intelligence
        result = {
            'external_js_files': js_urls,
            'api_endpoints':     self._extract_api_endpoints(full_blob),
            'secrets_flagged':   self._extract_secrets(full_blob),
            'initial_state':     self._extract_initial_state(inline_blob),
            'next_data':         self._extract_next_data(inline_blob),
            'webpack_chunks':    self._extract_webpack_chunks(full_blob),
            'domain_references': self._extract_domain_refs(full_blob),
            'graphql_queries':   self._extract_graphql(full_blob),
        }

        print(f"[JSIntel] API endpoints: {len(result['api_endpoints'])} | Secrets flagged: {len(result['secrets_flagged'])}")
        return result

    # ------------------------------------------------------------------ #
    #  JS FETCHING
    # ------------------------------------------------------------------ #

    async def _fetch_js(self, url: str) -> str:
        if url in self._fetched:
            return ''
        self._fetched.add(url)

        async with self.semaphore:
            try:
                async with AsyncSession(impersonate="chrome120") as session:
                    response = await session.get(url, timeout=15)
                    if response.status_code == 200:
                        content = response.text
                        if len(content) > JS_SIZE_LIMIT:
                            return content[:JS_SIZE_LIMIT]  # Truncate huge files
                        return content
            except Exception:
                pass
        return ''

    # ------------------------------------------------------------------ #
    #  EXTRACTION
    # ------------------------------------------------------------------ #

    def _extract_api_endpoints(self, blob: str) -> list:
        matches = set()
        for m in self.API_ENDPOINT_PATTERN.finditer(blob):
            path = m.group('path')
            # Filter out obvious non-endpoints
            if not any(ext in path for ext in ['.png', '.jpg', '.css', '.woff']):
                matches.add(path)
        return sorted(matches)

    def _extract_secrets(self, blob: str) -> list:
        """Flags potential secrets for manual review."""
        found = []
        for secret_type, pattern in self.SECRET_PATTERNS.items():
            matches = re.findall(pattern, blob)
            for match in matches:
                value = match if isinstance(match, str) else match[0]
                # Avoid flagging obvious placeholders
                if value not in ('YOUR_API_KEY', 'XXXX', 'undefined', 'null', ''):
                    found.append({
                        'type': secret_type,
                        'value_preview': value[:8] + '...' + value[-4:] if len(value) > 12 else value,
                        'note': 'Requires manual verification'
                    })
        return found

    def _extract_initial_state(self, inline_blob: str) -> dict:
        """Extracts window.__INITIAL_STATE__ (common in React/Redux apps)."""
        patterns = [
            r'window\.__INITIAL_STATE__\s*=\s*({.{10,}}?});',
            r'window\.__STATE__\s*=\s*({.{10,}}?});',
            r'__PRELOADED_STATE__\s*=\s*({.{10,}}?});',
        ]
        for pattern in patterns:
            match = re.search(pattern, inline_blob, re.DOTALL)
            if match:
                try:
                    return json.loads(match.group(1))
                except Exception:
                    return {'raw': match.group(1)[:500]}
        return {}

    def _extract_next_data(self, inline_blob: str) -> dict:
        """Extracts __NEXT_DATA__ from Next.js pages (contains page props as JSON)."""
        match = re.search(r'<script[^>]+id=["\']__NEXT_DATA__["\'][^>]*>(.*?)</script>', inline_blob, re.DOTALL)
        if not match:
            match = re.search(r'__NEXT_DATA__\s*=\s*({.+?})\s*(?:;|$)', inline_blob, re.DOTALL)
        if match:
            try:
                return json.loads(match.group(1))
            except Exception:
                return {'raw': match.group(1)[:500]}
        return {}

    def _extract_webpack_chunks(self, blob: str) -> list:
        """
        Finds webpack chunk manifest — reveals internal route map.
        Pattern: {0:"index",1:"about",2:"login",...}
        """
        chunks = []
        pattern = re.compile(r'\{(?:\d+:"[^"]+",?\s*)+\}')
        for match in pattern.finditer(blob):
            chunk_str = match.group(0)
            if len(chunk_str) > 30:  # Filter tiny matches
                chunks.append(chunk_str[:200])
        return chunks[:10]  # Return up to 10 chunk maps

    def _extract_domain_refs(self, blob: str) -> list:
        """Finds all domain/URL references in JS (internal API servers, CDNs, etc.)."""
        found = set(re.findall(r'https?://[^\s"\'`<>)]{5,100}', blob))
        # Filter out obvious noise
        noise = ['example.com', 'localhost', 'schema.org', 'w3.org', 'mozilla.org']
        return sorted(u for u in found if not any(n in u for n in noise))[:50]

    def _extract_graphql(self, blob: str) -> list:
        """Finds GraphQL query/mutation definitions."""
        gql_pattern = re.compile(
            r'(?:query|mutation|subscription)\s+\w+\s*(?:\([^)]*\))?\s*\{[^}]{10,}\}',
            re.DOTALL
        )
        return [m.group(0)[:300] for m in gql_pattern.finditer(blob)][:10]
