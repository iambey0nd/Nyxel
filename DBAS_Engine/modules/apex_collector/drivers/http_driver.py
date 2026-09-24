from __future__ import annotations
import asyncio
import re
from urllib.parse import urlparse
from curl_cffi.requests import AsyncSession

MAX_RETRIES   = 3
RETRY_BACKOFF = 2.0  # seconds — exponential: 1s, 2s, 4s


def _detect_encoding(content_type: str, raw_bytes: bytes | None) -> str | None:
    """
    Determine encoding from:
      1. Content-Type response header  (charset=utf-8)
      2. HTML meta http-equiv / charset tag in the first 2KB of the body
    Falls back to None (curl_cffi will use its own heuristic).
    """
    # 1. Content-Type header
    if content_type:
        m = re.search(r'charset\s*=\s*([^\s;,"\']+)', content_type, re.I)
        if m:
            return m.group(1).strip()

    # 2. HTML meta charset
    if raw_bytes:
        head = raw_bytes[:2048].decode('ascii', errors='ignore')
        m = re.search(
            r'<meta[^>]+(?:charset\s*=\s*["\']?([^"\';\s>]+)'
            r'|http-equiv=["\']?content-type["\']?[^>]+content=["\'][^"\']*charset=([^"\';\s>]+))',
            head, re.I
        )
        if m:
            return (m.group(1) or m.group(2) or '').strip() or None

    return None


class HTTPDriver:
    """
    Async HTTP client using curl_cffi for TLS fingerprint impersonation.

    Fixes applied:
    - Long-lived AsyncSession (connection pool + HTTP/2 reuse).
    - Exponential back-off retries on transient network failures.
    - Cookie injection for authenticated session crawls.
    - Charset/encoding detection from header + meta tag (Fix 3).
    - Enterprise Upgrade: Optional proxy support for distributed scanning.
    """

    def __init__(self, cookies: dict | None = None, proxy: str | None = None):
        self.impersonate = "chrome120"
        self._session: AsyncSession | None = None
        # Optional session cookies for authenticated crawls
        self._cookies: dict = cookies or {}
        # Optional HTTP/HTTPS proxy
        self._proxies = {"http": proxy, "https": proxy} if proxy else None

    def set_cookies(self, cookies: dict):
        """Inject session cookies — replaces any previously set cookies."""
        self._cookies = cookies
        # Force the session to be recreated with the new cookies
        if self._session:
            self._session = None

    async def _get_session(self) -> AsyncSession:
        """Return the shared session, creating it on first call."""
        if self._session is None:
            self._session = AsyncSession(
                impersonate=self.impersonate,
                proxies=self._proxies
            )
        return self._session

    async def close(self):
        """Release the session. Call once when the crawl is done."""
        if self._session:
            await self._session.close()
            self._session = None

    async def reset_session(self):
        """BAS Mode: Force a fresh TCP+TLS session (new fingerprint, new cookies)."""
        if self._session:
            await self._session.close()
            self._session = None

    async def fetch(self, url: str, retries: int = MAX_RETRIES,
                    user_agent: str | None = None,
                    reset_session: bool = False) -> dict:
        """Fetch a URL with automatic retry on transient errors.
        
        BAS Mode args:
          user_agent    — override the default UA for this single request
          reset_session — create a fresh HTTP session before fetching
        """
        if reset_session:
            await self.reset_session()

        s          = await self._get_session()
        last_error = None

        # curl_cffi's AsyncSession.get(cookies=...) per-request kwarg does NOT
        # reliably attach cookies to the outgoing request (confirmed: DVWA
        # kept 302-redirecting to its login page even with a valid session
        # cookie passed this way) — every authenticated crawl silently ran
        # as an anonymous visitor. Registering the cookies on the session's
        # own jar, scoped to the target's host, is what actually works.
        if self._cookies:
            host = urlparse(url).hostname
            for name, value in self._cookies.items():
                s.cookies.set(name, value, domain=host)

        for attempt in range(retries):
            try:
                kwargs = {"timeout": 15, "allow_redirects": True}
                if user_agent:
                    kwargs["headers"] = {"User-Agent": user_agent}

                response = await s.get(url, **kwargs)

                # Fix 3: resolve encoding before accessing .text
                ct = response.headers.get("content-type", "")
                detected_enc = _detect_encoding(ct, response.content)
                if detected_enc:
                    try:
                        html_text = response.content.decode(detected_enc, errors="replace")
                    except (LookupError, UnicodeDecodeError):
                        html_text = response.text  # fallback to curl_cffi heuristic
                else:
                    html_text = response.text

                return {
                    "status":   response.status_code,
                    "html":     html_text,
                    "headers":  dict(response.headers),
                    "cookies":  dict(response.cookies),
                    "encoding": detected_enc or "auto",
                    "mode":     "HTTP",
                }
            except Exception as e:
                last_error = e
                if attempt < retries - 1:
                    wait = RETRY_BACKOFF ** attempt
                    print(f"[HTTPDriver] Retry {attempt + 1}/{retries} for {url} — "
                          f"waiting {wait:.1f}s")
                    await asyncio.sleep(wait)

        return {"status": 500, "html": None, "error": str(last_error)}
