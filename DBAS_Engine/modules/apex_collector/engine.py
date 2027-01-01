from __future__ import annotations
import asyncio
import re
from urllib.parse import urljoin, urlparse, parse_qsl
from pathlib import Path

from apex_components.smart_switch import SmartSwitch
from apex_components.deep_parse import DeepParse
from apex_components.vault import EvidenceVault
from apex_components.dns_intel import DNSIntel
from apex_components.header_intel import HeaderIntel
from apex_components.js_intel import JSIntel
from apex_components.media_downloader import MediaDownloader

from drivers.http_driver import HTTPDriver
from drivers.browser_driver import BrowserDriver

from apex_components.active_fuzzer import ActiveFuzzer
from apex_components.evasion_manager import EvasionManager
from apex_components.detection_tracker import DetectionTracker
from apex_components.bas_reporter import BASReporter

CRAWL_CONCURRENCY = 4

PRIORITY_KEYWORDS = [
    'contact', 'team', 'staff', 'people', 'directory',
    'login', 'signin', 'admin', 'dashboard', 'portal',
    'register', 'signup', 'account', 'members', 'api',
]

# Pages that are the LEAST useful to a DAST scan — static help/info/legal
# content with no attack surface. On a bounded page budget these must be
# crawled AFTER real application pages, never before them. Previously 'about'
# and 'docs' were in PRIORITY_KEYWORDS (promoted), which — together with the
# query-string boost below firing on doc nav params like ?doc=readme — spent
# the budget on instructions/about/changelog pages while clean-path
# application pages (e.g. DVWA's /vulnerabilities/xss_r/) got starved out and
# never visited, so their forms were never tested at all.
DEPRIORITIZE_KEYWORDS = [
    'about', 'docs', 'documentation', 'instructions', 'changelog', 'readme',
    'license', 'licence', 'help', 'faq', 'privacy', 'terms', 'phpinfo',
]

# Query params that do NOT make a URL worth prioritizing as injectable surface
# — they select a document/view/language rather than feed a sink. A URL whose
# query is ONLY these gets no query-string boost (e.g. instructions.php?doc=readme).
LOW_VALUE_QUERY_PARAMS = {
    'doc', 'lang', 'locale', 'language', 'theme', 'view', 'readme', 'license',
    'ref', 'return', 'returnto', 'redirect_back', 'tab',
}

# Binary / non-HTML document and asset extensions. These are not HTML pages
# with links or forms to crawl, so fetching them as "pages" just burns the
# crawl budget (a single PDF previously took a page slot). Media is handled
# separately by MediaDownloader; JS by JSIntel — neither needs a crawl slot.
NON_HTML_EXTENSIONS = (
    '.pdf', '.zip', '.tar', '.gz', '.tgz', '.rar', '.7z', '.doc', '.docx',
    '.xls', '.xlsx', '.ppt', '.pptx', '.png', '.jpg', '.jpeg', '.gif', '.bmp',
    '.svg', '.ico', '.webp', '.mp3', '.mp4', '.avi', '.mov', '.wmv', '.woff',
    '.woff2', '.ttf', '.eot', '.css', '.exe', '.dmg', '.iso', '.bin',
)

LOGOUT_URL_PATTERN = re.compile(r'\b(log[-_]?out|sign[-_]?out|de-?auth|session[/_]?destroy)\b', re.I)


def _is_non_html_document(url: str) -> bool:
    """True for a URL whose path ends in a binary/asset extension — not a
    crawlable HTML page. Checks the path only, so a query string doesn't hide
    the extension (…/report.pdf?v=2)."""
    try:
        return urlparse(url).path.lower().rstrip('/').endswith(NON_HTML_EXTENSIONS)
    except Exception:
        return False


def _normalize_url(url: str) -> str:
    """Canonical form for dedup: drop the fragment (…#foo and …#bar are one
    page) and collapse the bare origin to a trailing-slash root so
    'http://h' and 'http://h/' aren't crawled as two separate pages."""
    try:
        p = urlparse(url)
        path = p.path or '/'
        rebuilt = f"{p.scheme}://{p.netloc}{path}"
        if p.query:
            rebuilt += f"?{p.query}"
        return rebuilt
    except Exception:
        return url


def host_in_scope(url: str, target_host: str) -> bool:
    """A crawl is authorized only for the target host and its subdomains.
    Host-only (port stripped), case-insensitive, matched as exact host or a
    dot-suffix subdomain -- never a substring, so "evil-example.com" and
    "example.com.evil.com" are both out of scope for "example.com"."""
    if not target_host:
        return False
    try:
        h = (urlparse(url).hostname or "").lower()
    except Exception:
        return False
    th = target_host.lower()
    return bool(h) and (h == th or h.endswith("." + th))


def _looks_like_logout(url: str) -> bool:
    """
    Heuristic: does this URL look like it ends the current session?
    Deliberately generic (checks path + query, not one hardcoded app's
    routes) since the whole point is to protect ANY authenticated crawl,
    not just DVWA's /logout.php.
    """
    return bool(LOGOUT_URL_PATTERN.search(url))


class ApexCollector:
    def __init__(self, download_media: bool = True, proxy: str | None = None,
                 bas_mode: bool = False):
        self.detector       = SmartSwitch()
        self.parser         = DeepParse()
        self.vault          = EvidenceVault()
        self.http_engine    = HTTPDriver(proxy=proxy)
        self.browser_engine = BrowserDriver(proxy=proxy)
        self.dns_intel      = DNSIntel()
        self.header_intel   = HeaderIntel()
        self.active_fuzzer  = ActiveFuzzer(proxy=proxy)
        self.download_media = download_media
        self.visited        = set()
        self.semaphore      = asyncio.Semaphore(CRAWL_CONCURRENCY)
        self._rate_delay    = 0.8  # Adaptive rate-limiting seed value (seconds)
        self._js_fetched_cache  = set()   # Prevents re-downloading same JS file
        self._seen_form_sigs    = set()   # Fix 4: cross-page form deduplication

        # BAS Mode
        self.bas_mode         = bas_mode
        self._evasion         = EvasionManager() if bas_mode else None
        self._det_tracker     = DetectionTracker() if bas_mode else None
        self._page_counter    = 0

    def inject_cookies(self, cookies: dict):
        """
        Fix 1: Inject session cookies for authenticated crawls.
        Pass a dict from a browser export (e.g. EditThisCookie / cookies.json).
        Both drivers are updated so HTTP-mode and Browser-mode pages both
        send the authenticated session.
        """
        self.http_engine.set_cookies(cookies)
        # Convert dict → Playwright cookie list
        self.browser_engine.set_cookies(cookies)
        print(f"[Engine] Session cookies injected ({len(cookies)} entries).")

    # ------------------------------------------------------------------ #
    #  SINGLE PAGE
    # ------------------------------------------------------------------ #

    async def collect(self, url: str, base_url: str = None):
        """
        Scrape a single page.
        base_url: canonical root (e.g. https://example.com) — all pages of a
                  domain share one mission folder resolved from this URL.
        In BAS mode: rotates user-agents, varies timing, and logs detection events.
        """
        if url in self.visited:
            return None
        # Scope gate (defense in depth — deep_crawl already filters the queue,
        # but collect() can be called directly and a page can redirect off-site).
        in_scope = getattr(self, "_in_scope", None)
        if in_scope is not None and not in_scope(url):
            return None
        self.visited.add(url)

        async with self.semaphore:
            self._page_counter += 1
            page_num = self._page_counter

            # BAS Mode: get next user-agent and apply timing variation
            bas_ua = None
            bas_delay = 0.0
            if self.bas_mode and self._evasion:
                bas_ua    = self._evasion.next_user_agent()
                bas_delay = await self._evasion.wait()
                should_reset_session = self._evasion.should_rotate_session()
                if should_reset_session:
                    await self.http_engine.reset_session()
                    print(f"  [BAS] Session rotated (page {page_num})")
                print(f"  [BAS] UA: ...{bas_ua[-40:]} | delay: {bas_delay:.2f}s | profile: {self._evasion.current_profile}")
            else:
                should_reset_session = False

            print(f"[*] Extracting: {url}")

            probe       = await self.detector.probe_target(url)
            driver_mode = probe['driver']

            # P1 fix: reuse the probe response for HTTP-mode pages so we don't
            # fetch every page twice (probe + driver = double-fetch previously).
            #
            # BUT: SmartSwitch.probe_target() opens its own bare session purely
            # to fingerprint WAFs/driver-mode — it never carries the crawl's
            # injected session cookies. Reusing its response for an authenticated
            # crawl (--session-cookie / --login-flow) silently served every page
            # as an anonymous visitor would see it (e.g. DVWA's login page
            # instead of the actual authenticated app), so the crawl looked
            # like it completed but only ever discovered one page and no real
            # attack surface. Only take the shortcut when there's no session to
            # honor in the first place.
            has_session_cookies = bool(self.http_engine._cookies)
            if driver_mode == 'HTTP' and probe.get('html') and not has_session_cookies:
                data = {
                    'html':    probe['html'],
                    'headers': probe.get('headers', {}),
                    'status':  probe.get('status'),
                    'cookies': {},
                    'mode':    'HTTP_TURBO',
                }
            else:
                if driver_mode == 'HTTP':
                    data = await self.http_engine.fetch(
                        url, user_agent=bas_ua,
                        reset_session=should_reset_session
                    )
                else:
                    data = await self.browser_engine.fetch(url, user_agent=bas_ua)

            if not data or not data.get('html'):
                print(f"[!] No HTML for {url}")
                return None

            data['url']          = url
            data['mode']         = driver_mode
            data['waf_detected'] = probe.get('waf')

            # BAS Mode: classify any detection events from this page response
            if self.bas_mode and self._det_tracker:
                event = self._det_tracker.record_page(
                    url=url,
                    page_number=page_num,
                    http_status=data.get('status', 200),
                    headers=data.get('headers', {}),
                    html=data.get('html', ''),
                    user_agent=bas_ua or 'default',
                    timing_delay_s=bas_delay,
                    evasion_profile=self._evasion.current_profile if self._evasion else 'N/A',
                    waf_name=probe.get('waf'),
                )
                # If detection event: log bypass attempt
                if event:
                    if driver_mode == 'HTTP':
                        # Try upgrading to browser mode as bypass
                        print(f"  [BAS] Attempting bypass: BROWSER_MODE")
                        retry_data = await self.browser_engine.fetch(url, user_agent=bas_ua)
                        if retry_data and retry_data.get('html') and len(retry_data['html']) > 500:
                            self._det_tracker.record_bypass(event, 'BROWSER_MODE', succeeded=True)
                            data = retry_data
                        else:
                            self._det_tracker.record_bypass(event, 'HARD_BLOCK', succeeded=False)
                    else:
                        # Browser mode was already in use — try a new UA
                        new_ua = self._evasion.next_user_agent() if self._evasion else bas_ua
                        retry_data = await self.browser_engine.fetch(url, user_agent=new_ua)
                        if retry_data and retry_data.get('html') and len(retry_data['html']) > 500:
                            self._det_tracker.record_bypass(event, 'UA_ROTATION', succeeded=True)
                            data = retry_data
                        else:
                            self._det_tracker.record_bypass(event, 'HARD_BLOCK', succeeded=False)

            data['loot']         = self.parser.extract_all(
                data['html'], url,
                global_seen_form_sigs=self._seen_form_sigs  # Fix 4
            )
            data['header_intel'] = self.header_intel.analyze(data.get('headers', {}))

            js_analyzer      = JSIntel(base_url=url, fetched_cache=self._js_fetched_cache)
            data['js_intel'] = await js_analyzer.analyze(data['html'])

            # Merge JS endpoints — v4.0 uses flat loot['api_endpoints']
            existing = data['loot'].get('api_endpoints', [])
            from_js  = data['js_intel'].get('api_endpoints', [])
            data['loot']['api_endpoints'] = list(set(existing + from_js))

            # P0 fix: use base_url (not page url) so all pages share one folder
            mission_folder = Path(self.vault._get_mission_folder(base_url or url))
            media_dir      = mission_folder / 'media'
            media_dir.mkdir(parents=True, exist_ok=True)
            downloader = MediaDownloader(output_dir=media_dir, base_url=url)

            if self.download_media:
                data['media_manifest'] = await downloader.download_all(data['html'])
            else:
                urls, embeds = downloader.discover_media_urls(data['html'])
                data['media_manifest'] = {'urls_discovered': urls, 'embeds': embeds, 'downloaded': []}

            data['vault_path'] = await self.vault.store(data)
            return data

    # ------------------------------------------------------------------ #
    #  PRIORITY QUEUE
    # ------------------------------------------------------------------ #

    def _priority_score(self, url: str) -> int:
        """
        Homepage (exact base URL) always scores 0 — scraped first. Then
        URLs carrying a query string, since that's the actual testable
        surface every DAST module needs (SQLi/XSS/SSRF/IDOR/Open Redirect
        all require a parameter to inject into) — a bounded crawl budget
        previously got spent almost entirely on generic marketing-site
        keywords (contact/about/login/...) while pages a scanner could
        actually exploit got starved out and silently never visited. Then
        priority keywords. Everything else last.
        """
        url_lower = url.lower().rstrip('/')
        # Give homepage the absolute highest priority
        parsed = urlparse(url)
        if not parsed.path or parsed.path == '/':
            return 0
        # Static help/info/legal pages go LAST — never ahead of real app pages
        # on a bounded budget (they carry no attack surface).
        if any(kw in url_lower for kw in DEPRIORITIZE_KEYWORDS):
            return len(PRIORITY_KEYWORDS) + 3
        # A query string is the real testable surface — but only when at least
        # one param is something a sink would consume. A query that's purely
        # document/view/language nav (e.g. ?doc=readme) is not injectable
        # surface and must not outrank clean-path application pages.
        if parsed.query:
            param_names = {k.lower() for k, _ in parse_qsl(parsed.query)}
            if param_names and not param_names.issubset(LOW_VALUE_QUERY_PARAMS):
                return 1
        for i, kw in enumerate(PRIORITY_KEYWORDS, start=2):
            if kw in url_lower:
                return i
        return len(PRIORITY_KEYWORDS) + 2

    def _sort_queue(self, queue: list) -> list:
        # dict.fromkeys (not set()) dedupes while preserving discovery
        # order — a plain set() reorders by hash, which for same-priority
        # URLs (the common case: everything outside the keyword list ties
        # at the same score) turned "which of these pages get crawled
        # before the page budget runs out" into effectively arbitrary
        # per-run luck instead of the order they were actually found in.
        return sorted(dict.fromkeys(queue), key=self._priority_score)

    # ------------------------------------------------------------------ #
    #  ROBOTS + SITEMAP
    # ------------------------------------------------------------------ #

    async def _fetch_robots(self, base_url: str) -> dict:
        """
        Parse robots.txt, applying Disallow rules only from User-agent: * sections.
        P3 fix: previously all Disallow lines were applied regardless of which
        User-agent block they belonged to (e.g. Googlebot-only rules were
        incorrectly blocking our scraper).
        """
        result = {'disallowed': [], 'sitemaps': []}
        try:
            data = await self.http_engine.fetch(urljoin(base_url, '/robots.txt'))
            if data and data.get('html'):
                in_wildcard = False
                for line in data['html'].splitlines():
                    line = line.strip()
                    if not line or line.startswith('#'):
                        continue
                    lower = line.lower()
                    if lower.startswith('user-agent:'):
                        ua = line.split(':', 1)[1].strip()
                        in_wildcard = (ua == '*')
                    elif lower.startswith('sitemap:'):
                        # Sitemap directives are global, not agent-specific
                        result['sitemaps'].append(line.split(':', 1)[1].strip())
                    elif in_wildcard and lower.startswith('disallow:'):
                        path = line.split(':', 1)[1].strip()
                        if path and path != '/':
                            result['disallowed'].append(urljoin(base_url, path))
        except Exception as e:
            print(f"[!] robots.txt error: {e}")
        return result

    async def _fetch_sitemap(self, sitemap_url: str) -> list:
        urls = []
        try:
            data = await self.http_engine.fetch(sitemap_url)
            if data and data.get('html'):
                for loc in re.findall(r'<loc>(.*?)</loc>', data['html'], re.IGNORECASE):
                    loc = loc.strip()
                    if loc.endswith('.xml'):
                        urls.extend(await self._fetch_sitemap(loc))
                    else:
                        urls.append(loc)
        except Exception:
            pass
        return urls

    # ------------------------------------------------------------------ #
    #  RATE LIMITING
    # ------------------------------------------------------------------ #

    async def _adaptive_sleep(self, results: list):
        """
        P1 fix: replaces the hard-coded 0.8s sleep between batches.
        Doubles delay on 429/503 (up to 30s); gradually reduces on success.
        """
        if any(isinstance(r, dict) and r.get('status') in (429, 503)
               for r in results):
            self._rate_delay = min(self._rate_delay * 2, 30.0)
            print(f"[Engine] Rate-limited — backing off to {self._rate_delay:.1f}s")
        elif results:
            self._rate_delay = max(self._rate_delay * 0.9, 0.3)
        await asyncio.sleep(self._rate_delay)

    # ------------------------------------------------------------------ #
    #  DEEP CRAWL
    # ------------------------------------------------------------------ #

    async def deep_crawl(self, start_url: str, max_pages: int = 10):
        parsed   = urlparse(start_url)
        base_url = f"{parsed.scheme}://{parsed.netloc}"
        domain   = parsed.netloc

        print(f"\n[Engine] ═══════════════════════════════════")
        print(f"[Engine]  APEX-COLLECTOR v4.0")
        print(f"[Engine]  Target : {start_url}")
        print(f"[Engine]  Max    : {max_pages} pages")
        print(f"[Engine] ═══════════════════════════════════\n")

        # P1 fix: pre-create mission folder BEFORE concurrent tasks start,
        # preventing the race where concurrent pages create duplicate timestamped
        # folders for the same domain.
        self.vault._get_mission_folder(base_url)

        dns_data = await self.dns_intel.gather(start_url)
        robots   = await self._fetch_robots(base_url)

        sitemap_urls = []
        for sm in robots.get('sitemaps', []):
            sitemap_urls.extend(await self._fetch_sitemap(sm))
        if not sitemap_urls:
            sitemap_urls = await self._fetch_sitemap(urljoin(base_url, '/sitemap.xml'))

        # Scope gate: the crawler MUST stay on the authorized target host (and
        # its subdomains) — the scan is only authorized for that host. Without
        # this, a single off-site link in the target's page (e.g. a vendor
        # footer link) pulls the crawler onto an unrelated domain and we end up
        # sending scan traffic to a site nobody authorized. netloc is compared
        # host-only (port stripped), case-insensitively, as exact host or a
        # dot-suffix subdomain — never a substring, so "evil-example.com" and
        # "example.com.evil.com" are both out of scope for "example.com".
        target_host = (parsed.hostname or domain).lower()
        self._scope_host = target_host

        def _in_scope(u: str) -> bool:
            return host_in_scope(u, target_host)
        self._in_scope = _in_scope
        seed  = [_normalize_url(start_url)] + [
            _normalize_url(u) for u in sitemap_urls
            if _in_scope(u) and not _is_non_html_document(u)
        ]
        queue = self._sort_queue(seed)

        results, count = [], 0

        # Fix: adaptive rate limiting replaces hard-coded 0.8s sleep
        await self.browser_engine.start()
        
        # Launch active discovery concurrent fuzzing
        fuzz_task = asyncio.create_task(self.active_fuzzer.fuzz(base_url))
        active_discoveries = []

        try:
            while queue and count < max_pages:
                batch_size = min(CRAWL_CONCURRENCY, max_pages - count, len(queue))
                # P0 fix: disallow filter moved to link-insertion time (below).
                # Previously, disallowed URLs were consumed from the queue slice
                # but never processed, stalling the engine when they clustered.
                batch = [u for u in queue[:batch_size] if u not in self.visited]
                queue = queue[batch_size:]

                if not batch:
                    continue

                batch_results = await asyncio.gather(
                    *[self.collect(u, base_url=base_url) for u in batch],
                    return_exceptions=True
                )

                valid_results = []
                for result in batch_results:
                    if not isinstance(result, dict) or not result:
                        continue
                    valid_results.append(result)
                    results.append(result)
                    count += 1
                    print(f"[Engine] Progress: {count}/{max_pages}")

                    new_links = (
                        result['loot']['links'].get('high_value', []) +
                        result['loot']['links'].get('internal', [])
                    )
                    # P0 fix: filter disallowed URLs at insertion time
                    for link in new_links:
                        # On an authenticated crawl (session cookie or login
                        # flow), following a logout link mid-crawl silently
                        # kills the session for every request after it — the
                        # rest of the queue then gets crawled as an anonymous
                        # visitor with no error or warning, just a crawl that
                        # quietly stops finding anything real past that point.
                        if self.http_engine._cookies and _looks_like_logout(link):
                            continue
                        # Don't spend a page slot on a binary/asset document
                        # (PDF, image, archive) — it has no links/forms to crawl.
                        if _is_non_html_document(link):
                            continue
                        # Normalize before every dedup check so '/path' and
                        # '/path#frag' (and bare-origin vs '/') can't slip in as
                        # separate pages and double-spend the budget.
                        link = _normalize_url(link)
                        if (_in_scope(link)
                                and link not in self.visited
                                and link not in queue
                                and not any(link.startswith(d)
                                            for d in robots['disallowed'])):
                            queue.append(link)

                queue = self._sort_queue(queue)[:100]
                # P1 fix: adaptive rate limiting replaces hard-coded 0.8s sleep
                await self._adaptive_sleep(valid_results)

        finally:
            # Wait for active discovery to finish if still running
            try:
                active_discoveries = await fuzz_task
            except Exception:
                pass
            
            # Always clean up, even on KeyboardInterrupt or exception
            await self.browser_engine.stop()
            await self.http_engine.close()

        report = await self.vault.write_report(results, start_url, dns_data=dns_data, active_results=active_discoveries)

        # BAS Mode: generate defense assessment report
        bas_summary = None
        if self.bas_mode and self._det_tracker:
            mission_folder = self.vault._get_mission_folder(start_url)
            bas_summary    = self._det_tracker.get_summary()
            evasion_stats  = self._evasion.get_stats() if self._evasion else {}
            reporter       = BASReporter(str(mission_folder))
            reporter.generate(bas_summary, evasion_stats, start_url)
            print(f"\n[BAS] Detection events: {bas_summary['total_detection_events']}")
            print(f"[BAS] Bypass success rate: {bas_summary['bypass_success_rate_pct']}%")
            print(f"[BAS] Pages before first detection: {bas_summary['pages_before_first_detection']}")

        print(f"\n[Engine] Done — {count} pages scraped.")
        return results, dns_data, report, bas_summary
