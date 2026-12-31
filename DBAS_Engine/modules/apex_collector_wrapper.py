import sys
import os
import asyncio
from urllib.parse import urlparse, urljoin

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "apex_collector"))
from modules.base import BaseModule

# Import internal Apex Collector logic
from modules.apex_collector.engine import ApexCollector

class ApexCollectorModule(BaseModule):
    """
    Module 2 & 11: Web Scraping Simulator & Recon.
    Because ApexCollector is heavily async, we run it within the thread loop provided by the orchestrator.
    Wait, the orchestrator uses gather for async functions! We can just run it using asyncio.run if called synchronously, or natively.
    Let's run it synchronously since orchestrator wraps the run() method in run_in_executor anyway.
    """
    def __init__(self, target: str, config: dict):
        super().__init__(target, config)
        # 10 was too low for a pentesting crawl -- against a real
        # multi-section app (verified against DVWA, which has ~15 distinct
        # vulnerability-category pages alone), the budget was consumed by
        # generic pages before every category got a turn, so most of the
        # app's actual testable surface was silently never visited or
        # scanned. 40 covers a small-to-medium app's sections while
        # staying bounded; still overridable via config["max_pages"].
        self.max_pages = self.config.get("max_pages", 40)
        self.bas_mode = self.config.get("bas_mode", True)
        self.download_media = self.config.get("download_media", False)
        proxies = self.config.get("proxies", [])
        self.proxy = proxies[0] if proxies else None
        
    def _run_async(self):
        collector = ApexCollector(download_media=self.download_media, proxy=self.proxy, bas_mode=self.bas_mode)
        # Parse and inject session cookies if available
        cookie_str = self.config.get("session_cookie", "")
        if cookie_str:
            cookies = {}
            for chunk in cookie_str.split(";"):
                chunk = chunk.strip()
                if "=" in chunk:
                    k, v = chunk.split("=", 1)
                    cookies[k.strip()] = v.strip()
            if cookies:
                collector.inject_cookies(cookies)

        # Dynamic login flow sequence
        login_flow = self.config.get("login_flow", "")
        
        async def execute_crawl_flow():
            if login_flow:
                await collector.browser_engine.start()
                await collector.browser_engine.execute_login_flow(self.target, login_flow)
                # Transfer captured cookies to HTTP engine
                captured = collector.browser_engine._cookies
                if captured:
                    cookie_dict = {c["name"]: c["value"] for c in captured if "name" in c}
                    collector.http_engine.set_cookies(cookie_dict)
            return await collector.deep_crawl(self.target, self.max_pages)

        # Deep crawl returns results, dns, report, bas_summary
        result_tuple = asyncio.run(execute_crawl_flow())
        if len(result_tuple) >= 4:
            results, dns, report, bas = result_tuple[:4]
        else:
            results, dns, report, bas = [], {}, {}, {}
        return results, dns, report, bas

    # Missing-header -> (severity, human-readable risk) for the site-wide
    # findings below. HeaderIntel already computes present/missing per page —
    # this was sitting unused as recon-only data with no CVSS-scored finding
    # attached, so it never showed up as something a client's report could
    # act on.
    _HEADER_RISK = {
        "strict-transport-security": ("Medium", "Allows protocol downgrade / SSL-stripping MITM on subsequent visits"),
        "content-security-policy": ("Medium", "No defense-in-depth against XSS if an injection point is ever found"),
        "x-frame-options": ("Medium", "Page can be framed by another site — clickjacking"),
        "x-content-type-options": ("Low", "Browser may MIME-sniff responses, enabling content-type confusion attacks"),
        "referrer-policy": ("Info", "Full URLs (potentially containing sensitive query params) may leak via the Referer header"),
        "permissions-policy": ("Info", "No restriction on browser feature access (camera, geolocation, etc.) by embedded content"),
        "cross-origin-opener-policy": ("Info", "Page isn't isolated from cross-origin popups — weaker protection against some side-channel attacks"),
        "cross-origin-embedder-policy": ("Info", "Page can't use cross-origin isolation, weakening some browser-level protections"),
    }

    def _log_security_header_findings(self, results):
        """
        Aggregates missing-security-header data (already computed per page by
        HeaderIntel) across the whole crawl and logs ONE finding per distinct
        missing header — not one per page, which would flood a 20-page crawl
        with 20 duplicate "missing HSTS" findings for what is virtually
        always a single site-wide web-server/framework configuration issue.
        """
        if not isinstance(results, list):
            return

        missing_on_pages = {}  # header_name -> [urls]
        total_pages = 0
        for page in results:
            if not isinstance(page, dict):
                continue
            posture = page.get("header_intel", {}).get("security_posture")
            if not posture:
                continue
            total_pages += 1
            page_url = page.get("url", self.target)
            for header in posture.get("missing", []):
                # BUG FIX: Strict-Transport-Security tells a browser "always
                # upgrade this origin to HTTPS" -- it has no meaning and no
                # missing-header risk on a page that was never HTTPS in the
                # first place (there's no downgrade to defend against when
                # there was never an upgrade). Flagging it as "missing" on a
                # plain-http:// page/dev instance is a false positive;
                # verified in practice on this app's own http://localhost
                # instance, which correctly has no HSTS header and no HTTPS
                # at all -- there's nothing to fix here. Every other header
                # in _HEADER_RISK is meaningful regardless of scheme.
                if header == "strict-transport-security" and urlparse(page_url).scheme != "https":
                    continue
                missing_on_pages.setdefault(header, []).append(page_url)

        if total_pages == 0:
            return

        for header, urls in missing_on_pages.items():
            # Only flag it if it's missing site-wide (or on the clear
            # majority of pages) — a header present on most pages but
            # missing on one oddball route is more likely a per-route quirk
            # worth a human glance than a site-wide policy gap.
            if len(urls) < max(1, total_pages * 0.5):
                continue
            severity, risk = self._HEADER_RISK.get(header, ("Info", "Deviates from security header best practice"))
            sample_url = urls[0]
            req_data = {"url": sample_url, "method": "GET", "headers": {}}
            self.log_poc_event(
                "Missing_Security_Header", req_data,
                f"'{header}' header missing on {len(urls)}/{total_pages} crawled page(s) — {risk}",
                severity=severity,
            )

    def run(self):
        print(f"    [Apex Collector] Starting deep recon/BAS scan on {self.target}...")
        
        try:
             results, dns, report, bas = self._run_async()
        except RuntimeError:
             # Handle nested event loop if needed
             import nest_asyncio
             nest_asyncio.apply()
             results, dns, report, bas = self._run_async()
             
        # Extract vulnerabilities for PoC
        if bas and bas.get("bypass_strategies"):
            for strat, data in bas["bypass_strategies"].items():
                if data.get("successes", 0) > 0:
                    req_data = {"url": self.target, "method": "GET", "headers": {"User-Agent": strat}}
                    self.log_poc_event("Scraper_Bypass", req_data, f"Strategy: {strat}")

        self._log_security_header_findings(results)

        # Extract discovered login form fields for auto-detection
        # This feeds field names to auth modules via the orchestrator
        discovered_fields = {}
        user_patterns = ['user', 'username', 'email', 'login', 'account', 'userid', 'user_name', 'uname', 'mail', 'loginid', 'j_username']
        pass_patterns = ['pass', 'password', 'pwd', 'passwd', 'passw', 'j_password', 'user_pass']
        
        if isinstance(results, list):
            for page in results:
                if not isinstance(page, dict):
                    continue
                # Raw crawl results nest form data under page["loot"]["forms"]
                # (FormIntel's output) — there is no top-level page["forms"].
                # Reading the wrong level silently returned [] for every page,
                # so login fields were never actually discovered from the
                # crawl; auth-dependent modules (Credential Stuffer,
                # Dictionary Attack) always fell back to blind guessing.
                forms = page.get("loot", {}).get("forms", [])
                for form in forms:
                    if not isinstance(form, dict):
                        continue
                    # FormIntel names this key "fields", not "inputs".
                    inputs = form.get("fields", [])
                    
                    form_username = None
                    form_password = None
                    username_confidence = -1
                    
                    for inp in inputs:
                        if not isinstance(inp, dict):
                            continue
                        name = (inp.get("name") or inp.get("id") or "").lower()
                        input_type = (inp.get("type") or "text").lower()

                        # Hidden fields are never something a human types a
                        # username into — but a CSRF token routinely named
                        # things like "user_token" or "session_id" matches the
                        # 'user' pattern by pure substring luck. Excluding
                        # hidden fields here fixed a real bug: DVWA's
                        # user_token was winning over the actual "username"
                        # field, which then fed Credential Stuffer/Dictionary
                        # Attack a CSRF token as the login field to fill in.
                        if input_type == "hidden":
                            continue

                        if input_type == "password" or any(p in name for p in pass_patterns):
                            form_password = inp.get("name") or inp.get("id") or "password"
                        elif input_type in ("text", "email") or any(p in name for p in user_patterns):
                            # Only take a confidence-2 (pattern) match if we don't
                            # already have one — the FIRST such field in the form
                            # is virtually always the real username input; a
                            # later equal-confidence match used to silently
                            # overwrite it instead of being ignored.
                            if any(p in name for p in user_patterns) and username_confidence < 2:
                                form_username = inp.get("name") or inp.get("id") or "username"
                                username_confidence = 2
                            elif username_confidence < 1:
                                form_username = inp.get("name") or inp.get("id") or "username"
                                username_confidence = 1
                                
                    if form_password:
                        discovered_fields["password_field"] = form_password
                        if form_username:
                            discovered_fields["username_field"] = form_username
                        break
                if discovered_fields:
                    break

        if discovered_fields:
            print(f"    [Apex Collector] Discovered login form fields: {discovered_fields}")

        # ── Build report_summary for orchestrator intelligent filtering ─────────
        # The orchestrator's _build_recon_surface() needs these four keys:
        #   pages_with_params  - pages that had URL query parameters (injectable)
        #   forms_found        - total number of HTML forms found across all pages
        #   api_endpoints      - count of detected API endpoints
        #   redirect_links     - links containing redirect/redir/url/next params
        # We derive them from the vault's summary block and the per-page raw loot.
        vault_summary = report.get("summary", {}) if isinstance(report, dict) else {}

        # api_endpoints from vault is a sorted list
        raw_api_eps = vault_summary.get("api_endpoints", [])
        api_endpoints_count = len(raw_api_eps) if isinstance(raw_api_eps, list) else 0

        forms_found = vault_summary.get("forms_count", 0)
        login_forms_count = vault_summary.get("login_forms_count", 0)

        # Count pages that had ?param= style query strings in their URL or loot
        redirect_param_keywords = {"redirect", "redir", "url", "next", "return",
                                   "returnurl", "goto", "forward", "continue"}
        pages_with_params = 0
        redirect_links = 0

        if isinstance(results, list):
            for page in results:
                if not isinstance(page, dict):
                    continue
                page_url = page.get("url", "")

                # Count pages with query parameters
                if "?" in page_url:
                    pages_with_params += 1

                # Also count via loot: forms with GET method have params
                for form in page.get("loot", {}).get("forms", []):
                    if isinstance(form, dict) and form.get("method", "").upper() == "GET":
                        if form.get("fields"):
                            pages_with_params += 1
                            break

                # Count redirect-parameter links
                for link in page.get("loot", {}).get("links", {}).get("external", []):
                    if any(kw in link.lower() for kw in redirect_param_keywords):
                        redirect_links += 1
                for link in page.get("loot", {}).get("links", {}).get("internal", []):
                    if any(kw in link.lower() for kw in redirect_param_keywords):
                        redirect_links += 1

        computed_report_summary = {
            "pages_with_params":   pages_with_params,
            "forms_found":         forms_found,
            "login_forms_count":   login_forms_count,
            "api_endpoints":       api_endpoints_count,
            "redirect_links":      redirect_links,
            # Pass through everything else from vault summary
            **{k: v for k, v in vault_summary.items()
               if k not in ("pages_with_params", "forms_found",
                            "api_endpoints", "redirect_links", "login_forms_count")},
        }

        # raw_api_eps (JS-bundle-discovered API endpoint URLs, e.g. fetch()
        # calls found in loaded JS) was previously only ever used for its
        # COUNT (api_endpoints_count above) -- the actual URLs were
        # discarded, so SQLi/XSS/IDOR/API-security testing never saw them
        # even though recon had already found them. Many of these are
        # pure-JSON API endpoints with no crawlable <form>/<a> on any page
        # (an SPA's fetch() call to it, not a link), so without this merge
        # they were untestable no matter how thorough the crawl was.
        crawled_pages = results if isinstance(results, list) else []
        if raw_api_eps:
            existing_urls = {p.get("url") for p in crawled_pages if isinstance(p, dict)}
            js_param_endpoints = 0
            for api_url in raw_api_eps:
                # Endpoints discovered in JS bundles are usually relative paths
                # (e.g. "/rest/products/search?q=1"); resolve them against the
                # target so the testing modules can actually request them.
                abs_url = urljoin(self.target, api_url)
                if abs_url not in existing_urls:
                    crawled_pages.append({"url": abs_url, "loot": {}, "source": "js_api_discovery"})
                    existing_urls.add(abs_url)
                    if "?" in abs_url:
                        js_param_endpoints += 1

            # A JS-discovered API endpoint carrying a query parameter is an
            # injectable surface even though no crawlable <form>/<a> points at
            # it. Count these toward pages_with_params so the recon filter does
            # not skip SQLi/XSS/CmdI/SSTI on SPAs whose entire attack surface is
            # fetch() calls — the exact case where a Juice Shop scan found
            # nothing because every injection module was filtered out.
            if js_param_endpoints:
                computed_report_summary["pages_with_params"] = (
                    computed_report_summary.get("pages_with_params", 0) + js_param_endpoints
                )

        self.results = {
            # The actual list of crawled page dicts — the orchestrator wires
            # this straight into config["crawled_pages_list"], which SQLi
            # Scanner, XSS Scanner, and IDOR Tester all target directly.
            # This used to store len(results) (an int) instead of the list
            # itself, so every one of those modules silently fell back to
            # testing only the bare target URL, no matter how much the
            # crawler actually discovered.
            "crawled_pages":   crawled_pages,
            "dns_intel":       dns,
            "report_summary":  computed_report_summary,
            "bas_summary":     bas,
            "discovered_fields": discovered_fields,
        }
        return self.results
