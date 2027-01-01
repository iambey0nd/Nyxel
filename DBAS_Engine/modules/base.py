import json
import re
import threading
import requests
from abc import ABC, abstractmethod
from typing import Dict, Any, Optional
from urllib.parse import parse_qs, urljoin, urlparse

# "login"/"signin"/"auth" as a path SEGMENT, not a bare substring — so
# /login, /users/login, /auth/login match but /rest/saveLoginIp and
# /loginHistory (where the word is glued mid-identifier) do not.
_LOGIN_URL_SEGMENT = re.compile(r'(^|[/._-])(log[-_]?in|sign[-_]?in|auth)([/._?-]|$)', re.I)


def _form_has_password_field(form: dict) -> bool:
    """True if a discovered form actually carries a password input (or is
    classified as a login form) — i.e. it authenticates, rather than being
    any old form (search box, newsletter signup) on a page."""
    if not isinstance(form, dict):
        return False
    if str(form.get("classified_type") or form.get("form_type") or "").lower() == "login":
        return True
    for fld in form.get("fields") or []:
        if not isinstance(fld, dict):
            continue
        blob = " ".join(str(fld.get(k) or "").lower() for k in ("type", "classified_type", "name", "id"))
        if "password" in blob or "passwd" in blob or "pwd" in blob:
            return True
    return False

# Coverage lists are capped so a crawl-heavy module can't bloat the report.
_COVERAGE_ENDPOINT_CAP = 300


# Field-name substrings that identify anti-CSRF tokens. These must be
# submitted with their real, freshly-scraped value — overwriting one with a
# test payload gets the whole request rejected before the payload is ever
# evaluated by the vulnerable code path, producing a silent false negative.
CSRF_NAME_HINTS = ("csrf", "authenticity_token", "_token", "__requestverificationtoken",
                    "verificationtoken", "nonce", "csrfmiddlewaretoken")

# Field types that must never receive a fuzzing payload: they're not
# attacker-controlled text sinks, and mangling them (or omitting them)
# just breaks form submission instead of testing anything.
_NON_INJECTABLE_TYPES = ("submit", "button", "reset", "image", "file")


def discover_forms(session: requests.Session, url: str, timeout: int = 10) -> list:
    """
    Live-fetches `url` and parses every <form> into a submission-ready dict:

        {
            "action":          absolute URL the form actually submits to,
            "method":          "GET" or "POST" (as declared by the form),
            "base_data":       {field_name: value} pre-filled so every
                                required field is non-empty (server-side
                                validation won't reject the request before
                                the payload reaches a sink), with hidden
                                fields (CSRF tokens, etc.) carrying their
                                REAL current value,
            "testable_fields": field names safe to overwrite with a payload
                                (excludes CSRF-looking hidden fields and
                                non-text controls like submit/file buttons),
        }

    This always re-fetches the page rather than reusing crawl-time data,
    because CSRF tokens and other hidden state are only valid for a short
    window — a token scraped during the initial crawl may already be stale
    by the time a scanner module runs.

    Deliberately does its own lightweight parsing instead of depending on
    the apex_collector's FormIntel (which strips hidden-field values for
    report-safety reasons that make it unsuitable for actually submitting
    forms) — this keeps scanner modules usable standalone against a bare
    URL, without requiring a prior crawl stage.
    """
    try:
        from bs4 import BeautifulSoup
    except ImportError:
        return []

    try:
        resp = session.get(url, timeout=timeout, verify=False)
    except requests.RequestException:
        return []

    try:
        soup = BeautifulSoup(resp.text, "lxml")
    except Exception:
        soup = BeautifulSoup(resp.text, "html.parser")

    # Use the URL AFTER following redirects (e.g. a directory path the
    # server 301s to add a trailing slash to) as the base for a
    # self-submitting form's action, not the original `url` argument. A
    # form with no `action` attribute submits back to the page it's on --
    # if that page itself redirected, defaulting to the PRE-redirect URL
    # makes the submission redirect too, and `requests` (like every real
    # browser) downgrades POST to GET on a 301/302, silently dropping the
    # submitted field values. Every scanner module that submits a form
    # found this way (SQLi/XSS/SSRF/LFI...) would then always see the
    # same un-parameterized response no matter what payload was sent,
    # producing a false negative instead of a crash -- much harder to
    # notice than an error. Confirmed empirically against DVWA's SQLi
    # page: crawled as "/vulnerabilities/sqli" (no slash), the same
    # response length came back for every payload until this was fixed.
    final_url = resp.url

    forms = []
    for form_tag in soup.find_all("form"):
        action_attr = form_tag.get("action") or ""
        action = urljoin(final_url, action_attr) if action_attr else final_url
        action = action.split("#", 1)[0] or final_url  # strip client-only fragment (e.g. action="#")
        method = (form_tag.get("method") or "GET").strip().upper()
        if method not in ("GET", "POST"):
            method = "GET"

        base_data = {}
        testable_fields = []
        submit_chosen = False

        for tag in form_tag.find_all(["input", "textarea", "select"]):
            name = tag.get("name")
            if not name:
                continue

            if tag.name == "select":
                selected = tag.find("option", selected=True) or tag.find("option")
                value = selected.get("value") or selected.get_text(strip=True) if selected else ""
                base_data[name] = value
                testable_fields.append(name)
                continue

            if tag.name == "textarea":
                base_data[name] = tag.get_text(strip=True) or "dbastest"
                testable_fields.append(name)
                continue

            field_type = (tag.get("type") or "text").lower()
            value = tag.get("value", "")

            if field_type == "submit":
                # A real browser sends ONLY the one submit button that was
                # actually clicked. Many server-side handlers (classic PHP:
                # `if (isset($_POST['btnSign']))`) gate all processing on
                # that being present — omitting every submit button
                # silently no-ops the form. But a form can have several
                # (e.g. "Sign Guestbook" / "Clear Guestbook") and sending
                # ALL of their name=value pairs at once can trigger more
                # than one server-side action in a single request —
                # including destructive ones a real user never intended
                # to combine. Keep strictly the first and drop the rest.
                if not submit_chosen:
                    base_data[name] = value or "Submit"
                    submit_chosen = True
                continue
            if field_type in _NON_INJECTABLE_TYPES:
                continue
            if field_type == "checkbox":
                base_data[name] = value or "on"
                continue
            if field_type == "radio":
                if name not in base_data:
                    base_data[name] = value or "on"
                continue
            if field_type == "hidden":
                base_data[name] = value
                if not any(hint in name.lower() for hint in CSRF_NAME_HINTS):
                    testable_fields.append(name)
                continue

            # text, password, email, search, url, tel, number, etc.
            base_data[name] = value or "dbastest"
            testable_fields.append(name)

        if not testable_fields:
            continue

        # An absolute action="https://other-site.example/..." (a widget or
        # third-party embed on an otherwise in-scope page — e.g. a GitHub
        # reactions button) resolves via urljoin above to that OTHER host.
        # Every caller of this helper submits real payload requests to
        # `action`, so without this check a crawled page that merely embeds
        # a third-party form causes Nyxel to send live test traffic to a
        # host nobody authorized scanning of. Scope is enforced here, once,
        # for every module that calls discover_forms rather than in each
        # one separately.
        if urlparse(action).hostname != urlparse(url).hostname:
            continue

        forms.append({
            "action": action,
            "method": method,
            "base_data": base_data,
            "testable_fields": testable_fields,
        })

    return forms


class BaseModule(ABC):
    """
    Base API for all Nyxel Engine Modules.
    All modules must implement this interface to be orchestrator-compatible.
    """
    
    def __init__(self, target: str, config: Dict[str, Any]):
        self.target = target
        self.config = config
        self.results = {}
        self.poc_events = [] # Payloads that trigger a PoC generation
        # What this module actually sent requests to, recorded by a hook on
        # every session from get_http_session(): (method, endpoint) ->
        # {"params": set, "requests": int}. Feeds the report's coverage map.
        self._coverage = {}
        self._coverage_lock = threading.Lock()

    # ── Coverage ──────────────────────────────────────────────────────────

    @staticmethod
    def _param_names(request) -> set:
        """Parameter names a request carried (query string + form/JSON body),
        with injected operator suffixes like user[$ne] folded into 'user'."""
        names = set(parse_qs(urlparse(request.url).query, keep_blank_values=True).keys())
        body = request.body
        if isinstance(body, bytes):
            body = body.decode("utf-8", "replace")
        if isinstance(body, str) and body:
            ctype = (request.headers.get("Content-Type") or "").lower()
            if "json" in ctype:
                try:
                    parsed = json.loads(body)
                    if isinstance(parsed, dict):
                        names.update(parsed.keys())
                except ValueError:
                    pass
            elif "x-www-form-urlencoded" in ctype:
                names.update(parse_qs(body, keep_blank_values=True).keys())
        return {re.sub(r"\[.*\]$", "", n) for n in names if n}

    def _record_coverage(self, response, *args, **kwargs):
        try:
            # Coverage is recorded at the first hop: a redirect target the
            # module never asked for isn't something it tested.
            req = (response.history[0] if response.history else response).request
            parsed = urlparse(req.url)
            endpoint = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
            params = self._param_names(req)
            with self._coverage_lock:
                entry = self._coverage.get((req.method, endpoint))
                if entry is None:
                    if len(self._coverage) >= _COVERAGE_ENDPOINT_CAP:
                        return None
                    entry = self._coverage[(req.method, endpoint)] = {"params": set(), "requests": 0, "blocked": 0}
                entry["params"].update(params)
                entry["requests"] += 1
                # The status the module actually got back (after redirects).
                if response.status_code in (403, 429, 503):
                    entry["blocked"] += 1
        except Exception:
            pass  # bookkeeping must never break a scan
        return None

    def coverage_summary(self) -> Optional[dict]:
        """What this module tested, or None if it made no tracked requests
        (it uses its own HTTP client, a browser, or raw sockets)."""
        with self._coverage_lock:
            items = sorted(self._coverage.items(), key=lambda kv: (kv[0][1], kv[0][0]))
        if not items:
            return None
        endpoints = [{"method": m, "url": u, "params": sorted(v["params"]), "requests": v["requests"]}
                     for (m, u), v in items]
        return {
            "endpoint_count": len({u for (_, u), _ in items}),
            "request_count": sum(v["requests"] for _, v in items),
            # 403/429/503 answers: usually a WAF, CDN or bot protection
            # refusing the scanner rather than the application responding.
            "blocked_count": sum(v.get("blocked", 0) for _, v in items),
            "param_count": len({(u, p) for (_, u), v in items for p in v["params"]}),
            "endpoints": endpoints,
            "truncated": len(items) >= _COVERAGE_ENDPOINT_CAP,
        }

    @property
    def display_name(self) -> str:
        """
        Human-readable module name for reports.
        Converts class names like 'APIAbuseTesterModule' to 'API Abuse Tester'.
        Subclasses can override this for custom display names.
        """
        name = self.__class__.__name__
        # Remove trailing 'Module' or 'WrapperModule'
        name = re.sub(r'(Wrapper)?Module$', '', name)
        # Insert spaces before uppercase letters (handle acronyms like API, XSS)
        name = re.sub(r'([A-Z]+)([A-Z][a-z])', r'\1 \2', name)
        name = re.sub(r'([a-z])([A-Z])', r'\1 \2', name)
        return name.strip()

    @abstractmethod
    def run(self) -> Dict[str, Any]:
        """
        Executes the module synchronously.
        For async modules, this wrapper will run the event loop or use asyncio.run().
        Returns a dictionary containing the structured module output.
        """
        pass

    def discover_login_target(self, default_username_field: str = "username",
                               default_password_field: str = "password") -> dict:
        """
        Scan the recon crawl (config["crawled_pages_list"]) for a page that
        actually looks like a login surface -- one with a discovered <form>,
        or a URL containing "login"/"signin". Shared by every module that
        needs to attack a login page (Credential Stuffer, Dictionary Attack)
        instead of each keeping its own copy of this scan, which is how the
        same "no login page found -> silently attack the bare target URL
        anyway" fallback bug ended up duplicated in two places.

        Returns {"url", "username_field", "password_field", "found": bool}.
        When `found` is False, `url` is still set to `self.target` for
        callers that want it, but callers should treat this as "this
        technique does not apply here" rather than firing requests at it --
        a target with no discoverable login page/form at all (e.g. an
        OAuth/SSO-only app with no traditional username+password endpoint)
        is not a credential-stuffing/brute-force target, and mechanically
        attacking its homepage anyway produces nothing but noise.
        """
        crawled_list = self.config.get("crawled_pages_list", [])
        discovered_fields = self.config.get("discovered_fields", {})

        target_login_url = self.target
        found = False
        for item in crawled_list:
            if isinstance(item, dict):
                forms = item.get("forms", [])
                url = item.get("url", "")
                # orchestrator.py's --openapi-spec import gives EVERY
                # endpoint that declares a POST/PUT/PATCH method a synthetic
                # forms:[{"method":"POST",...}] entry (see the
                # "openapi_imported" marker it sets alongside it) -- that's
                # a schema fact, not evidence of an actual HTML login form.
                # Trusting it here picked literally the first POST-capable
                # API endpoint in the list as "the login page" (confirmed:
                # picked /api/a2a on a target with no login page at all),
                # then fed it real credentials as if it were one. A
                # synthetic forms entry only counts when the URL itself
                # also looks login-shaped; a real crawled HTML form
                # (openapi_imported not set) is still trusted on its own.
                has_real_form_signal = forms and not item.get("openapi_imported")
                # A page is a login surface only if a real form on it actually
                # carries a password field (any form on the page was treating,
                # e.g., a search box as a login), OR the URL path is login-shaped
                # as a SEGMENT. A bare "login" substring matched non-auth
                # endpoints like /rest/saveLoginIp and /rest/continue-code
                # (confirmed false positive: Fairness Tester brute-forced
                # /rest/saveLoginIp, which just records an IP and authenticates
                # nothing), so require a segment boundary, not a substring.
                form_is_login = has_real_form_signal and any(_form_has_password_field(f) for f in forms)
                url_is_login = bool(_LOGIN_URL_SEGMENT.search(urlparse(url).path))
                if form_is_login or url_is_login:
                    target_login_url = url
                    found = True
                    break

        return {
            "url": target_login_url,
            "username_field": discovered_fields.get("username_field") or self.config.get("username_field", default_username_field),
            "password_field": discovered_fields.get("password_field") or self.config.get("password_field", default_password_field),
            "found": found,
        }

    def apply_waf_bypass(self, payload: str, bypass_type: str) -> str:
        """
        Encodes a payload to bypass simple WAF character filters.
        Supported types: 'double_url', 'hex', 'html_entity', 'unicode_raw'
        """
        import urllib.parse
        if bypass_type == "double_url":
            # URL encode twice
            first = urllib.parse.quote(payload)
            return urllib.parse.quote(first)
        elif bypass_type == "hex":
            # Convert special chars to hex \xHH format
            return "".join(f"\\x{ord(c):02x}" if not c.isalnum() else c for c in payload)
        elif bypass_type == "html_entity":
            # Convert chars to HTML entities &#xHH;
            return "".join(f"&#x{ord(c):02x};" for c in payload)
        elif bypass_type == "unicode_raw":
            # Convert chars to raw unicode format \u00HH
            return "".join(f"\\u{ord(c):04x}" for c in payload)
        return payload

    def log_poc_event(self, name: str, request_data: dict, success_metric: str,
                      severity: Optional[str] = None):
        """
        Registers an event that successfully bypassed a defense or triggered a vulnerability.
        This provides data to the PoC Generator.
        
        Args:
            name: Vulnerability identifier (e.g. "SQL_Injection", "Token_Replay")
            request_data: Dict with method, url, headers, data, cookies
            success_metric: Human-readable description of what proved the vulnerability
            severity: Optional CVSS severity override (Critical/High/Medium/Low/Info).
                      If not provided, will be looked up from cvss_scorer.
        
        request_data should include:
        {
            "method": "POST",
            "url": "https://...",
            "headers": {"User-Agent": "..."},
            "data": "...",
            "cookies": {"session": "..."}
        }
        """
        event = {
            "name": name,
            "request_data": request_data,
            "success_metric": success_metric
        }
        if severity:
            event["severity"] = severity
        self.poc_events.append(event)

    def get_http_session(self, apply_backoff: bool = True) -> requests.Session:
        """
        Builds a pre-configured requests.Session object with:
          1. Default User-Agent header.
          2. Preserved session cookies (if parsed from --session-cookie configuration).
          3. Round-robin proxy rotation if a proxy pool is configured.
          4. (optional) Adaptive WAF back-off retry on HTTP 429.

        apply_backoff: set False when the caller needs the RAW first-response
        status code to measure actual defense behavior (e.g. Fairness Under
        Pressure Tester comparing legit vs. attack blocking rates) — the
        retry-until-it-succeeds wrapper below is helpful for modules that
        just want a request to eventually go through, but it silently erases
        429s for anything that inspects response.status_code afterward,
        which would corrupt a false-positive/false-negative measurement.
        """
        session = requests.Session()
        session.hooks["response"].append(self._record_coverage)

        # 1. Headers
        session.headers.update({
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36"
        })
        
        # 2. Parse and apply session cookie if available
        cookie_str = self.config.get("session_cookie", "")
        if cookie_str:
            cookies = {}
            for chunk in cookie_str.split(";"):
                chunk = chunk.strip()
                if "=" in chunk:
                    k, v = chunk.split("=", 1)
                    cookies[k.strip()] = v.strip()
            if cookies:
                requests.utils.add_dict_to_cookiejar(session.cookies, cookies)

        # 2b. Operator/enterprise API key, if supplied -- unlocks any route
        # gated behind an app-level API key check (distinct from a browser
        # session cookie or a JWT). Sent on every request this session
        # makes, the same way session_cookie/jwt_token are applied globally
        # rather than per-module.
        api_key = self.config.get("api_key", "")
        if api_key:
            header_name = self.config.get("api_key_header", "X-WorldMonitor-Key")
            session.headers[header_name] = api_key

        # 3. Configure Proxy if available
        proxies = self.config.get("proxies", [])
        if proxies:
            if not hasattr(self, "_proxy_counter"):
                self._proxy_counter = 0
            current_proxy = proxies[self._proxy_counter % len(proxies)]
            self._proxy_counter += 1
            
            session.proxies = {
                "http": current_proxy,
                "https": current_proxy
            }
            
        # 4. Integrate Adaptive Throttling & WAF Back-off retries (optional)
        # A global --no-waf-backoff override takes priority over whatever a
        # given module requested -- for a target that's genuinely rate
        # limiting (sending Retry-After: 60 on almost everything), honoring
        # that fully across dozens of endpoints x many modules compounds
        # into hours of pure sleeping. Useful for a fast pass where you
        # accept some 429s going through unretried in exchange for the scan
        # actually finishing in a reasonable time.
        if self.config.get("disable_waf_backoff"):
            apply_backoff = False
        if apply_backoff:
            original_request = session.request

            def rate_limited_request(*args, **kwargs):
                import time
                retries = 3
                backoff = 1.5
                for i in range(retries):
                    try:
                        response = original_request(*args, **kwargs)
                        if response.status_code == 429:
                            retry_after = response.headers.get("Retry-After")
                            delay = float(retry_after) if retry_after and retry_after.replace('.','',1).isdigit() else backoff
                            print(f"    [WAF Backoff] HTTP 429 Rate Limit hit. Backing off for {delay}s...")
                            time.sleep(delay)
                            backoff *= 2.0
                            continue
                        return response
                    except Exception as e:
                        if i == retries - 1:
                            raise e
                        time.sleep(backoff)
                        backoff *= 2.0
                return original_request(*args, **kwargs)

            session.request = rate_limited_request
        return session
