import sys
import os
import re
import requests
import time
import threading

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from modules.base import BaseModule

class SessionAuditorModule(BaseModule):
    """
    Module 9: Session Security Tester.
    Implements: session fixation, token replay after logout (only when both
    protected_url and logout_url are supplied), concurrent-session-limit
    observation, and idle session-timeout validation (both require
    protected_url; the timeout check additionally requires
    session_timeout_wait_s > 0, since it's a real wall-clock wait and 0
    means "skip it").
    """
    def __init__(self, target: str, config: dict):
        super().__init__(target, config)
        self.username = self.config.get("username", "testuser")
        self.password = self.config.get("password", "testpass")
        self.protected_url = self.config.get("protected_url")
        self.logout_url = self.config.get("logout_url")
        self.concurrent_session_count = self.config.get("concurrent_session_count", 3)
        self.session_timeout_wait_s = self.config.get("session_timeout_wait_s", 0)
        self.req_timeout = 5
        # Dedupe across the multiple requests test_fixation() makes (initial
        # GET, then POST) so the same cookie missing the same flag isn't
        # logged as more than one PoC event per scan.
        self._flagged_cookie_issues = set()
        # NOTE: resolved in run(), not here -- every module is instantiated
        # up front in cli.py sharing one config dict BEFORE Apex Collector's
        # recon has run, so config["crawled_pages_list"] is still empty at
        # __init__ time (see the identical note in fairness_tester.py).
        self.login_url = self.target
        self.login_found = False

    def _check_cookie_flags(self, resp):
        """
        Inspects every Set-Cookie header on `resp` for missing Secure/
        HttpOnly/SameSite attributes. Uses resp.raw.headers.getlist(...)
        rather than resp.headers/resp.cookies -- resp.headers merges
        multiple Set-Cookie values into one comma-joined string (losing
        which attributes belong to which cookie), and resp.cookies (a
        RequestsCookieJar) drops the flag information entirely, keeping
        only name/value. Only resp.raw.headers.getlist preserves each
        Set-Cookie header's own full attribute list.
        """
        try:
            raw_cookies = resp.raw.headers.getlist("Set-Cookie")
        except AttributeError:
            return
        is_https = resp.url.lower().startswith("https://")

        for raw in raw_cookies:
            name = raw.split("=", 1)[0].strip()
            if not name:
                continue
            lower = raw.lower()
            # (label, vuln_name, severity) -- severity is passed explicitly
            # because log_poc_event's severity is independent of
            # cvss_scorer's per-vuln_name severity; keep these in sync with
            # the CVSS_DATABASE entries in core/cvss_scorer.py.
            missing = []
            if "httponly" not in lower:
                missing.append(("HttpOnly", "Cookie_Missing_HttpOnly", "Medium"))
            if is_https and "secure" not in lower:
                # Secure is meaningless to flag on a plain-HTTP-only site --
                # there's no encrypted connection for it to protect yet, and
                # Missing_Security_Header already covers the lack of HTTPS.
                missing.append(("Secure", "Cookie_Missing_Secure", "Medium"))
            if "samesite" not in lower:
                missing.append(("SameSite", "Cookie_Missing_SameSite", "Low"))

            for flag_label, vuln_name, severity in missing:
                dedup_key = (name, vuln_name)
                if dedup_key in self._flagged_cookie_issues:
                    continue
                self._flagged_cookie_issues.add(dedup_key)
                req_data = {"url": resp.url, "method": "GET", "headers": {"Set-Cookie (observed)": raw}}
                self.log_poc_event(
                    vuln_name, req_data,
                    f"Cookie '{name}' set without the {flag_label} attribute — {raw}",
                    severity=severity,
                )

    def _sweep_crawled_pages_for_cookies(self):
        """
        Runs _check_cookie_flags against every crawled page, not just the
        login flow's two responses. Previously this check was only
        exercised inside test_fixation(), which itself only runs when a
        login page/form was actually discovered -- a target with no
        discoverable login at all (OAuth/SSO/passkey-only) skipped this
        module entirely (see run()'s early return), so Secure/HttpOnly/
        SameSite was never checked on ANY of its cookies regardless of how
        many ordinary pages set them. This sweep is unconditional and runs
        before that early return, since cookie-hygiene checking doesn't
        depend on a login flow existing -- any page that sets a cookie is
        in scope.
        """
        session = requests.Session()
        urls_to_check = [self.target]
        crawled_list = self.config.get("crawled_pages_list", [])
        for page in crawled_list:
            if isinstance(page, dict):
                url = page.get("url")
                if url and url not in urls_to_check:
                    urls_to_check.append(url)

        # A single cheap GET per page (no payload matrix the way the
        # injection modules have), but still capped -- there's no
        # additional signal in checking the same cookie's flags across
        # hundreds of pages on one site.
        max_pages = int(self.config.get("session_cookie_sweep_max_pages", 40) or 40)
        for url in urls_to_check[:max_pages]:
            try:
                resp = session.get(url, timeout=self.req_timeout)
                self._check_cookie_flags(resp)
            except requests.RequestException:
                continue
        session.close()

    def authenticate(self, session=None):
        s = session or requests.Session()
        u_f = self.config.get('username_field', 'username')
        p_f = self.config.get('password_field', 'password')
        data = {u_f: self.username, p_f: self.password}
        try:
            resp = s.post(self.login_url, data=data, timeout=self.req_timeout, allow_redirects=False)
            return s, resp
        except requests.RequestException:
            return None, None

    # Cookie names commonly used for an actual session identifier -- used
    # to restrict the fixation check to plausible session cookies instead
    # of every cookie present. A persistent locale/consent/analytics
    # cookie (which legitimately survives a login POST unchanged) would
    # otherwise make same_cookies stay True on almost any real site,
    # regardless of whether the SESSION cookie itself was ever rotated.
    _SESSION_COOKIE_NAME_RE = re.compile(r"(?i)sess|sid$|^sid|auth|token|connect\.sid")

    def test_fixation(self):
        s = requests.Session()
        try:
            initial_resp = s.get(self.login_url, timeout=self.req_timeout)
            self._check_cookie_flags(initial_resp)
            init_cookies = s.cookies.get_dict()
            session_cookie_names = {k for k in init_cookies if self._SESSION_COOKIE_NAME_RE.search(k)}
            if not session_cookie_names:
                return True, "No session-identifier-shaped cookie found before login -- nothing to check for fixation."

            u_f = self.config.get('username_field', 'username')
            p_f = self.config.get('password_field', 'password')

            login_resp = s.post(self.login_url, data={u_f: self.username, p_f: self.password}, timeout=self.req_timeout, allow_redirects=False)
            self._check_cookie_flags(login_resp)
            post_cookies = s.cookies.get_dict()

            # BUG FIX: this used to default same_cookies=True and only flip
            # to False when a NAMED session cookie was found in both
            # init/post with a DIFFERENT value -- so a server that rotates
            # to a DIFFERENTLY-NAMED cookie after login (clears the old one,
            # issues a new one under a new name -- valid, secure rotation)
            # never triggered that branch at all, leaving the default
            # "same_cookies=True" standing and flagging fixation on a
            # session that was actually properly regenerated. Flipped to
            # require POSITIVE evidence a specific cookie's VALUE survived
            # unchanged across the auth boundary -- that's the only thing
            # that actually constitutes fixation.
            same_cookies = False
            for k in session_cookie_names:
                if k in post_cookies and init_cookies[k] == post_cookies[k]:
                    same_cookies = True
                    break

            if same_cookies and init_cookies:
                u_f = self.config.get('username_field', 'username')
                req_data = {"url": self.login_url, "method": "POST", "cookies": post_cookies, "data": {u_f: self.username}}
                self.log_poc_event("Session_Fixation", req_data, "Cookie unchanged after auth")
                return False, "Session ID reused (Fixation possible)"
            return True, "Session ID regenerated"
        except (requests.RequestException, ValueError, KeyError) as e:
            return False, f"Connection or parsing error: {e}"

    def test_concurrent_sessions(self):
        """
        Logs in `concurrent_session_count` times SIMULTANEOUSLY (real threads,
        not a sequential loop — a session-limit implementation that only
        checks "how many active sessions does this user already have" at
        login time can be race-condition-bypassable by logins that all land
        before any of them commit, which a sequential loop would never
        exercise), then checks how many of the resulting sessions remain
        valid at once.

        Deliberately NOT reported as a pass/fail vulnerability: whether an
        app should allow multiple concurrent sessions per user is a product
        policy decision (many legitimately support multi-device login).
        What's reported is the observed fact, plus a note that several
        compliance frameworks (e.g. PCI-DSS 8.x) DO require a limit — left
        for the report reader to judge against their own policy.
        """
        if not self.protected_url:
            return {"tested": False, "message": "Skipped: --protected-url not supplied, can't verify session validity."}

        n = max(1, self.concurrent_session_count)
        established = []
        lock = threading.Lock()

        def _login():
            s, resp = self.authenticate()
            if s and resp is not None:
                with lock:
                    established.append(s.cookies.get_dict())

        threads = [threading.Thread(target=_login) for _ in range(n)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=self.req_timeout + 5)

        if len(established) < 2:
            return {
                "tested": False,
                "message": f"Could not establish at least 2 of {n} simultaneous sessions to compare "
                           f"(only {len(established)} succeeded) — check username/password/field config.",
            }

        valid_count = 0
        for cookies in established:
            check_s = requests.Session()
            requests.utils.add_dict_to_cookiejar(check_s.cookies, cookies)
            try:
                r = check_s.get(self.protected_url, timeout=self.req_timeout, allow_redirects=False)
                if r.status_code in (200, 204):
                    valid_count += 1
            except requests.RequestException:
                pass

        all_valid = valid_count == len(established)
        result = {
            "tested": True,
            "attempted": n,
            "established": len(established),
            "still_valid_simultaneously": valid_count,
            "message": (
                f"{valid_count}/{len(established)} simultaneously-created sessions remained valid at once."
            ),
            "policy_note": "Whether unlimited concurrent sessions is acceptable depends on your security "
                           "policy — this is an observation, not a pass/fail check. Several compliance "
                           "frameworks (e.g. PCI-DSS requirement 8) require a concurrent-session limit.",
        }

        if all_valid and len(established) > 1:
            req_data = {"url": self.protected_url, "method": "GET", "cookies": established[0]}
            self.log_poc_event(
                "No_Concurrent_Session_Limit", req_data,
                f"{valid_count} simultaneously-created sessions all remained valid at once — "
                f"no concurrent-session limit enforced",
                severity="Low"
            )
        return result

    def test_session_timeout(self):
        """
        Authenticates, confirms the fresh session actually works against
        protected_url, waits session_timeout_wait_s seconds of real idle
        time, then rechecks. This is a genuine wall-clock wait (there's no
        way to fast-forward a server's own idle-timeout clock from the
        outside), which is exactly why it defaults to 0/skipped — a
        meaningful idle-timeout policy (e.g. 15-30 minutes) would make this
        check dominate the whole scan's runtime unless the operator opts in.
        """
        if not self.protected_url:
            return {"tested": False, "message": "Skipped: --protected-url not supplied."}
        if self.session_timeout_wait_s <= 0:
            return {
                "tested": False,
                "message": "Skipped: --session-timeout-wait not set (0 = disabled by default; "
                           "testing a real idle timeout needs an actual wait of that many seconds).",
            }

        s, resp = self.authenticate()
        if not s:
            return {"tested": False, "message": "Could not authenticate to start the timeout test."}

        try:
            pre_resp = s.get(self.protected_url, timeout=self.req_timeout, allow_redirects=False)
            if pre_resp.status_code not in (200, 204):
                return {
                    "tested": False,
                    "message": f"Session wasn't valid immediately after login (status {pre_resp.status_code}) "
                               f"— can't test timeout against an already-invalid session.",
                }
        except requests.RequestException as e:
            return {"tested": False, "message": f"Connection error validating fresh session: {e}"}

        print(f"    [Session Auditor] Waiting {self.session_timeout_wait_s}s to test idle session timeout...")
        time.sleep(self.session_timeout_wait_s)

        try:
            post_resp = s.get(self.protected_url, timeout=self.req_timeout, allow_redirects=False)
        except requests.RequestException as e:
            return {"tested": False, "message": f"Connection error rechecking session: {e}"}

        if post_resp.status_code in (200, 204):
            req_data = {"url": self.protected_url, "method": "GET", "cookies": s.cookies.get_dict()}
            self.log_poc_event(
                "No_Session_Timeout", req_data,
                f"Session remained valid after {self.session_timeout_wait_s}s of inactivity",
                severity="Low"
            )
            return {
                "tested": True, "passed": False,
                "message": f"Session still valid after {self.session_timeout_wait_s}s idle — "
                           f"no timeout enforced within that window.",
            }
        return {
            "tested": True, "passed": True,
            "message": f"Session invalidated after {self.session_timeout_wait_s}s idle "
                       f"(status {post_resp.status_code}).",
        }

    def run(self):
        # Cookie-flag hygiene (Secure/HttpOnly/SameSite) doesn't depend on a
        # login flow existing at all -- runs unconditionally, before the
        # no-login-found early return below, so an OAuth/SSO/passkey-only
        # target (which has no login for this module to test at all) still
        # gets every crawled page's cookies checked instead of being
        # skipped entirely.
        print(f"    [Session Auditor] Sweeping crawled pages for cookie-flag hygiene...")
        self._sweep_crawled_pages_for_cookies()

        # Was posting straight to self.target (the bare homepage) regardless
        # of whether a real login page/form was ever discovered -- same
        # "shoot at the homepage" gap fixed elsewhere this session
        # (credential_stuffer_wrapper.py, dictionary_attack_wrapper.py,
        # rainbow_tester.py, fairness_tester.py).
        login_target = self.discover_login_target()
        self.login_url = login_target["url"]
        self.login_found = login_target["found"]

        if not self.login_found:
            print(f"    [Session Auditor] No login page/form found anywhere in the recon crawl of "
                  f"{self.target} -- fixation/concurrent-session/token-replay all need a real login "
                  f"to authenticate against, and none was discovered (the target may be "
                  f"OAuth/SSO/passkey-only, or the login lives behind client-side JS the crawler "
                  f"didn't render). Skipping the login-dependent checks, but the cookie-flag sweep "
                  f"above still ran against every crawled page.")
            self.results = {
                "skipped": True,
                "skipped_reason": "No login page/form discovered during recon; login-dependent "
                                   "techniques (fixation/concurrent-session/token-replay) don't apply. "
                                   "Cookie-flag hygiene was still checked against every crawled page.",
                "cookie_hygiene_findings": len(self._flagged_cookie_issues),
            }
            return self.results

        print(f"    [Session Auditor] Starting tests on {self.login_url}...")
        results = {}
        results["cookie_hygiene_findings"] = len(self._flagged_cookie_issues)

        fixation_pass, fix_msg = self.test_fixation()
        results["session_fixation"] = {"passed": fixation_pass, "message": fix_msg}
        
        # Token Replay
        if self.protected_url and self.logout_url:
            s, resp = self.authenticate()
            if s:
                caps = s.cookies.get_dict()
                try:
                    # BUG FIX: this used to replay `caps` after logout and
                    # report Token_Replay on any 200/204, without ever
                    # checking (a) that login actually succeeded, or (b)
                    # that `caps` granted access to protected_url BEFORE
                    # logout at all. A world-readable protected_url -- or a
                    # login that silently failed -- would report a replay
                    # "vulnerability" against a resource that was never
                    # actually access-gated in the first place. Pre-logout
                    # baseline check closes both gaps in one request: it can
                    # only succeed if login worked AND the session was
                    # actually privileged.
                    pre_logout_resp = s.get(self.protected_url, allow_redirects=False)
                    if pre_logout_resp.status_code not in (200, 204):
                        results["token_replay"] = {
                            "passed": True,
                            "message": f"Skipped: the authenticated session itself could not access "
                                       f"protected_url (status {pre_logout_resp.status_code}) -- either "
                                       f"login didn't succeed or this resource isn't actually access-gated, "
                                       f"so a post-logout replay test here would prove nothing.",
                        }
                    else:
                        s.get(self.logout_url)
                        s.post(self.logout_url)

                        rep_s = requests.Session()
                        requests.utils.add_dict_to_cookiejar(rep_s.cookies, caps)
                        r_resp = rep_s.get(self.protected_url, allow_redirects=False)
                        if r_resp.status_code in [200, 204]:
                            req_data = {"url": self.protected_url, "method": "GET", "cookies": caps}
                            self.log_poc_event(
                                "Token_Replay", req_data,
                                "Protected resource accessed with logged-out cookie "
                                "(confirmed this same cookie granted access BEFORE logout too, "
                                "so this is a real post-logout replay, not an always-public resource)"
                            )
                            results["token_replay"] = {"passed": False, "message": "Token valid after logout"}
                        else:
                            results["token_replay"] = {"passed": True, "message": "Token invalidated"}
                except (requests.RequestException, ValueError, KeyError) as e:
                    results["token_replay"] = {"passed": False, "message": f"Logout or Replay connection error: {e}"}

        results["concurrent_sessions"] = self.test_concurrent_sessions()
        results["session_timeout"] = self.test_session_timeout()

        self.results = results
        return self.results
