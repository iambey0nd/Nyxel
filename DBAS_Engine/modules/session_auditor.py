import sys
import os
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
        
    def authenticate(self, session=None):
        s = session or requests.Session()
        u_f = self.config.get('username_field', 'username')
        p_f = self.config.get('password_field', 'password')
        data = {u_f: self.username, p_f: self.password}
        try:
            resp = s.post(self.target, data=data, timeout=self.req_timeout, allow_redirects=False)
            return s, resp
        except requests.RequestException:
            return None, None

    def test_fixation(self):
        s = requests.Session()
        try:
            s.get(self.target, timeout=self.req_timeout)
            init_cookies = s.cookies.get_dict()
            u_f = self.config.get('username_field', 'username')
            p_f = self.config.get('password_field', 'password')
            s.post(self.target, data={u_f: self.username, p_f: self.password}, timeout=self.req_timeout, allow_redirects=False)
            post_cookies = s.cookies.get_dict()
            
            same_cookies = True
            for k in init_cookies:
                if k in post_cookies and init_cookies[k] != post_cookies[k]:
                    same_cookies = False
                    break
                    
            if same_cookies and init_cookies:
                u_f = self.config.get('username_field', 'username')
                req_data = {"url": self.target, "method": "POST", "cookies": post_cookies, "data": {u_f: self.username}}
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
        print(f"    [Session Auditor] Starting tests on {self.target}...")
        results = {}
        
        fixation_pass, fix_msg = self.test_fixation()
        results["session_fixation"] = {"passed": fixation_pass, "message": fix_msg}
        
        # Token Replay (simplified for refactor wrapper)
        if self.protected_url and self.logout_url:
            s, resp = self.authenticate()
            if s:
                caps = s.cookies.get_dict()
                try:
                    s.get(self.logout_url)
                    s.post(self.logout_url)
                    
                    rep_s = requests.Session()
                    requests.utils.add_dict_to_cookiejar(rep_s.cookies, caps)
                    r_resp = rep_s.get(self.protected_url, allow_redirects=False)
                    if r_resp.status_code in [200, 204]:
                        req_data = {"url": self.protected_url, "method": "GET", "cookies": caps}
                        self.log_poc_event("Token_Replay", req_data, "Protected resource accessed with logged-out cookie")
                        results["token_replay"] = {"passed": False, "message": "Token valid after logout"}
                    else:
                        results["token_replay"] = {"passed": True, "message": "Token invalidated"}
                except (requests.RequestException, ValueError, KeyError) as e:
                    results["token_replay"] = {"passed": False, "message": f"Logout or Replay connection error: {e}"}

        results["concurrent_sessions"] = self.test_concurrent_sessions()
        results["session_timeout"] = self.test_session_timeout()

        self.results = results
        return self.results
