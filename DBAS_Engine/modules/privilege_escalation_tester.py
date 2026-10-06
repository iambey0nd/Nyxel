"""
Privilege Escalation Tester Module for Nyxel.

Tests for VERTICAL privilege escalation / Broken Function-Level
Authorization (BFLA) -- can a session reach admin/management
functionality it shouldn't be able to. This is deliberately separate
from idor_tester.py, which only covers HORIZONTAL escalation (accessing
another user's data at the SAME privilege level via ID manipulation) --
see that module's own docstring. Whether a low-privilege account can
reach admin-only functions is a distinct authorization question IDOR
testing never exercises.

Two confidence tiers, matching the same honest-scoping pattern used by
ssrf_tester.py:

  1. CONFIRMED (Critical): admin/management-looking functionality is
     reachable with NO authentication at all. Unambiguous -- there is no
     session, privileged or not, so nothing to caveat.

  2. SUGGESTIVE (Medium, explicitly flagged as needing manual
     confirmation): the same functionality is reachable using the scan's
     configured session. This is NOT reported as confirmed vertical
     escalation, because Nyxel has no way to know from the outside whether
     the configured session already legitimately belongs to an admin
     account -- that's for the operator to confirm against their own
     account's actual role.
"""
import sys
import os
import uuid
import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
from urllib.parse import urljoin, urlparse

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from modules.base import BaseModule

# Common admin/management surface, both traditional web-UI style and API
# style. Path fragments below (used to also flag crawl-discovered URLs)
# intentionally overlap with these so a real discovered admin page and a
# blind guess get evaluated the same way.
COMMON_PRIVILEGED_PATHS = [
    "/admin", "/admin/", "/admin/dashboard", "/administrator", "/wp-admin/",
    "/management", "/manage", "/console", "/backend", "/cpanel",
    "/super-admin", "/root", "/system", "/system/config",
    "/api/admin", "/api/admin/users", "/api/v1/admin", "/api/v1/admin/users",
    "/api/internal", "/api/manage", "/api/management",
    "/api/users", "/api/users/all", "/api/users/list",
    "/dashboard/admin", "/settings/admin", "/config",
]

# Substrings used to recognize a crawl-discovered URL as admin/management
# flavored, even when it wasn't one of the guessed paths above.
PRIVILEGED_KEYWORDS = ("admin", "manage", "dashboard/admin", "settings/admin", "internal", "backend", "superuser")


class PrivilegeEscalationTesterModule(BaseModule):
    """
    Module: Privilege Escalation Tester.
    Tests whether admin/management functionality is reachable without
    proper authorization (vertical escalation / BFLA).
    """

    def __init__(self, target: str, config: dict):
        super().__init__(target, config)
        self.req_timeout = self.config.get("privesc_timeout", 8)
        self.session = self.get_http_session()

    @property
    def display_name(self):
        return "Privilege Escalation Tester"

    def _candidate_urls(self):
        parsed = urlparse(self.target)
        base = f"{parsed.scheme}://{parsed.netloc}/"
        candidates = {urljoin(base, p) for p in COMMON_PRIVILEGED_PATHS}

        for page in self.config.get("crawled_pages_list", []):
            if not isinstance(page, dict):
                continue
            url = page.get("url", "")
            if url and any(kw in url.lower() for kw in PRIVILEGED_KEYWORDS):
                candidates.add(url)

        return candidates

    def _get_baseline(self, probe_url):
        """A definitely-nonexistent path, so a soft-404 catch-all page
        (same pattern as active_fuzzer.py's soft_404_body) doesn't get
        misread as a real 200-OK admin page."""
        try:
            resp = requests.get(probe_url, timeout=self.req_timeout, verify=False, allow_redirects=False)
            return resp.status_code, len(resp.text)
        except requests.RequestException:
            return None, 0

    def _baseline_for(self, url, base_url, html_baseline, api_baseline):
        """
        An API route's generic 404/error shape (a short JSON body) can look
        nothing like an HTML root's soft-404 page -- comparing every
        candidate against one global HTML baseline risks misreading a
        genuine but differently-shaped error response (e.g. a 40-byte
        {"error":"forbidden"} JSON body) as "real access" purely because it
        differs from an unrelated baseline. Route /api/ candidates against
        an /api/<random> baseline instead, so the comparison is apples to
        apples.
        """
        return api_baseline if "/api/" in url.lower() else html_baseline

    def _looks_like_real_access(self, resp, baseline_status, baseline_len):
        if resp.status_code not in (200, 204):
            return False
        # Distinctly different from the site's generic "nothing here"
        # response -- a soft-404 that happens to return 200 would
        # otherwise false-positive on every single candidate path.
        if resp.status_code == baseline_status and abs(len(resp.text) - baseline_len) < max(20, baseline_len * 0.05):
            return False
        return True

    def run(self):
        print(f"    [Privilege Escalation Tester] Probing admin/management surface on {self.target}...")
        findings = []
        parsed = urlparse(self.target)
        base_url = f"{parsed.scheme}://{parsed.netloc}/"
        html_baseline = self._get_baseline(urljoin(base_url, f"/{uuid.uuid4().hex}"))
        api_baseline = self._get_baseline(urljoin(base_url, f"/api/{uuid.uuid4().hex}"))

        candidates = self._candidate_urls()
        print(f"    [Privilege Escalation Tester] Testing {len(candidates)} candidate path(s).")

        has_session = bool(self.config.get("session_cookie") or self.config.get("jwt_token"))

        for url in candidates:
            baseline_status, baseline_len = self._baseline_for(url, base_url, html_baseline, api_baseline)
            # 1. Unauthenticated -- CONFIRMED tier if this alone gets in.
            try:
                anon_resp = requests.get(url, timeout=self.req_timeout, verify=False, allow_redirects=False)
            except requests.RequestException:
                continue

            if self._looks_like_real_access(anon_resp, baseline_status, baseline_len):
                findings.append({"url": url, "confidence": "confirmed", "authenticated": False})
                req_data = {"url": url, "method": "GET", "headers": {}}
                self.log_poc_event(
                    "Unauthenticated_Privileged_Access", req_data,
                    f"Admin/management-looking endpoint {url} returned {anon_resp.status_code} "
                    f"with NO authentication at all",
                    severity="Critical",
                )
                continue  # already the strongest possible finding for this URL

            # 2. With the scan's configured session, if any -- SUGGESTIVE tier.
            if not has_session:
                continue
            try:
                auth_resp = self.session.get(url, timeout=self.req_timeout, verify=False, allow_redirects=False)
            except requests.RequestException:
                continue

            if self._looks_like_real_access(auth_resp, baseline_status, baseline_len):
                findings.append({"url": url, "confidence": "suggestive", "authenticated": True})
                req_data = {"url": url, "method": "GET", "headers": dict(self.session.headers)}
                self.log_poc_event(
                    "Possible_Broken_Function_Level_Auth", req_data,
                    f"Admin/management-looking endpoint {url} was reachable using the scan's configured "
                    f"session (status {auth_resp.status_code}) -- confirm this account isn't actually an "
                    f"admin/privileged account before treating this as a real finding",
                    severity="Medium",
                )

        self.results = {"tested": len(candidates), "findings": findings}
        return self.results
