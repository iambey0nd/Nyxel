"""
Open Redirect Checker Module for Nyxel.

Tests URL parameters commonly used for redirects (e.g., ?redirect=, ?next=, ?url=)
to determine if the application allows redirection to external, attacker-controlled domains.

Detection method:
  1. Identifies redirect-related parameters in the target URL or tests common ones
  2. Injects external domain URLs as parameter values
  3. Checks if the server responds with a 3xx redirect to the injected URL
"""

import sys
import os
import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from modules.base import BaseModule


# Common parameter names used for redirects
REDIRECT_PARAMS = [
    "redirect", "redirect_url", "redirect_uri",
    "next", "next_url", "nextUrl",
    "url", "return", "return_url", "returnUrl",
    "continue", "dest", "destination",
    "redir", "rurl", "target", "view",
    "forward", "forward_url", "goto",
    "out", "checkout_url", "return_to",
    "callback", "callback_url",
]

# External URLs to test redirection to. Target-independent -- doesn't need
# the real domain to be meaningful.
EXTERNAL_TARGETS = [
    "https://evil.com",
    "//evil.com",
    "https://evil.com/phish",
    "/\\evil.com",
    "https:evil.com",
    "////evil.com",
    "https://evil.com%00.legitimate.com",
    "https://evil.com?.legitimate.com",
    "https://evil.com#.legitimate.com",
]


def _userinfo_bypass_target(target_domain: str) -> str:
    """
    The classic userinfo-bypass payload needs the REAL target's own domain
    embedded as decoy userinfo, with evil.com as the actual host --
    `https://<real-domain>@evil.com` fools a naive validator that merely
    checks "does this URL contain/start with our domain" (it does, as the
    userinfo segment) while a real browser navigates to evil.com, the part
    after `@`. A previous fixed literal ("https://evil.com@legitimate.com")
    had this backwards: BEFORE `@` is userinfo, AFTER is the real host, so
    that payload's actual navigation target was legitimate.com, not
    evil.com -- it tested nothing, and matching "evil.com" as a substring
    in the Location header still let it slip through as an inaccurate
    finding (flagged as "redirects to evil.com" when the real destination
    wasn't evil.com at all).
    """
    return f"https://{target_domain}@evil.com" if target_domain else "https://evil.com"


class OpenRedirectCheckerModule(BaseModule):
    """
    Module: Open Redirect Checker.
    Tests for unvalidated redirects in URL parameters.
    """

    def __init__(self, target: str, config: dict):
        super().__init__(target, config)
        self.req_timeout = self.config.get("redirect_timeout", 10)
        self.session = self.get_http_session()

    @property
    def display_name(self):
        return "Open Redirect Checker"

    def _is_external_redirect(self, response, target_domain):
        """
        Check if the response redirects to an external domain THAT ACTUALLY
        REFLECTS OUR INJECTED PAYLOAD -- checking only "did it redirect
        somewhere external" would flag any endpoint that unconditionally
        3xx-redirects off-site regardless of the parameter (an outbound-
        link tracker, an SSO bounce, an apex-to-marketing-domain redirect)
        as an open redirect, even when the injected value was ignored
        entirely. Every payload in EXTERNAL_TARGETS targets "evil.com" (via
        various encoding/bypass tricks), so requiring that marker in the
        redirect target is what actually proves the parameter drove it.
        """
        if response.status_code in [301, 302, 303, 307, 308]:
            location = response.headers.get("Location", "")
            if location and "evil.com" in location.lower():
                try:
                    redirect_parsed = urlparse(location)
                    redirect_host = redirect_parsed.hostname or ""
                    # Check if redirect goes outside the target domain
                    if redirect_host and redirect_host != target_domain:
                        # Verify it's actually an external domain, not a subdomain
                        if not redirect_host.endswith(f".{target_domain}"):
                            return True, location
                except Exception:
                    pass
        return False, ""

    def _test_param_redirect(self, base_url, param_name, params):
        """Test a specific parameter for open redirect."""
        findings = []
        target_domain = urlparse(base_url).hostname

        targets_to_try = list(EXTERNAL_TARGETS) + [_userinfo_bypass_target(target_domain)]
        for external_url in targets_to_try:
            test_params = params.copy()
            test_params[param_name] = [external_url]

            parsed = urlparse(base_url)
            query_string = urlencode(test_params, doseq=True)
            test_url = urlunparse(parsed._replace(query=query_string))

            try:
                resp = self.session.get(
                    test_url, timeout=self.req_timeout,
                    verify=False, allow_redirects=False
                )

                is_external, redirect_location = self._is_external_redirect(resp, target_domain)
                if is_external:
                    finding = {
                        "parameter": param_name,
                        "payload": external_url,
                        "redirect_status": resp.status_code,
                        "redirect_location": redirect_location,
                        "test_url": test_url,
                    }
                    findings.append(finding)

                    req_data = {
                        "url": test_url,
                        "method": "GET",
                        "headers": dict(self.session.headers),
                    }
                    self.log_poc_event(
                        "Open_Redirect", req_data,
                        f"Open redirect via '{param_name}' → {redirect_location} (HTTP {resp.status_code})",
                        severity="Medium"
                    )
                    break  # One confirmed redirect per param is enough

            except requests.RequestException:
                continue

        return findings

    def _test_url(self, url):
        """Run the redirect-parameter probes against a single URL, returning
        (findings, tested_param_names)."""
        findings = []
        parsed = urlparse(url)
        existing_params = parse_qs(parsed.query)

        # Test existing URL parameters that look redirect-related
        params_to_test = []
        for param_name in existing_params:
            if param_name.lower() in [p.lower() for p in REDIRECT_PARAMS]:
                params_to_test.append(param_name)

        # Also probe common redirect parameter names even if not in URL
        base_url_no_query = urlunparse(parsed._replace(query=""))
        for common_param in REDIRECT_PARAMS:
            if common_param not in [p.lower() for p in existing_params.keys()]:
                params_to_test.append(common_param)

        for param_name in params_to_test:
            if param_name in existing_params:
                test_params = existing_params.copy()
            else:
                test_params = {param_name: ["/"]}

            param_findings = self._test_param_redirect(
                base_url_no_query if param_name not in existing_params else url,
                param_name, test_params
            )
            findings.extend(param_findings)

        return findings, params_to_test

    def run(self):
        print(f"    [Open Redirect] Starting redirect tests on {self.target}...")

        results = {
            "findings": [],
            "tested_params": [],
            "summary": "",
        }

        try:
            # Build the list of endpoints to test: the target itself plus every
            # page recon actually crawled (config["crawled_pages_list"]) — not
            # just the single target URL — so real discovered redirect params
            # (needs_redirect_params surface) are actually exercised.
            urls_to_scan = [self.target]
            crawled_list = self.config.get("crawled_pages_list", [])
            for page in crawled_list:
                if isinstance(page, dict):
                    url = page.get("url")
                    if url and url not in urls_to_scan:
                        urls_to_scan.append(url)

            print(f"    [Open Redirect] Derived {len(urls_to_scan)} endpoint(s) for redirect testing.")

            all_tested_params = []
            for url in urls_to_scan:
                findings, tested_params = self._test_url(url)
                results["findings"].extend(findings)
                for p in tested_params:
                    if p not in all_tested_params:
                        all_tested_params.append(p)

            results["tested_params"] = all_tested_params

            total = len(results["findings"])
            if total > 0:
                results["summary"] = f"Found {total} open redirect vulnerabilities"
                results["vulnerable"] = True
            else:
                results["summary"] = f"No open redirect vulnerabilities detected (tested {len(all_tested_params)} param name(s) across {len(urls_to_scan)} endpoint(s))"
                results["vulnerable"] = False
        finally:
            self.session.close()

        self.results = results
        return self.results
