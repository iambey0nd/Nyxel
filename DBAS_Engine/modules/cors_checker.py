"""
CORS Misconfiguration Checker Module for Nyxel.

Tests the target's CORS (Cross-Origin Resource Sharing) response headers by
sending requests with a series of crafted `Origin` headers and inspecting
whether `Access-Control-Allow-Origin` (ACAO) reflects them, and whether
`Access-Control-Allow-Credentials` (ACAC) is also set to true.

Why this matters: a server that reflects an arbitrary attacker-controlled
Origin back in ACAO, combined with ACAC: true, lets ANY website read
authenticated (cookie-bearing) responses from the victim's browser via a
simple background fetch() — effectively a cross-site account-takeover
primitive for any endpoint that returns sensitive data. This is one of the
most commonly missed, most commonly exploited misconfigurations in modern
API-driven apps, and every mainstream scanner tests for it — its absence
here was a real, noticeable gap.

Detection method — for each tested URL, send several crafted Origin headers
and classify the response:
  1. Arbitrary/unrelated origin reflected back verbatim in ACAO
     -> the core "reflects anything" misconfiguration.
  2. `null` origin accepted -> exploitable via sandboxed iframes / data: URIs
     / file:// origins, all of which send `Origin: null`.
  3. Origin-validation boundary bugs: a naive `origin.endswith(domain)` or
     `domain in origin` check (instead of exact host matching) can be
     bypassed with `https://evil<domain>` (prefix) or
     `https://<domain>.evil.com` (suffix) — extremely common real-world bug
     in hand-rolled allowlist logic.
  4. `Access-Control-Allow-Origin: *` combined with
     `Access-Control-Allow-Credentials: true` — browsers ignore credentials
     on a wildcard ACAO, so this specific combination isn't itself directly
     exploitable, but it's a clear signal of broken CORS logic worth
     flagging at lower severity.

Each finding's severity scales with whether credentials are also allowed,
since that's what turns "this response is world-readable" into "this
response is world-readable AS THE LOGGED-IN VICTIM."
"""

import sys
import os
import uuid
import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
from urllib.parse import urlparse

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from modules.base import BaseModule


def _build_test_origins(real_domain: str) -> list:
    """
    Returns (label, origin_header_value) pairs to probe with. `real_domain`
    is the target's own hostname, used to construct boundary-bypass origins
    specific to it.
    """
    origins = [
        ("arbitrary_origin", "https://dbas-cors-probe-unrelated.example"),
        ("null_origin", "null"),
    ]
    if real_domain:
        origins.append(("prefix_bypass", f"https://evil{real_domain}"))
        origins.append(("suffix_bypass", f"https://{real_domain}.dbas-cors-probe-evil.example"))
        origins.append(("protocol_downgrade", f"http://{real_domain}"))
    return origins


class CORSCheckerModule(BaseModule):
    """
    Module: CORS Misconfiguration Checker.
    Tests for overly permissive Access-Control-Allow-Origin / -Credentials
    responses using arbitrary and boundary-bypass Origin headers.
    """

    def __init__(self, target: str, config: dict):
        super().__init__(target, config)
        self.req_timeout = self.config.get("cors_timeout", 10)
        self.session = self.get_http_session()

    @property
    def display_name(self):
        return "CORS Checker"

    def _classify(self, label: str, injected_origin: str, acao: str, acac: str, real_domain: str,
                  is_static: bool = False) -> dict:
        """Returns a finding dict if this response is a real misconfiguration, else None."""
        acac_true = (acac or "").strip().lower() == "true"

        if acao == "*":
            if acac_true:
                return {
                    "issue": "Wildcard ACAO combined with Allow-Credentials: true",
                    "severity": "Medium",
                    "detail": "Access-Control-Allow-Origin: * together with Access-Control-Allow-Credentials: "
                              "true is a contradictory, non-compliant configuration (browsers ignore credentials "
                              "on a wildcard ACAO, so this isn't directly exploitable as-is) but signals broken "
                              "CORS logic worth fixing — a small code change away from the exploitable version.",
                }
            return None  # plain "*" with no credentials is a normal, intentional public-API pattern

        if acao != injected_origin:
            return None  # not reflected — nothing to report for this probe

        # BUG FIX: matching `acao == injected_origin` alone doesn't prove the
        # server actually REFLECTS the Origin it's sent -- a server that
        # returns a fixed, hardcoded ACAO value regardless of input will
        # "match" by pure coincidence on whichever probe happens to send
        # that exact value as its `injected_origin` (confirmed in practice:
        # the protocol_downgrade probe sends `http://{real_domain}`, and a
        # target with a static "allow http://localhost" dev-mode default
        # matched it on every single endpoint -- verified independently via
        # curl with five unrelated Origins, e.g. 'http://evil.com' and
        # 'null', which ALL got back the identical static ACAO instead of
        # being reflected, denied, or rejected). `is_static` (set by the
        # caller from a real per-URL control probe using a random,
        # never-coincidental Origin) distinguishes "the server tracks
        # whatever Origin I send" from "the server always says the same
        # thing" -- only the former is the "reflects an attacker-controlled
        # Origin" vulnerability this module claims to detect.
        if is_static:
            return {
                "issue": "Static Access-Control-Allow-Origin value does not match the real origin",
                # Genuinely lower severity than true reflection: exploitable
                # only by whatever can actually present a request with
                # Origin set to exactly this fixed value (e.g. another local
                # process/site sharing that exact origin) -- NOT by an
                # arbitrary attacker-controlled website, since the server
                # ignores the Origin header entirely rather than trusting it.
                "severity": "Medium" if acac_true else "Low",
                "detail": (
                    f"Access-Control-Allow-Origin is hardcoded to '{acao}' regardless of the Origin sent "
                    f"(confirmed static, not reflected, via a control probe with an unrelated random Origin "
                    f"that got the identical ACAO back) — it coincidentally matched this probe's crafted "
                    f"Origin ('{injected_origin}'). This is not exploitable by an arbitrary attacker site the "
                    f"way a true reflection bug would be; it's only reachable by whatever can present a "
                    f"request with Origin exactly '{acao}'."
                    + (" Access-Control-Allow-Credentials: true is also set, which still makes this worth "
                       "fixing (a static allow-value for a non-canonical origin plus credentials is bad "
                       "practice), but it's a configuration cleanup item, not a cross-site exploitation "
                       "primitive." if acac_true else "")
                ),
            }

        # From here, ACAO genuinely reflects our crafted origin (verified
        # non-static via the control probe).
        severity = "Critical" if acac_true else "High"
        cred_note = ("Access-Control-Allow-Credentials: true is also set, so this is directly exploitable — "
                      "any website can read this endpoint's response AS THE LOGGED-IN VICTIM via a background "
                      "fetch(), a full cross-site account-takeover primitive for any sensitive endpoint."
                      if acac_true else
                      "Access-Control-Allow-Credentials is not set, so exploitation is limited to endpoints "
                      "whose response is sensitive without relying on cookies/session for authorization.")

        if label == "arbitrary_origin":
            return {
                "issue": "Access-Control-Allow-Origin reflects an arbitrary, unrelated Origin",
                "severity": severity,
                "detail": f"A completely unrelated Origin ('{injected_origin}') was reflected back verbatim. {cred_note}",
            }
        if label == "null_origin":
            return {
                "issue": "Access-Control-Allow-Origin accepts the 'null' origin",
                "severity": severity,
                "detail": "The 'null' Origin was reflected/allowed. Browsers send Origin: null from sandboxed "
                           f"iframes, data: URIs, and file:// pages, so this is exploitable without controlling "
                           f"any real domain. {cred_note}",
            }
        if label == "prefix_bypass":
            return {
                "issue": "Origin validation bypassed via domain PREFIX match",
                "severity": severity,
                "detail": f"'{injected_origin}' was accepted for a target on '{real_domain}' — this is the "
                          f"classic bug where origin validation checks a substring/prefix instead of the exact "
                          f"host, so 'evil{real_domain}' passes a check meant to only allow '{real_domain}'. {cred_note}",
            }
        if label == "suffix_bypass":
            return {
                "issue": "Origin validation bypassed via domain SUFFIX match",
                "severity": severity,
                "detail": f"'{injected_origin}' was accepted for a target on '{real_domain}' — this is the "
                          f"classic bug where origin validation checks `origin.endswith(real_domain)` without a "
                          f"boundary character, so an attacker-registered domain like "
                          f"'{real_domain}.attacker.com' passes a check meant to only allow '{real_domain}'. {cred_note}",
            }
        if label == "protocol_downgrade":
            return {
                "issue": "Origin validation accepts the same host over a different scheme",
                "severity": "Medium" if not acac_true else "High",
                "detail": f"'{injected_origin}' (plain HTTP) was accepted even though the real origin should be "
                          f"HTTPS-only — an active network attacker who can force an HTTP context "
                          f"(e.g. via a mixed-content page) inherits the same CORS trust. {cred_note}",
            }
        return {
            "issue": "Access-Control-Allow-Origin reflects a crafted Origin",
            "severity": severity,
            "detail": cred_note,
        }

    def _test_url(self, url: str) -> list:
        findings = []
        real_domain = urlparse(url).hostname or ""
        test_origins = _build_test_origins(real_domain)

        # Control probe: a random, never-coincidental Origin that no crafted
        # probe below would ever naturally produce. Its ACAO establishes
        # whether this endpoint's CORS response actually varies with the
        # Origin header at all -- see the long comment in _classify() for
        # why this is necessary to tell real reflection apart from a static
        # ACAO value that happens to match one particular probe's Origin.
        control_origin = f"https://dbas-cors-control-{uuid.uuid4().hex[:16]}.example"
        control_acao = None
        # One retry: a lone transient timeout/connection blip on just this
        # one probe (out of several requests per endpoint, across a whole
        # crawl) would otherwise leave is_static permanently False for this
        # URL and let a static-ACAO endpoint slip through misclassified as
        # "genuinely reflects" -- confirmed happening in practice (2 of 237
        # endpoints in one run), re-curling those exact endpoints immediately
        # after showed the same static behavior as every other endpoint.
        for _ in range(2):
            try:
                control_resp = self.session.get(
                    url, timeout=self.req_timeout, verify=False,
                    headers={"Origin": control_origin},
                )
                control_acao = control_resp.headers.get("Access-Control-Allow-Origin", "")
                break
            except requests.RequestException:
                continue  # if both attempts fail, control_acao stays None -- treated as unknown, not static

        for label, injected_origin in test_origins:
            try:
                resp = self.session.get(
                    url, timeout=self.req_timeout, verify=False,
                    headers={"Origin": injected_origin},
                )
            except requests.RequestException:
                continue

            acao = resp.headers.get("Access-Control-Allow-Origin", "")
            acac = resp.headers.get("Access-Control-Allow-Credentials", "")
            if not acao:
                continue

            # Static (not genuinely origin-dependent) if the control probe's
            # totally unrelated random Origin got back the exact same ACAO
            # this probe did -- the server isn't reflecting either one, it's
            # returning a fixed value that happened to coincide here.
            is_static = control_acao is not None and control_acao == acao and acao != "*"

            classification = self._classify(label, injected_origin, acao, acac, real_domain, is_static=is_static)
            if not classification:
                continue

            finding = {
                "url": url,
                "test": label,
                "injected_origin": injected_origin,
                "reflected_acao": acao,
                "allow_credentials": acac,
                **classification,
            }
            findings.append(finding)

            req_data = {
                "url": url, "method": "GET",
                "headers": {"Origin": injected_origin},
            }
            self.log_poc_event(
                "CORS_Misconfiguration", req_data,
                f"{classification['issue']} at {url} (Origin '{injected_origin}' -> "
                f"ACAO '{acao}', Allow-Credentials '{acac or 'unset'}')",
                severity=classification["severity"],
            )

        return findings

    def run(self):
        print(f"    [CORS Checker] Starting CORS misconfiguration tests on {self.target}...")

        results = {
            "findings": [],
            "tested_endpoints": 0,
            "summary": "",
        }

        try:
            urls_to_scan = [self.target]
            crawled_list = self.config.get("crawled_pages_list", [])
            for page in crawled_list:
                if isinstance(page, dict):
                    url = page.get("url")
                    if url and url not in urls_to_scan:
                        urls_to_scan.append(url)

            print(f"    [CORS Checker] Derived {len(urls_to_scan)} endpoint(s) for CORS testing.")

            for url in urls_to_scan:
                results["findings"].extend(self._test_url(url))
            results["tested_endpoints"] = len(urls_to_scan)

            total = len(results["findings"])
            if total > 0:
                results["summary"] = f"Found {total} CORS misconfiguration(s)"
                results["vulnerable"] = True
            else:
                results["summary"] = f"No CORS misconfigurations detected across {len(urls_to_scan)} endpoint(s)"
                results["vulnerable"] = False
        finally:
            self.session.close()

        self.results = results
        return self.results
