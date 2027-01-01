from modules.base import BaseModule
from collections import Counter
import threading
import time
import sys
import os
import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Add parent to path for importing Nyxel BaseModule
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class APIAbuseTesterModule(BaseModule):
    """
    Module 6: API Abuse Tester.
    Refactored from finalabuse.py. Simulates stress tests, DOS patterns, and measures rate-limit bypasses.
    """

    def __init__(self, target: str, config: dict):
        super().__init__(target, config)
        # apply_backoff=False is required here, not optional: this module's
        # entire job is to observe whether/how the target rate-limits, by
        # counting status codes in status_distribution and checking for 429.
        # The default backoff-enabled session silently retries past 429s
        # with sleep+backoff until it gets a non-429 response, which means
        # status_distribution would show 0 occurrences of 429 even against a
        # target that DOES rate-limit correctly -- producing a false "No
        # Rate Limiting Enforced" finding for a defended target. Same bug
        # class as the one fixed in fairness_tester.py.
        self.session = self.get_http_session(apply_backoff=False)
        self.volume = self.config.get("api_abuse_volume", 100)
        self.concurrency = self.config.get("api_abuse_concurrency", 10)

    # Keywords that mark an endpoint as one a site is expected to rate-limit
    # (auth, state-changing, or an API surface). Absence of throttling on a
    # plain static homepage GET is not a finding — a homepage is meant to be
    # served to repeated requests — so the Rate_Limit_Bypass finding is only
    # emitted when the tested target actually looks like such an endpoint.
    _RL_WORTHY_KEYWORDS = (
        "login", "signin", "sign-in", "auth", "token", "otp", "register",
        "signup", "password", "reset", "forgot", "api", "rest", "graphql",
        "search", "query", "checkout", "cart", "order", "pay", "upload",
        "/rest/", "/api/", "admin",
    )

    def _is_rate_limit_worthy_target(self) -> bool:
        """True when self.target is a specific endpoint a site should throttle,
        not the bare static homepage. A homepage root (path '/' or empty, no
        query, no auth/API keyword) is excluded so we don't report 'no rate
        limiting' for serving a homepage repeatedly."""
        from urllib.parse import urlparse
        try:
            p = urlparse(self.target)
        except Exception:
            return False
        path = (p.path or "/").rstrip("/")
        low = self.target.lower()
        if any(kw in low for kw in self._RL_WORTHY_KEYWORDS):
            return True
        if p.query:                      # a parameterised endpoint, not the bare root
            return True
        return bool(path)                # any path beyond the bare origin/root

    def _make_request(self, url, method='GET', timeout=3):
        try:
            resp = self.session.request(
                method, url, timeout=timeout, verify=False)
            return resp.status_code, resp.text, resp.headers, resp.cookies
        except Exception:
            return "FAILED", "", {}, {}

    def execute_stress_test(self, test_name, volume, concurrency):
        status_tracker = Counter()
        completed_requests = 0
        lock = threading.Lock()

        # Capture the first successful bypass for PoC
        first_bypass_captured = False

        def worker():
            nonlocal completed_requests, first_bypass_captured
            while True:
                with lock:
                    if completed_requests >= volume:
                        break
                    completed_requests += 1

                status, text, hdrs, cookies = self._make_request(self.target)

                with lock:
                    status_tracker[status] += 1

                    # If we bypassed rate-limiting (e.g., getting a 200 instead of 429 after many requests)
                    # For simplicity, if we hit a 200 after 50 requests, we log the PoC
                    if status == 200 and completed_requests > 50 and not first_bypass_captured:
                        first_bypass_captured = True
                        req_data = {
                            "url": self.target,
                            "method": "GET",
                            "headers": dict(self.session.headers),
                            "cookies": dict(cookies)
                        }
                        self.log_poc_event(
                            test_name, req_data, f"Status 200 after {completed_requests} requests")

        threads = []
        for _ in range(concurrency):
            t = threading.Thread(target=worker)
            t.daemon = True
            t.start()
            threads.append(t)

        start_time = time.time()
        for t in threads:
            t.join()
        end_time = time.time()

        duration = end_time - start_time
        rps = volume / duration if duration > 0 else 0

        return {
            "volume": volume,
            "duration_sec": round(duration, 2),
            "rps": round(rps, 2),
            "status_distribution": dict(status_tracker)
        }

    def _run_baseline_check(self, count=5, delay=1.0):
        """
        A handful of slow, sequential, unmistakably-legitimate requests
        BEFORE the burst test -- establishes what this endpoint's normal
        status-code behavior looks like under light load with no volume
        involved at all. Without this, the burst test's status codes are
        uninterpretable in two directions:
          - A target that 503s/403s on every single request regardless of
            volume (a flaky dependency, a misconfigured health check, an
            unrelated outage) would have those same codes counted as
            "throttling engaged" and get credited with a rate-limiting
            control it doesn't actually have.
          - Conversely, if the baseline itself is clean, a burst-test
            throttle signal is real, credible evidence the limiter engaged
            specifically under load -- not an artifact of the endpoint
            being broken in general.
        Mirrors the baseline-differential discipline used elsewhere in this
        codebase (sqli_scanner's baseline_db_type, credential_stuffer's
        moved_off_login_url status gate, etc.) rather than trusting the
        burst test's raw status codes on their own.
        """
        baseline_tracker = Counter()
        for _ in range(count):
            status, _, _, _ = self._make_request(self.target)
            baseline_tracker[status] += 1
            time.sleep(delay)
        return dict(baseline_tracker)

    def run(self):
        print(f"    [API Abuse] Establishing baseline (5 sequential, slow requests) before the burst test...")
        baseline_dist = self._run_baseline_check()
        baseline_throttle_hits = sum(baseline_dist.get(code, 0) for code in (429, 403, 503))
        baseline_unstable = baseline_throttle_hits > 0 or baseline_dist.get("FAILED", 0) > 0

        # We run the stress test logic natively
        print(
            f"    [API Abuse] Starting Rate Limit Test on {self.target} (Vol: {self.volume}, Conc: {self.concurrency})")
        rl_stats = self.execute_stress_test(
            "Rate_Limit_Bypass", self.volume, self.concurrency)

        self.results["rate_limit_test"] = rl_stats
        self.results["baseline_check"] = baseline_dist

        # Many real targets throttle without ever returning a literal 429 --
        # a WAF/load balancer commonly answers with 403 or 503 instead, and
        # some just drop the connection under load (surfaced here as the
        # "FAILED" bucket -- see _make_request's exception fallback). Only
        # checking for 429 declared "No Rate Limiting Enforced" against
        # targets that were actually throttling the whole time, just not
        # with that specific status code.
        status_dist = rl_stats["status_distribution"]
        throttle_status_hits = sum(status_dist.get(code, 0) for code in (429, 403, 503))
        # A meaningful fraction of dropped/reset connections under load is
        # itself a (blunter) form of throttling; a handful of FAILED
        # entries is more likely ordinary network flakiness, so this
        # requires a real proportion of the volume, not just one.
        dropped_connection_hits = status_dist.get("FAILED", 0)
        throttle_signal = throttle_status_hits > 0 or dropped_connection_hits > rl_stats["volume"] * 0.1

        if baseline_unstable:
            # The endpoint already shows the same class of signal (errors /
            # throttle-looking codes) even under light, non-abusive load --
            # neither "vulnerable" nor "defended" can be concluded from the
            # burst test alone, since we can't attribute its status codes to
            # volume rather than a pre-existing condition.
            self.results["vulnerability"] = (
                "Inconclusive: baseline (light, non-abusive load) already showed "
                f"{baseline_dist} before the burst test began, so the burst test's status "
                "codes can't be attributed to rate limiting specifically -- this looks like a "
                "pre-existing endpoint condition, not evidence for or against a rate-limiting control."
            )
            # Not a finding: it says nothing about the target either way.
            # Reported as a scan note instead (see orchestrator's caveats).
            self.results["scan_caveat"] = (
                f"API Abuse Tester: the rate-limiting test was inconclusive, because the target "
                f"already answered light, normal traffic with {baseline_dist} before the burst "
                f"test began (often a CDN or bot-protection layer challenging the scanner)."
            )
        elif not throttle_signal and not self._is_rate_limit_worthy_target():
            # Throttling is absent, but the only thing we tested is the bare
            # static homepage — serving that to repeated requests is expected,
            # not an API-abuse vulnerability. Record it as a note, not a
            # Medium finding (this was a recurring false positive: "Status 200
            # after 51 requests" against a site's homepage root).
            self.results["vulnerability"] = (
                "No rate limiting seen, but only the homepage root was available to test — "
                "not a meaningful rate-limit target, so not reported as a finding."
            )
            self.results["scan_caveat"] = (
                "API Abuse Tester: rate limiting was only exercised against the target's homepage "
                "root, where absence of throttling isn't a vulnerability. Point the scan at an "
                "auth/API endpoint (login, /api/…, search) to meaningfully test rate limiting."
            )
        elif not throttle_signal:
            self.results["vulnerability"] = "No Rate Limiting Enforced (no 429/403/503 or connection drops seen)."
            # This finding must be logged as a PoC event, not just set on
            # self.results: the client-facing PDF report is built exclusively
            # from poc_results (see report_manager.py's
            # _compile_executive_summary), so without this call the finding
            # is correctly *detected* here but silently never appears in the
            # report a client receives.
            self.log_poc_event(
                "Rate_Limit_Bypass",
                {
                    "url": self.target,
                    "method": "GET",
                    "headers": dict(self.session.headers),
                },
                f"No throttling signal (429/403/503, or a meaningful rate of dropped connections) seen "
                f"across {rl_stats['volume']} requests ({rl_stats['rps']} req/s) — rate limiting appears absent. "
                f"Baseline check ({baseline_dist}) confirmed the endpoint was healthy beforehand, so this "
                f"isn't an artifact of a pre-existing endpoint problem.",
                severity="Medium",
            )

        return self.results
