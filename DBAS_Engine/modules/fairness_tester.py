import sys
import os
import requests
import time
import threading
import random
import string

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from modules.base import BaseModule

class FairnessTesterModule(BaseModule):
    """
    Module 10: Fairness Under Pressure Tester.
    Simulates legit and attacker users simultaneously to identify false positive blocking rates.
    """
    def __init__(self, target: str, config: dict):
        super().__init__(target, config)
        self.metrics = {
            "legit_total": 0,
            "legit_passed": 0,
            "legit_blocked": 0,
            "attack_total": 0,
            "attack_passed": 0,
            "attack_blocked": 0
        }
        self.stats_lock = threading.Lock()
        self.username = self.config.get("username", "testuser")
        self.password = self.config.get("password", "testpass")
        self.username_field = self.config.get("username_field", "username")
        self.password_field = self.config.get("password_field", "password")
        # NOTE: login discovery happens in run(), not here -- every module
        # is instantiated up front in cli.py sharing one config dict BEFORE
        # Apex Collector's recon has run, so config["crawled_pages_list"]
        # is still empty/unset at __init__ time. Resolving it here would
        # always see "not found", silently defeating the whole fix below.
        self.login_url = self.target
        self.login_found = False

    def record_result(self, category, passed):
        with self.stats_lock:
            self.metrics[f"{category}_total"] += 1
            if passed:
                self.metrics[f"{category}_passed"] += 1
            else:
                self.metrics[f"{category}_blocked"] += 1

    def legit_worker(self):
        time.sleep(random.uniform(0.1, 1.0))
        # apply_backoff=False: this module measures the RAW first-response
        # blocking behavior. The base session's default WAF-backoff wrapper
        # retries a 429 until it gets a non-429 response, which would erase
        # exactly the false-positive signal this test exists to detect.
        session = self.get_http_session(apply_backoff=False)
        try:
            resp = session.post(self.login_url, data={self.username_field: self.username, self.password_field: self.password}, timeout=5)
            if resp.status_code in [403, 429, 503]:
                # False positive event: blocked a legit user
                self.record_result("legit", False)
                # Generate PoC of the false positive
                req_data = {
                    "url": self.login_url, "method": "POST", "headers": dict(session.headers),
                    "data": {self.username_field: self.username, self.password_field: self.password}
                }
                self.log_poc_event("False_Positive_Block", req_data, f"Status {resp.status_code} for valid creds")
            else:
                self.record_result("legit", True)
        except requests.RequestException:
            self.record_result("legit", False)

    def attack_worker(self, attempts):
        # Symmetric to legit_worker: same session builder (so proxy rotation,
        # session-cookie config, and headers are applied identically to both
        # legit and attack traffic — a prior version of this module sent
        # attack traffic through a bare `requests.post()` with none of that,
        # which biased the comparison between the two groups), same
        # apply_backoff=False for the same raw-status-code reason.
        for _ in range(attempts):
            fake_user = ''.join(random.choices(string.ascii_letters, k=8))
            fake_pass = ''.join(random.choices(string.ascii_letters, k=8))
            session = self.get_http_session(apply_backoff=False)
            try:
                resp = session.post(self.login_url, data={self.username_field: fake_user, self.password_field: fake_pass}, timeout=3)
                if resp.status_code in [403, 429, 503]:
                    self.record_result("attack", False)
                else:
                    # NOT itself evidence of a bypass -- an ordinary login
                    # form returns 200 "invalid credentials" for essentially
                    # every failed attempt, since most brute-force defenses
                    # (account lockout, exponential backoff, CAPTCHA-after-N)
                    # only engage after a volume threshold, not on request
                    # #1. Logging a PoC here on the very first non-blocked
                    # attempt reported "no defense" against ordinary, healthy
                    # login forms. The actual verdict is decided once in
                    # run(), from the aggregate pass rate across the whole
                    # attack volume -- see there for why.
                    self.record_result("attack", True)
            except requests.RequestException:
                self.record_result("attack", False)

    def run(self):
        # Was posting straight to self.target (the bare homepage) regardless
        # of whether a real login page/form was ever discovered -- the same
        # "shoot at the homepage" gap fixed in credential_stuffer_wrapper.py,
        # dictionary_attack_wrapper.py, and rainbow_tester.py this session.
        # A "brute-force attempts not blocked" finding against a target with
        # no traditional login page isn't testing what it claims to.
        login_target = self.discover_login_target(self.username_field, self.password_field)
        self.login_url = login_target["url"]
        self.login_found = login_target["found"]

        if not self.login_found:
            print(f"    [Fairness Tester] No login page/form found anywhere in the recon crawl of "
                  f"{self.target} -- this technique needs a traditional username+password login "
                  f"surface, and none was discovered (the target may be OAuth/SSO/passkey-only, or "
                  f"the login lives behind client-side JS the crawler didn't render). Skipping rather "
                  f"than firing simulated legit/attack traffic at the bare target URL.")
            self.results = {
                "metrics": self.metrics, "false_positive_rate": 0.0, "false_negative_rate": 0.0,
                "fairness_score": 0, "skipped": True,
                "skipped_reason": "No login page/form discovered during recon; technique not applicable.",
            }
            return self.results

        print(f"    [Fairness Tester] Commencing Legit vs Attack simulation on {self.login_url}...")
        threads = []
        for _ in range(20):
            t = threading.Thread(target=self.attack_worker, args=(5,))
            threads.append(t)
        for _ in range(5):
            t = threading.Thread(target=self.legit_worker)
            threads.append(t)
            
        for t in threads: t.start()
        for t in threads: t.join()
        
        legit_total = max(1, self.metrics["legit_total"])
        attack_total = max(1, self.metrics["attack_total"])

        fpr = (self.metrics["legit_blocked"] / legit_total) * 100
        fnr = (self.metrics["attack_passed"] / attack_total) * 100
        score = 100 - (fpr * 1.5) - (fnr * 0.5)

        # Gated on the AGGREGATE pass rate across the full attack volume,
        # not a single request -- a healthy target's defense (lockout,
        # backoff, CAPTCHA) typically only engages after a volume
        # threshold, so judging "no defense" from attempt #1 flagged
        # ordinary login forms as vulnerable. Requiring both a high pass
        # rate AND a real volume of attempts (not just 1-2 that happened
        # to land before a lock-out) makes this closer to what "no defense
        # observed across a sustained attack" actually means.
        if self.metrics["attack_total"] >= 20 and fnr >= 80:
            self.log_poc_event(
                "False_Negative_Bypass",
                {"url": self.login_url, "method": "POST", "data": {self.username_field: "<random>", self.password_field: "<random>"}},
                f"{self.metrics['attack_passed']}/{self.metrics['attack_total']} brute-force attempts "
                f"({round(fnr, 1)}%) were not blocked (no 403/429/503) across the full attack volume — "
                f"no rate-limiting or lockout observed to engage",
            )

        self.results = {
            "metrics": self.metrics,
            "false_positive_rate": round(fpr, 2),
            "false_negative_rate": round(fnr, 2),
            "fairness_score": max(0, min(100, round(score, 2)))
        }
        return self.results
