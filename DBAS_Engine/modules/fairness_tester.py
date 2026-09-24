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
        self._bypass_poc_logged = False  # Ensures only one PoC is generated per run
        self.username = self.config.get("username", "testuser")
        self.password = self.config.get("password", "testpass")
        self.username_field = self.config.get("username_field", "username")
        self.password_field = self.config.get("password_field", "password")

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
            resp = session.post(self.target, data={self.username_field: self.username, self.password_field: self.password}, timeout=5)
            if resp.status_code in [403, 429, 503]:
                # False positive event: blocked a legit user
                self.record_result("legit", False)
                # Generate PoC of the false positive
                req_data = {
                    "url": self.target, "method": "POST", "headers": dict(session.headers),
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
                resp = session.post(self.target, data={self.username_field: fake_user, self.password_field: fake_pass}, timeout=3)
                if resp.status_code in [403, 429, 503]:
                    self.record_result("attack", False)
                else:
                    self.record_result("attack", True)
                    # Only log ONE representative PoC for the first bypass, not one per request
                    with self.stats_lock:
                        if not self._bypass_poc_logged:
                            self._bypass_poc_logged = True
                            req_data = {
                                "url": self.target, "method": "POST",
                                "data": {self.username_field: fake_user, self.password_field: fake_pass}
                            }
                            self.log_poc_event("False_Negative_Bypass", req_data, "No defense triggered on brute force")
            except requests.RequestException:
                self.record_result("attack", False)

    def run(self):
        print(f"    [Fairness Tester] Commencing Legit vs Attack simulation on {self.target}...")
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
        
        self.results = {
            "metrics": self.metrics,
            "false_positive_rate": round(fpr, 2),
            "false_negative_rate": round(fnr, 2),
            "fairness_score": max(0, min(100, round(score, 2)))
        }
        return self.results
