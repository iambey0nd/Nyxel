"""
Regression suite for DBAS Engine bug fixes.

Runs entirely against the local stdlib vulnerable app in
tests/fixtures/vuln_app.py — no external network access needed, so this
runs the same way in a locked-down sandbox as on a real machine.

This does NOT try to be a full test suite for every module. It targets the
specific false-positive / false-negative bug classes found and fixed during
this development pass, so a future regression gets caught automatically
instead of only being noticed the next time someone happens to paste a live
scan log for review.

Run with:  python3 -m unittest tests.test_regression -v
"""
import asyncio
import os
import sys
import unittest

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import json
import os
import re
import shutil
import tempfile

from tests.fixtures.vuln_app import start_vuln_app, VALID_USER, VALID_PASS
from tests.fixtures.fixed_app import start_fixed_app
from modules.credential_stuffer import CredentialStuffer
from modules.idor_tester import IDORTesterModule
from modules.open_redirect_checker import OpenRedirectCheckerModule
from modules.sqli_scanner import SQLiScannerModule
from modules.xss_scanner import XSSScannerModule
from modules.remediation_validator import RemediationValidatorModule
from modules.api_abuse_tester import APIAbuseTesterModule
from modules.session_auditor import SessionAuditorModule
from modules.rainbow_tester import RainbowTesterModule
from modules.fairness_tester import FairnessTesterModule
from modules.codebase_scanner import CodebaseScannerModule
from modules.sca_scanner import SCAScannerModule
from modules.bot_evaluator.evaluator import BotDetectionEvaluator
from modules.bot_evaluator_wrapper import BotEvaluatorModule
from modules.dictionary_attack_wrapper import DictionaryAttackWrapperModule
import multiprocessing as mp
import core.audit_log as audit_log
from datetime import datetime
from core.poc_generator import POCGenerator
from core.report_manager import ReportManager


class VulnAppTestCase(unittest.TestCase):
    """Base class: spins up one shared vuln app instance for all tests."""

    @classmethod
    def setUpClass(cls):
        cls.server, cls.base_url = start_vuln_app()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()


class TestCredentialStufferRedirectBounce(VulnAppTestCase):
    """
    Regression target: credential_stuffer.py used to treat ANY 301/302/303
    response from a login POST as unconditional SUCCESS. Many login forms
    (including this fixture's) redirect on FAILURE too, bouncing back to
    /login?error=1 — that used to be misreported as a valid credential pair.
    """

    def test_only_the_real_credential_pair_is_flagged_success(self):
        plugin_config = {
            "target_url": f"{self.base_url}/login",
            "fields": {"username_field": "username", "password_field": "password"},
            "proxies": [],
            "fast_mode": True,      # fast pacing so the test doesn't sleep 15s/attempt
            "attack_pattern": "fast",
        }
        stuffer = CredentialStuffer(plugin_config)
        credentials = [
            ("admin", "wrongpass1"),
            ("admin", "wrongpass2"),
            (VALID_USER, VALID_PASS),   # the one genuinely valid pair
            ("baduser", "badpass"),
        ]
        asyncio.run(stuffer.run(credentials))

        successes = [r for r in stuffer.results if r.get("result") == "SUCCESS"]
        self.assertEqual(
            len(successes), 1,
            f"Expected exactly 1 SUCCESS (the real credential pair), got {len(successes)}: {stuffer.results}"
        )
        self.assertEqual(successes[0]["user"], VALID_USER)
        self.assertEqual(successes[0]["pass"], VALID_PASS)


class TestIDORControlCheck(VulnAppTestCase):
    """
    Regression target: idor_tester.py used to flag ANY 200-with-content
    response for a modified ID as IDOR, with no check for whether the
    endpoint is even ID-differentiated. Fixed by comparing against a
    near-certainly-nonexistent control ID.
    """

    def _run_idor(self, url):
        config = {"crawled_pages_list": [{"url": url, "forms": []}]}
        module = IDORTesterModule(url, config)
        module.run()
        return module

    def test_true_positive_flagged_for_id_differentiated_endpoint(self):
        module = self._run_idor(f"{self.base_url}/account?id=5")
        names = [e["name"] for e in module.poc_events]
        self.assertTrue(
            any("IDOR" in n or "Idor" in n or "idor" in n.lower() for n in names) or module.poc_events,
            f"Expected an IDOR finding for the ID-differentiated /account endpoint, got events: {module.poc_events}"
        )

    def test_false_positive_not_flagged_for_generic_endpoint(self):
        module = self._run_idor(f"{self.base_url}/public/post?id=5")
        self.assertEqual(
            len(module.poc_events), 0,
            f"Expected NO IDOR finding for the generic (non-differentiated) /public/post "
            f"endpoint, since a control ID returns the same generic content — got: {module.poc_events}"
        )


class TestOpenRedirectChecker(VulnAppTestCase):
    def test_flags_the_vulnerable_redirect_param(self):
        url = f"{self.base_url}/redirect?url=http://example.com/x"
        config = {"crawled_pages_list": [{"url": url, "forms": []}]}
        module = OpenRedirectCheckerModule(url, config)
        module.run()
        self.assertTrue(
            len(module.poc_events) > 0,
            "Expected the unconditional /redirect?url= endpoint to be flagged as an open redirect."
        )




class TestRemediationValidator(unittest.TestCase):
    """
    Regression target: this module didn't exist before this development
    pass ("Remediation Validator" was an honestly-labeled stub). Verifies
    it can tell a genuinely-fixed finding from a still-present one, rather
    than just verifying it runs without crashing.

    Runs its own two app instances (vuln then fixed, same port) rather than
    sharing VulnAppTestCase's single instance, since it needs to swap which
    app is listening mid-test.
    """

    def test_distinguishes_fixed_from_still_vulnerable(self):
        vuln_srv, vuln_url = start_vuln_app()
        port = int(vuln_url.rsplit(":", 1)[1])

        crawled = [{"url": f"{vuln_url}/item?id=1", "forms": []},
                   {"url": f"{vuln_url}/search?q=test", "forms": []}]
        config = {"crawled_pages_list": crawled}

        # IMPORTANT: go through POCGenerator.process_events(), exactly like
        # orchestrator.py does for a real scan, rather than handing
        # module.poc_events straight to the validator. A real scan's JSON
        # report only ever contains the enriched shape process_events()
        # produces ("vulnerability"/"metric" keys, not the raw "name"/
        # "success_metric" log_poc_event() writes) -- testing against the
        # raw shape previously let a real bug (remediation_validator.py
        # reading fields that don't exist in an actual report) pass this
        # suite while failing against every real report.
        pocgen = POCGenerator(output_dir=tempfile.mkdtemp())
        all_pocs = {}
        for cls, name in [(SQLiScannerModule, "SQL Injection Scanner"),
                           (XSSScannerModule, "XSS Scanner")]:
            mod = cls(vuln_url, config)
            mod.run()
            if mod.poc_events:
                all_pocs[name] = pocgen.process_events(name, mod.poc_events)

        self.assertTrue(all_pocs, "Expected at least one baseline finding from the vulnerable app")
        for events in all_pocs.values():
            for e in events:
                self.assertIn("request_data", e, "process_events() output must carry request_data for remediation replay")

        report_fd, report_path = tempfile.mkstemp(suffix=".json")
        os.close(report_fd)
        with open(report_path, "w") as f:
            json.dump({"proof_of_concepts": all_pocs}, f)

        try:
            vuln_srv.shutdown()
            vuln_srv.server_close()

            fixed_srv, fixed_url = start_fixed_app(port)
            try:
                validator = RemediationValidatorModule(fixed_url, {"remediation_check_report": report_path})
                validator.run()
                self.assertEqual(
                    validator.results["summary"]["Still Vulnerable"], 0,
                    f"Expected no Still-Vulnerable results against the patched app: {validator.results['details']}"
                )
                self.assertGreater(validator.results["summary"]["Fixed"], 0)
            finally:
                fixed_srv.shutdown()
                fixed_srv.server_close()

            vuln_srv2, vuln_url2 = start_vuln_app(port)
            try:
                validator2 = RemediationValidatorModule(vuln_url2, {"remediation_check_report": report_path})
                validator2.run()
                self.assertGreater(
                    validator2.results["summary"]["Still Vulnerable"], 0,
                    f"Expected Still-Vulnerable results against the unpatched app: {validator2.results['details']}"
                )
            finally:
                vuln_srv2.shutdown()
                vuln_srv2.server_close()
        finally:
            os.remove(report_path)




class TestAPIAbuseTesterRateLimiting(VulnAppTestCase):
    """
    Regression target: this module's whole job is to observe whether the
    target rate-limits, but it used a session with the shared WAF-backoff
    retry wrapper enabled (apply_backoff defaults True), which silently
    retries past every 429 -- so status_distribution would never contain a
    429 even against a target that DOES rate-limit, producing a false "No
    Rate Limiting Enforced" finding regardless of the target's real
    behavior. Fixed by using apply_backoff=False for this module's session.
    """

    def test_detects_absence_of_rate_limiting(self):
        module = APIAbuseTesterModule(f"{self.base_url}/api/data",
                                       {"api_abuse_volume": 60, "api_abuse_concurrency": 5})
        module.run()
        self.assertNotIn(429, module.results["rate_limit_test"]["status_distribution"])
        names = [e["name"] for e in module.poc_events]
        self.assertIn("Rate_Limit_Bypass", names)

    def test_detects_presence_of_rate_limiting_without_false_positive(self):
        fixed_srv, fixed_url = start_fixed_app()
        try:
            module = APIAbuseTesterModule(f"{fixed_url}/api/data",
                                           {"api_abuse_volume": 60, "api_abuse_concurrency": 5})
            module.run()
            self.assertIn(429, module.results["rate_limit_test"]["status_distribution"],
                          "A backoff-retrying session would silently erase every 429 here")
            self.assertNotIn("Rate_Limit_Bypass", [e["name"] for e in module.poc_events])
        finally:
            fixed_srv.shutdown()
            fixed_srv.server_close()


class TestSessionAuditor(unittest.TestCase):
    """
    Covers session fixation (cookie unchanged across the auth boundary) and
    token replay (a post-logout cookie still granting access) -- both
    genuine access-control checks, verified against a vulnerable and a
    patched fixture rather than just "the module ran".
    """

    def _config(self, base_url):
        return {
            "username": "testuser", "password": "testpass",
            "username_field": "username", "password_field": "password",
            "protected_url": f"{base_url}/session/protected",
            "logout_url": f"{base_url}/session/logout",
            "crawled_pages_list": [{"url": f"{base_url}/session/login", "forms": []}],
        }

    def test_flags_fixation_and_replay_on_vulnerable_app(self):
        srv, url = start_vuln_app()
        try:
            module = SessionAuditorModule(f"{url}/session/login", self._config(url))
            module.run()
            names = [e["name"] for e in module.poc_events]
            self.assertIn("Session_Fixation", names)
            self.assertIn("Token_Replay", names)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_no_false_positives_on_patched_app(self):
        srv, url = start_fixed_app()
        try:
            module = SessionAuditorModule(f"{url}/session/login", self._config(url))
            module.run()
            # NOT a bare `poc_events == []`: run() also always checks
            # concurrent-session limits and idle timeout (session_auditor.py
            # lines 232-233), neither of which this fixture's /session/login
            # ever claimed to enforce -- its docstring only promises to fix
            # fixation ("ALWAYS issues a fresh token... no fixation"). A
            # concurrent-session-limit finding here is DBAS correctly
            # reporting a real, if low-severity/policy-dependent, fact about
            # the fixture (see No_Concurrent_Session_Limit's own remediation
            # text: "policy decision, not automatically a vulnerability") --
            # not a false positive. This test's job is only to confirm the
            # two checks the fixture actually patched don't misfire.
            names = [e["name"] for e in module.poc_events]
            self.assertNotIn("Session_Fixation", names)
            self.assertNotIn("Token_Replay", names)
        finally:
            srv.shutdown()
            srv.server_close()


class TestFairnessTester(unittest.TestCase):
    """
    Covers false-negative brute-force bypass detection: an endpoint that
    accepts ANY submitted credentials (no validation at all) versus one that
    correctly rejects random/fake credentials while still passing the real
    legit user through -- the module's whole purpose is telling those two
    cases apart under concurrent legit + attack traffic.
    """

    def _config(self, url: str):
        return {"username": "testuser", "password": "testpass",
                "username_field": "username", "password_field": "password",
                "crawled_pages_list": [{"url": f"{url}/fairness/login", "forms": []}]}

    def test_flags_false_negative_bypass_when_target_accepts_anything(self):
        srv, url = start_vuln_app()
        try:
            module = FairnessTesterModule(f"{url}/fairness/login", self._config(url))
            module.run()
            self.assertIn("False_Negative_Bypass", [e["name"] for e in module.poc_events])
            self.assertLess(module.results["fairness_score"], 100)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_no_false_positive_when_target_validates_correctly(self):
        srv, url = start_fixed_app()
        try:
            module = FairnessTesterModule(f"{url}/fairness/login", self._config(url))
            module.run()
            self.assertEqual(module.poc_events, [])
            self.assertEqual(module.results["fairness_score"], 100)
        finally:
            srv.shutdown()
            srv.server_close()


class TestRainbowTester(unittest.TestCase):
    """
    Covers pass-the-hash detection: an endpoint that accepts a raw SHA256
    hash in place of a password (comparing the client-supplied value
    directly against a stored hash) versus one that re-hashes whatever the
    client sends before comparing, which defeats a pass-the-hash attempt.
    """

    def test_flags_pass_the_hash_acceptance(self):
        srv, url = start_vuln_app()
        try:
            config = {"username": "admin", "crawled_pages_list": [{"url": f"{url}/rainbow/login", "forms": []}]}
            module = RainbowTesterModule(f"{url}/rainbow/login", config)
            module.run()
            self.assertTrue(module.results["successful_hashes"])
            self.assertIn("Rainbow_Pass_The_Hash", [e["name"] for e in module.poc_events])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_no_false_positive_when_hash_is_rehashed(self):
        srv, url = start_fixed_app()
        try:
            config = {"username": "admin", "crawled_pages_list": [{"url": f"{url}/rainbow/login", "forms": []}]}
            module = RainbowTesterModule(f"{url}/rainbow/login", config)
            module.run()
            self.assertEqual(module.results["successful_hashes"], [])
            self.assertEqual(module.poc_events, [])
        finally:
            srv.shutdown()
            srv.server_close()


class TestSCAScanner(unittest.TestCase):
    """SCA Scanner queries OSV.dev live for the real vulnerability set of a
    pinned version, falling back to a small local table only when OSV is
    unreachable -- so this test needs network access, and must not pin an
    exact CVE id/ordering, since OSV's live dataset for a given package
    version grows over time as new disclosures land (confirmed in practice:
    requests==2.25.0 had 1 known CVE when this test was written and has 8
    today, in a different id order than before)."""

    def test_flags_known_vulnerable_pinned_version(self):
        d = tempfile.mkdtemp()
        try:
            with open(os.path.join(d, "requirements.txt"), "w") as f:
                f.write("requests==2.25.0\n")
            module = SCAScannerModule(d, {})
            module.run()
            self.assertTrue(module.poc_events)
            self.assertTrue(
                any(re.search(r"CVE-\d{4}-\d+", e["success_metric"]) for e in module.poc_events),
                f"No CVE id found in any poc_event: {[e['success_metric'] for e in module.poc_events]}",
            )
        finally:
            shutil.rmtree(d)

    def test_no_finding_for_patched_version(self):
        # A real, actively-maintained package is not a durable choice here --
        # confirmed in practice: every "requests" release up to the current
        # latest (2.32.6) still carries at least one open, unfixed OSV
        # advisory today, so "pin the current latest version" just goes
        # stale again the next time a new one is disclosed. A package name
        # that doesn't exist in any registry deterministically has zero OSV
        # and zero local-table results regardless of when this test runs,
        # which is what "no false positive on an unaffected dependency"
        # actually needs to assert.
        d = tempfile.mkdtemp()
        try:
            with open(os.path.join(d, "requirements.txt"), "w") as f:
                f.write("dbas-test-nonexistent-package-zzz==1.0.0\n")
            module = SCAScannerModule(d, {})
            module.run()
            self.assertEqual(module.poc_events, [])
        finally:
            shutil.rmtree(d)


class TestReportSemgrepCaveat(unittest.TestCase):
    """
    Regression target: when Semgrep isn't installed/runnable, Codebase
    Scanner's SAST engine silently only ran its fallback secret-regex pass
    -- that degraded-coverage warning used to print to console only and
    never reached the client-facing report, which could read as "clean
    codebase" rather than "most of the scan didn't run". Also exercises the
    finding-name field-mapping bug found while building this: real findings
    flow through POCGenerator.process_events() before reaching
    ReportManager, which renames "name"/"success_metric" to
    "vulnerability"/"metric" -- report_manager.py must read those renamed
    keys, not the raw ones.
    """

    def test_semgrep_caveat_surfaces_in_html_report_and_finding_name_is_not_none(self):
        d = tempfile.mkdtemp()
        out_dir = tempfile.mkdtemp()
        try:
            with open(os.path.join(d, "app.py"), "w") as f:
                f.write('api_key = "SuperSecretValue123XYZ"\n')

            module = CodebaseScannerModule(d, {})
            module.run()
            self.assertTrue(module.poc_events, "Expected the fallback secret scanner to find the planted secret")

            pocgen = POCGenerator(output_dir=out_dir)
            enriched = pocgen.process_events("Codebase Scanner", module.poc_events)
            all_pocs = {"Codebase Scanner": enriched}
            all_results = {"Codebase Scanner": module.results}

            scan_caveats = []
            if module.results.get("semgrep_error"):
                scan_caveats.append(f"Codebase Scanner: Semgrep did not run ({module.results['semgrep_error'][:100]})")

            rm = ReportManager(output_dir=out_dir)
            metadata = {"operator": "Test", "scope": "Test", "timestamp": "20260913_regtest",
                        "scan_caveats": scan_caveats}
            html_path = rm.generate_html_report(d, all_results, all_pocs, metadata=metadata)
            html = open(html_path).read()

            self.assertNotIn(">None<", html, "A finding's name rendered as literal None -- field-mapping regressed")
            self.assertIn("Hardcoded", html)
            if scan_caveats:
                self.assertIn("Scan Coverage Notice", html)
        finally:
            shutil.rmtree(d)
            shutil.rmtree(out_dir)



class TestBotEvaluatorHTTPDetection(unittest.TestCase):
    """
    Covers modules/bot_evaluator's Phase 1 (HTTP-level) bot detection --
    the part that drives requests through config/profiles.json's 13 UA/header
    profiles (a real-human baseline plus a range of bot signatures from bare
    python-requests up to browser-header-spoofing bots) and classifies each
    as correctly blocked / missed / a false positive.

    Exercised by calling BotDetectionEvaluator directly with
    run_humanized=False, so this covers the real detection algorithm
    (challenge_detector.detect() + the accuracy/false-positive math in
    evaluator._compute()) without needing a real browser binary -- Phase 2
    (humanized Playwright probes, covered separately below) is the only part
    of this module that actually needs one.
    """

    def _run(self, url):
        evaluator = BotDetectionEvaluator(timeout=5.0, run_humanized=False, verbose=False)
        return asyncio.run(evaluator._evaluate_async(f"{url}/bot/page"))

    def test_no_defense_means_zero_detection_and_zero_false_positives(self):
        srv, url = start_vuln_app()
        try:
            report = self._run(url)
            self.assertEqual(report.detection_accuracy_pct, 0.0,
                              "vuln_app's /bot/page never blocks anyone -- no bot profile should be flagged as detected")
            self.assertEqual(report.false_positive_rate_pct, 0.0)
        finally:
            srv.shutdown()
            srv.server_close()

    def test_ua_blocklist_catches_some_bots_without_blocking_the_human_baseline(self):
        srv, url = start_fixed_app()
        try:
            report = self._run(url)
            # fixed_app's /bot/page only blocks bots with a self-identifying
            # non-browser/headless User-Agent (python-requests, curl, Scrapy,
            # httpx, headless Chrome, PhantomJS) -- browser-header-spoofing
            # profiles (Selenium w/ a normal Chrome UA, disguised_bot,
            # playwright_stealth, ua_rotation, etc) are expected to still get
            # through, same as a real UA-blocklist-only defense would allow.
            self.assertGreater(report.detection_accuracy_pct, 0.0,
                                "UA-blocklisted bots (python-requests, curl, Scrapy, ...) should be detected")
            self.assertLess(report.detection_accuracy_pct, 100.0,
                             "Browser-header-spoofing profiles are expected to evade a UA-blocklist-only defense")
            self.assertEqual(report.false_positive_rate_pct, 0.0,
                              "The real-human baseline profile must never be blocked by this fixture")
        finally:
            srv.shutdown()
            srv.server_close()


def _chromium_available() -> bool:
    """
    Best-effort check for a locally installed Playwright Chromium binary.
    In network-restricted sandboxes (this dev container included) the
    browser binary can't be downloaded, so the full-module test below skips
    itself here rather than failing the suite -- it still provides real
    coverage on any machine (e.g. the maintainer's own) that has Playwright's
    browsers installed, since DBAS's requirements.txt already pins Playwright
    for the Bot Evaluator / Dictionary Attack modules.
    """
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        return False
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            browser.close()
        return True
    except Exception:
        return False


@unittest.skipUnless(_chromium_available(), "Playwright Chromium binary not available in this environment")
class TestBotEvaluatorFullModule(VulnAppTestCase):
    """
    End-to-end coverage of BotEvaluatorModule.run() (HTTP probes + one
    humanized Playwright run, via the module's real subprocess path) --
    only runs where a Chromium binary is actually installed.
    """

    def test_runs_end_to_end_against_vulnerable_app(self):
        module = BotEvaluatorModule(f"{self.base_url}/bot/page", {"humanized_runs": 1, "timeout": 8.0})
        results = module.run()
        self.assertNotIn("error", results, results.get("error"))
        self.assertIn("detection_accuracy_pct", results)
        self.assertIn("evasion_rating", results)


def _chromedriver_available() -> bool:
    """
    Best-effort check for a working Selenium Chrome WebDriver setup. Same
    rationale as _chromium_available() above: this sandboxed dev environment
    has no browser binary and no network access to fetch one, so the
    Selenium-driven Dictionary Attack test below skips itself here but still
    provides real end-to-end coverage on any machine with Chrome +
    chromedriver installed (which requirements.txt already assumes, since
    it pins selenium==4.46.0).
    """
    try:
        from selenium import webdriver
        from selenium.webdriver.chrome.options import Options
    except ImportError:
        return False
    try:
        opts = Options()
        opts.add_argument("--headless=new")
        opts.add_argument("--no-sandbox")
        driver = webdriver.Chrome(options=opts)
        driver.quit()
        return True
    except Exception:
        return False


@unittest.skipUnless(_chromedriver_available(), "Selenium Chrome WebDriver not available in this environment")
class TestDictionaryAttack(unittest.TestCase):
    """
    End-to-end coverage of DictionaryAttackWrapperModule (Selenium-driven):
    a weak, wordlist-guessable password on the vulnerable fixture should be
    found and logged as a PoC; a long random password absent from
    modules/passwords.txt on the patched fixture should never be found,
    with every one of the (capped) attempts exhausted with no false
    positive. Only runs where a real Chrome + chromedriver is installed.
    """

    def test_finds_weak_password_on_vulnerable_app(self):
        srv, url = start_vuln_app()
        try:
            module = DictionaryAttackWrapperModule(f"{url}/dict/login",
                                                    {"username": "admin", "dict_attack_max_passwords": 10,
                                                     "crawled_pages_list": [{"url": f"{url}/dict/login", "forms": []}]})
            module.run()
            self.assertEqual(module.results["found_password"], "password")
            self.assertIn("Dictionary_Attack", [e["name"] for e in module.poc_events])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_no_false_positive_on_patched_app(self):
        srv, url = start_fixed_app()
        try:
            module = DictionaryAttackWrapperModule(f"{url}/dict/login",
                                                    {"username": "admin", "dict_attack_max_passwords": 10,
                                                     "crawled_pages_list": [{"url": f"{url}/dict/login", "forms": []}]})
            module.run()
            self.assertIsNone(module.results["found_password"])
            self.assertEqual(module.poc_events, [])
        finally:
            srv.shutdown()
            srv.server_close()


def _concurrent_audit_writer(audit_dir, iterations):
    """
    multiprocessing worker (must be a top-level, picklable function -- macOS
    defaults to the 'spawn' start method) that repoints core.audit_log at a
    scratch directory and hammers it with scan_started/scan_completed pairs,
    simulating what actually happens when two or more DBAS scans run at the
    same time on one machine: multiple separate OS processes all appending
    to the same audit.jsonl.
    """
    import core.audit_log as al
    al._AUDIT_DIR = audit_dir
    al._AUDIT_FILE = os.path.join(audit_dir, "audit.jsonl")
    al._LOCK_FILE = os.path.join(audit_dir, ".audit.lock")
    for i in range(iterations):
        scan_id = al.log_scan_started(f"http://127.0.0.1/target-{i}", "concurrency-test", None, [])
        al.log_scan_completed(scan_id, 0.01, ["dummy"], [], {}, {"dummy": 0})


class TestConcurrentScans(unittest.TestCase):
    """
    Regression target (roadmap item: "no one's run two scans at once"):
    core/audit_log.py's hash-chain append was guarded only by an in-process
    threading.Lock. That protects concurrent threads inside one scan, but
    running two scans at once is two separate OS processes, each with its
    own Lock instance -- both could read the same prev_hash and each append
    an entry chained from it, corrupting the tamper-evident chain and
    causing verify_audit_log() to misreport the resulting mismatch as
    tampering. Fixed with a cross-process fcntl file lock around the
    read-prev_hash + append critical section. This test actually spawns
    multiple OS processes hammering the same audit log concurrently, rather
    than just multiple threads, since threads alone would not have caught
    the original bug.

    Also covers the related report/PoC filename-collision bug: orchestrator
    and poc_generator both timestamped output files at one-second
    resolution, so two scans (or two same-second findings) would silently
    overwrite each other's report/PoC files. See the added uuid suffixes in
    core/orchestrator.py, core/poc_generator.py and core/report_manager.py.
    """

    def test_concurrent_processes_produce_an_unbroken_hash_chain(self):
        d = tempfile.mkdtemp()
        try:
            n_processes = 4
            iterations_each = 10
            procs = [mp.Process(target=_concurrent_audit_writer, args=(d, iterations_each))
                     for _ in range(n_processes)]
            for p in procs:
                p.start()
            for p in procs:
                p.join(timeout=30)
                self.assertFalse(p.is_alive(), "Worker process hung")
                self.assertEqual(p.exitcode, 0, "Worker process crashed")

            audit_file = os.path.join(d, "audit.jsonl")
            ok, details = audit_log.verify_audit_log(audit_file)
            self.assertTrue(ok, f"Concurrent processes corrupted the hash chain: {details}")

            with open(audit_file, encoding="utf-8") as f:
                lines = [ln for ln in f if ln.strip()]
            expected = n_processes * iterations_each * 2  # started + completed per iteration
            self.assertEqual(len(lines), expected,
                              "Some entries were lost or duplicated under concurrent writes")
        finally:
            shutil.rmtree(d)

    def test_two_scans_finishing_in_the_same_second_do_not_overwrite_each_others_report(self):
        out_dir = tempfile.mkdtemp()
        try:
            same_second_timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            rm = ReportManager(output_dir=out_dir)

            # Simulate two scans whose orchestrator-generated timestamps
            # happen to land in the same second (the exact collision that
            # used to silently overwrite one scan's report with the
            # other's) by calling generate_json_report twice with metadata
            # that omits an explicit timestamp, forced to the same second.
            import core.report_manager as rm_module
            original_strftime_source = rm_module.datetime

            class _FrozenDatetime(rm_module.datetime):
                @classmethod
                def now(cls, tz=None):
                    return original_strftime_source.strptime(same_second_timestamp, "%Y%m%d_%H%M%S")

            rm_module.datetime = _FrozenDatetime
            try:
                path_a = rm.generate_json_report("http://target-a", {}, {}, metadata={})
                path_b = rm.generate_json_report("http://target-b", {}, {}, metadata={})
            finally:
                rm_module.datetime = original_strftime_source

            self.assertNotEqual(path_a, path_b,
                                 "Two reports generated in the same second collided onto one filename")
            self.assertTrue(os.path.exists(path_a))
            self.assertTrue(os.path.exists(path_b))
        finally:
            shutil.rmtree(out_dir)

if __name__ == "__main__":
    unittest.main()
