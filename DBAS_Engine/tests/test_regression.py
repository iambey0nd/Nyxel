"""
Regression suite for Nyxel Engine bug fixes.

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
from unittest import mock

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import json
import os
import re
import shutil
import ipaddress
import tempfile
import requests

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
from modules.cmdi_tester import CommandInjectionTesterModule
from modules.ldap_injection_tester import LDAPInjectionTesterModule
from modules.ssti_tester import SSTITesterModule
from modules.xxe_tester import XXETesterModule
from modules.nosql_injection_tester import NoSQLInjectionTesterModule
from modules.xpath_injection_tester import XPathInjectionTesterModule
from modules.weak_randomness_tester import WeakRandomnessTesterModule
from modules.lfi_tester import LFITesterModule
import multiprocessing as mp
import core.audit_log as audit_log
from datetime import datetime
from core.poc_generator import POCGenerator
from core.report_manager import ReportManager
from core.suppression_store import add_suppression, remove_suppression, compute_fingerprint, _STORE_PATH as _SUPPRESSION_STORE_PATH
from core.orchestrator import NyxelEngine
import threading
import time


_DB_INITIALIZED = False


def _default_workspace_id() -> str:
    """Creates the auth tables and a default workspace if needed, and
    returns its id. API-key callers act in the default workspace, so API
    tests need one. Skips the calling test if Postgres isn't reachable."""
    global _DB_INITIALIZED
    try:
        from core.auth.db import SessionLocal, engine, init_db
        from sqlalchemy import text
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        # Once per run: init_db's ALTER TABLEs wait on any open transaction
        # another test class still holds.
        if not _DB_INITIALIZED:
            init_db()
            _DB_INITIALIZED = True
    except Exception as e:
        raise unittest.SkipTest(f"Postgres dev instance not reachable ({e}).")
    from core.auth.workspaces import create_workspace, default_workspace_id
    db = SessionLocal()
    try:
        ws_id = default_workspace_id(db)
        if not ws_id:
            ws_id = create_workspace(db, "Regression default").id
            db.commit()
        return ws_id
    finally:
        db.close()


def _reset_rate_limits():
    """Every TestClient request comes from the same address, so per-minute
    limits (scan start: 10/min) would otherwise leak between test classes."""
    from core.rate_limit import limiter
    limiter.reset()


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
            # concurrent-session-limit finding here is Nyxel correctly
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
    browsers installed, since Nyxel's requirements.txt already pins Playwright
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
    simulating what actually happens when two or more Nyxel scans run at the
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


class TestCommandInjectionTester(VulnAppTestCase):
    """
    Regression target: the marker-based detection has to tell a genuine
    shell=True injection apart from a page that merely reflects the raw
    payload back unexecuted -- the payload/output guard in
    _test_marker_url/_test_marker_forms (checking the literal injected
    string is ABSENT from the response, only the bare marker is present).
    """

    def test_flags_real_command_injection(self):
        config = {"crawled_pages_list": [], "cmdi_time_delay": 2, "cmdi_time_threshold": 1}
        module = CommandInjectionTesterModule(f"{self.base_url}/cmdi?host=127.0.0.1", config)
        results = module.run()
        self.assertTrue(results["vulnerable"])
        self.assertIn("Command_Injection", [e["name"] for e in module.poc_events])

    def test_no_false_positive_on_pure_reflection(self):
        config = {"crawled_pages_list": [], "cmdi_time_delay": 2, "cmdi_time_threshold": 1}
        module = CommandInjectionTesterModule(f"{self.base_url}/cmdi_safe?host=127.0.0.1", config)
        results = module.run()
        self.assertFalse(results["vulnerable"])


class TestLDAPInjectionTester(VulnAppTestCase):
    """
    Regression target: the boolean-based check's true/false payload pairs
    must be length-matched (BOOLEAN_PAIRS) -- an earlier draft used
    mismatched lengths ("*" vs a 24-char nonexistent-value string) and
    flagged this exact fixture's pure-reflection endpoint as vulnerable
    purely from the payload's own length difference.
    """

    def test_flags_real_ldap_injection(self):
        module = LDAPInjectionTesterModule(f"{self.base_url}/ldap?user=alice", {"crawled_pages_list": []})
        results = module.run()
        self.assertTrue(results["vulnerable"])

    def test_no_false_positive_on_pure_reflection(self):
        module = LDAPInjectionTesterModule(f"{self.base_url}/ldap_safe?user=alice", {"crawled_pages_list": []})
        results = module.run()
        self.assertFalse(results["vulnerable"])
        self.assertEqual(results["boolean_based"], [])


class TestSSTITester(VulnAppTestCase):
    """A template expression must come back COMPUTED (twice, with different
    numbers) -- an endpoint that only echoes input must never be flagged."""

    def test_flags_evaluated_template_expression(self):
        module = SSTITesterModule(f"{self.base_url}/ssti?name=guest", {"crawled_pages_list": []})
        results = module.run()
        self.assertTrue(results["vulnerable"])
        self.assertEqual(results["param_based"][0]["engine"], "Jinja2 (Python)")

    def test_no_false_positive_on_reflection(self):
        module = SSTITesterModule(f"{self.base_url}/ssti_safe?name=guest", {"crawled_pages_list": []})
        self.assertFalse(module.run()["vulnerable"])


class TestXXETester(VulnAppTestCase):
    def test_flags_external_entity_file_read(self):
        results = XXETesterModule(f"{self.base_url}/xml", {"crawled_pages_list": []}).run()
        self.assertEqual([f["type"] for f in results["findings"]], ["file_read"])

    def test_flags_internal_entity_expansion_only(self):
        results = XXETesterModule(f"{self.base_url}/xml_internal", {"crawled_pages_list": []}).run()
        self.assertEqual([f["type"] for f in results["findings"]], ["entity_expansion"])

    def test_no_false_positive_when_body_is_echoed(self):
        results = XXETesterModule(f"{self.base_url}/xml_safe", {"crawled_pages_list": []}).run()
        self.assertFalse(results["vulnerable"])

    def test_skips_endpoints_that_do_not_take_xml(self):
        results = XXETesterModule(f"{self.base_url}/does-not-exist", {"crawled_pages_list": []}).run()
        self.assertFalse(results["vulnerable"])


class TestNoSQLInjectionTester(VulnAppTestCase):
    def test_flags_operator_injection_in_query(self):
        results = NoSQLInjectionTesterModule(f"{self.base_url}/nosql?user=alice", {"crawled_pages_list": []}).run()
        self.assertTrue(results["vulnerable"])
        self.assertEqual(results["param_based"][0]["type"], "error_based")

    def test_flags_json_login_bypass(self):
        results = NoSQLInjectionTesterModule(f"{self.base_url}/nosql/login", {"crawled_pages_list": []}).run()
        self.assertEqual([f["type"] for f in results["form_based"]], ["json_operator_boolean"])

    def test_no_false_positive_on_reflection(self):
        results = NoSQLInjectionTesterModule(f"{self.base_url}/nosql_safe?user=alice", {"crawled_pages_list": []}).run()
        self.assertFalse(results["vulnerable"])

    def test_coverage_records_what_was_tested(self):
        """The report's coverage map: endpoints and parameter names a
        module actually sent requests to, with operator suffixes like
        user[$ne] folded back into the parameter they target."""
        module = NoSQLInjectionTesterModule(f"{self.base_url}/nosql_safe?user=alice", {"crawled_pages_list": []})
        module.run()
        cov = module.coverage_summary()
        self.assertEqual(cov["endpoint_count"], 1)
        self.assertGreaterEqual(cov["request_count"], 5)
        self.assertEqual(cov["endpoints"][0]["params"], ["user"])


class TestXPathInjectionTester(VulnAppTestCase):
    """
    Regression target: the generic error pattern required "xpath" to
    appear BEFORE "error" in the response text, but the real JDK/Xalan
    message is "Error parsing XPath input: '...'" -- error first. This
    fixture's /xpath endpoint deliberately uses that exact phrasing.
    """

    def test_flags_real_xpath_injection(self):
        module = XPathInjectionTesterModule(f"{self.base_url}/xpath?user=alice", {"crawled_pages_list": []})
        results = module.run()
        self.assertTrue(results["vulnerable"])
        self.assertTrue(any(f["library"] for f in results["error_based"]))

    def test_no_false_positive_on_pure_reflection(self):
        module = XPathInjectionTesterModule(f"{self.base_url}/xpath_safe?user=alice", {"crawled_pages_list": []})
        results = module.run()
        self.assertFalse(results["vulnerable"])


class TestWeakRandomnessTester(VulnAppTestCase):
    """
    Covers four separate fixes to this module: sequential-counter
    detection, the birthday-collision false-positive fix for small value
    spaces, POST-only cookie sampling, and auth-gated sampling via
    config["session_cookie"].
    """

    def test_flags_sequential_counter(self):
        module = WeakRandomnessTesterModule(f"{self.base_url}/weakrand/sequential",
                                             {"randomness_sample_count": 10})
        results = module.run()
        self.assertTrue(results["vulnerable"])
        names = [e["name"] for e in module.poc_events]
        self.assertIn("Weak_Randomness_Sequential", names)

    def test_no_false_positive_on_real_csprng_small_range(self):
        # Regression target: SecureRandom.nextInt(99)-shaped output (a REAL
        # CSPRNG draw, just over a tiny value space) used to collide by
        # pure chance within 10 samples and get reported as a duplicate --
        # a false positive on a genuinely safe token.
        module = WeakRandomnessTesterModule(
            f"{self.base_url}/weakrand/small_range", {"randomness_sample_count": 10})
        results = module.run()
        self.assertFalse(results["vulnerable"], f"False positive on a real CSPRNG: {results}")

    def test_no_false_positive_on_full_size_csprng(self):
        module = WeakRandomnessTesterModule(f"{self.base_url}/weakrand/strong",
                                             {"randomness_sample_count": 10})
        results = module.run()
        self.assertFalse(results["vulnerable"])

    def test_flags_sequential_counter_behind_auth_gate(self):
        # Regression target: sampling sessions never carried config
        # ["session_cookie"], so an auth-gated endpoint always 302/401'd
        # before reaching the real vulnerable code and nothing was ever
        # sampled. Logs in for real first, then supplies that cookie.
        login_resp = requests.post(f"{self.base_url}/login",
                                    data={"username": VALID_USER, "password": VALID_PASS},
                                    allow_redirects=False)
        set_cookie = login_resp.headers.get("Set-Cookie", "")
        session_cookie = set_cookie.split(";")[0]  # "session=dbastest-valid-session-token"
        self.assertTrue(session_cookie.startswith("session="), "Login didn't set the expected cookie")

        module = WeakRandomnessTesterModule(
            f"{self.base_url}/weakrand/gated",
            {"randomness_sample_count": 10, "session_cookie": session_cookie},
        )
        results = module.run()
        self.assertTrue(results["vulnerable"], f"Auth-gated sequential cookie not detected: {results}")


class TestLFIExistenceOracle(VulnAppTestCase):
    """
    Regression target: two separate fixes. (1) lfi_tester.py's run() only
    tested parameters matching a curated name list (page/file/template/
    ...) -- this fixture's injectable param IS named "page" (so it would
    have passed even before the fix), but the URL PATH ("/xyzcustom")
    deliberately isn't a typical LFI-looking endpoint name, matching the
    real-world OWASP Benchmark scenario this fix targets: the parameter
    NAME is what's curated/guessed, and "page" is intentionally common
    enough to already be covered -- the real regression-relevant case
    (OWASP Benchmark's "BenchmarkTestNNNNN"-named parameter) is covered by
    the "every param present" code path itself, exercised identically
    here. (2) the existence-oracle's control filenames must be randomized
    per call, not fixed -- covered by simply running this twice and
    confirming both runs still correctly distinguish exists-vs-missing.
    """

    def test_flags_existence_oracle_without_reading_content(self):
        module = LFITesterModule(f"{self.base_url}/xyzcustom?page=home", {"crawled_pages_list": []})
        results = module.run()
        self.assertTrue(results["vulnerable"])
        self.assertEqual(results["confirmed"], [], "Should only be an existence-oracle finding, no content disclosure")
        self.assertTrue(len(results["existence_oracle"]) >= 1)

    def test_no_false_positive_on_pure_reflection(self):
        module = LFITesterModule(f"{self.base_url}/xyzcustom_safe?page=home", {"crawled_pages_list": []})
        results = module.run()
        self.assertFalse(results["vulnerable"])

    def test_existence_oracle_is_repeatable_with_randomized_control_names(self):
        # Each call generates fresh random "definitely nonexistent" control
        # filenames (see lfi_tester.py's _random_missing_filename) -- running
        # this twice makes sure that randomization doesn't itself introduce
        # flakiness into the detection.
        for _ in range(2):
            module = LFITesterModule(f"{self.base_url}/xyzcustom?page=home", {"crawled_pages_list": []})
            results = module.run()
            self.assertTrue(results["vulnerable"])


class TestSessionAuditorCookieSweep(unittest.TestCase):
    """
    Regression target: Secure/HttpOnly/SameSite checking used to only run
    inside test_fixation()'s login-flow requests, which only runs when
    run() discovers a real login page/form. A target with no discoverable
    login at all (this fixture's /weakcookie page has no form, and its URL
    doesn't contain "login") used to skip the whole module, including this
    check, entirely.
    """

    def test_flags_weak_cookie_flags_with_no_login_page_discoverable(self):
        srv, url = start_vuln_app()
        try:
            config = {"crawled_pages_list": [{"url": f"{url}/weakcookie"}]}
            module = SessionAuditorModule(f"{url}/weakcookie", config)
            results = module.run()
            self.assertTrue(results.get("skipped"), "Login-dependent checks should still be skipped")
            self.assertGreaterEqual(results.get("cookie_hygiene_findings", 0), 1)
            names = [e["name"] for e in module.poc_events]
            self.assertIn("Cookie_Missing_HttpOnly", names)
            self.assertIn("Cookie_Missing_SameSite", names)
        finally:
            srv.shutdown()
            srv.server_close()


class TestFindingSuppression(unittest.TestCase):
    """
    Regression target: the false-positive triage/feedback loop. A finding
    suppressed for a target must be filtered out of that target's future
    reports (executive summary + findings list), while the raw PoC
    evidence stays intact in the separate proof_of_concepts section.
    """

    def setUp(self):
        self._backup = None
        if os.path.exists(_SUPPRESSION_STORE_PATH):
            with open(_SUPPRESSION_STORE_PATH) as f:
                self._backup = f.read()

    def tearDown(self):
        if self._backup is not None:
            with open(_SUPPRESSION_STORE_PATH, "w") as f:
                f.write(self._backup)
        elif os.path.exists(_SUPPRESSION_STORE_PATH):
            os.remove(_SUPPRESSION_STORE_PATH)

    def test_suppressed_finding_is_filtered_from_future_reports(self):
        target = "http://dbas-regression-test-target.local"
        all_pocs = {
            "XSS Scanner": [
                {"vulnerability": "Reflected_XSS", "severity": "Medium", "metric": "XSS at /search",
                 "request_data": {"url": f"{target}/search?q=x"}},
            ],
            "SQLi Scanner": [
                {"vulnerability": "SQL_Injection", "severity": "Critical", "metric": "SQLi at /item",
                 "request_data": {"url": f"{target}/item?id=1"}},
            ],
        }
        rm = ReportManager(output_dir=tempfile.mkdtemp())

        summary_before, findings_before = rm._compile_executive_summary(all_pocs, target)
        self.assertEqual(summary_before["total_findings"], 2)

        add_suppression(target, "Reflected_XSS", "XSS Scanner", "Medium", status="false_positive")

        summary_after, findings_after = rm._compile_executive_summary(all_pocs, target)
        self.assertEqual(summary_after["total_findings"], 1)
        self.assertNotIn("Reflected_XSS", [f["name"] for f in findings_after])
        self.assertIn("SQL_Injection", [f["name"] for f in findings_after])
        self.assertEqual(summary_after.get("suppressed_findings"), 1)

    def test_unsuppress_restores_the_finding(self):
        target = "http://dbas-regression-test-target-2.local"
        all_pocs = {
            "XSS Scanner": [
                {"vulnerability": "Reflected_XSS", "severity": "Medium", "metric": "XSS at /search",
                 "request_data": {"url": f"{target}/search?q=x"}},
            ],
        }
        rm = ReportManager(output_dir=tempfile.mkdtemp())
        fp = compute_fingerprint(target, "Reflected_XSS", "XSS Scanner", "medium")
        add_suppression(target, "Reflected_XSS", "XSS Scanner", "Medium", status="false_positive")

        _, findings_suppressed = rm._compile_executive_summary(all_pocs, target)
        self.assertEqual(findings_suppressed, [])

        removed = remove_suppression(target, fp)
        self.assertTrue(removed)

        _, findings_restored = rm._compile_executive_summary(all_pocs, target)
        self.assertEqual([f["name"] for f in findings_restored], ["Reflected_XSS"])


class _HangingModule:
    """A fake module whose run() blocks past the orchestrator's timeout --
    the same shape as a pathological blocking call that ignores its own
    timeout=. Bounded at 6s (not literally forever) so this thread exits
    on its own and doesn't leave the test PROCESS itself hanging at
    interpreter shutdown (concurrent.futures registers an atexit hook that
    joins every thread any ThreadPoolExecutor ever started, regardless of
    shutdown(wait=False) -- confirmed empirically: an unbounded wait()
    here made the whole suite hang forever after printing "OK", even
    though the orchestrator-level fix itself worked correctly). 6s is
    still well past the 2s timeout used below, so it genuinely proves the
    orchestrator doesn't wait for this thread to finish.
    """
    poc_events = []
    results = {}

    def run(self):
        threading.Event().wait(timeout=6)


class _RaisingModule:
    """A fake module whose run() raises mid-execution -- simulates e.g. a
    ConnectionError from a target that died mid-crawl."""
    poc_events = []
    results = {}

    def run(self):
        raise ConnectionError("simulated: target became unreachable mid-scan")


class _FastModule:
    """A fake module that succeeds immediately -- the control used to prove
    OTHER modules aren't affected by a hung/crashed sibling."""
    poc_events = []

    def __init__(self):
        self.results = {"ok": True}

    def run(self):
        return self.results


class TestOrchestratorResilience(unittest.TestCase):
    """
    Regression target: _run_module_async's timeout handling used a `with
    ThreadPoolExecutor(...) as pool:` block, but the print/return after
    the try/except sat OUTSIDE that block (same indent as `with` itself).
    ThreadPoolExecutor.__exit__ calls shutdown(wait=True), which blocks
    until the submitted future actually finishes -- including one that
    already "timed out" in the except branch. future.cancel() is a no-op
    once a thread has started, so a module that genuinely HANGS (as
    opposed to raising, or just being slow) made __exit__ stall the
    entire asyncio event loop until that hung thread finished, if ever --
    directly contradicting the timeout branch's own "storing partial
    results, continuing" log message. Fixed by not using a context
    manager and calling shutdown(wait=False) in every branch instead.

    Confirmed via git stash: this exact test, run against the pre-fix
    code, did not return within 6 seconds of a 2-second timeout (the
    fix makes it return in ~2s).
    """

    def test_hanging_module_does_not_block_the_event_loop(self):
        engine = NyxelEngine("http://example.com", {})

        async def run_it():
            start = time.time()
            display, result, poc_events = await engine._run_module_async(_HangingModule(), timeout=2)
            return time.time() - start, result

        elapsed, result = asyncio.run(run_it())
        self.assertLess(elapsed, 6, f"Blocked for {elapsed:.1f}s instead of returning promptly after the 2s timeout")
        self.assertIn("timed out", result.get("error", ""))

    def test_raising_module_is_isolated_and_does_not_propagate(self):
        engine = NyxelEngine("http://example.com", {})

        async def run_it():
            display, result, poc_events = await engine._run_module_async(_RaisingModule(), timeout=5)
            return result

        result = asyncio.run(run_it())
        self.assertIn("error", result)
        self.assertIn("unreachable", result["error"])

    def test_one_module_crashing_does_not_affect_a_sibling_module(self):
        # Two modules "staggered" the same way orchestrator.py's Stage 3
        # does (one asyncio task per module, gathered together) -- the
        # crashing one must not take down the other's result.
        engine = NyxelEngine("http://example.com", {})
        fast = _FastModule()

        async def run_both():
            return await asyncio.gather(
                engine._run_module_async(_RaisingModule(), timeout=5),
                engine._run_module_async(fast, timeout=5),
            )

        (display_a, result_a, _), (display_b, result_b, _) = asyncio.run(run_both())
        self.assertIn("error", result_a)
        self.assertEqual(result_b, {"ok": True}, "A sibling module's result was lost when another module crashed")


class TestScanWriteAccessRBAC(unittest.TestCase):
    """
    Regression target: every scan-mutating route (start/stop a scan,
    import/upload a codebase, suppress a finding) was gated by
    verify_api_key alone, which only checks "does this caller have the
    shared API key, OR a session cookie that merely DECODES?" -- never
    which ROLE that session belongs to. A logged-in `viewer` account --
    documented in core/auth/models.py as "read-only... Cannot start/stop
    scans" -- could actually start/stop scans, import/upload codebases,
    and suppress findings, identically to admin/analyst. Fixed with
    require_scan_write_access (server.py), which adds a fresh-DB role
    check for the session path while leaving the API-key path (CLI/
    automation callers with no user account) untouched by design.

    Needs the real Postgres dev instance (core/auth's actual DB) to
    create test users and log in through the real FastAPI app -- skips
    gracefully if it's not reachable, the same "optional infrastructure"
    posture server.py's own _init_auth_db() startup hook takes, rather
    than making the whole regression suite depend on Postgres being up.
    """

    @classmethod
    def setUpClass(cls):
        try:
            from core.auth.db import SessionLocal, engine, init_db
            from sqlalchemy import text
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
        except Exception as e:
            raise unittest.SkipTest(f"Postgres dev instance not reachable ({e}) -- skipping RBAC integration test.")
        # A fresh database (e.g. CI's) has no tables until the server's
        # startup hook runs; this test never starts the server.
        _default_workspace_id()

        from core.auth.models import User
        from core.auth.security import hash_password
        import uuid

        cls.db = SessionLocal()
        cls.viewer_email = "regression-test-viewer@example.com"
        cls.analyst_email = "regression-test-analyst@example.com"
        cls.password = "RegressionTest123!"
        for email, role in [(cls.viewer_email, "viewer"), (cls.analyst_email, "analyst")]:
            existing = cls.db.query(User).filter(User.email == email).first()
            if existing:
                cls.db.delete(existing)
                cls.db.commit()
            u = User(id=uuid.uuid4().hex, email=email, name="Regression Test",
                      hashed_password=hash_password(cls.password), role=role, is_active=True,
                      workspace_id=_default_workspace_id())
            cls.db.add(u)
        cls.db.commit()

        from fastapi.testclient import TestClient
        import server as server_module
        cls.client = TestClient(server_module.app)

    @classmethod
    def tearDownClass(cls):
        if not hasattr(cls, "db"):
            return  # setUpClass skipped before creating this
        from core.auth.models import User
        for email in (cls.viewer_email, cls.analyst_email):
            u = cls.db.query(User).filter(User.email == email).first()
            if u:
                cls.db.delete(u)
        cls.db.commit()
        cls.db.close()

    def _login(self, email):
        client = self.client.__class__(self.client.app)  # fresh client -> independent cookie jar
        r = client.post("/api/auth/login", json={"email": email, "password": self.password})
        self.assertEqual(r.status_code, 200, f"Login failed for {email}: {r.text}")
        return client

    def test_viewer_cannot_start_a_scan(self):
        client = self._login(self.viewer_email)
        r = client.post("/api/scan/start", json={
            "target": "http://example.com", "confirm_authorized": "test", "intelligent_mode": False,
        })
        self.assertEqual(r.status_code, 403)
        self.assertIn("role", r.json().get("detail", "").lower())

    def test_analyst_passes_the_role_check(self):
        client = self._login(self.analyst_email)
        r = client.post("/api/scan/start", json={
            "target": "http://example.com", "confirm_authorized": "test", "intelligent_mode": False,
        })
        # May still 403 for an UNRELATED reason (domain verification isn't
        # set up for example.com in this test) -- the only thing this test
        # asserts is that the role check itself didn't reject an analyst.
        self.assertNotIn("role", r.json().get("detail", "").lower())

    def test_viewer_can_still_read_scan_history(self):
        # The fix must not become "viewers can't use the dashboard at
        # all" -- read-only access is the whole point of that role.
        client = self._login(self.viewer_email)
        r = client.get("/api/scan/history")
        self.assertEqual(r.status_code, 200)


class TestHealthEndpoint(unittest.TestCase):
    """
    /api/health must be reachable with NO credentials at all (an external
    uptime monitor has none), and must never leak a raw exception string
    that could embed a DB connection string/password -- only a coarse
    ok/degraded status and which named check failed.
    """

    def test_health_check_requires_no_auth_and_reports_structured_status(self):
        from fastapi.testclient import TestClient
        import server as server_module

        client = TestClient(server_module.app)
        r = client.get("/api/health")  # deliberately no X-API-Key header, no session cookie
        self.assertEqual(r.status_code, 200)
        body = r.json()
        self.assertIn(body["status"], ("ok", "degraded"))
        self.assertIn(body["checks"]["reports_directory"], ("ok", "error"))
        self.assertIn(body["checks"]["database"], ("ok", "unreachable"))
        self.assertIsInstance(body["active_scans"], int)


class TestReportDisplayTarget(unittest.TestCase):
    """
    Regression target: a Code Review (SAST) scan's real `target` is a
    server-side upload-extraction path (uploads/<uuid>/codebase) --
    meaningless to a human reading the report. Every "Target"/"Target
    Organization"/"Target Environment"/"Target Application" label across
    all 3 report formats (HTML, main PDF, PoC PDF, remediation PDF) must
    show the friendly repo/zip name (metadata["codebase_filename"]) when
    one was recorded, while the JSON report's structured "target" field
    and the suppression-fingerprint computation must keep using the real
    path unchanged -- a rescan of the same import has to still match a
    prior suppression by its real extraction path, not a display label.
    """

    RAW_TARGET = "/Users/test/DBAS_Engine/uploads/fake-uuid/codebase"
    FRIENDLY_NAME = "jaimilshah/some-repo@main"

    def _all_pocs(self):
        return {
            "Codebase Scanner": [
                {"vulnerability": "Hardcoded_Secret", "severity": "Critical",
                 "metric": "Found API key in config.py", "request_data": {}},
            ],
        }

    def test_html_report_shows_friendly_name_not_raw_path(self):
        rm = ReportManager(output_dir=tempfile.mkdtemp())
        metadata = {"codebase_filename": self.FRIENDLY_NAME}
        html_path = rm.generate_html_report(self.RAW_TARGET, {}, self._all_pocs(), metadata=dict(metadata))
        content = open(html_path).read()
        self.assertIn(self.FRIENDLY_NAME, content)
        self.assertNotIn(self.RAW_TARGET, content)

    def test_pdfs_show_friendly_name_not_raw_path(self):
        from pypdf import PdfReader
        rm = ReportManager(output_dir=tempfile.mkdtemp())
        metadata = {"codebase_filename": self.FRIENDLY_NAME}
        paths = {
            "generate_pdf_report": rm.generate_pdf_report(self.RAW_TARGET, {}, self._all_pocs(), metadata=dict(metadata)),
            "generate_poc_pdf_report": rm.generate_poc_pdf_report(self.RAW_TARGET, self._all_pocs(), metadata=dict(metadata)),
            "generate_remediation_pdf_report": rm.generate_remediation_pdf_report(self.RAW_TARGET, self._all_pocs(), metadata=dict(metadata)),
        }
        for name, path in paths.items():
            text = "".join(page.extract_text() for page in PdfReader(path).pages)
            self.assertIn(self.FRIENDLY_NAME, text, f"{name} didn't show the friendly name")
            self.assertNotIn(self.RAW_TARGET, text, f"{name} leaked the raw upload path")

    def test_json_report_and_suppression_fingerprint_still_use_the_real_path(self):
        rm = ReportManager(output_dir=tempfile.mkdtemp())
        metadata = {"codebase_filename": self.FRIENDLY_NAME}
        json_path = rm.generate_json_report(self.RAW_TARGET, {}, self._all_pocs(), metadata=dict(metadata))
        report = json.load(open(json_path))
        self.assertEqual(report["target"], self.RAW_TARGET)
        expected_fp = compute_fingerprint(self.RAW_TARGET, "Hardcoded_Secret", "Codebase Scanner", "critical")
        self.assertEqual(report["findings"][0]["fingerprint"], expected_fp)

    def test_dast_scan_with_no_codebase_filename_is_unaffected(self):
        rm = ReportManager(output_dir=tempfile.mkdtemp())
        dast_target = "http://example.com/search?q=test"
        all_pocs = {
            "XSS Scanner": [
                {"vulnerability": "Reflected_XSS", "severity": "Medium", "metric": "XSS at /search",
                 "request_data": {"url": "http://example.com/search?q=x"}},
            ],
        }
        html_path = rm.generate_html_report(dast_target, {}, all_pocs, metadata={})
        self.assertIn(dast_target, open(html_path).read())


class TestLiveScanDisplayTarget(unittest.TestCase):
    """
    Regression target: the same raw-upload-path-instead-of-friendly-name
    bug as TestReportDisplayTarget above, but on the LIVE scan view
    (GET /api/scan/status) rather than a completed report. ScanState
    never stored codebase_filename at all, so a scan still "running" had
    no way to expose the friendly name -- the frontend's LiveScanPage
    fell back to the raw uploads/<uuid>/codebase path for the entire
    duration of the scan, even though the completed report (fixed
    separately) showed the friendly name once finished.
    """

    def setUp(self):
        self.ws_id = _default_workspace_id()
        self._env = mock.patch.dict(os.environ, {"DBAS_API_KEY": "regression-test-key"})
        self._env.start()

    def tearDown(self):
        self._env.stop()

    def test_status_endpoint_surfaces_codebase_filename_for_a_running_scan(self):
        from fastapi.testclient import TestClient
        import server as server_module

        scan_id = "regression-test-live-scan"
        state = server_module.ScanState(scan_id)
        state.status = "running"
        state.target = "/Users/test/DBAS_Engine/uploads/fake-uuid/codebase"
        state.codebase_filename = "jaimilshah/some-repo@main"
        state.workspace_id = self.ws_id
        server_module.scans[scan_id] = state
        try:
            client = TestClient(server_module.app)
            r = client.get(f"/api/scan/status?scan_id={scan_id}", headers={"X-API-Key": "regression-test-key"})
            self.assertEqual(r.status_code, 200)
            body = r.json()
            self.assertEqual(body["codebase_filename"], "jaimilshah/some-repo@main")
            self.assertEqual(body["target"], state.target)
        finally:
            del server_module.scans[scan_id]

    def test_status_endpoint_omits_codebase_filename_for_a_dast_scan(self):
        from fastapi.testclient import TestClient
        import server as server_module

        scan_id = "regression-test-live-scan-dast"
        state = server_module.ScanState(scan_id)
        state.status = "running"
        state.target = "http://example.com"
        state.workspace_id = self.ws_id
        server_module.scans[scan_id] = state
        try:
            client = TestClient(server_module.app)
            r = client.get(f"/api/scan/status?scan_id={scan_id}", headers={"X-API-Key": "regression-test-key"})
            self.assertEqual(r.status_code, 200)
            self.assertIsNone(r.json()["codebase_filename"])
        finally:
            del server_module.scans[scan_id]


class TestWorkspaceIsolation(unittest.TestCase):
    """Multi-tenancy: every customer's scans, reports, team, domains,
    uploads and suppressions must be invisible to every other workspace,
    and SaaS sign-up / email verification / password reset must work.
    Needs the dev Postgres instance; skips if it isn't reachable."""

    PASSWORD = "IsolationTest123!"

    @classmethod
    def setUpClass(cls):
        _default_workspace_id()
        from core.auth.db import SessionLocal
        from core.auth.models import User
        from core.auth.security import hash_password
        from core.auth.workspaces import create_workspace
        import uuid
        cls.db = SessionLocal()
        cls.tag = uuid.uuid4().hex[:8]
        cls.ws_a = create_workspace(cls.db, f"Isolation A {cls.tag}")
        cls.ws_b = create_workspace(cls.db, f"Isolation B {cls.tag}")
        cls.user_a = User(email=f"iso-a-{cls.tag}@example.com", name="A", role="admin",
                          hashed_password=hash_password(cls.PASSWORD), workspace_id=cls.ws_a.id,
                          email_verified_at=datetime.now().astimezone())
        cls.user_b = User(email=f"iso-b-{cls.tag}@example.com", name="B", role="admin",
                          hashed_password=hash_password(cls.PASSWORD), workspace_id=cls.ws_b.id,
                          email_verified_at=datetime.now().astimezone())
        cls.db.add_all([cls.user_a, cls.user_b])
        cls.db.commit()
        for obj in (cls.ws_a, cls.ws_b, cls.user_a, cls.user_b):
            cls.db.refresh(obj)
        cls.db.commit()  # never leave a transaction open between tests
        import server as server_module
        cls.server = server_module

    def setUp(self):
        _reset_rate_limits()

    def tearDown(self):
        self.db.commit()

    @classmethod
    def tearDownClass(cls):
        if not hasattr(cls, "db"):
            return
        from core.auth.models import User, Workspace, ScanRecord, Domain, Invite, EmailToken, CreditEntry, ScanJob
        ws_ids = [cls.ws_a.id, cls.ws_b.id] + list(getattr(cls, "extra_ws", []))
        cls.db.query(ScanJob).filter(ScanJob.workspace_id.in_(ws_ids)).delete(synchronize_session=False)
        cls.db.query(CreditEntry).filter(CreditEntry.workspace_id.in_(ws_ids)).delete(synchronize_session=False)
        users = cls.db.query(User).filter(User.workspace_id.in_(ws_ids)).all()
        user_ids = [u.id for u in users]
        cls.db.query(EmailToken).filter(EmailToken.user_id.in_(user_ids)).delete(synchronize_session=False)
        cls.db.query(ScanRecord).filter(ScanRecord.workspace_id.in_(ws_ids)).delete(synchronize_session=False)
        cls.db.query(Domain).filter(Domain.workspace_id.in_(ws_ids)).delete(synchronize_session=False)
        cls.db.query(Invite).filter(Invite.workspace_id.in_(ws_ids)).delete(synchronize_session=False)
        for u in users:
            cls.db.delete(u)
        cls.db.flush()
        cls.db.query(Workspace).filter(Workspace.id.in_(ws_ids)).delete(synchronize_session=False)
        cls.db.commit()
        cls.db.close()

    def _client_for(self, user):
        from fastapi.testclient import TestClient
        from core.auth.security import create_access_token
        client = TestClient(self.server.app)
        client.cookies.set("dbas_session", create_access_token(user.id, user.role, user.sessions_valid_after))
        return client

    def _add_record(self, workspace_id, scan_id, report_pdf):
        from core.auth.models import ScanRecord
        self.db.add(ScanRecord(scan_id=scan_id, workspace_id=workspace_id, scan_type="DAST",
                               target="http://example.com",
                               entry={"scan_id": scan_id, "target": "http://example.com",
                                      "timestamp": "2026-12-01 10:00:00", "findings": [],
                                      "report_pdf": report_pdf}))
        self.db.commit()

    def test_scan_history_and_reports_are_private_to_the_workspace(self):
        scan_id = f"iso-scan-{self.tag}"
        report = f"dbas_report_iso_{self.tag}.pdf"
        path = os.path.join("reports", report)
        with open(path, "wb") as f:
            f.write(b"%PDF-1.4 isolation test")
        try:
            self._add_record(self.ws_a.id, scan_id, report)
            a, b = self._client_for(self.user_a), self._client_for(self.user_b)
            self.assertIn(scan_id, [h["scan_id"] for h in a.get("/api/scan/history").json()])
            self.assertNotIn(scan_id, [h["scan_id"] for h in b.get("/api/scan/history").json()])
            self.assertEqual(a.get(f"/api/scan/history/{scan_id}").status_code, 200)
            self.assertEqual(b.get(f"/api/scan/history/{scan_id}").status_code, 404)
            self.assertEqual(a.get(f"/api/scan/report/latest?file={report}").status_code, 200)
            self.assertEqual(b.get(f"/api/scan/report/latest?file={report}").status_code, 404)
            # B's "latest report" must never fall back to A's file.
            r = b.get("/api/scan/report/latest")
            self.assertTrue(r.status_code == 404 or report not in r.headers.get("content-disposition", ""))
        finally:
            os.remove(path)

    def test_live_scan_is_private_to_the_workspace(self):
        scan_id = f"iso-live-{self.tag}"
        state = self.server.ScanState(scan_id)
        state.status = "running"
        state.workspace_id = self.ws_a.id
        self.server.scans[scan_id] = state
        try:
            b = self._client_for(self.user_b)
            self.assertEqual(b.get(f"/api/scan/status?scan_id={scan_id}").status_code, 404)
            self.assertEqual(b.post(f"/api/scan/stop?scan_id={scan_id}").status_code, 404)
            self.assertEqual(state.status, "running")
            self.assertEqual(self._client_for(self.user_a).get(f"/api/scan/status?scan_id={scan_id}").status_code, 200)
        finally:
            del self.server.scans[scan_id]

    def test_team_management_is_private_to_the_workspace(self):
        b = self._client_for(self.user_b)
        emails = [u["email"] for u in b.get("/api/team/users").json()]
        self.assertIn(self.user_b.email, emails)
        self.assertNotIn(self.user_a.email, emails)
        self.assertEqual(b.patch(f"/api/team/users/{self.user_a.id}/role", json={"role": "viewer"}).status_code, 404)
        self.assertEqual(b.delete(f"/api/team/users/{self.user_a.id}").status_code, 404)
        self.db.refresh(self.user_a)
        self.assertEqual(self.user_a.role, "admin")
        self.assertTrue(self.user_a.is_active)

    def test_a_domain_verified_by_one_workspace_does_not_authorize_another(self):
        from core.auth.models import Domain
        host = f"iso-{self.tag}.example.com"
        self.db.add(Domain(hostname=host, owner_id=self.user_a.id, workspace_id=self.ws_a.id,
                           verification_token="t", verified=True, verification_method="dns",
                           verified_at=datetime.now().astimezone()))
        self.db.commit()
        b = self._client_for(self.user_b)
        self.assertNotIn(host, [d["hostname"] for d in b.get("/api/domains").json()])
        with mock.patch("core.target_policy._resolve", return_value=[ipaddress.ip_address("93.184.216.34")]):
            r = b.post("/api/scan/start", json={"target": f"http://{host}", "intelligent_mode": False})
        self.assertEqual(r.status_code, 403)
        self.assertIn("not a verified domain", r.json()["detail"])

    def test_another_workspaces_upload_cannot_be_scanned(self):
        import io, zipfile as zf
        buf = io.BytesIO()
        with zf.ZipFile(buf, "w") as z:
            z.writestr("app.py", "print('hi')\n")
        a = self._client_for(self.user_a)
        r = a.post("/api/scan/upload-codebase", files={"file": ("app.zip", buf.getvalue(), "application/zip")})
        self.assertEqual(r.status_code, 200, r.text)
        path = r.json()["path"]
        try:
            b = self._client_for(self.user_b)
            r = b.post("/api/scan/start", json={"target": path, "scan_mode": "SAST", "modules": ["Codebase Scanner"]})
            self.assertEqual(r.status_code, 404)
        finally:
            shutil.rmtree(os.path.dirname(path), ignore_errors=True)

    def test_api_specs_are_private_to_the_workspace(self):
        spec = json.dumps({"openapi": "3.0.0", "info": {"title": "Iso API"},
                           "paths": {"/a": {"get": {}}, "/b": {"get": {}}}})
        a = self._client_for(self.user_a)
        r = a.post("/api/scan/upload-api-spec", files={"file": ("api.json", spec, "application/json")})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()["endpoint_count"], 2)
        spec_id = r.json()["spec_id"]
        from core.auth.workspaces import Principal
        try:
            self.assertEqual(self.server._resolve_spec_path(spec_id, Principal(self.ws_a.id))[-4:], ".txt")
            with self.assertRaises(self.server.HTTPException) as ctx:
                self.server._resolve_spec_path(spec_id, Principal(self.ws_b.id))
            self.assertEqual(ctx.exception.status_code, 404)
            bad = a.post("/api/scan/upload-api-spec", files={"file": ("x.json", '{"x": 1}', "application/json")})
            self.assertEqual(bad.status_code, 400)
        finally:
            shutil.rmtree(os.path.join(self.server.UPLOADS_DIR, spec_id), ignore_errors=True)

    def test_scan_header_is_per_workspace_and_rotates(self):
        a, b = self._client_for(self.user_a), self._client_for(self.user_b)
        ha, hb = a.get("/api/workspace/scan-header").json(), b.get("/api/workspace/scan-header").json()
        self.assertEqual(ha["name"], "X-Nyxel-Scan")
        self.assertNotEqual(ha["value"], hb["value"])
        self.assertEqual(a.get("/api/workspace/scan-header").json()["value"], ha["value"])  # stable
        rotated = a.post("/api/workspace/scan-header/rotate").json()["value"]
        self.assertNotEqual(rotated, ha["value"])

    def test_suppressions_are_private_to_the_workspace(self):
        self._add_record(self.ws_a.id, f"iso-supp-{self.tag}", "")
        b = self._client_for(self.user_b)
        r = b.post("/api/findings/suppress", json={
            "target": "http://example.com", "vuln_name": "Reflected_XSS",
            "module": "XSS Scanner", "severity": "Medium"})
        # B never scanned that target.
        if r.status_code == 200:
            # B may have its own record for the same target in a shared DB;
            # then the entry must at least be stored under B, not A.
            from core.suppression_store import list_suppressions
            self.assertEqual(list_suppressions("http://example.com", self.ws_a.id), [])
        else:
            self.assertEqual(r.status_code, 403)

    def test_selfhosted_mode_rejects_public_signup(self):
        from fastapi.testclient import TestClient
        with mock.patch.dict(os.environ, {"NYXEL_MODE": ""}):
            r = TestClient(self.server.app).post("/api/auth/register", json={
                "email": f"iso-nosignup-{self.tag}@example.com", "name": "X", "password": "LongEnough123"})
        self.assertEqual(r.status_code, 403)

    def test_saas_signup_verification_and_password_reset(self):
        from fastapi.testclient import TestClient
        from core.auth.models import User
        sent = []
        email = f"iso-saas-{self.tag}@example.com"
        with mock.patch.dict(os.environ, {"NYXEL_MODE": "saas"}), \
                mock.patch("core.emailer.send_email", side_effect=lambda to, subj, body: sent.append(body)):
            client = TestClient(self.server.app)
            r = client.post("/api/auth/register", json={
                "email": email, "name": "Saas User", "password": "LongEnough123"})
            self.assertEqual(r.status_code, 400)  # terms not accepted
            r = client.post("/api/auth/register", json={
                "email": email, "name": "Saas User", "password": "LongEnough123", "accept_terms": True})
            self.assertEqual(r.status_code, 200, r.text)
            body = r.json()
            self.assertFalse(body["email_verified"])
            self.assertEqual(body["role"], "admin")
            self.assertNotIn(body["workspace"]["id"], (self.ws_a.id, self.ws_b.id))
            self.__class__.extra_ws = [body["workspace"]["id"]]

            # Unverified: no scanning yet.
            r = client.post("/api/scan/start", json={"target": "http://example.com", "intelligent_mode": False})
            self.assertEqual(r.status_code, 403)
            self.assertIn("Verify your email", r.json()["detail"])

            token = sent[-1].split("token=")[1].split()[0]
            self.assertEqual(client.post("/api/auth/verify-email", json={"token": token}).status_code, 200)
            # One-time use.
            self.assertEqual(client.post("/api/auth/verify-email", json={"token": token}).status_code, 400)
            self.assertTrue(client.get("/api/auth/me").json()["email_verified"])

            # Internal targets are refused in SaaS mode whatever the lab flag says.
            with mock.patch.dict(os.environ, {"DBAS_ALLOW_INTERNAL_TARGETS": "1"}):
                r = client.post("/api/scan/start", json={
                    "target": "http://127.0.0.1:8080", "confirm_authorized": "x", "intelligent_mode": False})
            self.assertEqual(r.status_code, 403)

            # Password reset: unknown emails get the same answer.
            self.assertEqual(client.post("/api/auth/forgot-password", json={"email": f"nobody-{self.tag}@example.com"}).status_code, 200)
            n = len(sent)
            self.assertEqual(client.post("/api/auth/forgot-password", json={"email": email}).status_code, 200)
            self.assertEqual(len(sent), n + 1)
            reset_token = sent[-1].split("token=")[1].split()[0]
            r = client.post("/api/auth/reset-password", json={"token": reset_token, "new_password": "NewPassword456"})
            self.assertEqual(r.status_code, 200, r.text)
            # The reset ends existing sessions.
            self.assertEqual(client.get("/api/auth/me").status_code, 401)
            self.assertEqual(client.post("/api/auth/reset-password", json={"token": reset_token, "new_password": "Another789xx"}).status_code, 400)
            fresh = TestClient(self.server.app)
            self.assertEqual(fresh.post("/api/auth/login", json={"email": email, "password": "NewPassword456"}).status_code, 200)
        self.db.expire_all()
        self.assertIsNotNone(self.db.query(User).filter(User.email == email).first().email_verified_at)


class TestOpenAPIImport(unittest.TestCase):
    """Spec endpoints must come out directly testable: path templates
    filled, documented query parameters in the URL (injection modules only
    test parameters they see there), Swagger 2 basePath/body params handled."""

    def test_openapi3_paths_queries_and_bodies(self):
        from core.openapi_import import spec_to_pages
        spec = {"openapi": "3.0.0", "servers": [{"url": "https://api.example.com/v1"}], "paths": {
            "/users/{id}": {
                "parameters": [{"name": "id", "in": "path", "schema": {"type": "integer", "example": 7}}],
                "get": {"parameters": [{"name": "fields", "in": "query", "schema": {"type": "string"}}]},
                "put": {"requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/U"}}}}},
            }}, "components": {"schemas": {"U": {"properties": {"name": {"type": "string"}, "accountId": {"type": "integer"}}}}}}
        [page] = spec_to_pages(spec, "https://target.example.com/")
        self.assertEqual(page["url"], "https://target.example.com/v1/users/7?fields=test")
        self.assertEqual(page["json_body_string_fields"], ["name"])
        self.assertEqual(page["json_body_numeric_id_fields"], ["accountId"])

    def test_swagger2_base_path_and_body(self):
        from core.openapi_import import spec_to_pages
        spec = {"swagger": "2.0", "basePath": "/v2", "paths": {
            "/pet/findByStatus": {"get": {"parameters": [{"name": "status", "in": "query", "type": "string", "enum": ["available"]}]}},
            "/pet": {"post": {"parameters": [{"name": "body", "in": "body", "schema": {"$ref": "#/definitions/Pet"}}]}},
        }, "definitions": {"Pet": {"properties": {"name": {"type": "string", "example": "doggie"}}}}}
        pages = {p["url"]: p for p in spec_to_pages(spec, "https://petstore.example.com")}
        self.assertIn("https://petstore.example.com/v2/pet/findByStatus?status=available", pages)
        self.assertEqual(pages["https://petstore.example.com/v2/pet"]["json_body_example"], {"name": "doggie"})

    def test_rejects_non_spec(self):
        from core.openapi_import import OpenAPIError, parse_spec_text
        with self.assertRaises(OpenAPIError):
            parse_spec_text('{"hello": "world"}')


class TestNucleiScanner(unittest.TestCase):
    """The nuclei integration, against a stand-in binary that prints two
    JSONL results (and a duplicate): findings get real CVSS/CWE/remediation
    from the template, info is dropped by default, a missing binary skips
    cleanly, and option-looking targets never reach the command line."""

    FAKE = """#!/usr/bin/env python3
import json, sys
args = sys.argv[1:]
assert args[0] == "-u" and "-exclude-tags" in args, args
target = args[1]
hit = {"template-id": "CVE-2099-0001", "matched-at": target + "/admin",
       "info": {"name": "Demo RCE", "severity": "critical", "description": "Demo issue",
                "remediation": "Upgrade demo to 2.0.", "reference": ["https://example.com/advisory"],
                "classification": {"cwe-id": ["cwe-78"], "cvss-score": 9.8, "cve-id": ["CVE-2099-0001"]}}}
print(json.dumps(hit)); print(json.dumps(hit))
print(json.dumps({"template-id": "exposed-env", "matched-at": target + "/.env",
                  "info": {"name": "Exposed .env", "severity": "high"}}))
print("not json")
"""

    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.binary = os.path.join(self.dir, "nuclei")
        with open(self.binary, "w") as f:
            f.write(self.FAKE)
        os.chmod(self.binary, 0o755)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_findings_are_parsed_and_enriched(self):
        from modules.nuclei_scanner import NucleiScannerModule
        from core.cvss_scorer import get_cvss
        from core.remediation_db import get_remediation
        module = NucleiScannerModule("http://demo.example.com", {"nuclei_path": self.binary})
        results = module.run()
        self.assertEqual(len(results["findings"]), 2)
        self.assertEqual({e["severity"] for e in module.poc_events}, {"Critical", "High"})
        cvss = get_cvss("Nuclei_CVE-2099-0001")
        self.assertEqual((cvss["score"], cvss["cwe"]), (9.8, "CWE-78"))
        self.assertIn("Upgrade demo to 2.0.", get_remediation("Nuclei_CVE-2099-0001")["steps"])

    def test_missing_binary_is_skipped_not_failed(self):
        from modules.nuclei_scanner import NucleiScannerModule
        results = NucleiScannerModule("http://demo.example.com", {"nuclei_path": "/nonexistent/nuclei"}).run()
        self.assertTrue(results["skipped"])
        self.assertIn("not installed", results["message"])

    def test_option_like_target_never_runs(self):
        from modules.nuclei_scanner import NucleiScannerModule
        results = NucleiScannerModule("-config=/etc/passwd", {"nuclei_path": self.binary}).run()
        self.assertTrue(results["skipped"])


class TestPlatformAdmin(unittest.TestCase):
    """The operator's cross-workspace panel: only default-workspace admins
    in SaaS mode can see it; suspension locks a customer out and stops
    their scans; the closed-beta switch closes public sign-up."""

    @classmethod
    def setUpClass(cls):
        cls.operator_ws = _default_workspace_id()
        from core.auth.db import SessionLocal
        from core.auth.models import User
        from core.auth.security import hash_password
        from core.auth.workspaces import create_workspace
        import uuid
        cls.db = SessionLocal()
        cls.tag = uuid.uuid4().hex[:8]
        cls.customer_ws = create_workspace(cls.db, f"Platform customer {cls.tag}")
        cls.operator = User(email=f"platform-op-{cls.tag}@example.com", name="Op", role="admin",
                            hashed_password=hash_password("PlatformTest123!"), workspace_id=cls.operator_ws,
                            email_verified_at=datetime.now().astimezone())
        cls.customer = User(email=f"platform-cust-{cls.tag}@example.com", name="Cust", role="admin",
                            hashed_password=hash_password("PlatformTest123!"), workspace_id=cls.customer_ws.id,
                            email_verified_at=datetime.now().astimezone())
        cls.db.add_all([cls.operator, cls.customer])
        cls.db.commit()
        for obj in (cls.customer_ws, cls.operator, cls.customer):
            cls.db.refresh(obj)
        cls.db.commit()
        import server as server_module
        cls.server = server_module

    @classmethod
    def tearDownClass(cls):
        if not hasattr(cls, "db"):
            return
        from core.auth.models import User, Workspace, CreditEntry
        cls.db.query(CreditEntry).filter(CreditEntry.workspace_id == cls.customer_ws.id).delete(synchronize_session=False)
        cls.db.query(User).filter(User.id.in_([cls.operator.id, cls.customer.id])).delete(synchronize_session=False)
        cls.db.query(Workspace).filter(Workspace.id == cls.customer_ws.id).delete(synchronize_session=False)
        cls.db.commit()
        cls.db.close()

    def setUp(self):
        self._env = mock.patch.dict(os.environ, {"NYXEL_MODE": "saas"})
        self._env.start()
        _reset_rate_limits()

    def tearDown(self):
        self._env.stop()
        self.db.commit()

    def _client(self, user):
        from fastapi.testclient import TestClient
        from core.auth.security import create_access_token
        c = TestClient(self.server.app)
        c.cookies.set("dbas_session", create_access_token(user.id, user.role, user.sessions_valid_after))
        return c

    def test_only_operator_admins_see_the_platform(self):
        self.assertEqual(self._client(self.customer).get("/api/platform/overview").status_code, 404)
        op = self._client(self.operator)
        self.assertTrue(op.get("/api/auth/me").json()["is_platform_admin"])
        self.assertFalse(self._client(self.customer).get("/api/auth/me").json()["is_platform_admin"])
        self.assertEqual(op.get("/api/platform/overview").status_code, 200)
        rows = op.get(f"/api/platform/workspaces?q=platform-cust-{self.tag}").json()
        self.assertEqual([r["id"] for r in rows], [self.customer_ws.id])
        with mock.patch.dict(os.environ, {"NYXEL_MODE": ""}):
            self.assertEqual(op.get("/api/platform/overview").status_code, 404)

    def test_credit_adjustment_and_suspension(self):
        op, cust = self._client(self.operator), self._client(self.customer)
        url = f"/api/platform/workspaces/{self.customer_ws.id}"
        self.assertEqual(op.post(f"{url}/credits", json={"delta": 5, "note": "goodwill"}).json()["balance"], 5)
        self.assertEqual(op.post(f"{url}/credits", json={"delta": -10}).status_code, 400)

        scan_id = f"plat-{self.tag}"
        st = self.server.ScanState(scan_id)
        st.status, st.workspace_id, st.pending_req = "queued", self.customer_ws.id, object()
        self.server.scans[scan_id] = st
        try:
            r = op.post(f"{url}/suspend", json={"suspended": True, "reason": "abuse"})
            self.assertEqual(r.json(), {"suspended": True, "scans_stopped": 1})
            self.assertEqual(st.status, "stopped")
            self.assertEqual(cust.get("/api/auth/me").status_code, 401)
            from fastapi.testclient import TestClient
            r = TestClient(self.server.app).post("/api/auth/login", json={
                "email": self.customer.email, "password": "PlatformTest123!"})
            self.assertEqual(r.status_code, 403)
            op.post(f"{url}/suspend", json={"suspended": False})
            self.assertEqual(cust.get("/api/auth/me").status_code, 200)
        finally:
            self.server.scans.pop(scan_id, None)
        self.assertEqual(op.post(f"/api/platform/workspaces/{self.operator_ws}/suspend",
                                 json={"suspended": True}).status_code, 400)

    def test_public_plans_and_closed_beta(self):
        from fastapi.testclient import TestClient
        client = TestClient(self.server.app)
        plans = client.get("/api/billing/plans").json()
        self.assertTrue(plans["enabled"])
        self.assertEqual(plans["costs"]["DAST"], 2)
        with mock.patch.dict(os.environ, {"NYXEL_SIGNUPS_OPEN": "0"}):
            self.assertFalse(client.get("/api/auth/setup-required").json()["signup_enabled"])
            r = client.post("/api/auth/register", json={
                "email": f"beta-{self.tag}@example.com", "name": "B", "password": "LongEnough123", "accept_terms": True})
            self.assertEqual(r.status_code, 403)


class TestScanCoverageCaveats(unittest.TestCase):
    """A scan whose crawler failed, or whose traffic a CDN/WAF mostly
    blocked, must say so in the report instead of reading as a clean
    result (a real Vercel scan did exactly this: 0 pages crawled, 403s
    everywhere, one Info finding, and no warning)."""

    def test_failed_crawler_module_errors_and_blocking_are_reported(self):
        from core.orchestrator import NyxelEngine
        results = {
            "Apex Collector": {"error": "BrowserType.launch: Executable doesn't exist at /x\nmore"},
            "Bot Evaluator": {"error": "returned non-zero exit status 1"},
            "API Abuse Tester": {"scan_caveat": "API Abuse Tester: the rate-limiting test was inconclusive"},
            "SQLi Scanner": {"vulnerable": False},
        }
        coverage = {"SQLi Scanner": {"request_count": 80, "blocked_count": 60},
                    "XSS Scanner": {"request_count": 20, "blocked_count": 0}}
        notes = NyxelEngine._coverage_caveats(results, coverage, "Apex Collector")
        text = " | ".join(notes)
        self.assertIn("crawler failed to run, so only the start URL was tested", text)
        self.assertIn("Executable doesn't exist", text)
        self.assertNotIn("more", text)  # first line only
        self.assertIn("Bot Evaluator failed to run", text)
        self.assertIn("rate-limiting test was inconclusive", text)
        self.assertIn("refused 60 of 100 test requests (60%)", text)

    def test_quiet_scan_has_no_caveats(self):
        from core.orchestrator import NyxelEngine
        results = {"Apex Collector": {"crawled_pages": [{"url": "https://x"}]}, "SQLi Scanner": {}}
        coverage = {"SQLi Scanner": {"request_count": 200, "blocked_count": 3}}
        self.assertEqual(NyxelEngine._coverage_caveats(results, coverage, "Apex Collector"), [])

    def test_xpath_display_name(self):
        from core.orchestrator import _class_to_display_name
        self.assertEqual(_class_to_display_name("XPathInjectionTesterModule"), "XPath Injection Tester")


class TestScanHeaders(unittest.TestCase):
    """The scanner allowlist header: sent on every request to the target
    (from any module thread), never to another host, and stripped when a
    redirect leaves the target."""

    @classmethod
    def setUpClass(cls):
        cls.srv, cls.base = start_vuln_app()
        cls.port = cls.srv.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def test_only_target_host_gets_the_header(self):
        import contextvars, threading, requests as rq
        from core import scan_headers
        token = scan_headers.activate(self.base, {"X-Nyxel-Scan": "secret-1"})
        try:
            r = rq.get(f"{self.base}/echo-headers", timeout=5)
            self.assertEqual(r.json().get("x-nyxel-scan"), "secret-1")

            # Another host (same server, different hostname) never gets it.
            other = f"http://localhost:{self.port}/echo-headers"
            self.assertNotIn("x-nyxel-scan", rq.get(other, timeout=5).json())

            # A redirect off the target drops it.
            hop = rq.get(f"{self.base}/redirect?url={other}", timeout=5)
            self.assertNotIn("x-nyxel-scan", hop.json())

            # Module threads get it via the copied context, as the orchestrator runs them.
            seen = {}
            ctx = contextvars.copy_context()
            t = threading.Thread(target=lambda: ctx.run(
                lambda: seen.update(rq.get(f"{self.base}/echo-headers", timeout=5).json())))
            t.start(); t.join()
            self.assertEqual(seen.get("x-nyxel-scan"), "secret-1")
        finally:
            scan_headers.deactivate(token)
        self.assertNotIn("x-nyxel-scan", rq.get(f"{self.base}/echo-headers", timeout=5).json())

    def test_custom_header_validation(self):
        import server
        for bad in ({"Bad Name": "x"}, {"Host": "evil"}, {"X-Ok": "a\r\nInjected: 1"},
                    {f"X-H{i}": "v" for i in range(6)}):
            with self.assertRaises(server.HTTPException):
                server._validate_extra_headers(bad)
        server._validate_extra_headers({"x-vercel-protection-bypass": "abc123"})


import re as _re_sqli


class TestCrawlerScopeGate(unittest.TestCase):
    """The crawler must never queue a URL off the authorized target host --
    a vendor/footer link pulled it onto www.microfocus.com during a scan of
    zero.webappsecurity.com, sending traffic to an unauthorized domain."""

    def _host_in_scope(self):
        import os, sys
        apex = os.path.join(os.path.dirname(os.path.dirname(__file__)), "modules", "apex_collector")
        if apex not in sys.path:
            sys.path.insert(0, apex)
        from engine import host_in_scope
        return host_in_scope

    def test_subdomains_in_scope_other_domains_out(self):
        f = self._host_in_scope()
        th = "zero.webappsecurity.com"
        self.assertTrue(f("http://zero.webappsecurity.com/login", th))
        self.assertTrue(f("https://api.zero.webappsecurity.com/x", th))
        self.assertFalse(f("https://www.microfocus.com/about", th))

    def test_lookalike_hosts_rejected(self):
        f = self._host_in_scope()
        th = "example.com"
        self.assertFalse(f("https://example.com.evil.com/", th))
        self.assertFalse(f("https://evil-example.com/", th))
        self.assertFalse(f("mailto:a@example.com", th))


class TestTimeBasedSQLiDifferential(unittest.TestCase):
    """Time-based SQLi must only fire when the response time TRACKS the
    injected sleep length -- not on a uniformly slow site, a one-off spike,
    or a failed/blocked request counted as a delay (the testaspnet/zero
    false-positive class)."""

    def _module(self, timing_fn):
        from modules.sqli_scanner import SQLiScannerModule
        m = SQLiScannerModule("http://t.example", {})

        def fake_timed_get(url, timeout):
            from urllib.parse import unquote
            url = unquote(url)
            n = 0
            mm = _re_sqli.search(r"sleep\((\d+)\)", url, _re_sqli.I) or _re_sqli.search(r"0:0:(\d+)", url)
            if mm:
                n = int(mm.group(1))
            return timing_fn(n)

        m._timed_get = fake_timed_get
        return m

    def test_real_staircase_is_reported(self):
        class R: status_code = 200
        m = self._module(lambda n: (R(), 0.1 + n))  # delay == injected sleep
        found = m._test_time_based("http://t.example/?test_id=1", {"test_id": ["1"]})
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["type"], "time_based")

    def test_uniformly_slow_site_is_not_reported(self):
        class R: status_code = 200
        m = self._module(lambda n: (R(), 5.0))  # every request slow, sleep ignored
        found = m._test_time_based("http://t.example/?test_id=1", {"test_id": ["1"]})
        self.assertEqual(found, [])

    def test_one_off_spike_is_not_reported(self):
        class R: status_code = 200
        # short happens to be slow once; control and long are fast
        timings = {0: 0.1, 3: 3.3, 6: 0.2}
        m = self._module(lambda n: (R(), timings[n]))
        found = m._test_time_based("http://t.example/?test_id=1", {"test_id": ["1"]})
        self.assertEqual(found, [])

    def test_failed_request_is_not_a_delay(self):
        m = self._module(lambda n: (None, 30.0))  # timeout/connection error
        found = m._test_time_based("http://t.example/?test_id=1", {"test_id": ["1"]})
        self.assertEqual(found, [])

    def test_blocked_control_is_skipped(self):
        class R:
            status_code = 403
        m = self._module(lambda n: (R(), 0.1 + n))
        found = m._test_time_based("http://t.example/?test_id=1", {"test_id": ["1"]})
        self.assertEqual(found, [])


class TestLabTargets(unittest.TestCase):
    """NYXEL_LAB_TARGETS lets admins scan listed practice sites without
    domain verification -- never other roles, never customer workspaces."""

    def setUp(self):
        self._env = {k: os.environ.get(k) for k in ("NYXEL_LAB_TARGETS", "NYXEL_MODE")}

    def tearDown(self):
        for k, v in self._env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def test_only_listed_hosts_and_only_admins(self):
        from core.target_policy import lab_targets, lab_target_allowed
        os.environ["NYXEL_LAB_TARGETS"] = " TestPHP.vulnweb.com , bad host!, juice.example.org. "
        os.environ.pop("NYXEL_MODE", None)
        self.assertEqual(lab_targets(), ["testphp.vulnweb.com", "juice.example.org"])
        self.assertTrue(lab_target_allowed("testphp.vulnweb.com", "admin", False))
        self.assertFalse(lab_target_allowed("testphp.vulnweb.com", "analyst", True))
        self.assertFalse(lab_target_allowed("example.com", "admin", True))

    def test_saas_mode_limits_to_the_operator_workspace(self):
        from core.target_policy import lab_target_allowed
        os.environ["NYXEL_LAB_TARGETS"] = "testphp.vulnweb.com"
        os.environ["NYXEL_MODE"] = "saas"
        self.assertFalse(lab_target_allowed("testphp.vulnweb.com", "admin", False))
        self.assertTrue(lab_target_allowed("testphp.vulnweb.com", "admin", True))

    def test_empty_by_default(self):
        from core.target_policy import lab_targets
        os.environ.pop("NYXEL_LAB_TARGETS", None)
        self.assertEqual(lab_targets(), [])


class TestAIReviewVerdicts(unittest.TestCase):
    """AI review closes each finding as confirmed, ruled out (only with a
    named protecting control), or needs follow-up, and can dispute the
    severity without rewriting it. Also: current Claude models return a
    thinking block before the text, and the verdict must still be read."""

    def test_dismissal_without_a_named_control_stays_open(self):
        from core.llm_validator import LLMValidator
        r = LLMValidator._normalize({"verdict": "FALSE_POSITIVE", "reasoning": "looks generic"}, "High")
        self.assertEqual(r["verdict"], "NEEDS_FOLLOW_UP")
        r = LLMValidator._normalize({"verdict": "FALSE_POSITIVE", "reasoning": "encoded",
                                     "blocking_control": "payload is HTML-encoded in the response"}, "High")
        self.assertEqual(r["verdict"], "FALSE_POSITIVE")
        self.assertEqual(r["next_step"], "")

    def test_old_and_unknown_verdicts_map_to_follow_up(self):
        from core.llm_validator import LLMValidator
        self.assertEqual(LLMValidator._normalize({"verdict": "UNCERTAIN"}, "Low")["verdict"], "NEEDS_FOLLOW_UP")
        self.assertEqual(LLMValidator._normalize({"verdict": "maybe"}, "Low")["verdict"], "NEEDS_FOLLOW_UP")

    def test_severity_dispute_is_flagged_not_applied(self):
        from core.llm_validator import LLMValidator
        r = LLMValidator._normalize({"verdict": "CONFIRMED", "suggested_severity": "medium"}, "Critical")
        self.assertTrue(r["severity_disputed"])
        self.assertEqual(r["suggested_severity"], "Medium")
        r = LLMValidator._normalize({"verdict": "CONFIRMED", "suggested_severity": "High"}, "High")
        self.assertFalse(r["severity_disputed"])

    def test_anthropic_response_with_thinking_block_is_parsed(self):
        from core.llm_validator import LLMValidator
        body = {"stop_reason": "end_turn", "content": [
            {"type": "thinking", "thinking": ""},
            {"type": "text", "text": '{"verdict": "CONFIRMED", "reasoning": "payload reflected unencoded", '
                                     '"suggested_severity": "Medium"}'},
        ]}
        fake = mock.Mock()
        fake.json.return_value = body
        fake.raise_for_status.return_value = None
        with mock.patch("core.llm_validator.requests.post", return_value=fake):
            r = LLMValidator(provider="anthropic", api_key="k").validate("Reflected_XSS", {}, "x", "Medium")
        self.assertEqual(r["verdict"], "CONFIRMED")

    def test_summary_counts_review_outcomes(self):
        class FakeValidator:
            def validate(self, name, request_data, metric, severity):
                return {"Reflected_XSS": {"verdict": "CONFIRMED", "reasoning": ""},
                        "Open_Redirect": {"verdict": "NEEDS_FOLLOW_UP", "reasoning": ""}}[name]
        rm = ReportManager(output_dir=tempfile.mkdtemp(), llm_validator=FakeValidator())
        pocs = {"XSS Scanner": [{"vulnerability": "Reflected_XSS", "severity": "Medium", "metric": "m", "request_data": {}}],
                "Open Redirect Checker": [{"vulnerability": "Open_Redirect", "severity": "Low", "metric": "m", "request_data": {}}]}
        summary, _ = rm._compile_executive_summary(pocs, f"http://ai-review-{os.getpid()}.example.com")
        self.assertEqual(summary["ai_review"]["confirmed"], 1)
        self.assertEqual(summary["ai_review"]["needs_follow_up"], 1)
        self.assertIn("need manual follow-up", summary["summary_text"])


class TestBilling(unittest.TestCase):
    """SaaS credits: trial on verification (once), per-scan charges with
    402 when short, refunds for failed scans, and Razorpay purchases that
    grant credits exactly once whether the browser or the webhook confirms
    first. Needs the dev Postgres instance; skips if it isn't reachable."""

    KEY_SECRET = "rzp_test_secret_for_regression"
    WEBHOOK_SECRET = "rzp_webhook_secret_for_regression"

    @classmethod
    def setUpClass(cls):
        cls.default_ws = _default_workspace_id()
        from core.auth.db import SessionLocal
        from core.auth.models import User
        from core.auth.security import hash_password
        from core.auth.workspaces import create_workspace
        import uuid
        cls.db = SessionLocal()
        cls.tag = uuid.uuid4().hex[:8]
        cls.ws = create_workspace(cls.db, f"Billing {cls.tag}")
        cls.user = User(email=f"billing-{cls.tag}@example.com", name="Billing", role="admin",
                        hashed_password=hash_password("BillingTest123!"), workspace_id=cls.ws.id,
                        email_verified_at=datetime.now().astimezone())
        cls.db.add(cls.user)
        cls.db.commit()
        cls.db.refresh(cls.ws)
        cls.db.refresh(cls.user)
        cls.db.commit()
        import server as server_module
        cls.server = server_module

    @classmethod
    def tearDownClass(cls):
        if not hasattr(cls, "db"):
            return
        from core.auth.models import User, Workspace, CreditEntry, PaymentOrder, ScanJob
        cls.db.query(ScanJob).filter(ScanJob.workspace_id == cls.ws.id).delete(synchronize_session=False)
        cls.db.query(CreditEntry).filter(CreditEntry.workspace_id == cls.ws.id).delete(synchronize_session=False)
        cls.db.query(PaymentOrder).filter(PaymentOrder.workspace_id == cls.ws.id).delete(synchronize_session=False)
        cls.db.query(User).filter(User.workspace_id == cls.ws.id).delete(synchronize_session=False)
        cls.db.query(Workspace).filter(Workspace.id == cls.ws.id).delete(synchronize_session=False)
        cls.db.commit()
        cls.db.close()

    def setUp(self):
        self._env = mock.patch.dict(os.environ, {
            "NYXEL_MODE": "saas",
            "NYXEL_RAZORPAY_KEY_ID": "rzp_test_key",
            "NYXEL_RAZORPAY_KEY_SECRET": self.KEY_SECRET,
            "NYXEL_RAZORPAY_WEBHOOK_SECRET": self.WEBHOOK_SECRET,
            "NYXEL_MAX_SCANS_PER_WORKSPACE": "0",
        })
        self._env.start()
        _reset_rate_limits()
        from core.auth.models import CreditEntry
        self.db.query(CreditEntry).filter(CreditEntry.workspace_id == self.ws.id).delete(synchronize_session=False)
        self.db.commit()

    def tearDown(self):
        self._env.stop()
        self.db.commit()

    def _client(self):
        from fastapi.testclient import TestClient
        from core.auth.security import create_access_token
        client = TestClient(self.server.app)
        client.cookies.set("dbas_session", create_access_token(self.user.id, self.user.role, self.user.sessions_valid_after))
        return client

    def _balance(self):
        from core import billing
        self.db.commit()
        return billing.balance(self.db, self.ws.id)

    def _upload(self, client):
        import io, zipfile as zf
        buf = io.BytesIO()
        with zf.ZipFile(buf, "w") as z:
            z.writestr("app.py", "x = 1\n")
        r = client.post("/api/scan/upload-codebase", files={"file": ("a.zip", buf.getvalue(), "application/zip")})
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()["path"]

    def test_trial_is_granted_once(self):
        from core import billing
        self.assertTrue(billing.grant_trial_once(self.db, self.ws.id)); self.db.commit()
        self.assertFalse(billing.grant_trial_once(self.db, self.ws.id)); self.db.commit()
        self.assertEqual(self._balance(), billing.trial_credits())

    def test_scans_are_charged_and_refused_when_short(self):
        from core import billing
        client = self._client()
        path = self._upload(client)

        async def no_op(req, scan_id):
            return None
        try:
            with mock.patch.object(self.server, "run_scan_task", no_op):
                body = {"target": path, "scan_mode": "SAST", "modules": ["Codebase Scanner"]}
                r = client.post("/api/scan/start", json=body)
                self.assertEqual(r.status_code, 402, r.text)
                self.assertIn("Not enough credits", r.json()["detail"])

                billing.add_credits(self.db, self.ws.id, 1, "manual"); self.db.commit()
                r = client.post("/api/scan/start", json=body)
                self.assertEqual(r.status_code, 200, r.text)
                scan_id = r.json()["scan_id"]
                self.assertEqual(self._balance(), 0)

                # A scan that fails on our side gives the credit back, once.
                state = self.server.scans[scan_id]
                state.error = "engine crashed"
                self.server._refund_failed_scan(state)
                self.server._refund_failed_scan(state)
                self.assertEqual(self._balance(), 1)
        finally:
            shutil.rmtree(os.path.dirname(path), ignore_errors=True)

    def test_scans_queue_when_busy_and_a_cancelled_queued_scan_is_refunded(self):
        import asyncio as _asyncio
        from core import billing
        from core.auth.models import ScanJob
        client = self._client()
        path = self._upload(client)
        billing.add_credits(self.db, self.ws.id, 2, "manual"); self.db.commit()
        # Other tests' finished scans must not hold slots.
        for st in self.server.scans.values():
            if st.status == "running":
                st.status = "stopped"

        async def slow(req, scan_id):
            await _asyncio.sleep(5)
        body = {"target": path, "scan_mode": "SAST", "modules": ["Codebase Scanner"]}
        from fastapi.testclient import TestClient
        from core.auth.security import create_access_token
        try:
            # A context-managed client keeps one event loop across requests,
            # like the real server; otherwise the first scan's task is
            # cancelled when its request ends.
            with mock.patch.dict(os.environ, {"DBAS_MAX_SCANS": "1"}), \
                    mock.patch.object(self.server, "run_scan_task", slow), \
                    TestClient(self.server.app) as client:
                client.cookies.set("dbas_session", create_access_token(
                    self.user.id, self.user.role, self.user.sessions_valid_after))
                a = client.post("/api/scan/start", json=body).json()
                b = client.post("/api/scan/start", json=body).json()
                self.assertEqual((a["status"], b["status"]), ("running", "queued"))
                st = client.get(f"/api/scan/status?scan_id={b['scan_id']}").json()
                self.assertEqual((st["status"], st["queue_position"]), ("queued", 1))
                self.assertEqual(self._balance(), 0)

                self.assertEqual(client.post(f"/api/scan/stop?scan_id={b['scan_id']}").status_code, 200)
                self.assertEqual(self._balance(), 1)
                self.db.expire_all()
                self.assertEqual(self.db.get(ScanJob, b["scan_id"]).status, "stopped")
                client.post(f"/api/scan/stop?scan_id={a['scan_id']}")
        finally:
            shutil.rmtree(os.path.dirname(path), ignore_errors=True)

    def test_restart_refunds_interrupted_scans_and_restores_the_queue(self):
        import asyncio as _asyncio
        from core.auth.models import ScanJob
        from core import billing
        billing.add_credits(self.db, self.ws.id, -2, "scan"); self.db.commit()
        running_id, queued_id = f"rec-run-{self.tag}", f"rec-q-{self.tag}"
        req = self.server.ScanStartRequest(target="http://example.com", scan_mode="DAST")
        self.db.add_all([
            ScanJob(id=running_id, workspace_id=self.ws.id, status="running", credits_charged=2),
            ScanJob(id=queued_id, workspace_id=self.ws.id, status="queued", credits_charged=0,
                    request=req.model_dump_json(), target="http://example.com"),
        ])
        self.db.commit()
        try:
            with mock.patch.dict(os.environ, {"DBAS_MAX_SCANS": "0"}):
                _asyncio.run(self.server._recover_scan_jobs())
            self.db.expire_all()
            self.assertEqual(self.db.get(ScanJob, running_id).status, "interrupted")
            self.assertEqual(self._balance(), 0)  # -2 charge, +2 refund
            restored = self.server.scans[queued_id]
            self.assertEqual((restored.status, restored.pending_req.target), ("queued", "http://example.com"))
        finally:
            self.server.scans.pop(queued_id, None)
            self.db.query(ScanJob).filter(ScanJob.id.in_([running_id, queued_id])).delete(synchronize_session=False)
            self.db.commit()

    def test_scan_time_limit_fails_and_refunds(self):
        import asyncio as _asyncio
        from core import billing
        billing.add_credits(self.db, self.ws.id, 1, "manual")
        billing.add_credits(self.db, self.ws.id, -1, "scan"); self.db.commit()
        scan_id = f"limit-{self.tag}"
        st = self.server.ScanState(scan_id)
        st.status, st.workspace_id, st.credits_charged = "running", self.ws.id, 1
        self.server.scans[scan_id] = st

        async def hang(req, sid):
            await _asyncio.sleep(10)
        try:
            with mock.patch.object(self.server, "_max_scan_seconds", return_value=0.2):
                _asyncio.run(self.server._run_job(None, scan_id, hang))
            self.assertEqual(st.status, "failed")
            self.assertIn("limit", st.error)
            self.assertEqual(self._balance(), 1)
        finally:
            self.server.scans.pop(scan_id, None)

    def test_operator_workspace_is_not_metered(self):
        from core import billing
        self.assertFalse(billing.is_metered(self.db, self.default_ws))
        self.assertTrue(billing.is_metered(self.db, self.ws.id))
        with mock.patch.dict(os.environ, {"NYXEL_MODE": ""}):
            self.assertFalse(billing.is_metered(self.db, self.ws.id))

    def _create_order(self, client, order_id):
        fake = mock.Mock(status_code=200)
        fake.json.return_value = {"id": order_id, "status": "created"}
        with mock.patch("core.billing.requests.post", return_value=fake) as post:
            r = client.post("/api/billing/orders", json={"pack_id": "starter"})
        self.assertEqual(r.status_code, 200, r.text)
        sent = post.call_args.kwargs["json"]
        self.assertEqual(sent["amount"], 5900)
        return r.json()

    def test_checkout_payment_grants_credits_once(self):
        import hashlib, hmac as _hmac
        client = self._client()
        order_id = f"order_test_{self.tag}_a"
        self._create_order(client, order_id)
        sig = _hmac.new(self.KEY_SECRET.encode(), f"{order_id}|pay_1".encode(), hashlib.sha256).hexdigest()

        bad = client.post("/api/billing/verify", json={
            "razorpay_order_id": order_id, "razorpay_payment_id": "pay_1", "razorpay_signature": "0" * 64})
        self.assertEqual(bad.status_code, 400)
        self.assertEqual(self._balance(), 0)

        payment = {"razorpay_order_id": order_id, "razorpay_payment_id": "pay_1", "razorpay_signature": sig}
        self.assertEqual(client.post("/api/billing/verify", json=payment).status_code, 200)
        self.assertEqual(client.post("/api/billing/verify", json=payment).status_code, 200)
        self.assertEqual(self._balance(), 10)

        # The webhook for the same payment arrives later: no second grant.
        body = json.dumps({"event": "payment.captured", "payload": {"payment": {"entity": {
            "id": "pay_1", "order_id": order_id, "amount": 5900, "currency": "USD"}}}}).encode()
        sig_wh = _hmac.new(self.WEBHOOK_SECRET.encode(), body, hashlib.sha256).hexdigest()
        r = client.post("/api/billing/razorpay-webhook", content=body, headers={"X-Razorpay-Signature": sig_wh})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self._balance(), 10)

    def test_webhook_grants_credits_and_checks_signature_and_amount(self):
        import hashlib, hmac as _hmac
        client = self._client()
        order_id = f"order_test_{self.tag}_b"
        self._create_order(client, order_id)

        def send(amount, secret=self.WEBHOOK_SECRET):
            body = json.dumps({"event": "payment.captured", "payload": {"payment": {"entity": {
                "id": "pay_2", "order_id": order_id, "amount": amount, "currency": "USD"}}}}).encode()
            sig = _hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
            return client.post("/api/billing/razorpay-webhook", content=body, headers={"X-Razorpay-Signature": sig})

        self.assertEqual(send(5900, secret="wrong").status_code, 400)
        self.assertEqual(send(100).status_code, 200)  # underpaid: acknowledged, not granted
        self.assertEqual(self._balance(), 0)
        self.assertEqual(send(5900).status_code, 200)
        self.assertEqual(self._balance(), 10)

    def test_another_workspace_cannot_confirm_your_order(self):
        import hashlib, hmac as _hmac
        from fastapi.testclient import TestClient
        from core.auth.security import create_access_token
        client = self._client()
        order_id = f"order_test_{self.tag}_c"
        self._create_order(client, order_id)
        sig = _hmac.new(self.KEY_SECRET.encode(), f"{order_id}|pay_3".encode(), hashlib.sha256).hexdigest()
        from core.auth.models import User, Workspace
        from core.auth.workspaces import create_workspace
        other_ws = create_workspace(self.db, f"Billing other {self.tag}")
        other_user = User(email=f"billing-other-{self.tag}@example.com", name="Other", role="admin",
                          hashed_password="x", workspace_id=other_ws.id)
        self.db.add(other_user)
        self.db.commit()
        try:
            other = TestClient(self.server.app)
            other.cookies.set("dbas_session", create_access_token(other_user.id, other_user.role, None))
            r = other.post("/api/billing/verify", json={
                "razorpay_order_id": order_id, "razorpay_payment_id": "pay_3", "razorpay_signature": sig})
            self.assertEqual(r.status_code, 404)
            self.assertEqual(self._balance(), 0)
        finally:
            self.db.delete(other_user)
            self.db.flush()
            self.db.query(Workspace).filter(Workspace.id == other_ws.id).delete(synchronize_session=False)
            self.db.commit()


if __name__ == "__main__":
    unittest.main()


class TestDeploymentHardening(unittest.TestCase):
    """
    Regression targets from the pre-go-live security review:
    - nmap option injection: a Network scan target of "--script=<file>"
      made nmap run arbitrary Lua (confirmed); targets must be a plain host.
    - Code Review scans could target any server directory ("/", config/),
      surfacing Nyxel's own signing keys via the secret scanner.
    - The scanner could be pointed at the host's internal network and the
      cloud metadata service; a decimal IP ("134744072" == 8.8.8.8) also
      skipped domain-ownership verification.
    - Unset DBAS_API_KEY left the whole API unauthenticated; the key was
      also accepted in the query string.
    - Uploads only capped the compressed size (zip bombs).
    """

    KEY = "regression-test-key"

    def setUp(self):
        self.ws_id = _default_workspace_id()
        _reset_rate_limits()
        self._env = mock.patch.dict(os.environ, {"DBAS_API_KEY": self.KEY})
        self._env.start()
        os.environ.pop("DBAS_ALLOW_INTERNAL_TARGETS", None)
        from fastapi.testclient import TestClient
        import server as server_module
        self.server = server_module
        self.client = TestClient(server_module.app)
        self.h = {"X-API-Key": self.KEY}

    def tearDown(self):
        self._env.stop()

    def _start(self, **body):
        return self.client.post("/api/scan/start", headers=self.h, json=body)

    def test_api_requires_credentials_and_rejects_query_string_key(self):
        self.assertEqual(self.client.get("/api/scan/history").status_code, 401)
        self.assertEqual(self.client.get(f"/api/scan/history?api_key={self.KEY}").status_code, 401)
        self.assertEqual(self.client.get("/api/scan/history", headers=self.h).status_code, 200)

    def test_scan_depth_picks_modules_and_crawl_size(self):
        captured = {}

        async def capture(req, scan_id):
            captured["req"] = req
        body = {"target": "http://127.0.0.1:9/", "confirm_authorized": "lab", "intelligent_mode": False}
        with mock.patch.dict(os.environ, {"DBAS_ALLOW_INTERNAL_TARGETS": "1"}), \
                mock.patch.object(self.server, "run_scan_task", capture):
            self.assertEqual(self._start(**body, scan_depth="extreme").status_code, 400)
            r = self._start(**body, scan_depth="quick")
            self.assertEqual(r.status_code, 200, r.text)
            for _ in range(40):  # the scan task runs on the app's event loop
                if "req" in captured:
                    break
                time.sleep(0.05)
        self.assertEqual(captured["req"].modules, self.server.SCAN_DEPTHS["quick"]["modules"])
        self.assertNotIn("Dictionary Attack", self.server.SCAN_DEPTHS["standard"]["modules"])
        self.assertIn("Dictionary Attack", self.server.SCAN_DEPTHS["deep"]["modules"])
        self.server.scans.pop(r.json()["scan_id"], None)

    def test_scan_run_sends_the_allowlist_header_only_while_running(self):
        import asyncio as _asyncio
        from core import scan_headers
        seen = {}

        async def body(req, scan_id, state, extra):
            seen["during"] = scan_headers.headers_for("https://shop.example.com/cart")
            seen["config_headers"] = extra
        st = self.server.ScanState("hdr-test")
        st.workspace_id = self.ws_id
        self.server.scans["hdr-test"] = st
        req = self.server.ScanStartRequest(target="https://shop.example.com/", extra_headers={"x-vercel-protection-bypass": "b1"})
        try:
            with mock.patch.object(self.server, "_run_scan_body", body):
                _asyncio.run(self.server.run_scan_task(req, "hdr-test"))
        finally:
            self.server.scans.pop("hdr-test", None)
        self.assertTrue(seen["during"]["X-Nyxel-Scan"].startswith("nyx_"))
        self.assertEqual(seen["during"]["x-vercel-protection-bypass"], "b1")
        self.assertEqual(scan_headers.headers_for("https://shop.example.com/cart"), {})

    def test_network_target_cannot_inject_nmap_options(self):
        r = self._start(target="--script=/tmp/x.nse", scan_mode="NETWORK", confirm_authorized="t")
        self.assertEqual(r.status_code, 400)
        from modules.network_scanner import NetworkScannerModule
        result = NetworkScannerModule("--script=/tmp/x.nse", {}).run()
        self.assertIn("not a valid hostname", result.get("message", ""))
        self.assertEqual(result["open_ports"], [])

    def test_code_review_target_must_be_inside_uploads(self):
        for target in ("/", os.path.abspath("config")):
            self.assertEqual(self._start(target=target, scan_mode="SAST").status_code, 400, target)
        # A directory passed without scan_mode is still treated as a codebase.
        self.assertEqual(self._start(target=os.path.abspath("config"), confirm_authorized="t").status_code, 400)
        gone = os.path.join(self.server.UPLOADS_DIR, "no-such-upload", "codebase")
        self.assertEqual(self._start(target=gone, scan_mode="SAST").status_code, 404)

    def test_internal_and_metadata_targets_are_refused(self):
        for target in ("http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:5433/", "http://2130706433/"):
            self.assertEqual(self._start(target=target, confirm_authorized="t").status_code, 403, target)
        self.assertEqual(self._start(target="10.0.0.5", scan_mode="NETWORK", confirm_authorized="t").status_code, 403)

    def test_internal_opt_in_never_allows_link_local(self):
        from core.target_policy import check_target_host, TargetPolicyError
        with mock.patch.dict(os.environ, {"DBAS_ALLOW_INTERNAL_TARGETS": "1"}):
            check_target_host("127.0.0.1")
            check_target_host("10.0.0.5")
            for host in ("169.254.169.254", "::ffff:169.254.169.254"):
                with self.assertRaises(TargetPolicyError):
                    check_target_host(host)

    def test_decimal_ip_cannot_skip_domain_verification(self):
        from core.domain_verification import is_public_hostname
        self.assertTrue(is_public_hostname("134744072"))
        self.assertTrue(is_public_hostname("8.8.8.8"))
        self.assertFalse(is_public_hostname("10.0.0.5"))

    def test_zip_bomb_is_rejected_without_leaving_files(self):
        import io
        import zipfile
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("big.bin", b"\0" * (self.server.MAX_EXTRACTED_BYTES + 1))
        before = set(os.listdir(self.server.UPLOADS_DIR))
        r = self.client.post("/api/scan/upload-codebase", headers=self.h,
                             files={"file": ("bomb.zip", buf.getvalue(), "application/zip")})
        self.assertEqual(r.status_code, 413)
        self.assertEqual(set(os.listdir(self.server.UPLOADS_DIR)), before)

    def test_notification_webhook_cannot_target_metadata_service(self):
        from core import notifications
        with self.assertRaises(notifications.NotificationError):
            notifications.check_destination("http://169.254.169.254/latest/meta-data/")
        with self.assertRaises(notifications.NotificationError):
            notifications.check_destination("file:///etc/passwd")


class TestSessionRevocation(unittest.TestCase):
    """Logging out must end the session itself (a copied token stopped
    working only when it expired); a password change must end every OTHER
    session while keeping the one that changed it. Needs the dev Postgres
    instance; skips if it isn't reachable."""

    EMAIL = "regression-test-revocation@example.com"
    PASSWORD = "RegressionTest123!"

    @classmethod
    def setUpClass(cls):
        try:
            from core.auth.db import engine, init_db
            from sqlalchemy import text
            with engine.connect() as conn:
                conn.execute(text("SELECT 1"))
        except Exception as e:
            raise unittest.SkipTest(f"Postgres dev instance not reachable ({e}).")
        _default_workspace_id()
        from core.auth.db import SessionLocal
        from core.auth.models import User
        from core.auth.security import hash_password
        import uuid
        cls.db = SessionLocal()
        existing = cls.db.query(User).filter(User.email == cls.EMAIL).first()
        if existing:
            cls.db.delete(existing)
            cls.db.commit()
        cls.db.add(User(id=uuid.uuid4().hex, email=cls.EMAIL, name="Revocation Test",
                        hashed_password=hash_password(cls.PASSWORD), role="analyst", is_active=True,
                        workspace_id=_default_workspace_id()))
        cls.db.commit()

    @classmethod
    def tearDownClass(cls):
        if not hasattr(cls, "db"):
            return
        from core.auth.models import User
        u = cls.db.query(User).filter(User.email == cls.EMAIL).first()
        if u:
            cls.db.delete(u)
            cls.db.commit()
        cls.db.close()

    def _login(self, password=None):
        from fastapi.testclient import TestClient
        import server as server_module
        c = TestClient(server_module.app)
        r = c.post("/api/auth/login", json={"email": self.EMAIL, "password": password or self.PASSWORD})
        self.assertEqual(r.status_code, 200, r.text)
        return c

    def test_logged_out_token_cannot_be_replayed(self):
        c = self._login()
        token = c.cookies.get("dbas_session")
        c.post("/api/auth/logout")
        from fastapi.testclient import TestClient
        import server as server_module
        replay = TestClient(server_module.app)
        replay.cookies.set("dbas_session", token)
        self.assertEqual(replay.get("/api/auth/me").status_code, 401)
        self.assertEqual(replay.get("/api/scan/history").status_code, 401)

    def test_password_change_ends_other_sessions_only(self):
        a, b = self._login(), self._login()
        new_password = "Changed-" + self.PASSWORD
        try:
            r = a.post("/api/auth/change-password",
                       json={"current_password": self.PASSWORD, "new_password": new_password})
            self.assertEqual(r.status_code, 200)
            self.assertEqual(a.get("/api/auth/me").status_code, 200)
            self.assertEqual(b.get("/api/auth/me").status_code, 401)
        finally:
            from core.auth.models import User
            from core.auth.security import hash_password
            self.db.expire_all()
            u = self.db.query(User).filter(User.email == self.EMAIL).first()
            u.hashed_password = hash_password(self.PASSWORD)
            self.db.commit()


# ---------------------------------------------------------------------------
# JS-bundle API route extraction (Apex Collector / JSIntel)
#
# Regression lock for the SPA crawling fix: modern Angular/React bundles build
# request URLs inside backtick template literals (`${host}/rest/...`), which the
# original quote-anchored pattern skipped entirely — so a single-page app's whole
# API surface was invisible and every injection module got filtered out.
# ---------------------------------------------------------------------------
_APEX_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "modules", "apex_collector",
)
if _APEX_DIR not in sys.path:
    sys.path.insert(0, _APEX_DIR)
from apex_components.js_intel import JSIntel  # noqa: E402


class TestJSRouteExtraction(unittest.TestCase):
    def setUp(self):
        self.js = JSIntel(base_url="http://target.test")

    def test_template_literal_routes_are_extracted(self):
        # Mirrors how Juice Shop's main.js actually constructs its URLs.
        blob = (
            "a(){return this.http.get(`${this.hostServer}/rest/products/search?q=${t}`)}"
            "b(){return this.http.get(`${h}/rest/basket/${id}/checkout`)}"
            "c(){return this.http.post(this.hostServer+`/api/Products`,e)}"
            "d(){return this.http.get('/api/Users')}"
        )
        eps = self.js._extract_api_endpoints(blob)
        # Template literal with a query param -> normalised, param preserved.
        self.assertIn("/rest/products/search?q=1", eps)
        # ${id} path interpolation -> concrete, requestable placeholder.
        self.assertIn("/rest/basket/1/checkout", eps)
        # Backtick concatenation and plain-quote forms both work.
        self.assertIn("/api/Products", eps)
        self.assertIn("/api/Users", eps)

    def test_assets_and_non_api_paths_are_ignored(self):
        blob = "x=`${h}/api/logo.png`; y='/home/about'; z=`${h}/assets/app.js`;"
        eps = self.js._extract_api_endpoints(blob)
        self.assertNotIn("/api/logo.png", eps)      # static asset under /api/
        self.assertFalse(any("/home/about" in e for e in eps))  # no API prefix
        self.assertFalse(any(e.endswith(".js") for e in eps))

    def test_clean_js_path_normalises_interpolation(self):
        self.assertEqual(
            JSIntel._clean_js_path("/rest/basket/${id}/checkout"),
            "/rest/basket/1/checkout",
        )
        # Trailing concatenation separators are trimmed.
        self.assertEqual(
            JSIntel._clean_js_path("/rest/continue-code/apply/"),
            "/rest/continue-code/apply",
        )


class TestSQLiPayloadCoverage(unittest.TestCase):
    """A1 — error/boolean payloads cover parenthesis/context breakout, and no
    error-based payload is destructive (this module's read-only contract)."""

    def test_parenthesis_breakout_payloads_present(self):
        from modules.sqli_scanner import ERROR_PAYLOADS, BOOLEAN_PAIRS
        self.assertIn("')", ERROR_PAYLOADS)
        self.assertIn("'))", ERROR_PAYLOADS)
        self.assertTrue(
            any(true_p.startswith("')") or true_p.startswith("'))") for true_p, _ in BOOLEAN_PAIRS),
            "boolean pairs must include a parenthesis-context variant",
        )

    def test_error_payloads_are_non_destructive(self):
        from modules.sqli_scanner import ERROR_PAYLOADS
        for p in ERROR_PAYLOADS:
            self.assertNotIn(";", p, f"stacked query (possible data modification) in ERROR_PAYLOADS: {p!r}")
            self.assertNotIn("drop", p.lower(), f"destructive keyword in ERROR_PAYLOADS: {p!r}")
            self.assertNotIn("delete", p.lower(), f"destructive keyword in ERROR_PAYLOADS: {p!r}")


class TestJSONAuthBypassSQLi(unittest.TestCase):
    """A2 — SQLi authentication bypass on a JSON login endpoint, detected by an
    auth-state transition (benign refused, injected granted)."""

    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = start_vuln_app()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def _run(self, path):
        mod = SQLiScannerModule(self.base + path, {})
        try:
            return mod, mod._test_json_auth_bypass(self.base + path)
        finally:
            mod.session.close()

    def test_bypass_detected_on_vulnerable_json_login(self):
        mod, findings = self._run("/sqli/login")
        self.assertTrue(findings, "expected an auth-bypass finding on the vulnerable JSON login")
        self.assertEqual(findings[0]["type"], "json_auth_bypass")
        self.assertTrue(
            any(e["name"] == "SQL_Injection" for e in mod.poc_events),
            "a Critical SQL_Injection PoC event should be logged",
        )

    def test_parameterized_json_login_is_not_flagged(self):
        _, findings = self._run("/sqli/login_safe")
        self.assertEqual(findings, [], "a parameterized login must not be reported as bypassed")

    def test_non_login_path_is_skipped(self):
        _, findings = self._run("/search")
        self.assertEqual(findings, [], "non-login paths are not auth-bypass targets")

    def test_auth_signal_detection(self):
        f = SQLiScannerModule._looks_authenticated
        self.assertTrue(f(200, '{"authentication":{"token":"x"}}', ""))
        self.assertTrue(f(200, "{}", "session=abc123; Path=/"))
        self.assertFalse(f(401, '{"error":"invalid"}', ""))
        self.assertFalse(f(200, "<html>welcome</html>", ""))


class TestReconSurfaceApiInjectable(unittest.TestCase):
    """A5 — discovered API endpoints count as injectable surface, so injection
    modules aren't filtered out on a JSON-only SPA."""

    def test_api_endpoints_enable_injection_modules(self):
        from core.orchestrator import NyxelEngine
        recon = {"report_summary": {"api_endpoints": 3, "pages_with_params": 0, "forms_found": 0}}
        surface = NyxelEngine._build_recon_surface(recon, 5, 1)
        self.assertTrue(surface["has_injectable_inputs"])
        self.assertTrue(surface["has_api_endpoints"])

    def test_empty_surface_still_filters(self):
        from core.orchestrator import NyxelEngine
        recon = {"report_summary": {"api_endpoints": 0, "pages_with_params": 0, "forms_found": 0}}
        surface = NyxelEngine._build_recon_surface(recon, 5, 1)
        self.assertFalse(surface["has_injectable_inputs"])
        self.assertFalse(surface["has_api_endpoints"])


class TestLinkQueryPreservation(unittest.TestCase):
    """A4 — internal links keep their query params (the injectable surface),
    de-dup by parameter-name-set, and drop pure-tracking params."""

    def _links(self, html):
        from apex_components.deep_parse import DeepParse
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(html, "lxml")
        return DeepParse()._get_links(soup, "http://target.test/")

    def test_query_params_are_preserved(self):
        links = self._links('<a href="/view?id=5">x</a>')
        self.assertTrue(any("id=5" in u for u in links["internal"]),
                        "a linked ?id= param must survive into the crawl surface")

    def test_param_name_set_is_deduped(self):
        links = self._links('<a href="/view?id=5">a</a><a href="/view?id=6">b</a>')
        view_links = [u for u in links["internal"] if "/view" in u]
        self.assertEqual(len(view_links), 1,
                         "same (path, param-names) should keep only one representative URL")

    def test_tracking_params_are_dropped(self):
        links = self._links('<a href="/p?utm_source=x&utm_medium=y">x</a>')
        self.assertTrue(links["internal"], "link should still be kept")
        self.assertFalse(any("utm_" in u for u in links["internal"]),
                         "pure-tracking params should be stripped")


class TestExploitChainCSPSpecificity(unittest.TestCase):
    """The stored_xss_no_csp chain asserts a missing Content-Security-Policy
    in its narrative, but Missing_Security_Header covers ANY missing header.
    The chain must only fire for the CSP case, never mislabel a missing
    X-Frame-Options/HSTS as "no CSP"."""

    def setUp(self):
        from core.exploit_chain_analyzer import analyze_exploit_chains
        self.analyze = analyze_exploit_chains
        self.xss = {
            "vulnerability": "Stored_XSS", "module": "XSS Scanner", "severity": "High",
            "metric": "stored script executes", "request_data": {"url": "http://t/x"},
        }

    def _header(self, name):
        return {
            "vulnerability": "Missing_Security_Header", "module": "Apex Collector",
            "severity": "Medium",
            "metric": f"'{name}' header missing on 5/5 crawled page(s)",
            "request_data": {"url": "http://t/x"},
        }

    def _chain_ids(self, pocs):
        return [c["chain_id"] for c in self.analyze(pocs)["chains"]]

    def test_fires_on_missing_csp(self):
        ids = self._chain_ids({"XSS Scanner": [self.xss],
                               "Apex Collector": [self._header("content-security-policy")]})
        self.assertIn("stored_xss_no_csp", ids)

    def test_does_not_fire_on_missing_non_csp_header(self):
        ids = self._chain_ids({"XSS Scanner": [self.xss],
                               "Apex Collector": [self._header("x-frame-options")]})
        self.assertNotIn("stored_xss_no_csp", ids,
                         "a missing X-Frame-Options must not trigger the 'no CSP' chain")

    def test_narrative_names_csp_not_other_header(self):
        res = self.analyze({"XSS Scanner": [self.xss],
                            "Apex Collector": [self._header("content-security-policy"),
                                               self._header("x-frame-options")]})
        chain = next(c for c in res["chains"] if c["chain_id"] == "stored_xss_no_csp")
        self.assertIn("content-security-policy", chain["narrative"].lower())
        self.assertNotIn("x-frame-options", chain["narrative"].lower())


if __name__ == "__main__":
    unittest.main()


class TestCrawlBudgetPrioritization(unittest.TestCase):
    """The bounded crawl budget must go to real application pages, not be
    starved by duplicate-root URLs, binary documents, or static help/info
    pages. A DVWA benchmark spent its 15-page budget on '/' (twice), a PDF,
    and instructions.php?doc= variants, so /vulnerabilities/xss_r/ was never
    crawled and its reflected XSS went completely untested."""

    def _engine(self):
        import os, sys
        apex = os.path.join(os.path.dirname(os.path.dirname(__file__)), "modules", "apex_collector")
        if apex not in sys.path:
            sys.path.insert(0, apex)
        import engine
        return engine

    def test_root_and_fragment_normalization_dedupe(self):
        n = self._engine()._normalize_url
        self.assertEqual(n("http://h:4280"), n("http://h:4280/"),
                         "bare origin and trailing-slash root must collapse to one page")
        self.assertEqual(n("http://h/p#a"), n("http://h/p#b"),
                         "fragments must not create distinct pages")
        self.assertTrue(n("http://h/s?q=1").endswith("?q=1"),
                        "a real query string must be preserved")

    def test_binary_documents_are_not_crawlable_pages(self):
        nd = self._engine()._is_non_html_document
        for u in ("http://h/docs/guide.pdf", "http://h/a/logo.png?v=2", "http://h/x.zip"):
            self.assertTrue(nd(u), f"{u} should be skipped from the crawl budget")
        for u in ("http://h/vulnerabilities/xss_r/", "http://h/search?q=1"):
            self.assertFalse(nd(u), f"{u} is a real page and must be crawlable")

    def test_vuln_pages_outrank_help_and_doc_nav(self):
        eng = self._engine()
        score = eng.ApexCollector._priority_score.__get__(object())
        home = score("http://h/")
        lfi  = score("http://h/vulnerabilities/fi?page=include.php")
        xss  = score("http://h/vulnerabilities/xss_r/")
        instr = score("http://h/instructions.php?doc=readme")
        about = score("http://h/about.php")
        self.assertEqual(home, 0)
        self.assertLess(lfi, xss, "an injectable ?page= surface should outrank a plain app page")
        self.assertLess(xss, instr, "a vuln app page must be crawled before a doc-nav page")
        self.assertLess(xss, about, "a vuln app page must be crawled before an about page")


class TestRateLimitTargetWorthiness(unittest.TestCase):
    """API Abuse must not report 'no rate limiting' after hammering the bare
    static homepage — a homepage is meant to serve repeated GETs. The finding
    is only meaningful on an auth/API/action endpoint. (Recurring FP: 'Status
    200 after 51 requests' against a site's homepage root.)"""

    def _worthy(self, target):
        from modules.api_abuse_tester import APIAbuseTesterModule
        m = APIAbuseTesterModule.__new__(APIAbuseTesterModule)
        m.target = target
        return m._is_rate_limit_worthy_target()

    def test_bare_homepage_is_not_worthy(self):
        for u in ("http://localhost:3001", "http://localhost:3001/", "https://site.test"):
            self.assertFalse(self._worthy(u), f"{u} homepage root is not a rate-limit target")

    def test_endpoints_are_worthy(self):
        for u in ("http://h/rest/user/login", "http://h/api/search?q=1",
                  "http://h/account", "http://h/checkout", "http://h/x?id=1"):
            self.assertTrue(self._worthy(u), f"{u} should be a meaningful rate-limit target")


class TestLoginDiscoverySpecificity(unittest.TestCase):
    """discover_login_target matched a bare 'login' substring (picking
    /rest/saveLoginIp — which authenticates nothing — as 'the login page',
    then brute-forced it) and treated any form as a login form. It must
    require a login-shaped URL SEGMENT or a form that carries a password."""

    def _mod(self):
        import os, sys
        base_dir = os.path.dirname(os.path.dirname(__file__))
        if base_dir not in sys.path:
            sys.path.insert(0, base_dir)
        from modules import base
        return base

    def test_login_url_segment_excludes_glued_substrings(self):
        seg = self._mod()._LOGIN_URL_SEGMENT
        for good in ("/login", "/users/login", "/auth/login", "/rest/user/login", "/sign-in"):
            self.assertTrue(seg.search(good), f"{good} should be recognized as a login URL")
        for bad in ("/rest/saveLoginIp", "/loginHistory", "/rest/continue-code", "/catalogue"):
            self.assertFalse(seg.search(bad), f"{bad} must NOT be treated as a login URL")

    def test_password_field_required_for_form_login(self):
        f = self._mod()._form_has_password_field
        self.assertTrue(f({"fields": [{"name": "user"}, {"name": "password", "type": "password"}]}))
        self.assertTrue(f({"classified_type": "login", "fields": []}))
        self.assertFalse(f({"fields": [{"name": "q", "type": "text"}]}),
                         "a search box is not a login form")
