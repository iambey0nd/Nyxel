"""
NoSQL Injection Tester Module for Nyxel.

Targets the MongoDB-style operator injection common in Node/Express, PHP and
Python apps: a framework that turns `user[$ne]=x` (or a JSON body) into an
object lets an attacker hand query operators straight to the database.

  1. Error-based: `param[$nyxelop]=1` -- an operator that doesn't exist.
     Only an app that passes the object to MongoDB gets back "unknown
     operator"; anything else ignores it. Reported Critical.
  2. Operator boolean, query string: `param[$ne]=<random>` (matches
     everything) vs `param[$eq]=<random>` (matches nothing). The two are
     the same length and carry the same value, so a page that just
     reflects input renders them identically; a difference means the
     operator reached the query. Each side is requested twice to rule out
     pages that change on every load. Reported High.
  3. Operator boolean, JSON body: the same pair sent as a JSON body to
     every form that POSTs (login forms especially: {"$ne": ...} on the
     username and password is a login bypass). Reported High.
"""

import json
import os
import random
import re
import string
import sys
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from modules.base import BaseModule, discover_forms

NOSQL_ERROR_PATTERNS = [
    r"unknown (top level )?operator",
    r"mongo(server)?error",
    r"mongoerror",
    r"bsontypeerror",
    r"cast to (objectid|string|number) failed",
    r"\$where",
    r"e11000",
]


def _token(rng: random.Random, n=10):
    return "".join(rng.choice(string.ascii_lowercase + string.digits) for _ in range(n))


class NoSQLInjectionTesterModule(BaseModule):
    """Module: NoSQL (MongoDB operator) Injection Tester."""

    def __init__(self, target: str, config: dict):
        super().__init__(target, config)
        self.req_timeout = self.config.get("nosqli_timeout", 10)
        self.session = self.get_http_session()
        self._rng = random.Random()

    @property
    def display_name(self):
        return "NoSQL Injection Tester"

    @staticmethod
    def _detect_error(text):
        lower = text.lower()
        return next((p for p in NOSQL_ERROR_PATTERNS if re.search(p, lower)), None)

    def _get(self, base_url, params, replaced, extra):
        """GET with `replaced` removed from the query and `extra` added."""
        query = {k: list(v) for k, v in params.items() if k != replaced}
        query.update(extra)
        url = urlunparse(urlparse(base_url)._replace(query=urlencode(query, doseq=True)))
        resp = self.session.get(url, timeout=self.req_timeout, verify=False)
        return resp, {"url": url, "method": "GET", "headers": dict(self.session.headers)}

    @staticmethod
    def _differs(a, b):
        """Responses differ in a way that isn't noise: status, or body length
        by more than a few bytes."""
        return a.status_code != b.status_code or abs(len(a.text) - len(b.text)) > 3

    def _boolean_pair(self, send_true, send_false):
        """send_* -> (resp, req). True when the pair differs, consistently."""
        try:
            t1, treq = send_true()
            f1, _ = send_false()
            if not self._differs(t1, f1):
                return None
            t2, _ = send_true()
            f2, _ = send_false()
        except requests.RequestException:
            return None
        # Each side must be stable, and the difference must repeat.
        if self._differs(t1, t2) or self._differs(f1, f2) or not self._differs(t2, f2):
            return None
        return treq

    def _test_params(self, url, params, baseline_text):
        findings = []
        baseline_error = self._detect_error(baseline_text)
        for name in params:
            try:
                resp, req = self._get(url, params, name, {f"{name}[$nyxelop]": ["1"]})
                err = self._detect_error(resp.text)
                if err and err != baseline_error:
                    findings.append({"type": "error_based", "parameter": name, "url": req["url"]})
                    self.log_poc_event(
                        "NoSQL_Injection", req,
                        f"Parameter '{name}' passes query operators to the database: an invalid "
                        f"operator produced a database error",
                        severity="Critical")
                    continue
            except requests.RequestException:
                pass

            value = _token(self._rng)
            req = self._boolean_pair(
                lambda n=name, v=value: self._get(url, params, n, {f"{n}[$ne]": [v]}),
                lambda n=name, v=value: self._get(url, params, n, {f"{n}[$eq]": [v]}),
            )
            if req:
                findings.append({"type": "operator_boolean", "parameter": name, "url": req["url"]})
                self.log_poc_event(
                    "NoSQL_Injection_Boolean", req,
                    f"Parameter '{name}' accepts query operators: [$ne] and [$eq] with the same value "
                    f"return consistently different results",
                    severity="High")
        return findings

    def _post_json(self, action, body):
        headers = {"Content-Type": "application/json"}
        resp = self.session.post(action, data=json.dumps(body), headers=headers,
                                 timeout=self.req_timeout, verify=False)
        return resp, {"url": action, "method": "POST", "headers": {**dict(self.session.headers), **headers},
                      "data": json.dumps(body)}

    def _test_forms(self, url):
        findings = []
        for form in discover_forms(self.session, url, timeout=self.req_timeout):
            if form["method"] != "POST" or not form["testable_fields"]:
                continue
            value = _token(self._rng)

            def body(op, fm=form, v=value):
                data = {k: v for k, v in fm["base_data"].items()}
                for field in fm["testable_fields"]:
                    data[field] = {op: v}
                return data

            req = self._boolean_pair(lambda: self._post_json(form["action"], body("$ne")),
                                     lambda: self._post_json(form["action"], body("$eq")))
            if req:
                fields = ", ".join(form["testable_fields"])
                findings.append({"type": "json_operator_boolean", "url": form["action"], "fields": fields})
                self.log_poc_event(
                    "NoSQL_Injection_Boolean", req,
                    f"Form at {form['action']} accepts query operators in a JSON body (fields: {fields}): "
                    f"$ne and $eq with the same value return consistently different results",
                    severity="High")
        return findings

    def run(self):
        print(f"    [NoSQL Injection Tester] Starting NoSQL injection tests on {self.target}...")
        urls = [self.target]
        for page in self.config.get("crawled_pages_list", []):
            if isinstance(page, dict) and page.get("url") and page["url"] not in urls:
                urls.append(page["url"])
        print(f"    [NoSQL Injection Tester] Derived {len(urls)} endpoint(s) for NoSQL testing.")

        param_findings, form_findings = [], []
        for url in urls:
            params = parse_qs(urlparse(url).query)
            try:
                baseline_text = self.session.get(url, timeout=self.req_timeout, verify=False).text
            except requests.RequestException:
                baseline_text = ""
            if params:
                param_findings.extend(self._test_params(url, params, baseline_text))
            form_findings.extend(self._test_forms(url))

        total = len(param_findings) + len(form_findings)
        self.session.close()
        self.results = {
            "param_based": param_findings,
            "form_based": form_findings,
            "vulnerable": total > 0,
            "summary": (f"Found {total} NoSQL injection point(s)" if total
                        else "No NoSQL injection detected"),
        }
        return self.results
