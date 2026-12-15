"""
Server-Side Template Injection (SSTI) Tester Module for Nyxel.

Tests URL parameters and form fields for user input being evaluated by a
server-side template engine (Jinja2, Twig, Freemarker, Velocity, ERB, EJS,
Smarty, Thymeleaf, Razor, Pug...). In most engines that is a short step from
remote code execution, so a confirmed finding is Critical.

Detection is evaluation-based, never reflection-based: each probe is an
arithmetic expression on two random numbers, wrapped in one engine's
expression syntax (e.g. {{4127*3391}}). The finding requires the PRODUCT
(13994657) to appear in the response, which only happens if something
evaluated the expression:
  - the product is checked against the baseline page first, and the
    numbers are chosen so the product never appears inside the payload
    text itself, so echoing the input back can't produce it;
  - a second, different pair of numbers must also evaluate before anything
    is reported, so a coincidental number on the page can't either.

When the {{...}} syntax evaluates, one more probe tells Jinja2 (Python,
which repeats a string: 7*'7' = '7777777') from Twig (PHP, which multiplies:
49), since the follow-up exploitation path differs.
"""

import os
import random
import sys
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from modules.base import BaseModule, discover_forms

# (syntax label, template wrapping "{expr}") -- one per expression syntax
# family; each engine listed accepts that form for arithmetic.
SYNTAXES = [
    ("{{ }} (Jinja2/Twig/Nunjucks/Handlebars-likes)", "{{{{{expr}}}}}"),
    ("${ } (Freemarker/Velocity/Thymeleaf/JSP EL/Mako)", "${{{expr}}}"),
    ("<%= %> (ERB/EJS)", "<%= {expr} %>"),
    ("#{ } (Ruby interpolation/Pug/Thymeleaf)", "#{{{expr}}}"),
    ("{ } (Smarty)", "{{{expr}}}"),
    ("@( ) (Razor)", "@({expr})"),
    ("*{ } (Thymeleaf selection)", "*{{{expr}}}"),
]


def _number_pair(rng: random.Random):
    """Two 4-digit numbers whose product contains neither as a substring and
    isn't a substring of the payload text -- so seeing the product proves
    evaluation, not echoing."""
    while True:
        a, b = rng.randint(1013, 9973), rng.randint(1013, 9973)
        product = str(a * b)
        if str(a) not in product and str(b) not in product:
            return a, b, product


class SSTITesterModule(BaseModule):
    """Module: Server-Side Template Injection Tester."""

    def __init__(self, target: str, config: dict):
        super().__init__(target, config)
        self.req_timeout = self.config.get("ssti_timeout", 10)
        self.session = self.get_http_session()
        self._rng = random.Random()

    @property
    def display_name(self):
        return "SSTI Tester"

    # ── request helpers ──────────────────────────────────────────────────

    def _send_param(self, base_url, params, name, value):
        test_params = {k: list(v) for k, v in params.items()}
        test_params[name] = [value]
        parsed = urlparse(base_url)
        url = urlunparse(parsed._replace(query=urlencode(test_params, doseq=True)))
        resp = self.session.get(url, timeout=self.req_timeout, verify=False)
        return resp, {"url": url, "method": "GET", "headers": dict(self.session.headers)}

    def _send_form(self, form, field, value):
        data = dict(form["base_data"])
        data[field] = value
        if form["method"] == "POST":
            resp = self.session.post(form["action"], data=data, timeout=self.req_timeout, verify=False)
            req = {"url": form["action"], "method": "POST",
                   "headers": {"Content-Type": "application/x-www-form-urlencoded"}, "data": data}
        else:
            resp = self.session.get(form["action"], params=data, timeout=self.req_timeout, verify=False)
            req = {"url": form["action"], "method": "GET", "headers": {}, "data": data}
        return resp, req

    # ── core check ───────────────────────────────────────────────────────

    def _probe(self, send, baseline_text):
        """Tries each syntax through `send(value) -> (resp, req_data)`.
        Returns (syntax_label, payload, req_data, engine_hint) for the first
        syntax that evaluates twice with different numbers, else None."""
        for label, template in SYNTAXES:
            a, b, product = _number_pair(self._rng)
            if product in baseline_text:
                continue
            payload = template.format(expr=f"{a}*{b}")
            try:
                resp, req = send(payload)
            except requests.RequestException:
                continue
            if product not in resp.text:
                continue

            # Confirm with fresh numbers before believing it.
            a2, b2, product2 = _number_pair(self._rng)
            payload2 = template.format(expr=f"{a2}*{b2}")
            try:
                resp2, req2 = send(payload2)
            except requests.RequestException:
                continue
            if product2 not in resp2.text or product2 in baseline_text:
                continue

            engine = None
            if template.startswith("{{"):
                engine = self._fingerprint_curly(send, baseline_text)
            return label, payload2, req2, engine
        return None

    def _fingerprint_curly(self, send, baseline_text):
        """A hint only, for the report: Jinja2 repeats the string, Twig multiplies."""
        try:
            resp, _ = send("{{7*'7'}}")
        except requests.RequestException:
            return None
        if "7777777" in resp.text and "7777777" not in baseline_text:
            return "Jinja2 (Python)"
        if "49" in resp.text and "49" not in baseline_text:
            return "Twig (PHP)"
        return None

    def _report(self, where, label, payload, req, engine):
        engine_note = f", engine looks like {engine}" if engine else ""
        self.log_poc_event(
            "Server_Side_Template_Injection", req,
            f"Template expression evaluated in {where} (syntax {label}{engine_note}): "
            f"payload {payload!r} came back computed",
            severity="Critical",
        )

    def _test_params(self, url, params, baseline_text):
        findings = []
        for name in params:
            hit = self._probe(lambda v, n=name: self._send_param(url, params, n, v), baseline_text)
            if hit:
                label, payload, req, engine = hit
                findings.append({"type": "param", "parameter": name, "syntax": label,
                                 "engine": engine, "payload": payload, "url": req["url"]})
                self._report(f"parameter '{name}'", label, payload, req, engine)
        return findings

    def _test_forms(self, url):
        findings = []
        for form in discover_forms(self.session, url, timeout=self.req_timeout):
            try:
                baseline_resp, _ = self._send_form(form, form["testable_fields"][0], "nyxel") \
                    if form["testable_fields"] else (None, None)
            except requests.RequestException:
                baseline_resp = None
            baseline_text = baseline_resp.text if baseline_resp is not None else ""
            for field in form["testable_fields"]:
                hit = self._probe(lambda v, f=field, fm=form: self._send_form(fm, f, v), baseline_text)
                if hit:
                    label, payload, req, engine = hit
                    findings.append({"type": "form", "field": field, "method": form["method"],
                                     "url": form["action"], "syntax": label, "engine": engine,
                                     "payload": payload})
                    self._report(f"{form['method']} form field '{field}' at {form['action']}",
                                 label, payload, req, engine)
        return findings

    def run(self):
        print(f"    [SSTI Tester] Starting template injection tests on {self.target}...")
        urls = [self.target]
        for page in self.config.get("crawled_pages_list", []):
            if isinstance(page, dict) and page.get("url") and page["url"] not in urls:
                urls.append(page["url"])
        print(f"    [SSTI Tester] Derived {len(urls)} endpoint(s) for SSTI testing.")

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
            "summary": (f"Found {total} server-side template injection point(s)" if total
                        else "No server-side template injection detected"),
        }
        return self.results
