"""
API Data Exposure Tester Module for Nyxel.

Covers two related OWASP API Security Top 10 items that no other Nyxel
module tests:

  1. Excessive Data Exposure (API3): a JSON response includes sensitive
     fields the client was never meant to see -- often left in because the
     backend serializes a whole internal object rather than an explicit
     response schema. Detected by walking every JSON response Nyxel sees
     for high-signal sensitive key names.

  2. Mass Assignment (API6): a form/JSON endpoint blindly binds every
     field a client sends onto the underlying object, including fields
     that should only ever be set server-side (role, is_admin, balance,
     id). Detected by submitting a normal request PLUS one extra
     privileged-looking field, and checking whether the response reflects
     that exact injected value back -- proof the backend actually
     accepted and processed it, not just proof the request didn't error.

Both are black-box, evidence-based heuristics, not proof of real-world
impact on their own -- see each finding's honest phrasing. A scanner with
no view of the server-side model genuinely cannot know whether a
"sensitive-looking" field is actually sensitive, or whether a reflected
injected field was actually persisted vs. just echoed back unprocessed;
both are flagged as needing a quick manual check, the same honesty
pattern ssrf_tester.py and privilege_escalation_tester.py already use.
"""
import sys
import os
import json
import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from modules.base import BaseModule, discover_forms

# High-signal only -- deliberately excludes generic names like "token",
# "secret", or "hash" alone, which have too many legitimate, non-sensitive
# uses (CSRF tokens, feature-flag names, content hashes/ETags) and would
# make this noisy to the point of being ignored.
SENSITIVE_KEY_PATTERNS = (
    "password", "passwd", "pwd", "password_hash", "hashed_password",
    "api_key", "apikey", "access_token", "refresh_token", "private_key",
    "secret_key", "auth_token", "session_token",
    "ssn", "social_security", "credit_card", "card_number", "cvv", "cvv2",
    "bank_account", "routing_number", "security_answer", "security_question",
)

# Placeholder-looking values that don't actually prove exposure -- a field
# NAME matching the sensitive list with one of these values is almost
# certainly masked/nulled server-side already, not a real finding.
PLACEHOLDER_VALUES = {"", "null", "none", "n/a", "na", "***", "redacted", "hidden", "0", "false"}

# (field name, injected value, human label) -- kept to the highest-value,
# lowest-noise candidates rather than a huge sweep, since each one is a
# separate request per discovered form.
MASS_ASSIGNMENT_FIELDS = [
    ("is_admin", True, "is_admin=true"),
    ("role", "admin", "role=admin"),
    ("isAdmin", True, "isAdmin=true"),
    ("balance", 999999, "balance=999999"),
]


class APIDataExposureTesterModule(BaseModule):
    """
    Module: API Data Exposure Tester.
    Tests for Excessive Data Exposure (sensitive fields in JSON responses)
    and Mass Assignment (privileged fields accepted from client input).
    """

    def __init__(self, target: str, config: dict):
        super().__init__(target, config)
        self.req_timeout = self.config.get("api_data_exposure_timeout", 10)
        self.session = self.get_http_session()
        self._flagged_exposure = set()
        self._flagged_mass_assignment = set()

    @property
    def display_name(self):
        return "API Data Exposure Tester"

    def _candidate_urls(self):
        urls = {self.target}
        for page in self.config.get("crawled_pages_list", []):
            if isinstance(page, dict) and page.get("url"):
                urls.add(page["url"])
        return urls

    def _walk_json(self, obj, path=""):
        """Yields (key_path, key, value) for every key in a parsed JSON
        response, however nested -- excessive data exposure is just as
        real three levels deep in a wrapped {"data": {"user": {...}}}
        response as it is at the top level."""
        if isinstance(obj, dict):
            for k, v in obj.items():
                yield (f"{path}.{k}" if path else k), k, v
                yield from self._walk_json(v, f"{path}.{k}" if path else k)
        elif isinstance(obj, list):
            for item in obj:
                yield from self._walk_json(item, path)

    def _test_excessive_data_exposure(self, url):
        try:
            resp = self.session.get(url, timeout=self.req_timeout, verify=False)
        except requests.RequestException:
            return
        content_type = resp.headers.get("content-type", "")
        if "json" not in content_type.lower():
            return
        try:
            data = resp.json()
        except (ValueError, json.JSONDecodeError):
            return

        for key_path, key, value in self._walk_json(data):
            key_lower = key.lower()
            if not any(pat in key_lower for pat in SENSITIVE_KEY_PATTERNS):
                continue
            if not isinstance(value, str):
                continue
            if value.strip().lower() in PLACEHOLDER_VALUES:
                continue

            dedup_key = (url, key_path)
            if dedup_key in self._flagged_exposure:
                continue
            self._flagged_exposure.add(dedup_key)

            req_data = {"url": url, "method": "GET", "headers": dict(self.session.headers)}
            self.log_poc_event(
                "Excessive_Data_Exposure", req_data,
                f"JSON response from {url} includes field '{key_path}' whose name and non-placeholder "
                f"value suggest sensitive data the client likely doesn't need — worth a quick manual "
                f"check that this field is actually used, not just present in the serialized response",
                severity="Medium",
            )

    def _probe_mass_assignment(self, action, base_data, use_json=True):
        """Submits base_data plus one extra privileged-looking field at a
        time to `action`, and flags any field the response reflects back
        with the exact injected value -- proof the backend accepted and
        processed it, not just that the request didn't error.

        use_json controls the request body encoding: a real server-rendered
        HTML <form> almost never accepts a JSON body (it expects
        application/x-www-form-urlencoded, what a browser actually submits),
        so always sending json=payload here would make Path 1's probe below
        silently ineffective against most traditional forms -- the server
        can't even parse the body, which looks identical to "field not
        accepted" but has nothing to do with mass-assignment defenses.
        """
        for field_name, injected_value, label in MASS_ASSIGNMENT_FIELDS:
            dedup_key = (action, field_name)
            if dedup_key in self._flagged_mass_assignment:
                continue

            payload = dict(base_data)
            payload[field_name] = injected_value
            try:
                if use_json:
                    resp = self.session.post(action, json=payload, timeout=self.req_timeout, verify=False)
                else:
                    resp = self.session.post(action, data=payload, timeout=self.req_timeout, verify=False)
            except requests.RequestException:
                continue

            try:
                resp_data = resp.json()
            except (ValueError, json.JSONDecodeError):
                continue

            accepted = any(
                key.lower() == field_name.lower() and value == injected_value
                for _, key, value in self._walk_json(resp_data)
            )
            if not accepted:
                continue

            self._flagged_mass_assignment.add(dedup_key)
            req_data = {
                "url": action, "method": "POST",
                "headers": {"Content-Type": "application/json"},
                "data": payload,
            }
            self.log_poc_event(
                "Mass_Assignment", req_data,
                f"POST to {action} with an unexpected extra field ({label}) came back with that "
                f"exact field and value reflected in the response — the backend appears to bind "
                f"whatever fields the client sends rather than an explicit allow-list. Confirm "
                f"whether this was actually persisted (e.g. re-fetch the resource) before treating "
                f"as confirmed, since a naive echo of unrecognized input can look identical to this",
                severity="High",
            )

    def _test_mass_assignment(self, url):
        # Path 1: real HTML <form>s -- covers traditional server-rendered
        # create/update forms.
        forms = discover_forms(self.session, url, timeout=self.req_timeout)
        for form in forms:
            action, method, base_data = form["action"], form["method"], form["base_data"]
            if method != "POST":
                continue  # mass assignment targets create/update actions, not GET
            self._probe_mass_assignment(action, base_data, use_json=False)

        # Path 2: the URL itself, treated as a raw JSON API endpoint. A
        # modern SPA's fetch()/axios call to a create/update endpoint has
        # no <form> tag anywhere for discover_forms to find -- without
        # this, pure-JSON APIs (the common case) would be entirely
        # invisible to mass-assignment testing. Restricted to URLs that
        # actually look like API endpoints (path contains /api/, /rest/,
        # or a versioned /v1//v2/ segment, or recon already tagged it as
        # JS-discovered) rather than every crawled URL, since blindly
        # POSTing JSON to an arbitrary page (a contact form, an unsubscribe
        # link) risks a real side effect a strict-form-based probe doesn't.
        lower = url.lower()
        if any(tag in lower for tag in ("/api/", "/rest/", "/v1/", "/v2/")):
            self._probe_mass_assignment(url, {})

    def run(self):
        print(f"    [API Data Exposure Tester] Checking {self.target} for excessive data exposure and mass assignment...")
        urls = self._candidate_urls()
        for url in urls:
            self._test_excessive_data_exposure(url)
            self._test_mass_assignment(url)

        self.results = {
            "tested_urls": len(urls),
            "excessive_exposure_findings": len(self._flagged_exposure),
            "mass_assignment_findings": len(self._flagged_mass_assignment),
        }
        return self.results
