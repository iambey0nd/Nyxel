"""
Remediation Validator Module for Nyxel.

Retests findings captured in a PRIOR scan's JSON report against the (hopefully
now-fixed) live target, and classifies each as Fixed / Still Vulnerable /
Inconclusive. This closes a real gap: producing a report of vulnerabilities
is only half of a VAPT engagement's value — a real engagement also needs to
verify remediation actually worked before it's considered closed. Until now
this was an honestly-labeled "Not Implemented" placeholder in the UI/CLI
rather than a module silently borrowing another module's output.

Configure with:
    config["remediation_check_report"] = "path/to/dbas_report_YYYYMMDD_HHMMSS.json"

Design constraints, stated honestly rather than glossed over:
  - This replays the EXACT request captured in the original finding
    (method/url/headers/data) and applies a lightweight, per-finding-type
    check. It is NOT a full re-run of the original scanner's discovery logic
    (which may have tried many parameters/paths before landing on the one it
    flagged) — it targets specifically the request that proved the finding,
    which is the right scope for "did THIS get fixed", but a broader
    post-fix regression scan with the relevant module is still worth doing
    for full assurance.
  - IDOR retesting is inherently partial: the original finding's
    request_data captures only the one manipulated-ID URL that succeeded,
    not the paired control-ID request idor_tester.py used to rule out false
    positives. A control comparison can't be reconstructed from that alone,
    so IDOR results default to Inconclusive unless the retest response is
    unambiguous (now blocked outright with a 401/403/redirect-to-login).
"""
import json
import os
import re
import sys
import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from modules.base import BaseModule

SUCCESS_KEYWORDS = ["success", "dashboard", "logout", "welcome", "my account", "profile", "authenticated"]
FAILURE_KEYWORDS = ["invalid", "incorrect", "failed", "denied", "error", "try again", "unauthorized"]
SQL_ERROR_SNIPPETS = ["sql syntax", "mysql", "odbc", "ora-", "postgresql", "sqlite", "unclosed quotation"]

# Statuses this module can assign to a retested finding.
FIXED = "Fixed"
STILL_VULNERABLE = "Still Vulnerable"
INCONCLUSIVE = "Inconclusive"


class RemediationValidatorModule(BaseModule):

    def __init__(self, target: str, config: dict):
        super().__init__(target, config)
        self.report_path = config.get("remediation_check_report", "")
        self.session = requests.Session()
        self.session.headers.update({"User-Agent": "Nyxel-RemediationValidator/1.0"})

    def _load_prior_findings(self):
        if not self.report_path:
            return None, "No 'remediation_check_report' path configured — nothing to retest against."
        if not os.path.exists(self.report_path):
            return None, f"Prior report not found: {self.report_path}"
        try:
            with open(self.report_path, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception as e:
            return None, f"Could not parse prior report '{self.report_path}': {e}"

        pocs = data.get("proof_of_concepts", {})
        findings = []
        for module_name, events in pocs.items():
            for event in events:
                # Never retest our own remediation-validation findings from a
                # prior run of this same module — that would compound.
                if str(event.get("vulnerability", "")).startswith("Remediation_Failed_"):
                    continue
                if not event.get("request_data"):
                    # Older reports generated before request_data was added
                    # to process_events() output have nothing replayable
                    # here — skip rather than silently mis-report.
                    continue
                findings.append({**event, "module": module_name})
        if not findings:
            return [], "Prior report contains no retestable findings (either none were found, or it predates request_data being captured — re-run the baseline scan)."
        return findings, None

    def _replay(self, request_data):
        method = (request_data.get("method") or "GET").upper()
        url = request_data.get("url")
        headers = request_data.get("headers", {}) or {}
        data = request_data.get("data")
        cookies = request_data.get("cookies", {}) or {}
        if not url:
            return None
        try:
            return self.session.request(
                method, url, headers=headers, data=data, cookies=cookies,
                timeout=15, allow_redirects=False, verify=False,
            )
        except requests.RequestException as e:
            return e

    def _follow_if_same_origin(self, resp):
        """For login-style findings only: a redirect is meaningful evidence
        (success vs. failure page) only if we actually look at where it
        lands. Only follow it when the destination is same-origin -- an
        open-redirect finding replayed here should never cause us to
        actually visit an attacker-controlled external host."""
        if resp is None or isinstance(resp, Exception):
            return resp
        if resp.status_code not in (301, 302, 303, 307, 308):
            return resp
        location = resp.headers.get("Location", "")
        if not location:
            return resp
        from urllib.parse import urljoin, urlparse
        dest = urljoin(resp.url, location)
        if urlparse(dest).netloc != urlparse(resp.url).netloc:
            return resp  # external destination -- do not follow
        try:
            return self.session.get(dest, timeout=15, allow_redirects=True, verify=False)
        except requests.RequestException as e:
            return e

    def _build_control_request(self, request_data):
        """
        Build a 'clean' control variant of the captured request: every
        query-string / form-data value replaced with a short benign
        placeholder, so a retest can tell a genuine injection-caused signal
        (500 / SQL error snippet) apart from a pre-existing condition the
        endpoint exhibits regardless of input (e.g. it 500s on any request).
        This is the same baseline discipline sqli_scanner.py itself applies
        at discovery time (see `baseline_db_type` in that module) — this
        module was skipping it on retest, trusting the raw signal alone.
        """
        from urllib.parse import urlparse, urlunparse, parse_qs, urlencode
        control = dict(request_data)
        data = request_data.get("data")
        if isinstance(data, dict) and data:
            control["data"] = {k: "wmctrl1" for k in data}
        else:
            url = request_data.get("url") or ""
            parsed = urlparse(url)
            qs = parse_qs(parsed.query)
            if qs:
                control["url"] = urlunparse(parsed._replace(
                    query=urlencode({k: "wmctrl1" for k in qs})
                ))
        return control

    def _classify(self, finding, resp):
        name = finding.get("vulnerability", "")

        if resp is None:
            return INCONCLUSIVE, "No replayable request captured in the original finding."
        if isinstance(resp, Exception):
            return INCONCLUSIVE, f"Retest request failed to complete: {resp}"

        body = (resp.text or "").lower()

        if name == "SQL_Injection":
            vulnerable_signal = resp.status_code >= 500 or any(s in body for s in SQL_ERROR_SNIPPETS)
            if not vulnerable_signal:
                return FIXED, f"No SQL error pattern on retest (HTTP {resp.status_code})."
            # Signal present -- rule out a pre-existing condition (endpoint
            # 500s / errors regardless of input) before confirming, instead
            # of trusting the raw status/keyword signal on its own.
            control_resp = self._replay(self._build_control_request(finding.get("request_data", {}) or {}))
            if control_resp is None or isinstance(control_resp, Exception):
                return STILL_VULNERABLE, (
                    f"SQL error pattern still present (HTTP {resp.status_code}); a control request "
                    "with the injected value neutralized failed to complete, so a pre-existing "
                    "condition couldn't be ruled out, but the direct evidence is unchanged."
                )
            control_body = (control_resp.text or "").lower()
            control_vulnerable = control_resp.status_code >= 500 or any(s in control_body for s in SQL_ERROR_SNIPPETS)
            if control_vulnerable:
                return INCONCLUSIVE, (
                    f"HTTP {resp.status_code} / SQL error pattern appeared on retest, but the same "
                    "signal also appears on a control request with the injected value neutralized -- "
                    "this looks like a pre-existing condition, not evidence the injection is still "
                    "exploitable. Re-run the SQLi Scanner module directly for a definitive answer."
                )
            return STILL_VULNERABLE, (
                f"SQL error pattern still present (HTTP {resp.status_code}); confirmed absent on a "
                "neutralized control request, so this isn't a pre-existing condition."
            )

        if name == "Reflected_XSS":
            # The payload lives inside the same request_data we just
            # replayed — extract it and check whether it still shows up
            # unescaped in the response, rather than guessing a generic
            # "<script>" string.
            from urllib.parse import unquote
            raw = unquote(str(finding.get("request_data", {})))
            m = re.search(r"(<script>[^<]*</script>|on\w+=\S+|javascript:\S+)", raw, re.IGNORECASE)
            if not m:
                return INCONCLUSIVE, "Could not isolate the original payload string to re-check."
            if m.group(1).lower() in body:
                return STILL_VULNERABLE, "Original payload still reflected unescaped in the response."
            return FIXED, "Original payload no longer reflected unescaped."

        if name == "Open_Redirect":
            if resp.status_code in (301, 302, 303, 307, 308) and resp.headers.get("Location"):
                return STILL_VULNERABLE, f"Still redirects externally to: {resp.headers.get('Location')}"
            return FIXED, f"No longer redirects externally (HTTP {resp.status_code})."

        if name == "IDOR":
            if resp.status_code in (401, 403, 301, 302, 303):
                return FIXED, f"Access to the manipulated ID now blocked (HTTP {resp.status_code})."
            if resp.status_code == 200:
                return INCONCLUSIVE, (
                    "Manipulated ID still returns HTTP 200 — but a control comparison isn't "
                    "reconstructable from the original finding alone, so this alone doesn't confirm "
                    "the access-control gap is still there. Re-run the IDOR Tester module directly "
                    "against this target for a definitive answer."
                )
            return INCONCLUSIVE, f"Unexpected status on retest: HTTP {resp.status_code}"

        if name in ("Credential_Stuffing", "Dictionary_Attack", "Rainbow_Pass_The_Hash"):
            original_url = (finding.get("request_data", {}) or {}).get("url", "")
            resp = self._follow_if_same_origin(resp)
            if isinstance(resp, Exception):
                return INCONCLUSIVE, f"Retest request failed to complete: {resp}"
            body = (resp.text or "").lower()
            final_url = (resp.url or "").lower()
            login_url_tokens = ("login", "signin", "sign-in", "log-in", "auth", "error")
            if any(k in body for k in FAILURE_KEYWORDS) or any(t in final_url for t in login_url_tokens):
                return FIXED, "Replayed credentials no longer authenticate."
            # Same moved_off_login_url discipline as credential_stuffer.py's
            # fixed success check: a status < 400 AND a final URL that
            # actually differs from the login page (not just a keyword
            # match) is much harder to false-positive on than body text
            # alone. Without the status gate, an error page (4xx/5xx) whose
            # URL happens to differ from `original_url` would otherwise be
            # misread as a successful login -- exactly the bug fixed in
            # credential_stuffer.py earlier this session.
            moved_off_login = (
                resp.status_code < 400
                and bool(final_url)
                and final_url.rstrip("/") != original_url.lower().rstrip("/")
            )
            if moved_off_login or any(k in body for k in SUCCESS_KEYWORDS):
                return STILL_VULNERABLE, "Replayed credentials still authenticate successfully."
            # A 4xx client-error status (400/401/403/404/405/422/...) means
            # the server rejected the request outright before any auth
            # logic could have succeeded -- unambiguous non-authentication,
            # not merely "no keyword matched." Treating this as merely
            # Inconclusive undersells a clear result (e.g. the endpoint
            # doesn't even accept this method/path, so it plainly isn't a
            # working credential vector).
            if 400 <= resp.status_code < 500:
                return FIXED, f"Server rejected the replayed request outright (HTTP {resp.status_code}); no authentication occurred."
            return INCONCLUSIVE, f"Ambiguous response on retest (HTTP {resp.status_code}); manual verification recommended."

        return INCONCLUSIVE, f"No type-specific retest logic for '{name}' yet; manual verification recommended."

    def run(self):
        findings, err = self._load_prior_findings()
        if err and findings is None:
            print(f"    [Remediation Validator] {err}")
            self.results = {"error": err, "retested": 0}
            return self.results
        if err:
            print(f"    [Remediation Validator] {err}")
            self.results = {"retested": 0, "details": []}
            return self.results

        print(f"    [Remediation Validator] Retesting {len(findings)} finding(s) from {self.report_path}...")
        details = []
        counts = {FIXED: 0, STILL_VULNERABLE: 0, INCONCLUSIVE: 0}

        for finding in findings:
            resp = self._replay(finding.get("request_data", {}) or {})
            status, reason = self._classify(finding, resp)
            counts[status] += 1
            details.append({
                "name": finding.get("vulnerability"),
                "module": finding.get("module"),
                "original_metric": finding.get("metric"),
                "retest_status": status,
                "retest_reason": reason,
            })
            print(f"      - {finding.get('vulnerability')} ({finding.get('module')}): {status} — {reason}")

            if status == STILL_VULNERABLE:
                self.log_poc_event(
                    f"Remediation_Failed_{finding.get('vulnerability', 'Unknown')}",
                    finding.get("request_data", {}) or {},
                    f"Previously reported finding was retested and is STILL present: {reason}",
                    severity=finding.get("severity", "Medium"),
                )

        self.results = {
            "source_report": self.report_path,
            "retested": len(findings),
            "summary": counts,
            "details": details,
        }
        return self.results
