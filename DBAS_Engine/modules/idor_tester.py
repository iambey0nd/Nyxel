"""
IDOR (Insecure Direct Object Reference) Tester Module for Nyxel.

Tests API endpoints for authorization bypass by manipulating resource
identifiers (numeric IDs, UUIDs) in URLs and request parameters.
Detects horizontal privilege escalation by accessing resources that
should require different authorization.
"""

from urllib.parse import urlparse, urljoin
import sys
import os
import re
import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from modules.base import BaseModule


# Common API path patterns that contain resource IDs
ID_PATH_PATTERNS = [
    r'/api/(?:v\d+/)?(\w+)/(\d+)',           # /api/v1/users/123
    r'/(\w+)/(\d+)(?:/|$)',                    # /users/123
    # UUID
    r'/(\w+)/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})',
]

# Common endpoint patterns to test
COMMON_IDOR_PATHS = [
    "/api/users/{id}",
    "/api/user/{id}",
    "/api/profile/{id}",
    "/api/account/{id}",
    "/api/orders/{id}",
    "/api/order/{id}",
    "/api/documents/{id}",
    "/api/files/{id}",
    "/api/messages/{id}",
    "/api/data/{id}",
    "/users/{id}",
    "/profile/{id}",
    "/account/{id}",
]


class IDORTesterModule(BaseModule):
    """
    Module: IDOR Tester.
    Tests for Insecure Direct Object References by manipulating resource IDs.
    """

    def __init__(self, target: str, config: dict):
        super().__init__(target, config)
        self.req_timeout = self.config.get("idor_timeout", 10)
        self.test_ids = self.config.get("idor_test_ids", [1, 2, 3, 100, 999])
        self.session = self.get_http_session()
        self.session.headers.update({
            "Accept": "application/json, text/html, */*",
        })

    @property
    def display_name(self):
        return "IDOR Tester"

    def _extract_ids_from_url(self, url):
        """
        Extract any numeric or UUID IDs from the target URL path, recording
        the ID's exact character span within `url` (not just its string
        value) -- needed so a later ID substitution can replace precisely
        that occurrence. A naive url.replace(f"/{original_id}", ...) would
        replace EVERY occurrence of that substring: for /api/v1/users/1,
        replacing "/1" also corrupts the unrelated "/v1/" version segment,
        silently testing a mangled URL instead of the intended one.
        """
        parsed = urlparse(url)
        path = parsed.path
        path_offset = url.index(path) if path else 0

        found_ids = []
        for pattern in ID_PATH_PATTERNS:
            for m in re.finditer(pattern, path):
                groups = m.groups()
                if len(groups) == 2:
                    resource_type, resource_id = groups
                    found_ids.append({
                        "resource": resource_type,
                        "id": resource_id,
                        "pattern": pattern,
                        "id_start": path_offset + m.start(2),
                        "id_end": path_offset + m.end(2),
                    })
        return found_ids

    def _test_id_enumeration(self, base_url, resource_path, test_ids):
        """Test sequential ID access on a resource endpoint."""
        findings = []
        responses = {}

        for test_id in test_ids:
            url = base_url.rstrip(
                "/") + resource_path.replace("{id}", str(test_id))
            try:
                resp = self.session.get(
                    url, timeout=self.req_timeout, verify=False)
                responses[test_id] = {
                    "status": resp.status_code,
                    "length": len(resp.text),
                    "has_data": resp.status_code == 200 and len(resp.text) > 50,
                }
            except requests.RequestException:
                responses[test_id] = {"status": "error",
                                      "length": 0, "has_data": False}

        # Analyze: if multiple IDs return 200 with different content, IDOR is likely
        successful_ids = [tid for tid, r in responses.items()
                          if r.get("status") == 200 and r.get("has_data")]

        if len(successful_ids) >= 2:
            # Check content varies (not just a generic page)
            lengths = [responses[tid]["length"] for tid in successful_ids]
            has_variety = max(lengths) != min(lengths) if lengths else False

            if has_variety:
                # Reaching ≥2 sequential resources with varying content is
                # not on its own evidence of broken access control -- a
                # legitimately PUBLIC resource (a public profile, a blog
                # post, a product page) behaves identically. The
                # discriminating question is whether this endpoint is
                # gated by identity AT ALL: does a request with NO session
                # get the same access our (possibly authenticated) session
                # did? If an anonymous request succeeds too, nothing here
                # is actually authorization-gated, so there's no bypass to
                # report. Only when access requires a session but doesn't
                # check WHICH session -- i.e. anonymous is blocked but we
                # can still enumerate resources beyond our own -- is this
                # real IDOR evidence, mirroring the sound differential
                # _test_cross_session_access already uses elsewhere.
                probe_id = successful_ids[0]
                probe_url = base_url.rstrip("/") + resource_path.replace("{id}", str(probe_id))
                try:
                    anon_resp = requests.get(probe_url, timeout=self.req_timeout, verify=False)
                    anon_also_succeeds = anon_resp.status_code == 200 and len(anon_resp.text) > 50
                except requests.RequestException:
                    anon_also_succeeds = False

                if anon_also_succeeds:
                    # Not an IDOR: a plain anonymous request gets the same
                    # access, so this is public content, not a broken
                    # authorization check. Return WITHOUT recording a finding —
                    # appending an informational "not vulnerable" entry here
                    # still counted toward the module's finding total and
                    # flipped results["vulnerable"] = True (and the report's
                    # "access control audits completed with findings" summary),
                    # even though no PoC was ever logged. A non-finding must not
                    # inflate the result.
                    return findings

                finding = {
                    "endpoint": resource_path,
                    "accessible_ids": successful_ids,
                    "total_tested": len(test_ids),
                    "responses": responses,
                    "vulnerability": "Sequential ID enumeration — multiple resources accessible without auth differentiation",
                }
                findings.append(finding)

                # Log PoC for the first accessible ID
                poc_url = base_url.rstrip(
                    "/") + resource_path.replace("{id}", str(successful_ids[0]))
                req_data = {
                    "url": poc_url,
                    "method": "GET",
                    "headers": dict(self.session.headers),
                }
                self.log_poc_event(
                    "IDOR", req_data,
                    f"IDOR on {resource_path} — accessed IDs: {successful_ids} "
                    f"(confirmed access-gated: anonymous request to the same resource was refused)",
                    severity="High"
                )

        return findings

    def _test_id_manipulation_in_target(self, url):
        """If the target URL itself contains an ID (in path or query), try changing it."""
        findings = []
        extracted = self._extract_ids_from_url(url)
        
        # 1. Path-based ID manipulation
        for item in extracted:
            original_id = item["id"]
            resource = item["resource"]

            test_ids_to_try = []
            try:
                original_int = int(original_id)
                test_ids_to_try = [
                    original_int - 1, original_int + 1,
                    original_int + 2, original_int + 10,
                ]
            except ValueError:
                # UUID
                continue

            id_start, id_end = item["id_start"], item["id_end"]
            for new_id in test_ids_to_try:
                if new_id < 0:
                    continue
                modified_url = url[:id_start] + str(new_id) + url[id_end:]
                try:
                    resp = self.session.get(
                        modified_url, timeout=self.req_timeout, verify=False)
                    if resp.status_code == 200 and len(resp.text) > 50:
                        # Control check: an endpoint that ignores the ID and
                        # always renders the same generic page (a common,
                        # completely non-vulnerable pattern for public
                        # content — blog posts, product pages, etc.) would
                        # ALSO return 200 for an almost-certainly-nonexistent
                        # ID. Without ruling that out, a plain public page
                        # gets flagged as "IDOR" just for returning 200 on
                        # any ID at all, which isn't an authorization
                        # bypass — it's the page working as intended.
                        control_id = original_int + 999999937
                        control_url = url[:id_start] + str(control_id) + url[id_end:]
                        control_looks_same = False
                        try:
                            control_resp = self.session.get(
                                control_url, timeout=self.req_timeout, verify=False)
                            if control_resp.status_code == 200:
                                control_looks_same = abs(len(control_resp.text) - len(resp.text)) < max(50, len(resp.text) * 0.05)
                        except requests.RequestException:
                            pass
                        if control_looks_same:
                            continue
                        finding = {
                            "endpoint": url,
                            "type": "path_parameter",
                            "original_id": original_id,
                            "accessed_id": new_id,
                            "resource_type": resource,
                            "status": resp.status_code,
                        }
                        findings.append(finding)

                        req_data = {
                            "url": modified_url,
                            "method": "GET",
                            "headers": dict(self.session.headers),
                        }
                        self.log_poc_event(
                            "IDOR", req_data,
                            f"IDOR: Changed {resource} ID from {original_id} to {new_id} — got 200 OK",
                            severity="High"
                        )
                        break
                except requests.RequestException:
                    continue

        # 2. Query-string parameter ID manipulation (e.g. ?post=600)
        from urllib.parse import urlparse, parse_qs, urlencode, urlunparse
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        
        id_params = ['post', 'id', 'user', 'account', 'file', 'doc', 'order', 'profile']
        tampered_params = {}
        
        for k, vals in params.items():
            if k.lower() in id_params and vals:
                val = vals[0]
                try:
                    val_int = int(val)
                    # Try adjacent IDs
                    for offset in [-1, 1, 2, 5]:
                        test_val = val_int + offset
                        if test_val < 0:
                            continue
                        
                        # Rebuild URL query with the tampered parameter
                        new_params = dict(params)
                        new_params[k] = [str(test_val)]
                        new_query = urlencode(new_params, doseq=True)
                        modified_url = urlunparse((
                            parsed.scheme, parsed.netloc, parsed.path,
                            parsed.params, new_query, parsed.fragment
                        ))
                        
                        try:
                            resp = self.session.get(modified_url, timeout=self.req_timeout, verify=False)
                            if resp.status_code == 200 and len(resp.text) > 50:
                                # Verify the output differs from a basic 404 or empty redirect
                                if not any(err in resp.text.lower() for err in ["not found", "error", "invalid"]):
                                    # Same control check as the path-based
                                    # case above: rule out an endpoint that
                                    # just ignores the parameter and always
                                    # renders the same generic page.
                                    control_val = val_int + 999999937
                                    control_params = dict(params)
                                    control_params[k] = [str(control_val)]
                                    control_query = urlencode(control_params, doseq=True)
                                    control_url = urlunparse((
                                        parsed.scheme, parsed.netloc, parsed.path,
                                        parsed.params, control_query, parsed.fragment
                                    ))
                                    control_looks_same = False
                                    try:
                                        control_resp = self.session.get(control_url, timeout=self.req_timeout, verify=False)
                                        if control_resp.status_code == 200:
                                            control_looks_same = abs(len(control_resp.text) - len(resp.text)) < max(50, len(resp.text) * 0.05)
                                    except requests.RequestException:
                                        pass
                                    if control_looks_same:
                                        continue
                                    finding = {
                                        "endpoint": url,
                                        "type": "query_parameter",
                                        "parameter_key": k,
                                        "original_value": val,
                                        "accessed_value": test_val,
                                        "status": resp.status_code,
                                    }
                                    findings.append(finding)
                                    
                                    req_data = {
                                        "url": modified_url,
                                        "method": "GET",
                                        "headers": dict(self.session.headers),
                                    }
                                    self.log_poc_event(
                                        "IDOR", req_data,
                                        f"IDOR: Changed query parameter '{k}' from {val} to {test_val} — got 200 OK",
                                        severity="High"
                                    )
                                    break
                        except requests.RequestException:
                            continue
                except ValueError:
                    continue

        return findings

    def _test_json_body_id_manipulation(self, url, method, example_body, numeric_id_fields):
        """
        Schema-aware IDOR against a JSON-RPC-style POST/PUT/PATCH body (see
        sqli_scanner.py's _test_json_body_injection for why the JSON-body
        surface needs its own path at all -- every other IDOR check here
        works on a URL path/query ID, which a typed JSON object has none of).

        numeric_id_fields are schema-declared integer/number fields whose
        NAME looks like an ID (userId, orderId, ...) and that carry a real
        numeric value in the example -- mutating them to a nearby value and
        comparing against a control ID (same discipline
        _test_id_manipulation_in_target uses) rules out an endpoint that
        just renders the same generic content for any ID, which would
        otherwise look identical to a real cross-ID access bypass.
        """
        findings = []
        for field in numeric_id_fields:
            original_value = example_body.get(field)
            if not isinstance(original_value, (int, float)):
                continue
            try:
                original_int = int(original_value)
            except (TypeError, ValueError):
                continue

            for offset in (-1, 1, 2, 10):
                new_id = original_int + offset
                if new_id < 0:
                    continue
                test_body = dict(example_body)
                test_body[field] = new_id
                try:
                    resp = self.session.request(method, url, json=test_body, timeout=self.req_timeout, verify=False)
                except requests.RequestException:
                    continue
                if resp.status_code != 200 or len(resp.text) <= 50:
                    continue

                # Control: a definitely-different, far-off ID. If it looks
                # the same as the mutated-ID response, this endpoint just
                # renders generic content regardless of ID -- not IDOR.
                control_id = original_int + 999999937
                control_body = dict(example_body)
                control_body[field] = control_id
                try:
                    control_resp = self.session.request(method, url, json=control_body, timeout=self.req_timeout, verify=False)
                    # A lower/tighter bar than _test_id_manipulation_in_target's
                    # HTML-page threshold (max(50, 5%)) -- that was tuned for
                    # full rendered pages, where 50 bytes of template noise is
                    # nothing. A compact JSON API response can be under 150
                    # bytes total, where a genuine per-ID content difference
                    # (a few distinct field values) is itself only a few dozen
                    # bytes -- the HTML-page threshold would swallow real
                    # evidence as "looks the same" (confirmed empirically:
                    # a 24-byte difference on a 111-byte response tripped it).
                    # Same "compact JSON needs its own bar" precedent this
                    # module already uses in _test_cross_session_access.
                    control_looks_same = (
                        control_resp.status_code == 200
                        and abs(len(control_resp.text) - len(resp.text)) < max(10, len(resp.text) * 0.05)
                    )
                except requests.RequestException:
                    control_looks_same = False
                if control_looks_same:
                    continue

                finding = {
                    "endpoint": url, "type": "json_body_id_manipulation",
                    "field": field, "original_value": original_int,
                    "accessed_value": new_id, "status": resp.status_code,
                    "method": method,
                }
                findings.append(finding)
                req_data = {
                    "url": url, "method": method,
                    "headers": {"Content-Type": "application/json"},
                    "data": test_body,
                }
                self.log_poc_event(
                    "IDOR", req_data,
                    f"IDOR: JSON body field '{field}' ({method} {url}) changed from {original_int} to "
                    f"{new_id} — got substantive HTTP 200, distinct from a control response using an "
                    f"unrelated ID ({control_id})",
                    severity="High"
                )
                break
        return findings

    def _test_cross_session_access(self, urls_to_probe):
        """
        The strongest possible IDOR proof: does a SECOND, independently
        authenticated user's session (config["secondary_session_cookie"])
        return valid, substantive data for a URL that was only discovered
        under the FIRST session's authenticated crawl?

        Every other check in this module is a heuristic run from a single
        identity — sequential-ID enumeration and control-response comparison
        are suggestive, but neither can distinguish "broken per-user
        authorization" from "this happens to be public content" as cleanly
        as literally proving a second real account can read the first
        account's data. That's what an actual pentest engagement is paid to
        demonstrate, and it needs a second session to demonstrate at all —
        without config["secondary_session_cookie"], this check is skipped
        rather than faked.
        """
        findings = []
        secondary_cookie_str = self.config.get("secondary_session_cookie", "")
        if not secondary_cookie_str:
            return findings

        secondary_session = self.get_http_session()
        cookies = {}
        for chunk in secondary_cookie_str.split(";"):
            chunk = chunk.strip()
            if "=" in chunk:
                k, v = chunk.split("=", 1)
                cookies[k.strip()] = v.strip()
        if cookies:
            requests.utils.add_dict_to_cookiejar(secondary_session.cookies, cookies)

        anon_session = requests.Session()

        try:
            for url in urls_to_probe:
                if not self._extract_ids_from_url(url):
                    continue  # only meaningful for URLs that reference a specific resource ID
                try:
                    secondary_resp = secondary_session.get(url, timeout=self.req_timeout, verify=False)
                except requests.RequestException:
                    continue

                # A lower bar than the module's other "has_data" checks
                # (which use >50 for guessed HTML endpoints): a compact JSON
                # API response like {"user":"alice","secret":"..."} is
                # exactly the shape a real per-resource IDOR leak takes, and
                # can legitimately be under 50 bytes.
                if not (secondary_resp.status_code == 200 and len(secondary_resp.text) > 20):
                    continue

                # Rule out "this endpoint has no authentication at all" — a
                # real, separately-worth-flagging bug, but a DIFFERENT one
                # from "a second authenticated identity has excess access."
                # If a plain, cookie-less request gets the same free pass,
                # the second session's cookies were never actually the thing
                # granting access, so this isn't session-based IDOR proof.
                try:
                    anon_resp = anon_session.get(url, timeout=self.req_timeout, verify=False)
                except requests.RequestException:
                    anon_resp = None
                anon_also_succeeds = (
                    anon_resp is not None and anon_resp.status_code == 200 and len(anon_resp.text) > 20
                )
                if anon_also_succeeds:
                    continue

                finding = {
                    "endpoint": url,
                    "type": "cross_session_access",
                    "vulnerability": "A second, independently authenticated session (a different user "
                                      "account) accessed a resource discovered under a different session's "
                                      "context and received a valid, substantive response — direct evidence "
                                      "of missing per-user object-level authorization. (An anonymous, "
                                      "cookie-less request to the same URL was confirmed NOT to succeed, "
                                      "ruling out 'this endpoint just has no auth at all' as the explanation.)",
                }
                findings.append(finding)
                req_data = {
                    "url": url, "method": "GET",
                    "headers": dict(secondary_session.headers),
                    "cookies": cookies,
                }
                self.log_poc_event(
                    "IDOR_Cross_Session", req_data,
                    f"Second authenticated session (different user account) accessed {url} — "
                    f"resource discovered under a different session's context",
                    severity="Critical"
                )
        finally:
            secondary_session.close()
            anon_session.close()
        return findings

    def run(self):
        print(f"    [IDOR Tester] Starting access control & IDOR tests on {self.target}...")

        results = {
            "url_id_manipulation": [],
            "endpoint_enumeration": [],
            "cross_session_access": [],
            "summary": "",
        }

        try:
            parsed = urlparse(self.target)
            base = f"{parsed.scheme}://{parsed.netloc}"

            # 1. Real discovered surface first: mutate IDs found in the target
            # URL itself and in every page/endpoint recon actually crawled
            # (config["crawled_pages_list"]), instead of only guessing.
            urls_to_probe = [self.target]
            json_body_targets = {}
            crawled_list = self.config.get("crawled_pages_list", [])
            for page in crawled_list:
                if isinstance(page, dict):
                    url = page.get("url")
                    if url and url not in urls_to_probe:
                        urls_to_probe.append(url)
                    if url and page.get("json_body_example") and page.get("json_body_numeric_id_fields"):
                        json_body_targets[url] = {
                            "method": page.get("json_body_method", "POST"),
                            "example": page["json_body_example"],
                            "numeric_id_fields": page["json_body_numeric_id_fields"],
                        }

            print(f"    [IDOR Tester] Probing {len(urls_to_probe)} discovered endpoint(s) for ID manipulation.")
            for url in urls_to_probe:
                manip_findings = self._test_id_manipulation_in_target(url)
                if manip_findings:
                    results["url_id_manipulation"].extend(manip_findings)

                json_target = json_body_targets.get(url)
                if json_target:
                    json_findings = self._test_json_body_id_manipulation(
                        url, json_target["method"], json_target["example"], json_target["numeric_id_fields"]
                    )
                    if json_findings:
                        results["url_id_manipulation"].extend(json_findings)

            if json_body_targets:
                print(f"    [IDOR Tester] Tested {len(json_body_targets)} schema-discovered JSON request "
                      f"body endpoint(s) with numeric ID field(s) (OpenAPI-derived).")

            # 2. Fallback/guessed endpoint enumeration: only useful when the
            # target exposes common REST-style resource paths. Kept as a
            # secondary check alongside (not instead of) the real surface above.
            common_paths_to_test = list(COMMON_IDOR_PATHS) + ["/wp-json/wp/v2/users/{id}"]
            for endpoint_path in common_paths_to_test:
                enum_findings = self._test_id_enumeration(base, endpoint_path, self.test_ids)
                if enum_findings:
                    results["endpoint_enumeration"].extend(enum_findings)

            results["cross_session_access"] = self._test_cross_session_access(urls_to_probe)
            if not self.config.get("secondary_session_cookie"):
                results["cross_session_note"] = (
                    "Skipped: no config['secondary_session_cookie'] supplied. This is the strongest "
                    "IDOR check available (proving a second real account can read the first account's "
                    "data) but needs a second authenticated session to run at all."
                )

            total = len(results["url_id_manipulation"]) + \
                len(results["endpoint_enumeration"]) + \
                len(results["cross_session_access"])

            if total > 0 or len(self.poc_events) > 0:
                results["summary"] = "Access control audits completed with findings."
                results["vulnerable"] = True
            else:
                results["summary"] = "No access control vulnerabilities detected"
                results["vulnerable"] = False
        finally:
            self.session.close()

        self.results = results
        return self.results
