"""
File Upload Vulnerability Tester Module for Nyxel.

Tests every discovered <form> with a file input for unrestricted file
upload: does the application accept a dangerous file type, and — if it
does — is the stored file both reachable and SERVER-SIDE EXECUTED?

This is inherently a three-step vulnerability class, and the module is
structured around that instead of collapsing it into "upload returned 200":

  1. UPLOAD: submit a payload file using several extension/content-type
     bypass techniques (double extension, alternate executable extensions,
     case variation, magic-byte spoofing) alongside one unmodified,
     obviously-dangerous baseline (a plain .php upload) so a target that
     already accepts anything doesn't need the bypass tricks credited to it.

  2. LOCATE: find where the file actually landed — first by parsing the
     upload response for a path/URL containing the filename (most upload
     UIs show a link or return one in a JSON response), falling back to a
     short list of conventional upload directories.

  3. CONFIRM: fetch the located file and check for the embedded canary
     string. Two distinct outcomes, reported at different severities:
       - Canary present WITHOUT its literal `<?php ... ?>` (or language
         equivalent) wrapper surviving -> the payload was EXECUTED by the
         server. This is Critical: full remote code execution.
       - Canary present WITH the wrapper still literally visible in the
         response -> the file was stored and served as static content, not
         executed. Still a real vulnerability (arbitrary file type
         acceptance enables stored XSS via .html/.svg, defacement, storage
         abuse) but reported as High, not Critical/RCE, since the report
         shouldn't claim code execution it didn't actually observe.
"""

import sys
import os
import re
import uuid
import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
from urllib.parse import urljoin, urlparse

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from modules.base import BaseModule, discover_forms


def _payload_bytes(canary: str, lang: str) -> bytes:
    markers = {
        "php": f'<?php echo "NYXEL_UPLOAD_{canary}"; ?>',
        "jsp": f'<% out.println("NYXEL_UPLOAD_{canary}"); %>',
        "asp": f'<% Response.Write("NYXEL_UPLOAD_{canary}") %>',
        "aspx": f'<%@ Page Language="C#" %><% Response.Write("NYXEL_UPLOAD_{canary}"); %>',
    }
    return markers[lang].encode()


def _build_upload_variants(canary: str) -> list:
    """
    Returns (filename, content_bytes, content_type, technique_label) tuples.
    Kept to a curated, high-signal set rather than every possible
    combination — this module already does 3 requests per upload (submit,
    then usually 1-2 location guesses), so the variant count directly
    multiplies total request volume.
    """
    php_payload = _payload_bytes(canary, "php")
    gif_magic_bytes_payload = b"GIF89a;\n" + php_payload  # bypasses magic-byte-only image checks

    variants = [
        ("shell.php", php_payload, "application/x-php", "baseline_php"),
        ("shell.PHP", php_payload, "application/x-php", "case_variation"),
        ("shell.phtml", php_payload, "application/octet-stream", "alt_php_extension"),
        ("shell.php5", php_payload, "application/octet-stream", "alt_php_extension"),
        ("shell.jpg.php", php_payload, "application/octet-stream", "double_extension"),
        ("shell.php.jpg", php_payload, "image/jpeg", "double_extension_trailing_image"),
        ("shell.gif.php", gif_magic_bytes_payload, "image/gif", "magic_byte_spoof"),
        ("shell.jsp", _payload_bytes(canary, "jsp"), "application/octet-stream", "baseline_jsp"),
        ("shell.aspx", _payload_bytes(canary, "aspx"), "application/octet-stream", "baseline_aspx"),
    ]
    return variants


COMMON_UPLOAD_DIRS = [
    "uploads", "upload", "files", "media", "static/uploads", "assets/uploads",
    "wp-content/uploads", "hackable/uploads",  # last one: DVWA's own fixed upload path
    "data/uploads", "public/uploads", "user_uploads", "attachments",
]


class FileUploadTesterModule(BaseModule):
    """
    Module: File Upload Tester.
    Tests discovered upload forms for unrestricted file type acceptance and
    confirms server-side execution where the uploaded file can be located.
    """

    def __init__(self, target: str, config: dict):
        super().__init__(target, config)
        self.req_timeout = self.config.get("upload_timeout", 12)
        self.session = self.get_http_session()

    @property
    def display_name(self):
        return "File Upload Tester"

    def _find_upload_forms(self, url):
        """
        discover_forms() (base.py) doesn't track file-type inputs — it's
        built for text-field injection testing. Do a lightweight second
        pass here specifically for <input type="file">, since upload forms
        need multipart handling entirely different from the urlencoded
        form_data discover_forms() prepares.
        """
        try:
            resp = self.session.get(url, timeout=self.req_timeout, verify=False)
        except requests.RequestException:
            return []
        try:
            from bs4 import BeautifulSoup
            soup = BeautifulSoup(resp.text, "lxml")
        except Exception:
            return []

        upload_forms = []
        for form_tag in soup.find_all("form"):
            file_fields = form_tag.find_all("input", {"type": "file"})
            if not file_fields:
                continue
            action_attr = form_tag.get("action") or ""
            action = urljoin(url, action_attr) if action_attr else url
            # Same scope guard as base.py's discover_forms(): an absolute
            # action="https://third-party.example/upload" (a widget/embed
            # on an otherwise in-scope page) resolves to that OTHER host.
            # This is a SEPARATE form-discovery pass from discover_forms()
            # (file-input handling needs multipart, which that shared
            # helper doesn't do) and did not inherit that fix -- meaning an
            # embedded third-party upload widget would get sent a REAL
            # multipart file upload, not just a probe parameter.
            if urlparse(action).hostname != urlparse(url).hostname:
                continue
            method = (form_tag.get("method") or "POST").strip().upper()
            if method != "POST":
                method = "POST"  # file uploads are POST in practice regardless of a stray GET markup bug

            other_fields = {}
            for tag in form_tag.find_all(["input", "textarea", "select"]):
                if tag in file_fields:
                    continue
                name = tag.get("name")
                if not name:
                    continue
                field_type = (tag.get("type") or "text").lower()
                if field_type in ("submit", "button", "reset", "image"):
                    if field_type == "submit" and name not in other_fields:
                        other_fields[name] = tag.get("value", "Submit")
                    continue
                other_fields[name] = tag.get("value", "dbastest")

            file_field_name = file_fields[0].get("name", "file")
            upload_forms.append({
                "page_url": url, "action": action, "method": method,
                "file_field_name": file_field_name, "other_fields": other_fields,
            })
        return upload_forms

    def _locate_uploaded_file(self, upload_response_text, page_url, action_url, filename):
        """
        Returns a list of candidate URLs the uploaded file might now be
        reachable at, in priority order (response-derived guesses first —
        those are actual evidence, not blind guesses).
        """
        candidates = []

        # 1a. Anything in the response that looks like a path/URL containing
        # our filename (href="...", src="...", or a bare JSON string value).
        for match in re.findall(r'["\']([^"\']*' + re.escape(filename) + r'[^"\']*)["\']', upload_response_text):
            candidates.append(urljoin(action_url, match))

        # 1b. Plain-text success messages that AREN'T quoted — e.g. DVWA's
        # own upload page literally prints
        # "../../hackable/uploads/shell.php succesfully uploaded!" with no
        # quotes around the path at all. Matches a bare path-looking token
        # (word chars, dots, slashes, hyphens) ending in the filename.
        for match in re.findall(r'[\w./\\-]*' + re.escape(filename), upload_response_text):
            candidates.append(urljoin(action_url, match))

        # 2. Conventional upload directories, relative to both the page and
        # the site root.
        site_root = f"{urlparse(page_url).scheme}://{urlparse(page_url).netloc}"
        for d in COMMON_UPLOAD_DIRS:
            candidates.append(urljoin(site_root + "/", f"{d}/{filename}"))
            candidates.append(urljoin(page_url, f"{d}/{filename}"))
            candidates.append(urljoin(page_url, filename))  # same directory as the form page

        # de-dup, preserve order
        return list(dict.fromkeys(candidates))

    def _confirm_execution(self, url, canary, php_marker):
        """
        Returns 'executed', 'stored_unexecuted', or None.
        `php_marker` is the literal source text that would survive if the
        server served the file as static content instead of running it.
        """
        import html as _html
        try:
            resp = self.session.get(url, timeout=self.req_timeout, verify=False)
        except requests.RequestException:
            return None
        if resp.status_code != 200 or f"NYXEL_UPLOAD_{canary}" not in resp.text:
            return None
        # The payload is a literal echo of the canary string, so the
        # canary substring alone is identical whether the server actually
        # RAN it or just reflected/previewed the uploaded content back --
        # only the wrapper syntax around it differs. Checking for the
        # exact raw source string alone missed the common case of a
        # preview/reflection endpoint HTML-escaping the response (`<`
        # becomes `&lt;`, etc.): the canary substring survives escaping,
        # but the literal `php_marker` no longer matches, and the old
        # check misread that as proof of execution -- a Critical RCE
        # finding for what was actually just an escaped echo.
        if php_marker in resp.text or _html.escape(php_marker) in resp.text:
            return "stored_unexecuted"
        return "executed"

    def _post_upload(self, action, data, files):
        """
        POSTs the upload WITHOUT letting `requests` auto-follow a redirect —
        confirmed during validation that this matters: Apache 301-redirects
        DVWA's own upload endpoint from /vulnerabilities/upload to
        /vulnerabilities/upload/ (a trailing-slash canonicalization, common
        in plenty of real frameworks, not a DVWA quirk), and `requests`
        converts a POST to a GET when following a 301/302 by default per
        the requests/urllib3 redirect-handling convention — which silently
        drops the entire file upload. A form whose action resolves to a
        pre-redirect URL (exactly what happens when a page gets crawled
        without its canonical trailing slash) would then always look "not
        vulnerable" regardless of the target's real behavior. Manually
        re-POSTing (not re-GETing) to a 301/302 Location preserves the
        upload; a 307/308 is method-preserving by spec already and
        `requests` handles those correctly on its own.
        """
        resp = self.session.post(
            action, data=data, files=files,
            timeout=self.req_timeout, verify=False, allow_redirects=False,
        )
        if resp.status_code in (301, 302, 303) and resp.headers.get("Location"):
            redirect_url = urljoin(action, resp.headers["Location"])
            resp = self.session.post(
                redirect_url, data=data, files=files,
                timeout=self.req_timeout, verify=False, allow_redirects=True,
            )
        return resp

    def _test_upload_form(self, form):
        findings = []
        action, method = form["action"], form["method"]
        file_field, other_fields = form["file_field_name"], form["other_fields"]

        for filename, content, content_type, technique in _build_upload_variants(uuid.uuid4().hex[:10]):
            canary = re.search(r"NYXEL_UPLOAD_(\w+)", content.decode(errors="ignore"))
            canary = canary.group(1) if canary else ""
            php_marker = content.decode(errors="ignore")  # the literal source, for the "not executed" check

            files = {file_field: (filename, content, content_type)}
            try:
                resp = self._post_upload(action, other_fields, files)
            except requests.RequestException:
                continue

            if resp.status_code >= 400:
                continue  # rejected outright — not vulnerable via this technique

            candidates = self._locate_uploaded_file(resp.text, form["page_url"], action, filename)
            for candidate_url in candidates[:15]:  # bound the location-guessing fan-out per upload
                outcome = self._confirm_execution(candidate_url, canary, php_marker)
                if outcome is None:
                    continue

                if outcome == "executed":
                    finding = {
                        "technique": technique, "filename": filename,
                        "stored_url": candidate_url, "confirmed": "executed",
                    }
                    findings.append(finding)
                    req_data = {"url": action, "method": "POST", "data": other_fields,
                                "files": {file_field: filename}}
                    self.log_poc_event(
                        "File_Upload_RCE", req_data,
                        f"Unrestricted file upload ({technique}: '{filename}') led to CONFIRMED remote "
                        f"code execution — payload ran server-side at {candidate_url}",
                        severity="Critical"
                    )
                else:
                    finding = {
                        "technique": technique, "filename": filename,
                        "stored_url": candidate_url, "confirmed": "stored_unexecuted",
                    }
                    findings.append(finding)
                    req_data = {"url": action, "method": "POST", "data": other_fields,
                                "files": {file_field: filename}}
                    self.log_poc_event(
                        "File_Upload_Unrestricted_Type", req_data,
                        f"Unrestricted file upload ({technique}: '{filename}') accepted and stored at "
                        f"{candidate_url}, served as static content (not executed) — still enables "
                        f"stored content attacks (e.g. HTML/SVG-based stored XSS) and storage abuse",
                        severity="High"
                    )
                break  # one confirmed location per upload attempt is enough

        return findings

    def run(self):
        print(f"    [File Upload Tester] Starting file upload tests on {self.target}...")

        results = {"findings": [], "forms_tested": 0, "summary": ""}

        urls_to_scan = [self.target]
        crawled_list = self.config.get("crawled_pages_list", [])
        for page in crawled_list:
            if isinstance(page, dict):
                url = page.get("url")
                if url and url not in urls_to_scan:
                    urls_to_scan.append(url)

        print(f"    [File Upload Tester] Scanning {len(urls_to_scan)} page(s) for upload forms.")

        upload_forms = []
        for url in urls_to_scan:
            upload_forms.extend(self._find_upload_forms(url))

        print(f"    [File Upload Tester] Found {len(upload_forms)} upload form(s) to test.")
        results["forms_tested"] = len(upload_forms)

        for form in upload_forms:
            results["findings"].extend(self._test_upload_form(form))

        total = len(results["findings"])
        executed = sum(1 for f in results["findings"] if f["confirmed"] == "executed")
        if total > 0:
            results["summary"] = (
                f"Found {total} file upload vulnerability(ies)"
                + (f" ({executed} with confirmed code execution)" if executed else "")
            )
            results["vulnerable"] = True
        elif upload_forms:
            results["summary"] = f"No file upload vulnerabilities detected across {len(upload_forms)} form(s)"
            results["vulnerable"] = False
        else:
            results["summary"] = "No file upload forms discovered"
            results["vulnerable"] = False

        self.session.close()
        self.results = results
        return self.results
