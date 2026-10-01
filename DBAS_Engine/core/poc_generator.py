import os
import json
import shlex
import uuid
from datetime import datetime

import sys
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core.cvss_scorer import get_cvss

class POCGenerator:
    """
    Module 12: Proof-of-Concept Generator
    Responsible for taking vulnerability/bypass events from other modules
    and producing reproducible scripts.
    """
    def __init__(self, output_dir="poc_outputs"):
        self.output_dir = output_dir
        if not os.path.exists(self.output_dir):
            os.makedirs(self.output_dir)

    def generate_curl(self, name, req_data):
        url = req_data.get("url", "")
        method = req_data.get("method", "GET").upper()
        headers = req_data.get("headers", {})
        data = req_data.get("data", "")
        cookies = dict(req_data.get("cookies", {}))

        if method == "LOCAL_SCAN":
            snippet = data.get("code_snippet", "") if isinstance(data, dict) else str(data)
            remediation = data.get("remediation", "") if isinstance(data, dict) else ""
            line_num = headers.get("Line", "Unknown")
            fingerprint = headers.get("Fingerprint", "Unknown")
            
            # Escape everything (all attacker/finding-derived strings) for bash
            safe_name = shlex.quote(f"[!] SAST LOCAL SCAN FINDING: {name.upper()}")
            safe_url = shlex.quote(f"  File:        {url}")
            safe_line = shlex.quote(f"  Line:        {line_num}")
            safe_fp = shlex.quote(f"  Triage Hash: {fingerprint}")
            safe_snippet = shlex.quote(f"    {snippet}")
            safe_remediation = shlex.quote(f"    {remediation}")

            msg = "echo '================================================================================'\n"
            msg += f"echo {safe_name}\n"
            msg += "echo '================================================================================'\n"
            msg += f"echo {safe_url}\n"
            msg += f"echo {safe_line}\n"
            msg += f"echo {safe_fp}\n"
            msg += "echo '--------------------------------------------------------------------------------'\n"
            msg += "echo '  Code Snippet:'\n"
            msg += f"echo {safe_snippet}\n"
            msg += "echo '--------------------------------------------------------------------------------'\n"
            msg += "echo '  Remediation Guidance:'\n"
            msg += f"echo {safe_remediation}\n"
            msg += "echo '================================================================================'\n"
            return msg

        # SECURITY: every value that originates from captured request/response
        # data (url, header names/values, cookie names/values, method, body)
        # is attacker-influenceable — a malicious target could return a header
        # or redirect location containing shell metacharacters. All such values
        # MUST be shell-escaped with shlex.quote() before being embedded in the
        # generated .sh script, never interpolated raw inside manual quotes.
        method_q = shlex.quote(method)
        url_q = shlex.quote(url)

        curl_cmd = ""
        # Rate limit bypass loop script
        if name == "Rate_Limit_Bypass":
            curl_cmd += "for i in $(seq 1 100); do\n"
            curl_cmd += f"  curl -s -o /dev/null -w \"%{{http_code}}\\n\" -X {method_q} {url_q} \\\n"
            for k, v in headers.items():
                curl_cmd += f"    -H {shlex.quote(f'{k}: {v}')} \\\n"
            if cookies:
                cookie_str = "; ".join([f"{k}={v}" for k, v in cookies.items()])
                curl_cmd += f"    -H {shlex.quote(f'Cookie: {cookie_str}')} \\\n"
            if data:
                if isinstance(data, dict):
                    if headers.get("Content-Type") == "application/x-www-form-urlencoded":
                        import urllib.parse
                        data_str = urllib.parse.urlencode(data)
                    else:
                        data_str = json.dumps(data)
                else:
                    data_str = str(data)
                curl_cmd += f"    -d {shlex.quote(data_str)} \\\n"
            # Remove trailing slash and newline for the curl command inside the loop
            curl_cmd = curl_cmd.rstrip(" \\\n")
            curl_cmd += "\n  echo \" - Request $i\"\ndone"
            return curl_cmd

        # Normal single request curl command
        curl_cmd += f"curl -X {method_q} {url_q} \\\n"
        for k, v in headers.items():
            curl_cmd += f"  -H {shlex.quote(f'{k}: {v}')} \\\n"

        if cookies:
            cookie_str = "; ".join([f"{k}={v}" for k, v in cookies.items()])
            curl_cmd += f"  -H {shlex.quote(f'Cookie: {cookie_str}')} \\\n"

        if data:
            if isinstance(data, dict):
                if headers.get("Content-Type") == "application/x-www-form-urlencoded":
                    import urllib.parse
                    data_str = urllib.parse.urlencode(data)
                else:
                    data_str = json.dumps(data)
            else:
                data_str = str(data)
            curl_cmd += f"  -d {shlex.quote(data_str)} \\\n"

        # Remove trailing slash and newline
        curl_cmd = curl_cmd.rstrip(" \\\n")
        return curl_cmd

    def generate_python(self, name, req_data):
        url = req_data.get("url", "")
        method = req_data.get("method", "GET").upper()
        headers = req_data.get("headers", {})
        data = req_data.get("data", "")
        cookies = dict(req_data.get("cookies", {}))

        if method == "LOCAL_SCAN":
            snippet = data.get("code_snippet", "") if isinstance(data, dict) else str(data)
            remediation = data.get("remediation", "") if isinstance(data, dict) else ""
            line_num = headers.get("Line", "Unknown")
            fingerprint = headers.get("Fingerprint", "Unknown")
            
            # Format visual Python report card
            # SECURITY: use repr() for every value embedded as Python source
            # below — a raw file path or finding value containing a quote
            # would otherwise break out of the generated string literal.
            py_cmd = "import os\n\n"
            py_cmd += "def print_report_card():\n"
            py_cmd += "    print('=' * 80)\n"
            py_cmd += f"    print({repr('[!] SAST VULNERABILITY REPORT CARD: ' + str(name))})\n"
            py_cmd += "    print('=' * 80)\n"
            py_cmd += f"    print({repr('  Target File: ' + str(url))})\n"
            py_cmd += f"    print({repr('  Line Number: ' + str(line_num))})\n"
            py_cmd += f"    print({repr('  Triage Hash: ' + str(fingerprint))})\n"
            py_cmd += "    print('-' * 80)\n"
            py_cmd += "    print('  Vulnerable Pattern:')\n"
            escaped_snippet = repr(snippet)
            py_cmd += f"    print(f'    {{ {escaped_snippet} }}')\n"
            py_cmd += "    print('-' * 80)\n"
            py_cmd += "    print('  Remediation Guidance:')\n"
            
            lines = remediation.split('\n')
            for line in lines:
                if line.strip():
                    escaped_line = repr(line.strip())
                    py_cmd += f"    print(f'    - {{ {escaped_line} }}')\n"
            py_cmd += "    print('=' * 80)\n\n"
            py_cmd += "if __name__ == '__main__':\n"
            py_cmd += "    print_report_card()\n"
            return py_cmd

        # SECURITY: url/method are captured, potentially attacker-influenced
        # request data being embedded as literal Python source below — always
        # use repr() (never manual quote wrapping) so an embedded quote can't
        # break out of the string literal and inject code into the generated
        # .py PoC script.
        py_cmd = f"import requests\n\n"
        py_cmd += f"url = {repr(url)}\n"
        py_cmd += f"headers = {json.dumps(headers, indent=4)}\n"
        py_cmd += f"cookies = {json.dumps(cookies, indent=4)}\n"

        if data:
            if isinstance(data, dict):
                py_cmd += f"data = {json.dumps(data, indent=4)}\n"
                kwarg = "json=data" if headers.get("Content-Type") == "application/json" else "data=data"
            else:
                py_cmd += f"data = {repr(data)}\n"
                kwarg = "data=data"

            py_cmd += f"response = requests.request({repr(method)}, url, headers=headers, cookies=cookies, {kwarg})\n"
        else:
             py_cmd += f"response = requests.request({repr(method)}, url, headers=headers, cookies=cookies)\n"
             
        py_cmd += "print(f'Status: {response.status_code}')\n"
        py_cmd += "print(response.text)\n"
        return py_cmd

    def process_events(self, module_name, poc_events):
        results = []
        seen = set()
        
        for idx, event in enumerate(poc_events):
            name = event.get("name", "Vulnerability")
            req = event.get("request_data", {})
            metric = event.get("success_metric", "Success")
            
            # Deduplication key based on module, vulnerability type, and
            # target URL -- collapsing repeat evidence of the SAME
            # underlying instance (e.g. a DAST module trying several
            # traversal-depth payloads against one endpoint until one
            # succeeds) down to one reported finding is correct there,
            # since (module, name, url) genuinely identifies one instance
            # for DAST-shaped events.
            #
            # It's wrong for SAST-shaped events (method LOCAL_SCAN/SCA_SCAN,
            # from codebase_scanner.py/sca_scanner.py): `url` there is a
            # FILE path, and `name` is a broad category
            # ("XSS_InnerHTML_Pattern", "SCA_Vulnerability") shared by every
            # instance of that category in the whole codebase -- so two
            # genuinely different vulnerable lines in the same file (or two
            # different vulnerable packages that happen to share a
            # manifest) collapsed into ONE reported finding, silently
            # dropping real, distinct findings from the client-facing
            # report. Confirmed in practice: a real scan with 6 distinct
            # innerHTML sinks across 2 files reported only 2. Those events
            # carry a Line and/or Fingerprint header identifying the exact
            # instance -- include them in the key when present so same-file
            # duplicates of the same rule stay distinct, without changing
            # dedup behavior for DAST events (which never set these).
            # For SAST-shaped events (method LOCAL_SCAN from
            # codebase_scanner.py, SCA_SCAN from sca_scanner.py), fold the
            # WHOLE headers dict into the key instead of just one field:
            # codebase_scanner's "Fingerprint" alone isn't reliable here --
            # it's a hash of (rule_id, file, code snippet TEXT), deliberately
            # content-based so the separate triage/ignore feature can
            # suppress "this exact pattern" wherever it recurs, which means
            # two genuinely different lines with byte-identical code (e.g.
            # the same one-liner `el.innerHTML = x;` appearing twice) share
            # one fingerprint -- but they never share a Line. sca_scanner
            # carries no Line/Fingerprint at all, only Library/Version/CVE,
            # which together are exactly what distinguishes one vulnerable
            # package from another in the same manifest. Left at "" (no
            # change to the key) for every other method, so DAST dedup
            # behavior -- collapsing repeat evidence of the same instance,
            # e.g. several traversal-depth payloads against one endpoint --
            # is unaffected.
            method = (req.get("method") or "").upper() if isinstance(req, dict) else ""
            if method in ("LOCAL_SCAN", "SCA_SCAN", "CONTAINER_SCAN", "NETWORK_SCAN"):
                headers = req.get("headers", {}) if isinstance(req, dict) else {}
                instance_id = tuple(sorted(headers.items()))
            else:
                instance_id = ""
            dedup_key = (module_name, name, req.get("url", ""), instance_id)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)

            # Retrieve CVSS data
            # BUG FIX: get_cvss() takes severity_override specifically so a
            # per-instance severity (e.g. cors_checker.py now reports a
            # given CORS instance as "Medium" or "Low" depending on what it
            # actually observed, not the vuln class's single table default)
            # replaces the SCORE and label together, keeping them
            # consistent. Calling get_cvss(name) with no override here meant
            # only the `severity` label below ever picked up the override --
            # `score`/`vector` stayed the static table default regardless.
            # Confirmed in practice: a CORS_Misconfiguration instance
            # correctly labeled "Medium" in the report still generated a PoC
            # .sh/.py script (and therefore the PoC PDF, which quotes that
            # script verbatim) printing "Severity: MEDIUM (CVSS 7.5)" --
            # 7.5 is the table's High-band default, contradicting the label
            # right next to it.
            severity_override = event.get("severity")
            cvss_data = get_cvss(name, severity_override=severity_override)
            severity = severity_override or cvss_data.get("severity", "Info")
            score = cvss_data.get("score", 0.0)
            vector = cvss_data.get("vector", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N")

            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            safe_name = "".join(c if c.isalnum() else "_" for c in name)
            # Use a single base filename to prevent timestamp mismatch between .sh and .py.
            # A short random suffix is required, not cosmetic: the same
            # module can log multiple PoCs of the same vulnerability type
            # within the same second (e.g. two Reflected_XSS findings on
            # different parameters), and two concurrent scans can do the
            # same across processes -- without this suffix, the second
            # write silently overwrites the first PoC's script files.
            unique_suffix = uuid.uuid4().hex[:6]
            base_filename = f"{module_name}_{safe_name}_{timestamp}_{unique_suffix}"
            
            # Write Curl
            curl_content = self.generate_curl(name, req)
            curl_filename = os.path.join(self.output_dir, f"{base_filename}.sh")
            with open(curl_filename, "w") as f:
                f.write("#!/bin/bash\n")
                f.write(f"# PoC: {name}\n")
                f.write(f"# Severity: {severity.upper()} (CVSS {score})\n")
                f.write(f"# Vector: {vector}\n")
                f.write(f"# Metric: {metric}\n\n")
                f.write(curl_content + "\n")
            
            # Write Python
            py_content = self.generate_python(name, req)
            py_filename = os.path.join(self.output_dir, f"{base_filename}.py")
            with open(py_filename, "w") as f:
                f.write(f"# PoC: {name}\n")
                f.write(f"# Severity: {severity.upper()} (CVSS {score})\n")
                f.write(f"# Vector: {vector}\n")
                f.write(f"# Metric: {metric}\n\n")
                f.write(py_content + "\n")
            
            results.append({
                "vulnerability": name,
                "sh_script": curl_filename,
                "py_script": py_filename,
                "metric": metric,
                "severity": severity,
                "cvss_score": score,
                "confidence": cvss_data.get("confidence", 75),
                # Preserved so downstream consumers (currently
                # remediation_validator.py) can replay the exact request
                # that proved this finding, rather than needing to parse it
                # back out of the generated .sh/.py PoC scripts. Every
                # report format still only reads the fields above (this is
                # additive, not a format change) -- but it does mean this
                # dict, and therefore every dbas_report_*.json's
                # "proof_of_concepts" section, now also carries the raw
                # request. That's intentional: it's the same data already
                # written into the .sh/.py files, just also available
                # structured.
                "request_data": req,
            })
        return results
