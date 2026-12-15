"""
Nuclei Scanner Module for Nyxel.

Runs ProjectDiscovery's nuclei (https://github.com/projectdiscovery/nuclei)
against the target and turns its findings into Nyxel findings. Nuclei's
community templates cover thousands of known CVEs, exposed admin panels,
default credentials, misconfigurations and leaked files -- the long tail
that Nyxel's own modules don't try to enumerate.

Needs the `nuclei` binary on PATH (or config["nuclei_path"]); without it
the module reports itself as skipped rather than failing the scan. Install:
`brew install nuclei` (macOS) or `go install -v
github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest`, then
`nuclei -update-templates` once.

Safety defaults: templates tagged dos / intrusive / fuzz / bruteforce are
excluded, the request rate is capped, and the whole run has a time limit.
Info-severity results (mostly technology fingerprints) are left out unless
config["nuclei_include_info"] is set.
"""

import json
import os
import shutil
import subprocess
import sys
from urllib.parse import urlparse

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from modules.base import BaseModule

EXCLUDED_TAGS = "dos,intrusive,fuzz,bruteforce"
_SEVERITY = {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low", "info": "Info"}


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


class NucleiScannerModule(BaseModule):
    """Module: Nuclei template scan."""

    def __init__(self, target: str, config: dict):
        super().__init__(target, config)
        self.rate_limit = int(self.config.get("nuclei_rate_limit", 50))
        self.max_seconds = int(self.config.get("nuclei_timeout", 1200))
        # Tells the orchestrator not to cut this module off at its default.
        self.estimated_timeout = self.max_seconds + 60

    @property
    def display_name(self):
        return "Nuclei Scanner"

    def _binary(self):
        configured = self.config.get("nuclei_path")
        if configured:
            return configured if os.path.isfile(configured) and os.access(configured, os.X_OK) else None
        return shutil.which("nuclei")

    def _command(self, binary):
        severities = "info,low,medium,high,critical" if self.config.get("nuclei_include_info") else "low,medium,high,critical"
        return [
            binary, "-u", self.target,
            "-jsonl", "-silent", "-no-color", "-disable-update-check",
            "-severity", severities,
            "-exclude-tags", EXCLUDED_TAGS,
            "-rate-limit", str(self.rate_limit),
            "-timeout", "10", "-retries", "1",
        ] + [arg for name, value in (self.config.get("extra_headers") or {}).items()
             for arg in ("-H", f"{name}: {value}")]

    def _register_finding_type(self, name, info, severity):
        """Teaches the report what this template's finding is (CVSS, CWE,
        description, references), since Nyxel's own tables only know its
        built-in finding types. Marked dynamic so the Knowledge page skips it."""
        from core.cvss_scorer import CVSS_DATABASE
        from core.remediation_db import REMEDIATION_DB
        classification = info.get("classification") or {}
        cwe = next((c.upper() for c in _as_list(classification.get("cwe-id")) if c), "")
        try:
            score = float(classification.get("cvss-score"))
        except (TypeError, ValueError):
            score = {"Critical": 9.5, "High": 7.5, "Medium": 5.3, "Low": 3.1}.get(severity, 0.0)
        CVSS_DATABASE.setdefault(name, {
            "score": score,
            "severity": severity,
            "vector": classification.get("cvss-metrics") or "",
            "cwe": cwe,
            "description": (info.get("description") or info.get("name") or name).strip()[:500],
            "dynamic": True,
        })
        references = [r for r in _as_list(info.get("reference")) if isinstance(r, str)][:5]
        cves = [c for c in _as_list(classification.get("cve-id")) if c]
        REMEDIATION_DB.setdefault(name, {
            "title": f"Fix: {info.get('name') or name}",
            "business_impact": (info.get("impact") or info.get("description") or
                                "Detected by a nuclei community template; see the references for impact.").strip()[:600],
            "steps": [s for s in [
                (info.get("remediation") or "").strip(),
                f"Patch or upgrade the affected component ({', '.join(cves)})." if cves else "",
                "Re-scan to confirm the fix.",
            ] if s],
            "references": references,
            "dynamic": True,
        })

    def run(self):
        print(f"    [Nuclei Scanner] Starting template scan on {self.target}...")
        binary = self._binary()
        if not binary:
            msg = "nuclei is not installed on the scanning server, so template checks were skipped."
            print(f"    [Nuclei Scanner] {msg}")
            self.results = {"skipped": True, "vulnerable": False, "message": msg, "findings": []}
            return self.results

        parsed = urlparse(self.target)
        if parsed.scheme not in ("http", "https") or not parsed.netloc or self.target.startswith("-"):
            self.results = {"skipped": True, "vulnerable": False,
                            "message": "Nuclei needs an http(s) URL target.", "findings": []}
            return self.results

        try:
            proc = subprocess.run(self._command(binary), capture_output=True, text=True,
                                  timeout=self.max_seconds)
            output, timed_out = proc.stdout, False
        except subprocess.TimeoutExpired as e:
            output = e.stdout.decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
            timed_out = True

        findings, seen = [], set()
        for line in output.splitlines():
            try:
                item = json.loads(line)
            except ValueError:
                continue
            if not isinstance(item, dict):
                continue
            template = str(item.get("template-id") or "unknown-template")
            info = item.get("info") or {}
            severity = _SEVERITY.get(str(info.get("severity", "")).lower(), "Info")
            where = item.get("matched-at") or item.get("host") or self.target
            if (template, where) in seen:
                continue
            seen.add((template, where))

            name = f"Nuclei_{template}"
            self._register_finding_type(name, info, severity)
            extracted = ", ".join(str(x) for x in _as_list(item.get("extracted-results"))[:5])
            metric = f"{info.get('name') or template} at {where}" + (f" (extracted: {extracted})" if extracted else "")
            request_data = {"url": where, "method": "GET", "headers": {}}
            if item.get("curl-command"):
                request_data["curl"] = item["curl-command"]
            self.log_poc_event(name, request_data, metric, severity=severity)
            findings.append({"template": template, "name": info.get("name"), "severity": severity, "matched_at": where})

        summary = f"Nuclei reported {len(findings)} finding(s)"
        if timed_out:
            summary += f" before hitting the {self.max_seconds}s time limit (results are partial)"
        self.results = {
            "skipped": False,
            "vulnerable": bool(findings),
            "timed_out": timed_out,
            "findings": findings,
            "summary": summary,
        }
        return self.results
