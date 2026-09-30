import json
import os
import shutil
import subprocess
import sys
from typing import Dict, Any

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from modules.base import BaseModule


class ContainerScannerModule(BaseModule):
    """
    Container image scanning: OS-level package CVEs (apt/apk/rpm) inside a
    Docker/OCI image, via trivy (https://trivy.dev). Distinct from SCA
    Scanner, which audits application-level dependency MANIFESTS
    (package.json, requirements.txt, go.mod) -- this audits what's actually
    installed at the OS layer inside a built image: base-image packages,
    anything an apt/apk/yum RUN step in the Dockerfile installed, none of
    which show up in any manifest file at all and so would be completely
    invisible to SCA Scanner.

    self.target is an image reference (e.g. "nginx:1.25-alpine",
    "myregistry.io/myapp:latest"), not a URL or filesystem path -- unlike
    every other DBAS module. trivy pulls the image itself (from a registry,
    or the local Docker/Podman daemon if the ref matches something already
    pulled there); no separate download/extraction step is needed here.

    Requires the `trivy` binary. Reimplementing OS-package-to-CVE matching
    ourselves (the way sca_scanner.py does for npm/PyPI/Go against OSV.dev)
    was deliberately NOT done here: OSV's coverage of OS distro packages
    (Alpine/Debian in particular) is far less consistent than its coverage
    of language package registries, whereas trivy maintains its own
    aggregated OS vulnerability database specifically for this purpose and
    is exactly what this codebase's own reference research (see
    modules/sca_scanner.py's design discussion) already pointed to for
    dependency/OS CVE matching. This mirrors codebase_scanner.py's existing
    pattern of shelling out to semgrep rather than reimplementing static
    analysis -- an external, purpose-built tool beats a hand-rolled
    approximation for both.
    """

    def __init__(self, target: str, config: dict):
        super().__init__(target, config)
        self.results = {
            "image": self.target,
            "trivy_installed": False,
            "total_packages": 0,
            "vulnerable_packages": 0,
            "findings": [],
        }
        # An image pull + full OS vulnerability scan is slower than a
        # manifest audit -- default generously, overridable per-scan.
        self.scan_timeout = self.config.get("container_scan_timeout", 300)

    def _get_trivy_path(self) -> str:
        return shutil.which("trivy") or ""

    def _check_trivy_installed(self) -> bool:
        """Check trivy is actually runnable, not just that a binary exists
        on PATH -- same "fail loudly, not with a false clean scan"
        discipline codebase_scanner.py's _check_semgrep_installed() already
        applies, and for the identical reason: a broken/missing tool must
        never look identical to a real scan that found nothing."""
        path = self._get_trivy_path()
        if not path:
            return False
        try:
            proc = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=15)
            return proc.returncode == 0
        except Exception:
            return False

    def _log_finding(self, pkg_name: str, installed_version: str, fixed_version: str,
                      cve: str, severity: str, description: str, cwe: str, layer_target: str):
        self.results["vulnerable_packages"] += 1
        finding_entry = {
            "package": pkg_name,
            "installed_version": installed_version,
            "fixed_version": fixed_version,
            "cve": cve,
            "severity": severity,
            "description": description,
            "cwe": cwe,
            "image": self.target,
            "layer_target": layer_target,
        }
        self.results["findings"].append(finding_entry)

        req_data = {
            "url": f"docker://{self.target}",
            "method": "CONTAINER_SCAN",
            "headers": {
                "Package": pkg_name,
                "Installed-Version": installed_version,
                "CVE": cve,
            },
            "data": {
                "code_snippet": f"{pkg_name}={installed_version}",
                "remediation": (
                    f"Vulnerability: {cve} ({description})\n\n"
                    f"Update '{pkg_name}' to {fixed_version or 'a patched version'} — rebuild the image "
                    f"against an updated base image / package index rather than patching the running "
                    f"container, since the fix must be baked into the image itself."
                ),
            },
        }
        self.log_poc_event(
            name="Container_OS_Package_Vulnerability",
            request_data=req_data,
            success_metric=(
                f"Container image '{self.target}' has OS package [{pkg_name}={installed_version}] "
                f"with known vulnerability [{cve}]"
            ),
            severity=severity,
        )

    def run(self) -> Dict[str, Any]:
        print(f"    [Container Scanner] Scanning image: {self.target}")

        if not self._check_trivy_installed():
            msg = (
                "trivy is not installed or not runnable — Container Scanner cannot audit OS-level "
                "packages without it. Install it (see https://trivy.dev/latest/getting-started/installation/) "
                "and re-run; nothing was scanned."
            )
            print(f"    [!] {msg}")
            self.results["message"] = msg
            return self.results
        self.results["trivy_installed"] = True

        trivy_path = self._get_trivy_path()
        try:
            proc = subprocess.run(
                [trivy_path, "image", "--format", "json", "--quiet",
                 "--timeout", f"{self.scan_timeout}s", self.target],
                capture_output=True, text=True, timeout=self.scan_timeout + 30,
            )
        except subprocess.TimeoutExpired:
            msg = f"trivy timed out after {self.scan_timeout}s scanning '{self.target}'."
            print(f"    [!] {msg}")
            self.results["message"] = msg
            return self.results
        except Exception as e:
            msg = f"Failed to run trivy against '{self.target}': {e}"
            print(f"    [!] {msg}")
            self.results["message"] = msg
            return self.results

        if proc.returncode != 0:
            # trivy's own stderr already explains why (image not found,
            # registry auth required, daemon unreachable, etc.) -- surface
            # it verbatim rather than a generic "scan failed".
            msg = f"trivy could not scan '{self.target}': {proc.stderr.strip()[:500] or 'unknown error'}"
            print(f"    [!] {msg}")
            self.results["message"] = msg
            return self.results

        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError:
            msg = f"trivy produced unparseable output scanning '{self.target}'."
            print(f"    [!] {msg}")
            self.results["message"] = msg
            return self.results

        for result in data.get("Results", []) or []:
            layer_target = result.get("Target", self.target)
            self.results["total_packages"] += len(result.get("Packages", []) or [])
            for v in result.get("Vulnerabilities", []) or []:
                cve = v.get("VulnerabilityID", "CVE-Unknown")
                pkg_name = v.get("PkgName", "unknown")
                installed = v.get("InstalledVersion", "unknown")
                fixed = v.get("FixedVersion") or None
                severity_raw = (v.get("Severity") or "UNKNOWN").capitalize()
                severity = severity_raw if severity_raw in ("Critical", "High", "Medium", "Low") else "Info"
                description = v.get("Title") or (v.get("Description") or "")[:200] or "OS package vulnerability"
                cwe_ids = v.get("CweIDs") or []
                cwe = cwe_ids[0] if cwe_ids else "CWE-1104"
                self._log_finding(pkg_name, installed, fixed, cve, severity, description, cwe, layer_target)

        print(f"    [Container Scanner] Completed. Scanned {self.results['total_packages']} package(s) in "
              f"'{self.target}'. Found {self.results['vulnerable_packages']} vulnerabilities.")
        return self.results
