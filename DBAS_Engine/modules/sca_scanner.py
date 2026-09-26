import os
import re
import json
import urllib.request
import urllib.error
import sys
from typing import Dict, Any, List

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from modules.base import BaseModule

# Local fallback database for offline scanning
LOCAL_VULN_DB = {
    "requests": [
        {"max_version": "2.31.0", "cve": "CVE-2023-32681", "severity": "High", "cwe": "CWE-400", "description": "Leak of sensitive credentials via Authorization header on redirect"},
    ],
    "urllib3": [
        {"max_version": "1.26.5", "cve": "CVE-2021-33503", "severity": "High", "cwe": "CWE-400", "description": "Open Redirect / URL parsing vulnerability"},
    ],
    "lodash": [
        {"max_version": "4.17.21", "cve": "CVE-2021-23337", "severity": "High", "cwe": "CWE-94", "description": "Prototype pollution vulnerability in template compilation"},
    ],
    "express": [
        {"max_version": "4.16.0", "cve": "CVE-2019-10777", "severity": "Medium", "cwe": "CWE-400", "description": "Denial of service in body-parser"},
    ],
    "cryptography": [
        {"max_version": "41.0.3", "cve": "CVE-2023-38320", "severity": "High", "cwe": "CWE-327", "description": "Weak encryption parameter key checks"},
    ]
}

class SCAScannerModule(BaseModule):
    """
    SCA Module: Software Composition Analysis & Dependency Scanner.
    Audits codebase package files (requirements.txt, package.json, go.mod) offline and online.
    """
    def __init__(self, target: str, config: dict):
        super().__init__(target, config)
        self.results = {
            "scanned_directory": self.target,
            "manifests_found": [],
            "total_dependencies": 0,
            "vulnerable_dependencies": 0,
            "findings": []
        }
        # Tracks whether OSV.dev was actually reachable this run. If every
        # single query fails (network down, OSV outage, sandboxed
        # environment with no egress), every package silently falls through
        # to the 5-entry LOCAL_VULN_DB table -- a scan that finds "no
        # vulnerabilities" in that state looks identical to a real clean
        # scan unless this is tracked and surfaced explicitly.
        self._osv_queries_attempted = 0
        self._osv_queries_failed = 0
        self._autofix_count = 0

    @property
    def display_name(self) -> str:
        return "SCA Dependency Scanner"

    def _query_osv(self, package_name: str, version: str, ecosystem: str) -> List[Dict[str, Any]]:
        """Query OSV.dev open vulnerability database (online)."""
        url = "https://api.osv.dev/v1/query"
        payload = {
            "version": version,
            "package": {
                "name": package_name,
                "ecosystem": ecosystem
            }
        }
        req = urllib.request.Request(
            url,
            data=json.dumps(payload).encode('utf-8'),
            headers={'Content-Type': 'application/json'},
            method='POST'
        )
        self._osv_queries_attempted += 1
        try:
            # Set a fast 3-second timeout to avoid blocking offline executions
            with urllib.request.urlopen(req, timeout=3) as resp:
                res_data = json.loads(resp.read().decode('utf-8'))
                vulns = res_data.get("vulns", [])
                parsed_vulns = []
                for v in vulns:
                    aliases = v.get("aliases", [])
                    cve = aliases[0] if aliases else v.get("id", "CVE-Unknown")
                    summary = v.get("summary", "SCA Dependency Vulnerability")
                    details = v.get("details", "")

                    # Estimate severity from CVSS if available
                    sev = "Medium"
                    for s in v.get("severity", []):
                        if s.get("type") == "CVSS_V3":
                            score = float(s.get("score", 5.0))
                            if score >= 9.0:
                                sev = "Critical"
                            elif score >= 7.0:
                                sev = "High"
                            elif score >= 4.0:
                                sev = "Medium"
                            else:
                                sev = "Low"

                    parsed_vulns.append({
                        "cve": cve,
                        "severity": sev,
                        "description": summary or details[:100] or "Vulnerability in third-party library",
                        "cwe": "CWE-1104",
                        "fixed_version": self._extract_fixed_version(v, package_name, ecosystem),
                    })
                return parsed_vulns
        except Exception:
            self._osv_queries_failed += 1
            return []

    def _extract_fixed_version(self, osv_vuln: dict, package_name: str, ecosystem: str):
        """
        Pull the earliest 'fixed' version OSV itself reports for this
        package out of the vuln's affected/ranges/events data, instead of
        only ever knowing an upgrade target for the 5 packages hardcoded in
        SAFE_UPGRADE_VERSIONS. Returns None if OSV didn't give one (still
        common — not every advisory carries structured fix data).
        """
        fixed_versions = []
        for affected in osv_vuln.get("affected", []):
            pkg = affected.get("package", {})
            if pkg.get("name", "").lower() != package_name.lower():
                continue
            if pkg.get("ecosystem", "") and ecosystem and pkg.get("ecosystem") != ecosystem:
                continue
            for rng in affected.get("ranges", []):
                for event in rng.get("events", []):
                    if "fixed" in event:
                        fixed_versions.append(event["fixed"])
        if not fixed_versions:
            return None
        try:
            def parse_ver(v_str):
                return [int(x) for x in re.sub(r'[^\d.]', '', v_str).split('.') if x.isdigit()]
            return min(fixed_versions, key=parse_ver)
        except Exception:
            return fixed_versions[0]

    def _check_vulnerability(self, name: str, version: str, ecosystem: str) -> List[Dict[str, Any]]:
        """Evaluate library version using online OSV.dev and local fallback database."""
        # 1. Try online API first
        online_vulns = self._query_osv(name, version, ecosystem)
        if online_vulns:
            return online_vulns
            
        # 2. Fallback to local offline dictionary
        local_entries = LOCAL_VULN_DB.get(name.lower(), [])
        matched = []
        for entry in local_entries:
            # Simple version parser: check if current version is less than or equal to max_version
            # Helper logic: split version components to make comparison
            try:
                def parse_ver(v_str):
                    return [int(x) for x in re.sub(r'[^\d.]', '', v_str).split('.') if x.isdigit()]
                
                curr_parsed = parse_ver(version)
                max_parsed = parse_ver(entry["max_version"])
                if curr_parsed <= max_parsed:
                    matched.append({
                        "cve": entry["cve"],
                        "severity": entry["severity"],
                        "description": entry["description"],
                        "cwe": entry["cwe"]
                    })
            except Exception:
                # Fallback to string match
                if version <= entry["max_version"]:
                    matched.append({
                        "cve": entry["cve"],
                        "severity": entry["severity"],
                        "description": entry["description"],
                        "cwe": entry["cwe"]
                    })
        return matched

    def _scan_requirements(self, filepath: str):
        """Parse Python requirements.txt manifest."""
        if not os.path.exists(filepath):
            return
        
        self.results["manifests_found"].append(os.path.abspath(filepath))
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
                
            for line in lines:
                line = line.strip()
                # Skip comments or empty lines
                if not line or line.startswith("#") or line.startswith("-r"):
                    continue
                
                # Regex match package==version
                m = re.match(r'^([a-zA-Z0-9\-_]+)\s*([<>=!~]+)\s*([0-9a-zA-Z\.\-_]+)', line)
                if m:
                    pkg_name, op, pkg_ver = m.groups()
                    self.results["total_dependencies"] += 1
                    
                    vulns = self._check_vulnerability(pkg_name, pkg_ver, "PyPI")
                    for vuln in vulns:
                        self._log_finding(pkg_name, pkg_ver, filepath, vuln)
        except Exception as e:
            print(f"    [!] Error parsing requirements.txt: {e}")

    def _load_npm_lockfile_versions(self, manifest_dir: str) -> Dict[str, str]:
        """
        Resolve actually-installed versions from package-lock.json (v2/v3
        format: {"packages": {"node_modules/<name>": {"version": ...}}}).
        Only top-level 'node_modules/<name>' entries (no further nested
        node_modules segments) are used -- that's the version actually
        resolved for a DIRECT dependency of this package.json, which is
        what a query against package.json's own dependency list needs.

        Without this, a range like "^4.17.0" gets queried at its raw
        minimum (4.17.0) regardless of what's actually installed
        (4.17.21, say) -- which can both miss a real vulnerability in the
        resolved version and flag a range that the resolved version isn't
        actually affected by. Every real SCA tool (Snyk, Dependabot, `npm
        audit`) reads the lockfile for exactly this reason.
        """
        lock_path = os.path.join(manifest_dir, "package-lock.json")
        versions = {}
        if not os.path.exists(lock_path):
            return versions
        try:
            with open(lock_path, "r", encoding="utf-8", errors="ignore") as f:
                lock_data = json.load(f)
            packages = lock_data.get("packages", {})
            prefix = "node_modules/"
            for path, info in packages.items():
                if not path.startswith(prefix):
                    continue
                name = path[len(prefix):]
                # Skip nested resolutions (node_modules/x/node_modules/y) --
                # only the top-level entry represents what a direct
                # dependency in package.json actually resolves to.
                if prefix in name:
                    continue
                version = info.get("version")
                if version:
                    versions[name] = version
        except Exception as e:
            print(f"    [!] Error parsing package-lock.json: {e}")
        return versions

    def _scan_package_json(self, filepath: str):
        """Parse Node.js package.json manifest, preferring package-lock.json's
        actually-resolved versions over the manifest's declared ranges."""
        if not os.path.exists(filepath):
            return

        self.results["manifests_found"].append(os.path.abspath(filepath))
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                data = json.load(f)

            dependencies = {}
            dependencies.update(data.get("dependencies", {}))
            dependencies.update(data.get("devDependencies", {}))

            lockfile_versions = self._load_npm_lockfile_versions(os.path.dirname(os.path.abspath(filepath)))
            if lockfile_versions:
                print(f"    [SCA Scanner] Resolved {len(lockfile_versions)} package(s) from "
                      f"package-lock.json alongside {os.path.basename(filepath)}.")

            for pkg_name, pkg_ver_raw in dependencies.items():
                resolved = lockfile_versions.get(pkg_name)
                if resolved:
                    pkg_ver = resolved
                else:
                    # No lockfile, or this dependency wasn't in it (e.g. an
                    # optional peer dep) -- fall back to the manifest's own
                    # declared range, same as before this fix existed.
                    pkg_ver = re.sub(r'^[^\d]+', '', pkg_ver_raw)
                if not pkg_ver:
                    continue

                self.results["total_dependencies"] += 1
                vulns = self._check_vulnerability(pkg_name, pkg_ver, "npm")
                for vuln in vulns:
                    self._log_finding(pkg_name, pkg_ver, filepath, vuln)
        except Exception as e:
            print(f"    [!] Error parsing package.json: {e}")

    def _scan_go_mod(self, filepath: str):
        """Parse Go go.mod manifest."""
        if not os.path.exists(filepath):
            return
            
        self.results["manifests_found"].append(os.path.abspath(filepath))
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
                
            in_require_block = False
            for line in lines:
                line = line.strip()
                if not line or line.startswith("//"):
                    continue
                
                if line.startswith("require ("):
                    in_require_block = True
                    continue
                elif in_require_block and line.startswith(")"):
                    in_require_block = False
                    continue
                
                if line.startswith("require "):
                    # Single require format: require name version
                    parts = line.split()
                    if len(parts) >= 3:
                        pkg_name = parts[1]
                        pkg_ver = re.sub(r'^v', '', parts[2])
                        self.results["total_dependencies"] += 1
                        vulns = self._check_vulnerability(pkg_name, pkg_ver, "Go")
                        for vuln in vulns:
                            self._log_finding(pkg_name, pkg_ver, filepath, vuln)
                elif in_require_block:
                    # In block format: name version
                    parts = line.split()
                    if len(parts) >= 2:
                        pkg_name = parts[0]
                        pkg_ver = re.sub(r'^v', '', parts[1])
                        self.results["total_dependencies"] += 1
                        vulns = self._check_vulnerability(pkg_name, pkg_ver, "Go")
                        for vuln in vulns:
                            self._log_finding(pkg_name, pkg_ver, filepath, vuln)
        except Exception as e:
            print(f"    [!] Error parsing go.mod: {e}")

    def _autofix_manifest(self, filepath: str, pkg_name: str, old_ver: str, new_ver: str, manifest_type: str) -> bool:
        """Rewrites dependency manifest to upgrade a vulnerable package version."""
        if not os.path.exists(filepath):
            return False
            
        print(f"    [SCA Auto-Fix] Attempting package upgrade: {pkg_name} ({old_ver} -> {new_ver}) in {os.path.basename(filepath)}...")
        # Back up the manifest before rewriting it -- this rewrite has no
        # build/test step after it to confirm new_ver doesn't break the
        # app, so an unattended `.bak` is the only rollback path if it does.
        try:
            backup_path = filepath + ".dbas-autofix.bak"
            if not os.path.exists(backup_path):
                with open(filepath, "rb") as src, open(backup_path, "wb") as dst:
                    dst.write(src.read())
                print(f"    [SCA Auto-Fix] Backed up original to {os.path.basename(backup_path)}")
        except Exception as e:
            print(f"    [!] Could not back up {filepath} before auto-fix, skipping this upgrade: {e}")
            return False
        try:
            if manifest_type == "requirements":
                with open(filepath, "r", encoding="utf-8") as f:
                    content = f.read()
                # Match line with pkg_name and old_ver
                pattern = re.compile(rf'^\s*{re.escape(pkg_name)}\s*([<>=!~]+)\s*{re.escape(old_ver)}\b', re.IGNORECASE | re.MULTILINE)
                new_content, count = pattern.subn(f"{pkg_name}=={new_ver}", content)
                if count > 0:
                    with open(filepath, "w", encoding="utf-8") as f:
                        f.write(new_content)
                    print(f"    [SCA Auto-Fix] [✓] Successfully upgraded {pkg_name} to {new_ver} in requirements.txt")
                    self._autofix_count += 1
                    return True
                    
            elif manifest_type == "json":
                with open(filepath, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    
                fixed = False
                for section in ["dependencies", "devDependencies"]:
                    if section in data and pkg_name in data[section]:
                        # Preserve caret/tilde prefix if present
                        prefix = ""
                        ver_val = data[section][pkg_name]
                        if ver_val.startswith("^"):
                            prefix = "^"
                        elif ver_val.startswith("~"):
                            prefix = "~"
                        data[section][pkg_name] = f"{prefix}{new_ver}"
                        fixed = True
                        
                if fixed:
                    with open(filepath, "w", encoding="utf-8") as f:
                        json.dump(data, f, indent=2)
                    print(f"    [SCA Auto-Fix] [✓] Successfully upgraded {pkg_name} to {new_ver} in package.json")
                    self._autofix_count += 1
                    return True
                    
            elif manifest_type == "go":
                with open(filepath, "r", encoding="utf-8") as f:
                    lines = f.readlines()
                    
                fixed = False
                new_lines = []
                for line in lines:
                    if pkg_name in line and old_ver in line:
                        pattern = re.compile(rf'require\s+{re.escape(pkg_name)}\s+v?{re.escape(old_ver)}\b')
                        if pattern.search(line):
                            line = pattern.sub(f"require {pkg_name} v{new_ver}", line)
                            fixed = True
                    new_lines.append(line)
                    
                if fixed:
                    with open(filepath, "w", encoding="utf-8") as f:
                        f.writelines(new_lines)
                    print(f"    [SCA Auto-Fix] [✓] Successfully upgraded {pkg_name} to {new_ver} in go.mod")
                    self._autofix_count += 1
                    return True
        except Exception as e:
            print(f"    [!] Error performing SCA Auto-Fix: {e}")
        return False

    def _log_finding(self, name: str, version: str, manifest: str, vuln: dict):
        """Register SCA findings inside self.results and PoC log events."""
        self.results["vulnerable_dependencies"] += 1
        finding_id = f"SCA-{vuln['cve']}-{name}"
        
        abs_manifest = os.path.abspath(manifest)
        file_uri = f"file://{abs_manifest}"
        
        finding_entry = {
            "library": name,
            "version": version,
            "cve": vuln["cve"],
            "severity": vuln["severity"],
            "description": vuln["description"],
            "manifest_file": abs_manifest,
            "manifest_uri": file_uri
        }
        self.results["findings"].append(finding_entry)
        
        # Format custom vulnerability category
        vuln_category = f"SCA_Vulnerability"
        
        req_data = {
            "url": file_uri,
            "method": "SCA_SCAN",
            "headers": {
                "Library": name,
                "Version": version,
                "CVE": vuln["cve"]
            },
            "data": {
                "code_snippet": f"{name}=={version}",
                "remediation": f"Vulnerability: {vuln['cve']} ({vuln['description']})\n\nFix recommendations: Update library '{name}' to a version higher than '{version}' immediately."
            }
        }
        
        self.log_poc_event(
            name=vuln_category,
            request_data=req_data,
            success_metric=f"Third-party library [{name}=={version}] has known vulnerability [{vuln['cve']}]",
            severity=vuln["severity"]
        )

        # ── Trigger SCA Auto-Remediation ──────────────────────────────────────
        # Hardcoded fallback ONLY for the 5 packages LOCAL_VULN_DB covers
        # (used when OSV.dev itself didn't supply a "fixed" version, e.g. an
        # offline run). Prefer OSV's own fixed_version when we have it --
        # that's the actual advisory data for whatever package OSV flagged,
        # not limited to these 5 names.
        SAFE_UPGRADE_VERSIONS = {
            "requests": "2.32.3",
            "urllib3": "1.26.18",
            "lodash": "4.17.21",
            "express": "4.19.2",
            "cryptography": "42.0.5"
        }
        if self.config.get("sca_autofix"):
            safe_ver = vuln.get("fixed_version") or SAFE_UPGRADE_VERSIONS.get(name.lower())
            if safe_ver:
                m_name = os.path.basename(manifest).lower()
                m_type = "requirements"
                if m_name == "package.json":
                    m_type = "json"
                elif m_name == "go.mod":
                    m_type = "go"
                self._autofix_manifest(manifest, name, version, safe_ver, m_type)

    _MANIFEST_HANDLERS = {
        "requirements.txt": "_scan_requirements",
        "package.json": "_scan_package_json",
        "go.mod": "_scan_go_mod",
    }
    _MANIFEST_NAMES = frozenset(_MANIFEST_HANDLERS.keys())
    # How many parent directories above the scanned target to check for a
    # manifest that lives at the *real* project root. Prevents the scanner
    # from silently reporting only a small nested manifest (e.g. a vendored
    # sub-tool's requirements.txt) when the target directory is itself a
    # subdirectory of a larger project whose real, much larger manifest sits
    # one or more levels up and was never visited by os.walk(target).
    _PARENT_SEARCH_DEPTH = 4

    _EXCLUDED_DIR_NAMES = frozenset({"venv", ".venv", "env", ".git", "node_modules",
                                      "__pycache__", "site-packages"})

    def _is_excluded_dir(self, root: str, target_path: str) -> bool:
        """
        True if `root` sits inside a vendored/irrelevant directory that
        should never be scanned. Compares path *components* relative to the
        scan root rather than doing a raw substring match on the full path,
        so a project directory that merely contains "venv" as a substring
        (e.g. ".../adventure-app/...") is never mistakenly skipped.
        """
        try:
            rel = os.path.relpath(root, target_path)
        except ValueError:
            rel = root
        parts = rel.split(os.sep)
        return any(part in self._EXCLUDED_DIR_NAMES for part in parts)

    def _scan_manifest_file(self, filepath: str, filename: str, seen: set):
        """Dispatch a single manifest file to its parser, skipping duplicates
        (the same absolute path can otherwise be reached twice, e.g. via a
        parent-directory search that overlaps the target tree)."""
        abs_path = os.path.abspath(filepath)
        if abs_path in seen:
            return
        seen.add(abs_path)
        handler_name = self._MANIFEST_HANDLERS.get(filename)
        if handler_name:
            getattr(self, handler_name)(filepath)

    def run(self) -> Dict[str, Any]:
        target_path = os.path.abspath(self.target)
        print(f"    [SCA Scanner] Auditing packages in target directory: {target_path}")
        
        if not os.path.isdir(target_path):
            # This branch used to be silent on stdout (only recorded in
            # self.results), unlike codebase_scanner.py's equivalent check
            # — so when this module got registered against a URL target
            # (see the cli.py "all"-mode fix), the only visible trace in the
            # console was a confusing "Auditing packages in target
            # directory: .../http:/example.com" line with no explanation
            # of why nothing was found. Print it plainly, matching
            # codebase_scanner.py's style.
            print(f"    [!] Error: Target {self.target} is not a valid directory.")
            self.results["message"] = f"Target {self.target} is not a directory."
            return self.results

        seen_manifests = set()

        # 1. Locate package manifests recursively within the target directory.
        # NOTE: every manifest found is scanned and aggregated (not just the
        # first/deepest match) — a monorepo can legitimately have several.
        for root, dirs, files in os.walk(target_path):
            if self._is_excluded_dir(root, target_path):
                dirs[:] = []
                continue

            for filename in files:
                if filename in self._MANIFEST_NAMES:
                    self._scan_manifest_file(os.path.join(root, filename), filename, seen_manifests)

        # 2. Walk *upward* from the target and check each ancestor directory
        # (non-recursively — just that single directory, not its whole tree)
        # for a manifest. This is the actual fix for the "wrong manifest"
        # bug: scanning a subdirectory of a project (e.g. an "engine" folder
        # a few levels below the repo root) must not silently miss the real,
        # much larger top-level manifest just because it lives outside the
        # directory that was walked in step 1.
        #
        # Only valid for a CLI user pointing at a real subfolder of their own
        # disk checkout. A server-extracted upload (server.py's
        # /api/scan/upload-codebase) IS the whole project already — there is
        # no legitimate "real root" above it, and walking up from there would
        # read the DBAS server's own directory tree (e.g. its requirements.txt)
        # and report it as the uploaded project's dependencies.
        parent = os.path.dirname(target_path) if not self.config.get("is_uploaded_codebase") else None
        for _ in range(self._PARENT_SEARCH_DEPTH):
            if not parent or parent == os.path.dirname(parent):
                break  # reached filesystem root
            # BUG FIX: this used to call self._is_excluded_dir(parent, parent),
            # whose relpath(parent, parent) is always "." — the excluded-name
            # check could never match, so the upward walk never actually
            # stopped at a vendored directory (venv/.git/node_modules/...) as
            # the comment/intent required. Check the parent's own directory
            # name directly instead, which is what "is this ancestor itself
            # an excluded dir" actually means.
            if os.path.basename(parent) in self._EXCLUDED_DIR_NAMES:
                break
            try:
                parent_files = os.listdir(parent)
            except OSError:
                break
            for filename in parent_files:
                if filename in self._MANIFEST_NAMES:
                    filepath = os.path.join(parent, filename)
                    if os.path.isfile(filepath):
                        print(f"    [SCA Scanner] Found project-root manifest above scan target: {filepath}")
                        self._scan_manifest_file(filepath, filename, seen_manifests)
            parent = os.path.dirname(parent)

        print(f"    [SCA Scanner] Completed. Audited {self.results['total_dependencies']} dependencies "
              f"across {len(self.results['manifests_found'])} manifest(s). "
              f"Found {self.results['vulnerable_dependencies']} vulnerabilities.")

        # If OSV.dev was queried at all and EVERY query failed, every
        # package fell back to the 5-entry LOCAL_VULN_DB table -- a "clean"
        # result in this state means "we couldn't actually check", not "no
        # vulnerabilities exist". Surface this loudly rather than letting it
        # look identical to a real clean scan.
        if self._osv_queries_attempted > 0 and self._osv_queries_failed == self._osv_queries_attempted:
            warning = (
                f"OSV.dev was unreachable for all {self._osv_queries_attempted} dependency "
                "lookup(s) this run -- every package fell back to a 5-package local table, "
                "NOT a real vulnerability database. This scan's results do not reflect a "
                "genuine dependency audit; re-run with network access to OSV.dev before "
                "trusting a 'no vulnerabilities found' result."
            )
            print(f"    [!] {warning}")
            self.results["osv_unreachable_warning"] = warning
        elif self._osv_queries_failed > 0:
            print(f"    [!] OSV.dev lookup failed for {self._osv_queries_failed} of "
                  f"{self._osv_queries_attempted} dependencies (fell back to the local table for those).")

        if self._autofix_count > 0:
            print(f"    [SCA Auto-Fix] {self._autofix_count} manifest edit(s) applied. These were "
                  f"NOT verified against your build or test suite -- run them before trusting the "
                  f"upgrade didn't break anything. Originals saved alongside each file as "
                  f"'<filename>.dbas-autofix.bak'.")

        return self.results
