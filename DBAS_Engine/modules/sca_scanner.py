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

# Reachability check (cheap "is this vulnerable package even imported"
# tier only -- not a call-graph/symbol-level analysis). A hit proves the
# package is imported somewhere; a miss does NOT prove it's safe (dynamic
# import()/reflection/framework auto-wiring all evade a static grep) --
# see the anti-overclaim note on _check_reachability(). This exists purely
# to help a reader prioritize; it never changes a finding's severity or
# suppresses it, matching how every other Nyxel module treats a lack of
# evidence (report honestly, don't hide the finding).
_SOURCE_EXTENSIONS = {
    "npm": (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue"),
    "PyPI": (".py",),
    "Go": (".go",),
}


def _import_pattern(package_name: str, ecosystem: str):
    esc = re.escape(package_name)
    if ecosystem == "npm":
        # require('pkg'), require('pkg/sub'), import ... from 'pkg', from 'pkg/sub'
        return re.compile(rf"""require\(\s*['"]{esc}(?:/[^'"]*)?['"]\s*\)|from\s+['"]{esc}(?:/[^'"]*)?['"]""")
    if ecosystem == "PyPI":
        # import pkg / import pkg.sub / from pkg import x / from pkg.sub import x
        return re.compile(rf"""^\s*(?:import\s+{esc}(?:\.\S+)?\b|from\s+{esc}(?:\.\S+)?\s+import\b)""", re.MULTILINE)
    if ecosystem == "Go":
        # import "example.com/pkg" or grouped import ( ... "example.com/pkg" ... )
        return re.compile(rf'"{esc}(?:/[^"]*)?"')
    return None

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
        # Cache of candidate source file paths per ecosystem, built once per
        # run() and reused across every vulnerable package's reachability
        # check -- avoids re-walking the whole target tree once per finding.
        self._source_files_by_ecosystem: Dict[str, List[str]] = {}
        # Full OSV vuln objects by id, shared across every package the
        # batch path finds it for (see _fetch_osv_vuln_details()).
        self._osv_detail_cache: Dict[str, dict] = {}

    @property
    def display_name(self) -> str:
        return "SCA Dependency Scanner"

    @staticmethod
    def _cvss_v31_base_score(vector: str) -> float:
        """
        Real CVSS v3.1 base-score formula (FIRST.org's published spec),
        applied to the metric values in a "CVSS:3.1/AV:N/AC:L/..." vector
        string. OSV.dev's severity[].score for CVSS_V3 entries is this
        vector string, NOT a numeric score -- feeding it straight to
        float() (the original code) always raised, was silently swallowed
        by the caller's broad except-Exception, and defaulted every single
        CVSS_V3-scored finding to "Medium" regardless of actual severity.
        Computing the real score here means a Critical OSV finding is
        actually reported as Critical, not silently flattened to Medium --
        the same "don't guess a score" standard applied to Nyxel's own CVSS
        scorer elsewhere in this codebase.
        """
        metrics = {}
        for part in vector.split('/'):
            if ':' in part:
                k, val = part.split(':', 1)
                metrics[k] = val

        AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}.get(metrics.get("AV"), 0.85)
        AC = {"L": 0.77, "H": 0.44}.get(metrics.get("AC"), 0.77)
        UI = {"N": 0.85, "R": 0.62}.get(metrics.get("UI"), 0.85)
        scope_changed = metrics.get("S") == "C"
        if metrics.get("PR") == "N":
            PR = 0.85
        elif metrics.get("PR") == "L":
            PR = 0.68 if scope_changed else 0.62
        elif metrics.get("PR") == "H":
            PR = 0.50 if scope_changed else 0.27
        else:
            PR = 0.85
        C = {"N": 0.0, "L": 0.22, "H": 0.56}.get(metrics.get("C"), 0.0)
        I = {"N": 0.0, "L": 0.22, "H": 0.56}.get(metrics.get("I"), 0.0)
        A = {"N": 0.0, "L": 0.22, "H": 0.56}.get(metrics.get("A"), 0.0)

        iss = 1 - ((1 - C) * (1 - I) * (1 - A))
        if scope_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * pow(iss - 0.02, 15)
        else:
            impact = 6.42 * iss
        exploitability = 8.22 * AV * AC * PR * UI

        if impact <= 0:
            return 0.0
        base = (1.08 * (impact + exploitability)) if scope_changed else (impact + exploitability)
        base = min(base, 10.0)
        # CVSS "Roundup": round UP to the nearest 0.1, not standard rounding.
        import math
        return math.ceil(base * 10) / 10

    def _parse_osv_vuln(self, v: dict, package_name: str, ecosystem: str) -> Dict[str, Any]:
        """Shared OSV vuln-object -> Nyxel finding-dict parser, used by both
        the single-query and batch query paths so they stay identical."""
        aliases = v.get("aliases", [])
        cve = aliases[0] if aliases else v.get("id", "CVE-Unknown")
        summary = v.get("summary", "SCA Dependency Vulnerability")
        details = v.get("details", "")

        # Prefer GHSA's own plain-text severity label when present -- it's
        # already a human triage call (LOW/MODERATE/HIGH/CRITICAL), no
        # vector math needed and nothing to get wrong.
        db_severity = (v.get("database_specific", {}) or {}).get("severity")
        sev_map = {"LOW": "Low", "MODERATE": "Medium", "HIGH": "High", "CRITICAL": "Critical"}
        sev = sev_map.get((db_severity or "").upper())

        if sev is None:
            for s in v.get("severity", []):
                if s.get("type") != "CVSS_V3":
                    continue
                raw = s.get("score", "")
                try:
                    # A few ecosystems really do give a bare numeric score.
                    score = float(raw)
                except (TypeError, ValueError):
                    if isinstance(raw, str) and raw.startswith("CVSS:3"):
                        score = self._cvss_v31_base_score(raw)
                    else:
                        continue
                if score >= 9.0:
                    sev = "Critical"
                elif score >= 7.0:
                    sev = "High"
                elif score >= 4.0:
                    sev = "Medium"
                else:
                    sev = "Low"
                break

        if sev is None:
            sev = "Medium"  # OSV gave no usable severity signal at all

        return {
            "cve": cve,
            "severity": sev,
            "description": summary or details[:100] or "Vulnerability in third-party library",
            "cwe": "CWE-1104",
            "fixed_version": self._extract_fixed_version(v, package_name, ecosystem),
        }

    def _query_osv(self, package_name: str, version: str, ecosystem: str) -> List[Dict[str, Any]]:
        """Query OSV.dev open vulnerability database (online), one package
        at a time. Used for requirements.txt/go.mod (typically tens of
        direct-only dependencies, not worth batching). For npm's full
        (direct + transitive) package list, which can run into the
        thousands on a real project, see _check_vulnerabilities_bulk()."""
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
                return [self._parse_osv_vuln(v, package_name, ecosystem) for v in res_data.get("vulns", [])]
        except Exception:
            self._osv_queries_failed += 1
            return []

    def _query_osv_batch(self, packages: List[Dict[str, str]], ecosystem: str) -> tuple:
        """
        Queries OSV.dev's /v1/querybatch endpoint -- up to 1000 packages in
        ONE request instead of one network round-trip per package. Without
        this, scanning a real project's full transitive dependency tree
        (package-lock.json routinely resolves 1000+ packages on anything
        beyond a toy app) after the transitive-scanning fix above would mean
        1000+ serial HTTP round-trips just for one manifest -- confirmed in
        practice against a real production monorepo's root lockfile alone
        (1796 packages): serial querying was still running after 3+ minutes
        and would have taken well over the timeout of any reasonable scan.

        The batch endpoint only returns vuln IDs + modified timestamps, not
        full vuln objects, so a second pass fetches full details per UNIQUE
        id found (far fewer than the package count, since most packages
        have zero vulnerabilities) via _fetch_osv_vuln_details(), which
        caches by id so the same CVE affecting multiple packages/ecosystems
        is only ever fetched once.

        Returns (id_lists, failed_indices): id_lists[i] is the list of vuln
        ids for packages[i] (empty list if a query genuinely found nothing);
        failed_indices is the set of indices whose CHUNK's request itself
        failed (network/timeout/OSV outage) -- the caller falls those back
        to the local table, same as the single-query path already does.
        """
        url = "https://api.osv.dev/v1/querybatch"
        id_lists: List[List[str]] = [[] for _ in packages]
        failed_indices = set()
        CHUNK = 1000  # OSV's documented batch size limit
        for start in range(0, len(packages), CHUNK):
            chunk = packages[start:start + CHUNK]
            chunk_indices = range(start, start + len(chunk))
            queries = [{"package": {"name": p["name"], "ecosystem": ecosystem}, "version": p["version"]} for p in chunk]
            payload = {"queries": queries}
            req = urllib.request.Request(
                url,
                data=json.dumps(payload).encode('utf-8'),
                headers={'Content-Type': 'application/json'},
                method='POST',
            )
            self._osv_queries_attempted += len(chunk)
            try:
                # A batch of up to 1000 packages needs real headroom over the
                # 3s single-query timeout -- 30s for the whole chunk, not per
                # package.
                with urllib.request.urlopen(req, timeout=30) as resp:
                    res_data = json.loads(resp.read().decode('utf-8'))
                    results = res_data.get("results", [])
                    for offset, result in enumerate(results):
                        idx = start + offset
                        vulns = result.get("vulns", [])
                        id_lists[idx] = [v.get("id") for v in vulns if v.get("id")]
            except Exception:
                self._osv_queries_failed += len(chunk)
                failed_indices.update(chunk_indices)
        return id_lists, failed_indices

    def _fetch_osv_vuln_details(self, vuln_id: str) -> dict:
        """Full vuln object for one OSV/GHSA id, cached for the life of this
        module instance -- the batch endpoint only returns ids, so this is
        the second pass that gets the actual summary/severity/fix data."""
        if vuln_id in self._osv_detail_cache:
            return self._osv_detail_cache[vuln_id]
        url = f"https://api.osv.dev/v1/vulns/{vuln_id}"
        try:
            with urllib.request.urlopen(url, timeout=5) as resp:
                data = json.loads(resp.read().decode('utf-8'))
        except Exception:
            data = {}
        self._osv_detail_cache[vuln_id] = data
        return data

    def _check_vulnerabilities_bulk(self, packages: List[Dict[str, str]], ecosystem: str) -> Dict[int, List[Dict[str, Any]]]:
        """
        Bulk equivalent of _check_vulnerability() for a whole package list
        at once -- one OSV batch call (chunked at 1000) instead of N serial
        single-package calls. packages: list of {"name":..., "version":...}.
        Returns index -> parsed vuln list, same shape _check_vulnerability
        returns for one package. Indices whose batch chunk failed fall back
        to the local table, exactly like the single-query path.
        """
        results: Dict[int, List[Dict[str, Any]]] = {}
        if not packages:
            return results
        id_lists, failed_indices = self._query_osv_batch(packages, ecosystem)
        for idx, pkg in enumerate(packages):
            if idx in failed_indices:
                results[idx] = self._check_vulnerability_local_only(pkg["name"], pkg["version"])
                continue
            parsed = []
            for vuln_id in id_lists[idx]:
                detail = self._fetch_osv_vuln_details(vuln_id)
                if detail:
                    parsed.append(self._parse_osv_vuln(detail, pkg["name"], ecosystem))
            results[idx] = parsed
        return results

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

    def _check_vulnerability_local_only(self, name: str, version: str) -> List[Dict[str, Any]]:
        """The 5-entry offline fallback table only -- shared by the
        single-query path (_check_vulnerability, when OSV itself returns
        nothing) and the batch path (_check_vulnerabilities_bulk, when a
        whole chunk's OSV request failed)."""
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

    def _check_vulnerability(self, name: str, version: str, ecosystem: str) -> List[Dict[str, Any]]:
        """Evaluate library version using online OSV.dev and local fallback database."""
        online_vulns = self._query_osv(name, version, ecosystem)
        if online_vulns:
            return online_vulns
        return self._check_vulnerability_local_only(name, version)

    def _build_source_file_index(self, target_path: str, ecosystem: str) -> List[str]:
        """
        File paths under target_path (excluding vendored dirs, same list as
        the manifest walk) whose extension matches this ecosystem, built
        once per ecosystem per run and cached in self._source_files_by_ecosystem.
        """
        if ecosystem in self._source_files_by_ecosystem:
            return self._source_files_by_ecosystem[ecosystem]
        exts = _SOURCE_EXTENSIONS.get(ecosystem, ())
        files = []
        if exts:
            for root, dirs, filenames in os.walk(target_path):
                if self._is_excluded_dir(root, target_path):
                    dirs[:] = []
                    continue
                for fn in filenames:
                    if fn.endswith(exts):
                        files.append(os.path.join(root, fn))
        self._source_files_by_ecosystem[ecosystem] = files
        return files

    def _check_reachability(self, package_name: str, ecosystem: str, target_path: str) -> str:
        """
        Cheap import-check reachability tier: does ANY application source
        file (excluding vendored/node_modules/venv dirs) import this
        package? Returns "imported", "not_imported", or "unknown" (no
        pattern for this ecosystem, or the search itself errored).

        This is NOT proof the vulnerable code path executes -- it is one
        rung of Strix's reachability ladder (import check only, no
        symbol-level or call-graph analysis) and is reported as a
        confidence signal alongside the finding, never as a reason to
        suppress or downgrade it. "not_imported" does not mean safe: a
        dynamic import(), reflection, or framework auto-wiring all evade
        this static search.
        """
        pattern = _import_pattern(package_name, ecosystem)
        if pattern is None:
            return "unknown"
        try:
            for filepath in self._build_source_file_index(target_path, ecosystem):
                try:
                    if os.path.getsize(filepath) > 1_000_000:
                        continue  # skip huge/bundled files -- not real hand-written source
                    with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                        content = f.read()
                except OSError:
                    continue
                if pattern.search(content):
                    return "imported"
            return "not_imported"
        except Exception:
            return "unknown"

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
                        # requirements.txt lists direct deps only -- pip has no
                        # lockfile-equivalent this scanner resolves yet, so
                        # transitive Python dependencies aren't covered here.
                        self._log_finding(
                            pkg_name, pkg_ver, filepath, vuln,
                            is_direct=True, introduced_by=None, ecosystem="PyPI",
                        )
        except Exception as e:
            print(f"    [!] Error parsing requirements.txt: {e}")

    def _load_npm_lockfile_full(self, manifest_dir: str, direct_deps: set) -> List[Dict[str, Any]]:
        """
        Every package the lockfile actually resolved, direct AND transitive
        -- not just the ones package.json declares. A direct dependency's
        own vulnerable sub-dependency (e.g. package.json lists 'express',
        but the CVE is in 'qs', which express pulls in) was previously never
        even queried, since _scan_package_json only ever looked at
        package.json's own dependency list. Most real-world CVEs land in
        transitive dependencies, not direct ones, so that was the single
        biggest coverage gap in this scanner.

        For each entry, resolves:
        - is_direct: True only for a genuinely top-level 'node_modules/<name>'
          entry whose name is also declared in package.json.
        - introduced_by: for a NESTED entry (npm had to install a private
          copy inside another package's own node_modules, usually because of
          a version conflict), the immediate parent package from the path
          itself -- e.g. 'node_modules/express/node_modules/qs' means 'qs'
          was installed specifically for 'express'. Left as None for a
          top-level transitive package that npm managed to hoist/dedupe,
          since the lockfile's flat structure doesn't reveal which direct
          dependency asked for it without a full resolution-graph walk;
          left unset rather than guessed, matching this codebase's existing
          discipline against unverified claims.
        """
        lock_path = os.path.join(manifest_dir, "package-lock.json")
        if not os.path.exists(lock_path):
            return []
        try:
            with open(lock_path, "r", encoding="utf-8", errors="ignore") as f:
                lock_data = json.load(f)
        except Exception as e:
            print(f"    [!] Error parsing package-lock.json: {e}")
            return []

        packages = lock_data.get("packages", {})
        prefix = "node_modules/"
        results = []
        for path, info in packages.items():
            if not path.startswith(prefix) or not isinstance(info, dict):
                continue
            version = info.get("version")
            if not version:
                continue  # a workspace/link entry with no real resolved version
            name = path[len(prefix):]
            is_nested = prefix in name
            if is_nested:
                # e.g. "express/node_modules/qs" -> name is the LAST segment,
                # parent is the segment right before the final "node_modules/".
                segments = path.split(prefix)
                # segments: ['', 'express/', 'qs'] for the example above.
                parent_segment = segments[-2].rstrip('/') if len(segments) >= 2 else None
                name = segments[-1]
                introduced_by = parent_segment
                is_direct = False
            else:
                introduced_by = None
                is_direct = name in direct_deps
            results.append({
                "name": name,
                "version": version,
                "is_direct": is_direct,
                "introduced_by": introduced_by,
            })
        return results

    def _scan_package_json(self, filepath: str):
        """
        Parse Node.js package.json manifest. When a package-lock.json sits
        alongside it, scans EVERY package the lockfile actually resolved
        (direct and transitive) instead of only package.json's own
        dependency list -- see _load_npm_lockfile_full(). Falls back to
        manifest-only (direct deps, declared ranges) when there's no
        lockfile to resolve transitive packages from.
        """
        if not os.path.exists(filepath):
            return

        self.results["manifests_found"].append(os.path.abspath(filepath))
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                data = json.load(f)

            direct_deps = {}
            direct_deps.update(data.get("dependencies", {}))
            direct_deps.update(data.get("devDependencies", {}))

            manifest_dir = os.path.dirname(os.path.abspath(filepath))
            resolved = self._load_npm_lockfile_full(manifest_dir, set(direct_deps.keys()))

            if resolved:
                transitive_count = sum(1 for r in resolved if not r["is_direct"])
                print(f"    [SCA Scanner] Resolved {len(resolved)} package(s) from "
                      f"package-lock.json alongside {os.path.basename(filepath)} "
                      f"({transitive_count} transitive). Querying OSV.dev in batch...")
                self.results["total_dependencies"] += len(resolved)
                # Bulk/batch query -- this list is routinely 1000+ packages on
                # a real project once transitive deps are included; querying
                # one at a time here would mean 1000+ serial HTTP round-trips
                # for a single manifest. See _check_vulnerabilities_bulk().
                vulns_by_index = self._check_vulnerabilities_bulk(resolved, "npm")
                for idx, pkg in enumerate(resolved):
                    for vuln in vulns_by_index.get(idx, []):
                        self._log_finding(
                            pkg["name"], pkg["version"], filepath, vuln,
                            is_direct=pkg["is_direct"], introduced_by=pkg["introduced_by"],
                            ecosystem="npm",
                        )
            else:
                # No lockfile -- only package.json's own declared ranges are
                # knowable; transitive dependencies can't be resolved without
                # one, so they're not scanned in this path.
                for pkg_name, pkg_ver_raw in direct_deps.items():
                    pkg_ver = re.sub(r'^[^\d]+', '', pkg_ver_raw)
                    if not pkg_ver:
                        continue
                    self.results["total_dependencies"] += 1
                    vulns = self._check_vulnerability(pkg_name, pkg_ver, "npm")
                    for vuln in vulns:
                        self._log_finding(
                            pkg_name, pkg_ver, filepath, vuln,
                            is_direct=True, introduced_by=None, ecosystem="npm",
                        )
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
                        # go.mod's own require lines are always direct
                        # dependencies (go.sum carries the resolved transitive
                        # closure, which this scanner doesn't parse yet).
                        for vuln in vulns:
                            self._log_finding(
                                pkg_name, pkg_ver, filepath, vuln,
                                is_direct=True, introduced_by=None, ecosystem="Go",
                            )
                elif in_require_block:
                    # In block format: name version
                    parts = line.split()
                    if len(parts) >= 2:
                        pkg_name = parts[0]
                        pkg_ver = re.sub(r'^v', '', parts[1])
                        self.results["total_dependencies"] += 1
                        vulns = self._check_vulnerability(pkg_name, pkg_ver, "Go")
                        for vuln in vulns:
                            self._log_finding(
                                pkg_name, pkg_ver, filepath, vuln,
                                is_direct=True, introduced_by=None, ecosystem="Go",
                            )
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

    def _log_finding(self, name: str, version: str, manifest: str, vuln: dict,
                      is_direct: bool = True, introduced_by: str = None, ecosystem: str = None):
        """Register SCA findings inside self.results and PoC log events."""
        self.results["vulnerable_dependencies"] += 1
        finding_id = f"SCA-{vuln['cve']}-{name}"

        abs_manifest = os.path.abspath(manifest)
        file_uri = f"file://{abs_manifest}"

        # Cheap import-check reachability -- see _check_reachability()'s
        # docstring for exactly what this does and doesn't prove. Computed
        # here (not upstream) so every caller gets it automatically instead
        # of each _scan_*() method needing to remember to ask for it.
        reachability = (
            self._check_reachability(name, ecosystem, self._target_root)
            if ecosystem else "unknown"
        )

        finding_entry = {
            "library": name,
            "version": version,
            "cve": vuln["cve"],
            "severity": vuln["severity"],
            "description": vuln["description"],
            "manifest_file": abs_manifest,
            "manifest_uri": file_uri,
            "fixed_version": vuln.get("fixed_version"),
            "is_direct": is_direct,
            "introduced_by": introduced_by,
            "reachability": reachability,
        }
        self.results["findings"].append(finding_entry)

        # Format custom vulnerability category
        vuln_category = f"SCA_Vulnerability"

        dependency_note = (
            f"direct dependency" if is_direct
            else f"transitive dependency (introduced by {introduced_by})" if introduced_by
            else "transitive dependency"
        )
        reachability_note = {
            "imported": "the application imports this package",
            "not_imported": "no import of this package was found in application source "
                             "(does not prove it's unused -- dynamic imports/reflection evade this check)",
            "unknown": "reachability was not checked for this ecosystem",
        }[reachability]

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
            success_metric=(
                f"Third-party library [{name}=={version}] has known vulnerability [{vuln['cve']}] "
                f"({dependency_note}; {reachability_note})"
            ),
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
        # Stored so _scan_*() and _check_reachability() don't need target_path
        # threaded through every call -- it's the same root for the whole run.
        self._target_root = target_path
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
        # read the Nyxel server's own directory tree (e.g. its requirements.txt)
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
