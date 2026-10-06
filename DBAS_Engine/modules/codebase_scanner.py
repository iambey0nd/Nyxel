import sys
import os
import subprocess
import json
import shutil
import re
import hashlib
from typing import Dict, Any, Optional

# Add parent to path for importing Nyxel BaseModule
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from modules.base import BaseModule

class CodebaseScannerModule(BaseModule):
    """
    SAST Module: Codebase Static Analysis Scanner.
    Integrates Semgrep to perform multi-language code analysis offline.
    """
    def __init__(self, target: str, config: dict):
        super().__init__(target, config)
        self.results = {
            "scanned_directory": self.target,
            "semgrep_installed": False,
            "total_findings": 0,
            "findings_by_severity": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0, "Info": 0},
            "findings": []
        }

    @property
    def display_name(self) -> str:
        return "Codebase Scanner"

    def _check_semgrep_installed(self) -> bool:
        """Check if semgrep is actually runnable, not just that a file exists
        at the expected path. A prior version only checked os.path.exists()
        on the venv script; if the venv was broken (e.g. stale shebang after
        the project folder was moved/renamed), this returned True, the actual
        scan then failed, and the exception was swallowed elsewhere — so the
        CLI printed a false "Total findings: 0" clean report instead of
        surfacing that the scanner never ran. This must fail loudly instead."""
        candidates = []
        which_path = shutil.which("semgrep")
        if which_path:
            candidates.append(which_path)
        root_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        for venv_name in ("venv", ".venv"):
            candidates.append(os.path.join(root_dir, venv_name, "bin", "semgrep"))
            candidates.append(os.path.join(root_dir, "DBAS_Engine", venv_name, "bin", "semgrep"))
        for path in candidates:
            if not os.path.exists(path) and path != which_path:
                continue
            try:
                proc = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=15)
                if proc.returncode == 0:
                    return True
            except Exception:
                continue
        return False

    def _get_semgrep_path(self) -> str:
        """Get the path to the semgrep binary to execute (mirrors the
        candidate order used by _check_semgrep_installed)."""
        root_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        path_candidates = [shutil.which("semgrep")]
        for venv_name in ("venv", ".venv"):
            path_candidates.append(os.path.join(root_dir, venv_name, "bin", "semgrep"))
            path_candidates.append(os.path.join(root_dir, "DBAS_Engine", venv_name, "bin", "semgrep"))
        for path in path_candidates:
            if not path:
                continue
            try:
                proc = subprocess.run([path, "--version"], capture_output=True, text=True, timeout=15)
                if proc.returncode == 0:
                    return path
            except Exception:
                continue
        return "semgrep"

    def _map_rule_to_vulnerability(self, rule_id: str, cwe_id: Optional[str]) -> str:
        """Map Semgrep rule IDs and CWEs to Nyxel vulnerability categories."""
        if cwe_id:
            cwe_map = {
                "CWE-798": "Hardcoded_Secret",
                "CWE-78": "Command_Injection_Pattern",
                "CWE-502": "Insecure_Deserialization_Pattern",
                "CWE-89": "SQL_Concatenation_Pattern",
                "CWE-489": "Debug_Mode_Enabled",
                "CWE-79": "XSS_InnerHTML_Pattern",
            }
            if cwe_id in cwe_map:
                return cwe_map[cwe_id]

        rule_lower = rule_id.lower()
        if any(x in rule_lower for x in ["hardcoded", "secret", "credential", "password", "token", "private-key", "api-key"]):
            return "Hardcoded_Secret"
        elif any(x in rule_lower for x in ["eval-detected", "eval", "exec", "subprocess", "popen", "command-injection", "system-call"]):
            return "Command_Injection_Pattern"
        elif any(x in rule_lower for x in ["pickle", "deserialization", "yaml-load", "untrusted-data"]):
            return "Insecure_Deserialization_Pattern"
        elif any(x in rule_lower for x in ["sqli", "sql-injection", "raw-sql", "sql-concatenation", "cursor-execute"]):
            return "SQL_Concatenation_Pattern"
        elif any(x in rule_lower for x in ["debug-enabled", "debug-mode", "django-debug", "flask-debug"]):
            return "Debug_Mode_Enabled"
        elif any(x in rule_lower for x in ["innerhtml", "xss", "dangerouslyset", "dangerously-set"]):
            return "XSS_InnerHTML_Pattern"
        
        return "Static_Security_Issue"

    def _map_severity(self, semgrep_sev: str) -> str:
        """Map Semgrep severity labels to CVSS severity ratings."""
        sev = semgrep_sev.upper()
        if sev == "ERROR":
            return "High"
        elif sev == "WARNING":
            return "Medium"
        elif sev == "INFO":
            return "Low"
        return "Info"

    def _get_code_snippet(self, filepath: str, start_line: int, end_line: int) -> str:
        """Manually extract code snippet from file (bypasses Semgrep login limits)."""
        try:
            if not os.path.exists(filepath):
                return "[Error: File not found]"
            with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()
            # Ensure index safety
            start_idx = max(0, start_line - 1)
            end_idx = min(len(lines), max(start_line, end_line))
            snippet_lines = lines[start_idx:end_idx]
            return "".join(snippet_lines).strip()
        except Exception as e:
            return f"[Error reading file: {e}]"

    def _is_source_file(self, filepath: str) -> bool:
        """Check if file should be scanned for hardcoded credentials based on extension."""
        ignored_dirs = {
            '.git', 'node_modules', 'venv', '.venv', '__pycache__', '.idea', '.vscode', 'dist', 'build',
            # Test code routinely contains placeholder credentials (mock
            # tokens, fixture secrets) by design -- scanning it for
            # "hardcoded secrets" mostly just finds intentional test data,
            # not real leaks. Real config.sast_rules.yaml Semgrep rules
            # (js/python/go-hardcoded-secret) exclude the same directories
            # for the same reason.
            '__tests__', 'test', 'tests', 'e2e',
        }
        path_parts = os.path.normpath(filepath).split(os.sep)
        for part in path_parts:
            if part in ignored_dirs:
                return False

        # Same reasoning, but for the common convention of a test file sitting
        # directly alongside the code it tests rather than in its own
        # directory (e.g. api/_api-key.test.mjs) -- a directory-name check
        # alone misses this layout entirely.
        basename = os.path.basename(filepath).lower()
        if '.test.' in basename or '.spec.' in basename:
            return False

        allowed_exts = {
            '.py', '.js', '.ts', '.jsx', '.tsx', '.go', '.java', '.cpp', '.c',
            '.h', '.rb', '.php', '.cs', '.sh', '.yml', '.yaml', '.json',
            '.toml', '.conf', '.ini', '.env'
        }
        _, ext = os.path.splitext(filepath)
        return ext.lower() in allowed_exts

    def _calculate_entropy(self, s: str) -> float:
        """Calculate Shannon entropy to identify random-looking API keys/tokens."""
        import math
        if not s:
            return 0.0
        probabilities = [float(s.count(c)) / len(s) for c in set(s)]
        return -sum(p * math.log2(p) for p in probabilities)

    def _scan_secrets_in_codebase(self, target_path: str, modified_files: Optional[set], ignored_fingerprints: set):
        """Scan target codebase files for exposed API keys, webhooks, and private keys."""
        import re
        import hashlib
        
        # High-fidelity regex patterns
        aws_pattern = re.compile(r'\b(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}\b')
        google_pattern = re.compile(r'\bAIza[0-9A-Za-z-_]{35}\b')
        slack_pattern = re.compile(r'https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+')
        pem_pattern = re.compile(r'-----BEGIN [A-Z ]+ PRIVATE KEY-----')
        assignment_pattern = re.compile(
            r'(?i)\b(secret|token|password|passwd|api_key|auth_token|credential|private_key|key_secret|aws_key)\s*[:=]\s*[\'"]([^\'"]{8,128})[\'"]'
        )
        
        # Identify files to check
        files_to_scan = []
        if modified_files is not None:
            # Incremental mode: scan only modified/untracked files
            for f in modified_files:
                if os.path.exists(f) and self._is_source_file(f):
                    files_to_scan.append(f)
        else:
            # Full scan: recurse directory
            for root, dirs, filenames in os.walk(target_path):
                dirs[:] = [d for d in dirs if d not in {'.git', 'node_modules', 'venv', '.venv', '__pycache__', '.idea', '.vscode'}]
                for fname in filenames:
                    filepath = os.path.join(root, fname)
                    if self._is_source_file(filepath):
                        files_to_scan.append(filepath)
                        
        print(f"    [Secret Scanner] Scanning {len(files_to_scan)} source files for hardcoded secrets...")
        
        # A value that's LITERALLY just one of these short common words
        # (someone genuinely set their password to the string "password")
        # is weak/fake regardless of where it appears -- exact match only,
        # since these are common enough English words that substring-
        # matching them would reject real high-entropy secrets too.
        dummy_words_exact = {"password", "admin", "secret", "token", "key", "default", "null", "none", "true", "false"}
        # These, by contrast, are deliberate "this is fake" markers that a
        # real generated secret essentially never contains by chance --
        # substring match, since a placeholder is usually EMBEDDED in a
        # longer string, not equal to the whole thing (e.g.
        # "test-secret-must-be-at-least-32-chars-xxx",
        # "v1.12345.invalidsignature", "wm_ent_LEAKY_VALUE_DO_NOT_LOG").
        # The old exact-match-only check let every one of those through.
        dummy_markers_substring = (
            "dummy", "placeholder", "test", "my_secret", "changeme",
            "fake", "mock", "example", "sample", "invalid", "leaky", "redacted", "removed",
            "todo", "fixme", "do_not_log", "xxx", "your-", "your_",
        )
        
        for filepath in files_to_scan:
            abs_filepath = os.path.abspath(filepath)
            try:
                with open(abs_filepath, 'r', encoding='utf-8', errors='ignore') as f:
                    lines = f.readlines()
            except Exception:
                continue
                
            for line_idx, line in enumerate(lines):
                line_number = line_idx + 1
                stripped = line.strip()
                if not stripped or stripped.startswith('#') or stripped.startswith('//'):
                    continue
                    
                finding_type = None
                matched_secret = None
                
                # Run pattern match checks
                aws_m = aws_pattern.search(line)
                google_m = google_pattern.search(line)
                slack_m = slack_pattern.search(line)
                pem_m = pem_pattern.search(line)
                
                if aws_m:
                    finding_type = "AWS Access Key"
                    matched_secret = aws_m.group(0)
                elif google_m:
                    finding_type = "Google API Key"
                    matched_secret = google_m.group(0)
                elif slack_m:
                    finding_type = "Slack Webhook"
                    matched_secret = slack_m.group(0)
                elif pem_m:
                    finding_type = "PEM Private Key"
                    matched_secret = "[Private Key Block]"
                else:
                    m = assignment_pattern.search(line)
                    if m:
                        var_name, val = m.groups()
                        clean_val = val.strip()
                        clean_val_lower = clean_val.lower()
                        looks_like_placeholder = (
                            clean_val_lower in dummy_words_exact
                            or any(marker in clean_val_lower for marker in dummy_markers_substring)
                            # A real secret/token is one unbroken string --
                            # a value with whitespace is an error message or
                            # description ("User API key requires gateway
                            # validation"), never a credential.
                            or any(c.isspace() for c in clean_val)
                            # Bracketed redaction marker, e.g. "[link removed]"
                            or (clean_val.startswith('[') and clean_val.endswith(']'))
                        )
                        if len(clean_val) >= 8 and not looks_like_placeholder:
                            if not any(x in clean_val for x in ['{', '}', '%s', '%d']):
                                entropy = self._calculate_entropy(clean_val)
                                if entropy > 3.8:
                                    finding_type = f"High-Entropy Secret ({var_name})"
                                    matched_secret = clean_val
                                    
                if finding_type:
                    rel_filepath = os.path.relpath(abs_filepath, target_path)
                    hash_input = f"secret:{finding_type}:{rel_filepath}:{stripped.strip()}"
                    fingerprint = hashlib.sha256(hash_input.encode('utf-8')).hexdigest()[:16]
                    
                    if fingerprint in ignored_fingerprints:
                        print(f"    [Secret Scanner] Skipping ignored secret: {finding_type} in {rel_filepath}:{line_number} (Fingerprint: {fingerprint})")
                        continue
                        
                    file_uri = f"file://{abs_filepath}"
                    
                    # Redact secret for report representation
                    display_secret = matched_secret
                    if len(matched_secret) > 8 and matched_secret != "[Private Key Block]":
                        display_secret = matched_secret[:4] + "..." + matched_secret[-4:]
                        
                    finding_entry = {
                        "rule_id": "dbas-native-secret-scanner",
                        "vulnerability": "Hardcoded_Secret",
                        "file_path": abs_filepath,
                        "file_uri": file_uri,
                        "line": line_number,
                        "severity": "Critical",
                        "code_snippet": stripped,
                        "remediation": f"Exposed {finding_type} detected: {display_secret}. Replace hardcoded credential definitions with secure environment variable loading.",
                        "fingerprint": fingerprint
                    }
                    
                    self.results["findings"].append(finding_entry)
                    self.results["total_findings"] += 1
                    self.results["findings_by_severity"]["Critical"] += 1
                    
                    req_data = {
                        "url": file_uri,
                        "method": "LOCAL_SCAN",
                        "headers": {
                            "Line": str(line_number),
                            "Fingerprint": fingerprint
                        },
                        "data": {
                            "code_snippet": stripped,
                            "remediation": f"Issue: Hardcoded secret {finding_type} found.\n\nFingerprint: {fingerprint}\n\nFix recommendations: Move configuration out of code."
                        }
                    }
                    
                    self.log_poc_event(
                        name="Hardcoded_Secret",
                        request_data=req_data,
                        success_metric=f"Secret Scanner match [{finding_type}] on line {line_number}",
                        severity="Critical"
                    )

    def run(self) -> Dict[str, Any]:
        print(f"    [Codebase Scanner] Target directory: {self.target}")
        
        target_path = os.path.abspath(self.target)
        if not os.path.isdir(target_path):
            print(f"    [!] Error: Target {self.target} is not a valid directory.")
            self.results["message"] = f"Target path {self.target} is not a directory."
            return self.results

        # Check incremental mode configuration
        incremental_mode = self.config.get("incremental_mode", False)
        modified_files = set()
        modified_lines = {}
        
        if incremental_mode:
            print("    [Codebase Scanner] Incremental Git Diff mode enabled. Analyzing changes...")
            # Unstaged modifications
            proc_unstaged = subprocess.run(["git", "diff", "--name-only"], capture_output=True, text=True, cwd=target_path)
            if proc_unstaged.returncode == 0:
                modified_files.update([os.path.abspath(os.path.join(target_path, f.strip())) for f in proc_unstaged.stdout.split('\n') if f.strip()])
            
            # Staged modifications
            proc_staged = subprocess.run(["git", "diff", "--cached", "--name-only"], capture_output=True, text=True, cwd=target_path)
            if proc_staged.returncode == 0:
                modified_files.update([os.path.abspath(os.path.join(target_path, f.strip())) for f in proc_staged.stdout.split('\n') if f.strip()])
                
            # Untracked files
            proc_untracked = subprocess.run(["git", "ls-files", "--others", "--exclude-standard"], capture_output=True, text=True, cwd=target_path)
            if proc_untracked.returncode == 0:
                modified_files.update([os.path.abspath(os.path.join(target_path, f.strip())) for f in proc_untracked.stdout.split('\n') if f.strip()])
                
            if not modified_files:
                print("    [Codebase Scanner] No modified or untracked files detected in repository. Skipping scan.")
                return self.results
                
            # Parse diff line numbers for files with changes
            proc_diff = subprocess.run(["git", "diff", "-U0"], capture_output=True, text=True, cwd=target_path)
            proc_diff_cached = subprocess.run(["git", "diff", "--cached", "-U0"], capture_output=True, text=True, cwd=target_path)
            
            combined_diff = proc_diff.stdout + "\n" + proc_diff_cached.stdout
            current_file = None
            for line in combined_diff.split('\n'):
                if line.startswith("+++ b/"):
                    rel_f = line[6:].strip()
                    current_file = os.path.abspath(os.path.join(target_path, rel_f))
                    if current_file not in modified_lines:
                        modified_lines[current_file] = set()
                elif line.startswith("@@") and current_file:
                    m = re.search(r'\+(\d+)(?:,(\d+))?', line)
                    if m:
                        start_l = int(m.group(1))
                        count = int(m.group(2)) if m.group(2) else 1
                        for i in range(start_l, start_l + count):
                            modified_lines[current_file].add(i)
            print(f"    [Codebase Scanner] Found {len(modified_files)} modified file(s) for incremental scan.")

        # Load triage state file
        triage_file = os.path.join(target_path, ".dbas_sast_state.json")
        ignored_fingerprints = set()
        if os.path.exists(triage_file):
            try:
                with open(triage_file, "r") as f:
                    state_data = json.load(f)
                    ignored_fingerprints = set(state_data.get("ignored_fingerprints", []))
                print(f"    [Codebase Scanner] Loaded {len(ignored_fingerprints)} triaged/ignored findings.")
            except Exception as e:
                print(f"    [!] Warning: Failed to load SAST triage file: {e}")

        # Resolve rules configuration path
        rules_path = self.config.get("sast_rules_path")
        if not rules_path or not os.path.exists(rules_path):
            root_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            rules_path = os.path.join(root_dir, "DBAS_Engine", "config", "sast_rules.yaml")

        # ── Part 1: Execute Semgrep Scan ──────────────────────────────────────
        findings_list = []
        if self._check_semgrep_installed() and os.path.exists(rules_path):
            self.results["semgrep_installed"] = True
            print("    [Codebase Scanner] Semgrep detected. Running static analysis...")
            try:
                scan_targets = list(modified_files) if incremental_mode else [target_path]
                # --no-git-ignore: semgrep's default is to scan only files
                # already tracked by git when the target sits inside a git
                # repo. A target that's inside Nyxel's own repo but was never
                # committed (e.g. a server-extracted upload under
                # DBAS_Engine/uploads/, or any code the user hasn't git-added
                # yet) would otherwise silently scan 0 files -- no error, no
                # findings, indistinguishable from a genuinely clean scan.
                #
                # p/security-audit + p/secrets: our own sast_rules.yaml is
                # only 13 hand-written rules -- real depth comes from
                # semgrep's public registry (hundreds of community-vetted
                # rules). These need network access the first time (cached
                # locally after); if that's unavailable, fall back to running
                # with just our local rules_path rather than silently
                # reporting a "clean" scan that's actually just a failed one.
                # --exclude applies across every ruleset in play, including
                # the public registry ones below -- the per-rule `paths:
                # exclude:` block in sast_rules.yaml only covers OUR OWN
                # rules; p/security-audit and p/secrets are third-party
                # rulesets we don't control and can't add path exclusions
                # to. Without this flag, a test file with a placeholder
                # secret/mock XSS payload that our own rules correctly skip
                # still gets flagged by a registry rule with no such
                # exclusion -- confirmed happening in practice (a
                # __tests__/*.test.mjs mock-payload assertion was still
                # flagged as XSS by a registry rule after our own rule's
                # exclusion was added).
                test_path_excludes = [
                    "--exclude", "__tests__",
                    "--exclude", "*.test.*",
                    "--exclude", "*.spec.*",
                    "--exclude", "test",
                    "--exclude", "tests",
                    "--exclude", "e2e",
                ]
                # This specific registry rule (from p/security-audit's
                # "audit" tier -- Semgrep's own lower-confidence bucket)
                # confirmed near-useless in practice: verified directly
                # against a real codebase, it fired 6 times in a single
                # file on nothing more than a variable being NAMED
                # something containing "Url" (e.g. `url: pageUrl,` inside
                # a plain JSON-LD object builder), with no actual <script>
                # tag anywhere near any of the flagged lines. A rule this
                # imprecise produces noise that drowns out real findings
                # rather than helping find them.
                noisy_registry_rules = [
                    "--exclude-rule", "javascript.lang.security.audit.unknown-value-with-script-tag.unknown-value-with-script-tag",
                    # Confirmed against a real nginx.conf (multiple `location`
                    # blocks, each independently restating its own header set --
                    # standard practice, since add_header in a location block
                    # does not inherit from server/http context once that
                    # location uses add_header at all): this rule doesn't scope
                    # "redefinition" to a single block, so it flags the SAME
                    # header name appearing in two unrelated location blocks
                    # identically to a real same-block duplicate (which nginx
                    # would silently resolve to only the last value, an actual
                    # bug). On that file it produced 57 of 67 total findings
                    # (85%) for entirely safe, intentional per-location headers.
                    "--exclude-rule", "generic.nginx.security.header-redefinition.header-redefinition",
                    # Same file: flags every reverse-proxy `location` block
                    # missing an `internal;` directive, but that directive is
                    # for routes ONLY ever reached via an internal redirect
                    # (error_page, X-Accel-Redirect) -- not for a public-facing
                    # API gateway route a client hits directly, which is the
                    # overwhelmingly common shape of a `location /api/ { proxy_pass ... }`
                    # block. Marking those `internal` would break the proxy, so
                    # this rule's "fix" is actively wrong for the standard
                    # pattern it fires on.
                    "--exclude-rule", "generic.nginx.security.missing-internal.missing-internal",
                ]
                base_cmd = [self._get_semgrep_path(), "scan", "--no-git-ignore", "--json", "--quiet"] + test_path_excludes + noisy_registry_rules
                registry_cmd = base_cmd + ["--config", rules_path, "--config", "p/security-audit", "--config", "p/secrets"] + scan_targets
                proc = subprocess.run(registry_cmd, capture_output=True, text=True, timeout=300)

                if proc.returncode != 0 and not proc.stdout.strip():
                    print("    [!] Semgrep public registry unreachable or failed — retrying with local rules only.")
                    local_cmd = base_cmd + ["--config", rules_path] + scan_targets
                    proc = subprocess.run(local_cmd, capture_output=True, text=True, timeout=300)
                    self.results["semgrep_registry_unavailable"] = True

                raw_stdout = proc.stdout.strip()
                if raw_stdout:
                    scan_data = json.loads(raw_stdout)
                    findings_list = scan_data.get("results", [])
                    scan_errors = scan_data.get("errors", [])
                    if scan_errors:
                        self.results["semgrep_scan_errors"] = scan_errors
                        print(f"    [!] Semgrep reported {len(scan_errors)} internal scan error(s) — findings may be incomplete.")
                elif proc.returncode != 0:
                    # Semgrep ran but failed outright (bad config, crashed, etc.)
                    # — this must NOT be reported as "0 findings, codebase clean".
                    self.results["semgrep_installed"] = False
                    self.results["semgrep_error"] = (proc.stderr or "").strip()[-2000:] or f"semgrep exited {proc.returncode} with no output"
                    print(f"    [!!!] Semgrep FAILED to run (exit {proc.returncode}). SAST results below are INCOMPLETE — secrets/taint findings from Semgrep rules were NOT collected.")
                    print(f"    [!!!] Semgrep stderr: {self.results['semgrep_error']}")
                else:
                    print(f"    [!] Warning: Semgrep scan completed with empty stdout. Stderr: {proc.stderr}")
            except Exception as e:
                self.results["semgrep_installed"] = False
                self.results["semgrep_error"] = str(e)
                print(f"    [!!!] Error running Semgrep: {e}. SAST results below are INCOMPLETE — Semgrep-based findings were NOT collected.")
        else:
            self.results["semgrep_error"] = "semgrep binary not runnable, or rules file missing"
            print("    [!!!] Semgrep not installed/runnable or config missing. Skipping Semgrep stage — SAST results below are INCOMPLETE, this is NOT a clean scan.")

        # Filter findings by modified lines if incremental mode is active
        if incremental_mode and findings_list:
            filtered_findings = []
            for finding in findings_list:
                filepath = finding.get("path", "")
                abs_filepath = os.path.abspath(filepath)
                line_number = finding.get("start", {}).get("line", 1)
                
                if abs_filepath not in modified_files:
                    continue
                if abs_filepath in modified_lines:
                    if line_number not in modified_lines[abs_filepath]:
                        continue
                filtered_findings.append(finding)
            findings_list = filtered_findings

        # Parse findings
        for idx, finding in enumerate(findings_list):
            rule_id = finding.get("check_id", "unknown_rule")
            filepath = finding.get("path", "")
            abs_filepath = os.path.abspath(filepath)
            
            start_info = finding.get("start", {})
            end_info = finding.get("end", {})
            line_number = start_info.get("line", 1)
            end_line_number = end_info.get("line", line_number)
            
            extra_info = finding.get("extra", {})
            message = extra_info.get("message", "No description available.")
            semgrep_sev = extra_info.get("severity", "WARNING")
            
            code_lines = self._get_code_snippet(abs_filepath, line_number, end_line_number)
            
            metadata = extra_info.get("metadata", {})
            cwe_list = metadata.get("cwe", [])
            cwe_id = None
            if cwe_list:
                for cwe_str in cwe_list:
                    m = re.search(r'CWE-\d+', cwe_str, re.IGNORECASE)
                    if m:
                        cwe_id = m.group(0).upper()
                        break

            vuln_name = self._map_rule_to_vulnerability(rule_id, cwe_id)
            severity = self._map_severity(semgrep_sev)
            
            rel_filepath = os.path.relpath(abs_filepath, target_path)
            hash_input = f"{rule_id}:{rel_filepath}:{code_lines.strip()}"
            fingerprint = hashlib.sha256(hash_input.encode('utf-8')).hexdigest()[:16]

            if fingerprint in ignored_fingerprints:
                print(f"    [Codebase Scanner] Skipping ignored finding: {vuln_name} in {rel_filepath}:{line_number} (Fingerprint: {fingerprint})")
                continue

            file_uri = f"file://{abs_filepath}"
            finding_entry = {
                "rule_id": rule_id,
                "vulnerability": vuln_name,
                "file_path": abs_filepath,
                "file_uri": file_uri,
                "line": line_number,
                "severity": severity,
                "code_snippet": code_lines,
                "remediation": message,
                "fingerprint": fingerprint
            }
            
            self.results["findings"].append(finding_entry)
            self.results["total_findings"] += 1
            self.results["findings_by_severity"][severity] += 1
            
            req_data = {
                "url": file_uri,
                "method": "LOCAL_SCAN",
                "headers": {
                    "Line": str(line_number),
                    "Fingerprint": fingerprint
                },
                "data": {
                    "code_snippet": code_lines,
                    "remediation": f"Issue: {message}\n\nRule ID: {rule_id}\n\nFingerprint: {fingerprint}\n\nFix recommendations: Update code pattern to remove structural weakness."
                }
            }
            
            self.log_poc_event(
                name=vuln_name,
                request_data=req_data,
                success_metric=f"Semgrep rule [{rule_id}] matched on line {line_number}",
                severity=severity
            )

        # ── Part 2: Execute Native Secret & Credential Scanner ────────────────
        self._scan_secrets_in_codebase(target_path, modified_files if incremental_mode else None, ignored_fingerprints)

        if self.results.get("semgrep_error"):
            print(f"    [Codebase Scanner] Completed codebase static scanning. Total findings: {self.results['total_findings']} "
                  f"(WARNING: Semgrep did not run successfully — this count excludes Semgrep-rule findings, see semgrep_error in results)")
        else:
            print(f"    [Codebase Scanner] Completed codebase static scanning. Total findings: {self.results['total_findings']}")
        return self.results
