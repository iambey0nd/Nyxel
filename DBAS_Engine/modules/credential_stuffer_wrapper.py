import sys
import os
import asyncio
import nest_asyncio

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from modules.base import BaseModule

# Import internal Credential Stuffer logic
from modules.credential_stuffer import CredentialStuffer

class CredentialStufferWrapperModule(BaseModule):
    """
    Wrapper for the CredentialStuffer plugin to make it compatible with DBAS Engine.
    """
    def __init__(self, target: str, config: dict):
        super().__init__(target, config)
        
        # Load credentials from external file if available, else fall back to defaults.
        # credential_dump.txt is gitignored on purpose (see .gitignore) --
        # it's meant to be swapped for a real breach dump per its own
        # header comment, which must never end up committed. A fresh clone
        # only has credential_dump.txt.example (the generic, safe default);
        # fall back to that so behavior is unchanged out of the box.
        config_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config")
        cred_file = os.path.join(config_dir, "credential_dump.txt")
        if not os.path.exists(cred_file):
            example_file = os.path.join(config_dir, "credential_dump.txt.example")
            if os.path.exists(example_file):
                cred_file = example_file
        if os.path.exists(cred_file):
            self.credentials = []
            with open(cred_file, "r") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    if ":" in line:
                        user, pwd = line.split(":", 1)
                        self.credentials.append((user.strip(), pwd.strip()))
            print(f"    [Credential Stuffer] Loaded {len(self.credentials)} credential pairs from {cred_file}")
        else:
            self.credentials = [
                ("admin", "admin"),
                ("admin", "password123"),
                ("testuser", "testpass"),
                ("user1", "user123"),
                ("root", "toor")
            ]

        # Estimate a realistic wall-clock budget from wordlist size x this
        # run's pacing pattern (mirrors CredentialStuffer's own pattern
        # resolution in credential_stuffer.py so the estimate matches what
        # will actually happen). The orchestrator's default 300s module
        # timeout is a floor it respects unless this is larger — see
        # orchestrator.py _run_module_async. Without this, a realistic-size
        # wordlist under 'slow' pacing (~15-20s/attempt by design) reliably
        # exceeds 300s and gets silently truncated mid-run.
        requested_pattern = (config.get('attack_pattern') or '').strip().lower()
        fast_mode = config.get('fast_mode', False)
        if requested_pattern in ('fast', 'slow', 'distributed', 'adaptive'):
            pattern = requested_pattern
        else:
            pattern = 'fast' if fast_mode else 'slow'
        avg_wait_s = {
            'fast': 1.0,
            'slow': 15.0,
            'distributed': 4.0 if config.get('proxies') else 15.0,
            'adaptive': 2.5,
        }.get(pattern, 15.0)
        per_attempt_overhead_s = 3.0  # CSRF fetch + 1-2 login POSTs, generous
        estimated_s = len(self.credentials) * (avg_wait_s + per_attempt_overhead_s)
        self.estimated_timeout = int(estimated_s * 1.3) + 30  # 30% buffer + fixed margin

    def _run_async(self):
        asyncio.run(self.stuffer.run(self.credentials))
        return self.stuffer.results

    def run(self):
        crawled_list = self.config.get("crawled_pages_list", [])
        discovered_fields = self.config.get("discovered_fields", {})
        
        # Determine exact target login URL from Stage 1 recon crawl
        target_login_url = self.target
        login_page_found = False
        
        for item in crawled_list:
            if isinstance(item, dict):
                forms = item.get("forms", [])
                url = item.get("url", "")
                if forms or "login" in url.lower() or "signin" in url.lower():
                    target_login_url = url
                    login_page_found = True
                    break

        username_field = discovered_fields.get("username_field") or self.config.get("username_field", "username")
        password_field = discovered_fields.get("password_field") or self.config.get("password_field", "password")

        if not login_page_found:
            print(f"    [Credential Stuffer] No login page identified from recon crawl; "
                  f"falling back to scan target: {target_login_url}")
        print(f"    [Credential Stuffer] Target Login URL: {target_login_url}")
        print(f"    [Credential Stuffer] Target Input Fields: username={username_field}, password={password_field}")

        plugin_config = {
            'target_url': target_login_url,
            'fields': {
                'username_field': username_field,
                'password_field': password_field
            },
            'proxies': self.config.get('proxies', []),
            'fast_mode': self.config.get('fast_mode', False),
            'attack_pattern': self.config.get('attack_pattern'),
        }
        self.stuffer = CredentialStuffer(plugin_config)

        try:
            results = self._run_async()
        except RuntimeError:
            nest_asyncio.apply()
            results = self._run_async()
             
        # Extract vulnerabilities for PoC
        success_count = 0
        for res in results:
            if res.get("result") == "SUCCESS":
                success_count += 1
                # Use the actual recon-discovered login URL/fields the attack
                # was run against (not self.target/hardcoded defaults) so the
                # PoC accurately reproduces the request that succeeded.
                req_data = {
                    "url": target_login_url,
                    "method": "POST",
                    "headers": {"Content-Type": "application/x-www-form-urlencoded"},
                    "data": {username_field: res["user"], password_field: res["pass"]}
                }
                self.log_poc_event("Credential_Stuffing", req_data, f"Valid credentials found: {res['user']}:{res['pass']}")
                    
        self.results = {
            "attempts": len(results),
            "successful_logins": success_count,
            "details": results
        }
        return self.results
