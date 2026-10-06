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
    Wrapper for the CredentialStuffer plugin to make it compatible with Nyxel Engine.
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

        # Optional cap on how many pairs actually get tried, same idea as
        # dictionary_attack_wrapper's dict_attack_max_passwords -- without
        # this, a full loaded list (e.g. a SecLists username x password
        # matrix) always runs end-to-end regardless of how much time this
        # particular run can afford.
        max_pairs = self.config.get("cred_stuff_max_pairs")
        if max_pairs:
            max_pairs = int(max_pairs)
            if max_pairs < len(self.credentials):
                print(f"    [Credential Stuffer] Capping to {max_pairs} of {len(self.credentials)} loaded pairs (cred_stuff_max_pairs).")
                self.credentials = self.credentials[:max_pairs]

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
        login_target = self.discover_login_target()
        target_login_url = login_target["url"]
        username_field = login_target["username_field"]
        password_field = login_target["password_field"]

        if not login_target["found"]:
            print(f"    [Credential Stuffer] No login page/form found anywhere in the recon crawl "
                  f"of {self.target} -- this technique needs a traditional username+password login "
                  f"surface, and none was discovered (the target may be OAuth/SSO/passkey-only, "
                  f"or the login lives behind client-side JS the crawler didn't render). Skipping "
                  f"rather than firing guessed-field requests at the bare target URL.")
            self.results = {
                "attempts": 0, "successful_logins": 0, "details": [],
                "skipped": True,
                "skipped_reason": "No login page/form discovered during recon; technique not applicable.",
            }
            return self.results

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

        locked_out = sorted({r["user"] for r in results if r.get("result") == "LOCKED_OUT"})
        captcha_hit = any(r.get("result") == "CAPTCHA_BLOCKED" for r in results)
        skipped = sum(1 for r in results if str(r.get("result", "")).startswith("SKIPPED_"))

        if locked_out:
            print(f"    [Credential Stuffer] Account lockout defense engaged for {len(locked_out)} "
                  f"account(s): {', '.join(locked_out)}. This is a positive finding -- the target's "
                  f"defenses activated -- not merely 'no valid credentials found'.")
        if captcha_hit:
            print(f"    [Credential Stuffer] CAPTCHA/challenge engaged mid-run; {skipped} remaining "
                  f"attempt(s) were skipped rather than testing against a wall that was already up.")

        self.results = {
            "attempts": len(results),
            "successful_logins": success_count,
            "locked_out_accounts": locked_out,
            "captcha_triggered": captcha_hit,
            "skipped_attempts": skipped,
            "details": results
        }
        return self.results
