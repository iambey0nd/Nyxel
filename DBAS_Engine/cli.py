import argparse
import sys
import asyncio

from core.orchestrator import NyxelEngine

def main():
    parser = argparse.ArgumentParser(
        description="Nyxel Unified Engine",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python cli.py --target https://example.com --modules all
  python cli.py --target https://example.com --modules api_abuse,session
  python cli.py --target https://example.com --no-intelligent   # Legacy: run all modules regardless of recon
        """
    )
    
    parser.add_argument("--target", default="", help="Target URL or local directory codebase path. Not required for maintenance flags that don't touch a target (--sast-update, --verify-audit-log).")
    parser.add_argument("--modules", default="all", help="Comma-separated list of modules (apex,bot_eval,api_abuse,fairness,session,cred_stuff,dict_attack,rainbow,sqli,xss,idor,open_redirect,cors,ssrf,lfi,jwt,cmdi,ldapi,xpathi,ssti,xxe,nosqli,nuclei,weakrand,file_upload,smuggling,distributed,code_scan) or 'all'")
    parser.add_argument("--username", default="testuser", help="Test username for auth/fairness modules")
    parser.add_argument("--password", default="testpass", help="Test password for auth/fairness modules")
    parser.add_argument("--protected-url", default="", help="Protected URL post-auth for token check")
    parser.add_argument("--logout-url", default="", help="Logout URL for replay checks")
    parser.add_argument("--fast-mode", action="store_true", help="Reduce delays (e.g. 1s instead of 15s for Credential Stuffer)")
    parser.add_argument("--proxy-file", default="", help="Path to file containing proxies (one per line)")
    parser.add_argument("--validate-proxies", action="store_true", help="Health-check proxies from --proxy-file before the scan and drop any that don't respond")
    parser.add_argument("--attack-pattern", default="", choices=["fast", "slow", "distributed", "adaptive"], help="Credential Stuffer pacing pattern (default: 'fast' with --fast-mode, else 'slow'). 'distributed' needs --proxy-file to actually rotate source IPs.")
    parser.add_argument("--concurrent-session-count", type=int, default=3, help="Number of simultaneous logins Session Security Tester uses to test concurrent-session limits")
    parser.add_argument("--session-timeout-wait", type=int, default=0, help="Seconds Session Security Tester should wait idle before rechecking session validity (0 = skip this real-timeout check; requires --protected-url)")
    parser.add_argument("--operator", default="Nyxel Automated", help="Name of the operator running the scan (for report metadata)")
    parser.add_argument("--scope", default="Full Scan", help="Scan scope description (for report metadata)")
    parser.add_argument("--session-cookie", default="", help="Pre-authenticated session cookie string (e.g. 'session=abc123xyz')")
    parser.add_argument("--secondary-session-cookie", default="", help="A SECOND, independently authenticated session's cookie string, for a different user account. Enables IDOR Tester's cross-session check: proving one account can read another account's data, instead of only the weaker single-identity heuristics (sequential-ID enumeration, control-response comparison).")
    parser.add_argument("--ssrf-callback-url", default="", help="A URL from a callback/collaborator service you control (Burp Collaborator, interactsh, webhook.site, etc.). SSRF Tester injects it into candidate parameters and logs that a probe was sent -- Nyxel cannot check that external service's inbox itself, so check it directly for inbound hits.")
    parser.add_argument("--jwt-token", default="", help="A captured JWT to test (JWT Tester). If not supplied, Nyxel looks for a JWT-shaped value inside --session-cookie automatically.")
    parser.add_argument("--jwt-cookie-name", default="", help="If the JWT is sent back as a named cookie rather than an Authorization: Bearer header, the cookie's name. Used by JWT Tester's forged-token replay checks.")
    parser.add_argument("--storage-state", default="", help="Path to Playwright storage state JSON file")
    parser.add_argument("--download-media", action="store_true", help="Download images and media files during crawling")
    parser.add_argument("--max-pages", type=int, default=10, help="Maximum pages to crawl during recon")
    parser.add_argument("--resume", action="store_true", help="Resume previous scan for the target if interrupted")
    parser.add_argument("--logo", default="", help="Path to custom logo image file or URL")
    parser.add_argument("--theme", default="dark", choices=["dark", "light", "corporate-blue", "cyber-green"], help="Visual color theme for HTML report")
    parser.add_argument("--no-intelligent", action="store_true",
                        help="Disable recon-driven module selection. Run ALL registered modules regardless of what the Apex Collector finds. (Legacy brute-force mode)")
    parser.add_argument("--min-recon-confidence", type=int, default=1,
                        help="Minimum number of crawled pages required before recon-driven filtering is applied. Default: 1")
    parser.add_argument("--sast-ignore", default="", help="Add a SAST finding fingerprint to target's triage ignore list")
    parser.add_argument("--fail-on", default="", choices=["Critical", "High", "Medium", "Low", "Info"], help="Fail build (exit code 1) if findings match or exceed this severity")
    parser.add_argument("--sast-update", action="store_true", help="Download and merge the latest community security rulesets into local database")
    parser.add_argument("--git-diff", action="store_true", help="Only scan modified or untracked files and modified lines (Git Diff / PR mode)")
    parser.add_argument("--openapi-spec", default="", help="Path or URL to OpenAPI / Swagger specification JSON/YAML file")
    parser.add_argument("--sca-autofix", action="store_true", help="Automatically patch and upgrade vulnerable package versions in manifests")
    parser.add_argument("--login-flow", default="", help="JSON string or path to JSON configuring Playwright dynamic auth sequence")
    parser.add_argument("--no-tor", action="store_true", help="Disable Tor as a source of IP diversity for Distributed Attack Assessor even if Tor is running locally")
    parser.add_argument("--tor-socks-port", type=int, default=9050, help="Tor SOCKS5 port (default 9050)")
    parser.add_argument("--tor-control-port", type=int, default=9051, help="Tor control port, used to rotate circuits between request batches (default 9051)")
    parser.add_argument("--tor-control-password", default="", help="Tor control port password, if ControlPort auth is configured (leave blank for cookie/no-auth setups)")
    parser.add_argument("--distributed-volume", type=int, default=20, help="Number of requests Distributed Attack Assessor sends, spread across whatever IP source is available. Kept modest by default to stay within the orchestrator's 300s per-module timeout — see distributed_attack_assessor.py.")
    parser.add_argument("--cred-stuff-max-pairs", type=int, default=0, help="Cap on how many username:password pairs Credential Stuffer tries from its loaded list (config/credential_dump.txt, or the .example fallback) before stopping. 0 (default) means no cap -- try every loaded pair. Useful to bound run time against a large public wordlist-derived combo list.")
    parser.add_argument("--lfi-max-guess-pages", type=int, default=15, help="Cap on how many distinct crawled base pages LFI Tester's blind-guessing sweep (GUESSED_PARAM_NAMES, run against pages with no LFI-looking param already in the URL) will cover. This sweep is what drives request count into the thousands against a large multi-page site; params already visible in a URL's query string are tested on every page regardless of this cap, since that's a small, high-signal set.")
    parser.add_argument("--no-waf-backoff", action="store_true", help="Disable the automatic sleep-and-retry backoff that every module's HTTP session applies on a 429 response (honors Retry-After up to 3 retries per request by default). Against a target that's genuinely rate-limiting a large multi-endpoint scan, honoring that fully can compound into hours of pure sleeping; this trades a faster scan for accepting some 429s going through unretried.")
    parser.add_argument("--api-key", default="", help="Operator/enterprise API key sent on every request this scan makes (via --api-key-header, default X-WorldMonitor-Key). Unlocks routes gated behind an app-level API key check -- distinct from --session-cookie (browser session) or --jwt-token (bearer JWT). Without this, any endpoint that 401s purely on a missing API key stays untestable for the injection/logic modules for the whole scan.")
    parser.add_argument("--api-key-header", default="X-WorldMonitor-Key", help="Header name --api-key is sent as (default: X-WorldMonitor-Key).")
    parser.add_argument("--llm-validate", action="store_true", help="Have an LLM independently review each GROUPED finding's raw evidence (the exact request sent + the recorded signal) and render a CONFIRMED/FALSE_POSITIVE/UNCERTAIN verdict with reasoning, the same way a human reviewer hand-verifies a finding before trusting it. One AI call per distinct finding, not per affected endpoint. Uses --llm-provider to pick anthropic (paid API key), groq (hosted, free tier, no credit card), or ollama (local model, free, no key but needs local RAM); silently disabled (with a warning) if a required key is missing, so a scan never fails just because AI validation wasn't configured.")
    parser.add_argument("--llm-provider", default="anthropic", choices=["anthropic", "groq", "ollama"], help="Which backend --llm-validate calls: 'anthropic' (Claude via API, needs a paid key), 'groq' (hosted free-tier model e.g. openai/gpt-oss-120b, needs a free key from console.groq.com, no credit card, no local resource cost), or 'ollama' (a locally-running model, free, no key, but needs spare local RAM -- default http://localhost:11434). Default: anthropic.")
    parser.add_argument("--llm-api-key", default="", help="API key for --llm-validate (provider anthropic or groq). Falls back to the ANTHROPIC_API_KEY or GROQ_API_KEY environment variable (matching --llm-provider) if omitted. Not needed for --llm-provider ollama.")
    parser.add_argument("--llm-model", default="", help="Model name for --llm-validate. Defaults to claude-sonnet-5 (anthropic), openai/gpt-oss-120b (groq), or deepseek-r1:8b (ollama).")
    parser.add_argument("--llm-base-url", default="", help="Base URL for --llm-provider ollama (default: http://localhost:11434). Ignored for provider anthropic/groq.")
    parser.add_argument("--dict-attack-max-passwords", type=int, default=25, help="Number of passwords Dictionary Attack tries from its wordlist (which has 9999 entries) before stopping. Module estimates its own timeout from this so a larger value won't get silently truncated, but a large run will genuinely take a long time (Selenium-driven, ~10-15s/attempt).")
    parser.add_argument("--dict-attack-verbose", action="store_true", help="Print per-attempt diagnostics for Dictionary Attack: which URL/keyword decided pass or fail for each password tried. Off by default (noisy across a full wordlist) -- turn on when a run looks wrong against a real target and you need to see why a specific attempt was classified as a failure.")
    parser.add_argument("--remediation-check", default="", help="Path to a prior Nyxel JSON report (reports/dbas_report_*.json). Retests every finding in it against the current target and classifies each as Fixed/Still Vulnerable/Inconclusive. Implies the 'remediation_check' module regardless of --modules.")
    parser.add_argument("--verify-audit-log", action="store_true", help="Verify the hash-chained audit_log/audit.jsonl hasn't been edited or had entries removed since they were written, then exit. Does not require --target/--authorization.")
    parser.add_argument("--sign-authorization", default="", metavar="PATH", help="Sign (or re-sign) an authorization JSON file at PATH with a local HMAC key, then exit. Required before --authorization <path> will accept that file. Does not require --target.")
    parser.add_argument("--authorization", default="", help="Path to a structured engagement authorization JSON file (see config/authorization.example.json). Enforces that --target is within the written scope before scanning.")
    parser.add_argument("--confirm-authorized", default="", help="Alternative to --authorization for ad-hoc/dev testing: a short free-text statement of why you're authorized to test this target (e.g. \"infra I personally own\"). No scope list is enforced in this mode. One of --authorization or --confirm-authorized is REQUIRED -- Nyxel refuses to scan without one.")

    args = parser.parse_args()

    if args.verify_audit_log:
        from core.audit_log import verify_audit_log
        ok, details = verify_audit_log()
        status = "[OK]" if ok else "[!] TAMPERING DETECTED"
        print(f"{status} Audit log verification:")
        for line in details:
            print(f"    - {line}")
        sys.exit(0 if ok else 1)

    if args.sign_authorization:
        from core.authorization import sign_authorization_file
        try:
            signature = sign_authorization_file(args.sign_authorization)
            print(f"[OK] Signed {args.sign_authorization} (signature: {signature[:16]}...)")
            sys.exit(0)
        except Exception as e:
            print(f"[!] Failed to sign {args.sign_authorization}: {e}")
            sys.exit(1)

    if not args.target and not args.sast_update:
        print("[!] Error: --target is required (unless using --verify-audit-log or --sast-update).")
        sys.exit(1)

    # -- Engagement authorization & scope enforcement --------------------
    # Nyxel is an authorized VAPT tool: refuse to run an actual scan against
    # a target without an explicit authorization. --sast-update and
    # --sast-ignore below don't touch a target at all (ruleset maintenance /
    # local triage-file bookkeeping) so they're exempt and checked first.
    authorization = None
    if not args.sast_update and not args.sast_ignore:
        from core.authorization import (
            load_authorization_file, make_self_declared,
            check_target_in_scope, AuthorizationError,
        )
        import os as _auth_os

        if args.authorization:
            try:
                authorization = load_authorization_file(args.authorization)
                print(f"[OK] Authorization loaded: engagement '{authorization.engagement_id}', "
                      f"authorized by {authorization.authorized_by}, valid until {authorization.valid_until}")
            except AuthorizationError as e:
                print(f"[!] Authorization check failed: {e}")
                sys.exit(1)
        elif args.confirm_authorized:
            authorization = make_self_declared(args.operator, args.confirm_authorized)
            print(f"[*] Proceeding on self-declared authorization by '{args.operator}': \"{args.confirm_authorized}\"")
            print(f"[*] No target-scope enforcement applies in this mode -- use --authorization for a scoped engagement record.")
        else:
            print("[!] Refusing to scan: no authorization provided.")
            print("    Either supply a structured engagement record with --authorization <path.json>")
            print("    (see config/authorization.example.json), or explicitly acknowledge you have")
            print("    standing permission to test this target with:")
            print("      --confirm-authorized \"<why you're authorized to test this target>\"")
            sys.exit(1)

        # Scope check only makes sense for a network target, not a local
        # codebase directory being statically analyzed.
        if authorization.mode == "file" and not _auth_os.path.isdir(args.target):
            try:
                check_target_in_scope(args.target, authorization)
            except AuthorizationError as e:
                print(f"[!] Scope check failed: {e}")
                sys.exit(1)

    # Handle ruleset update
    if args.sast_update:
        import urllib.request
        import os
        import yaml
        print("[*] Checking for SAST rules updates from community feed...")
        url = "https://raw.githubusercontent.com/semgrep/semgrep-rules/develop/python/security/audit/insecure-deserialization.yaml"
        
        root_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        local_rules = os.path.join(root_dir, "DBAS_Engine", "config", "sast_rules.yaml")
        
        try:
            req = urllib.request.Request(
                url,
                headers={'User-Agent': 'Mozilla/5.0'}
            )
            with urllib.request.urlopen(req, timeout=5) as response:
                remote_content = response.read().decode('utf-8')
                
            new_rules = yaml.safe_load(remote_content)
            if not isinstance(new_rules, dict) or "rules" not in new_rules:
                raise ValueError("Downloaded content is not a valid Semgrep ruleset.")
                
            with open(local_rules, "r") as f:
                local_rules_data = yaml.safe_load(f)
                
            local_rules_list = local_rules_data.get("rules", [])
            existing_ids = {r.get("id") for r in local_rules_list}
            
            added_count = 0
            for rule in new_rules.get("rules", []):
                if rule.get("id") not in existing_ids:
                    local_rules_list.append(rule)
                    added_count += 1
                    
            if added_count > 0:
                local_rules_data["rules"] = local_rules_list
                with open(local_rules, "w") as f:
                    yaml.dump(local_rules_data, f, default_flow_style=False)
                print(f"[✓] Successfully downloaded and merged {added_count} new community rules into local database.")
            else:
                print("[*] Local rules database is already up to date with community feed.")
                
        except Exception as e:
            print(f"[!] Warning: Failed to fetch rules update from online feed: {e}")
            print("[*] Falling back to existing local rule definitions.")
        sys.exit(0)
    
    # Handle immediate SAST ignore write
    if args.sast_ignore:
        import os
        import json
        if not os.path.isdir(args.target):
            print("[!] Error: --sast-ignore requires a valid directory target.")
            sys.exit(1)
        triage_file = os.path.join(os.path.abspath(args.target), ".dbas_sast_state.json")
        state_data = {"ignored_fingerprints": []}
        if os.path.exists(triage_file):
            try:
                with open(triage_file, "r") as f:
                    state_data = json.load(f)
            except Exception:
                pass
        
        fingerprints = state_data.get("ignored_fingerprints", [])
        if args.sast_ignore not in fingerprints:
            fingerprints.append(args.sast_ignore)
            state_data["ignored_fingerprints"] = fingerprints
            try:
                with open(triage_file, "w") as f:
                    json.dump(state_data, f, indent=4)
                print(f"[✓] Added fingerprint '{args.sast_ignore}' to ignore list at {triage_file}")
            except Exception as e:
                print(f"[!] Error writing triage file: {e}")
                sys.exit(1)
        else:
            print(f"[*] Fingerprint '{args.sast_ignore}' is already in the ignore list.")
        sys.exit(0)

    # Convert logo to base64 if it's a local file
    logo_val = args.logo
    if logo_val:
        import base64
        import mimetypes
        import os
        if os.path.exists(logo_val):
            try:
                mime_type, _ = mimetypes.guess_type(logo_val)
                mime_type = mime_type or "image/png"
                with open(logo_val, "rb") as f:
                    encoded = base64.b64encode(f.read()).decode('utf-8')
                    logo_val = f"data:{mime_type};base64,{encoded}"
            except Exception as e:
                print(f"[!] Warning: Failed to base64 encode logo file: {e}")

    # Global Config shared across modules
    config = {
        "username": args.username,
        "password": args.password,
        "protected_url": args.protected_url,
        "logout_url": args.logout_url,
        # Default tuning for modules:
        "api_abuse_volume": 100, 
        "api_abuse_concurrency": 20,
        "max_pages": args.max_pages,  # Recon max crawl
        "humanized_runs": 1,
        "fast_mode": args.fast_mode,
        "operator": args.operator,
        "scope": args.scope,
        "session_cookie": args.session_cookie,
        "secondary_session_cookie": args.secondary_session_cookie,
        "ssrf_callback_url": args.ssrf_callback_url,
        "jwt_token": args.jwt_token,
        "jwt_cookie_name": args.jwt_cookie_name,
        "storage_state": args.storage_state,
        "download_media": args.download_media,
        "resume": args.resume,
        "logo": logo_val,
        "theme": args.theme,
        # ── Intelligent scan mode ──────────────────────────────────
        # True  (default) = Run Apex Collector first, then dynamically
        #                   filter attack modules based on what was found.
        # False           = Legacy brute-force: run every registered module.
        "intelligent_mode": not args.no_intelligent,
        "min_recon_confidence": args.min_recon_confidence,
        "incremental_mode": args.git_diff,
        "openapi_spec": args.openapi_spec,
        "sca_autofix": args.sca_autofix,
        "login_flow": args.login_flow,
        "attack_pattern": args.attack_pattern,
        "concurrent_session_count": args.concurrent_session_count,
        "session_timeout_wait_s": args.session_timeout_wait,
        "use_tor": not args.no_tor,
        "tor_socks_port": args.tor_socks_port,
        "tor_control_port": args.tor_control_port,
        "tor_control_password": args.tor_control_password or None,
        "distributed_volume": args.distributed_volume,
        "cred_stuff_max_pairs": args.cred_stuff_max_pairs,
        "lfi_max_guess_pages": args.lfi_max_guess_pages,
        "disable_waf_backoff": args.no_waf_backoff,
        "api_key": args.api_key,
        "api_key_header": args.api_key_header,
        "llm_validate": args.llm_validate,
        "llm_provider": args.llm_provider,
        "llm_api_key": args.llm_api_key,
        "llm_model": args.llm_model,
        "llm_base_url": args.llm_base_url,
        "dict_attack_max_passwords": args.dict_attack_max_passwords,
        "dict_attack_verbose": args.dict_attack_verbose,
        "authorization": authorization,
        "remediation_check_report": args.remediation_check,
    }

    if args.proxy_file:
        from core.proxy_manager import ProxyManager
        pm = ProxyManager.from_file(args.proxy_file)
        print(f"[*] Loaded {pm.count} proxies from {args.proxy_file}")
        if args.validate_proxies:
            print(f"[*] Validating {pm.count} proxies...")
            result = pm.validate_proxies()
            print(f"[*] Proxy validation: {len(result['alive'])} alive, {len(result['dead'])} dead. Using {len(result['alive'])} proxies.")
        config["proxies"] = pm.proxies
    
    engine = NyxelEngine(target=args.target, config=config)
    
    import os
    is_codebase = os.path.isdir(args.target)
    mods = args.modules.split(",")
    if is_codebase and "all" not in mods and "code_scan" not in mods:
        mods.append("code_scan")

    if ("all" in mods or "apex" in mods) and not is_codebase:
        from modules.apex_collector_wrapper import ApexCollectorModule
        engine.register_module(ApexCollectorModule(args.target, config))
        
    if "all" in mods or "bot_eval" in mods:
        from modules.bot_evaluator_wrapper import BotEvaluatorModule
        # ensure nest_asyncio is applied if combining with other playwright/async things
        import nest_asyncio
        nest_asyncio.apply()
        engine.register_module(BotEvaluatorModule(args.target, config))
        
    if "all" in mods or "api_abuse" in mods:
        from modules.api_abuse_tester import APIAbuseTesterModule
        engine.register_module(APIAbuseTesterModule(args.target, config))
        
    if "all" in mods or "fairness" in mods:
        from modules.fairness_tester import FairnessTesterModule
        engine.register_module(FairnessTesterModule(args.target, config))
        
    if "all" in mods or "session" in mods:
        from modules.session_auditor import SessionAuditorModule
        engine.register_module(SessionAuditorModule(args.target, config))
        
    if "all" in mods or "cred_stuff" in mods:
        from modules.credential_stuffer_wrapper import CredentialStufferWrapperModule
        engine.register_module(CredentialStufferWrapperModule(args.target, config))
        
    if "all" in mods or "dict_attack" in mods:
        from modules.dictionary_attack_wrapper import DictionaryAttackWrapperModule
        engine.register_module(DictionaryAttackWrapperModule(args.target, config))
        
    if "all" in mods or "rainbow" in mods:
        from modules.rainbow_tester import RainbowTesterModule
        engine.register_module(RainbowTesterModule(args.target, config))

    if "all" in mods or "distributed" in mods:
        from modules.distributed_attack_assessor import DistributedAttackAssessorModule
        engine.register_module(DistributedAttackAssessorModule(args.target, config))

    if args.remediation_check or "remediation_check" in mods:
        from modules.remediation_validator import RemediationValidatorModule
        engine.register_module(RemediationValidatorModule(args.target, config))

    if "all" in mods or "sqli" in mods:
        from modules.sqli_scanner import SQLiScannerModule
        engine.register_module(SQLiScannerModule(args.target, config))

    if "all" in mods or "xss" in mods:
        from modules.xss_scanner import XSSScannerModule
        engine.register_module(XSSScannerModule(args.target, config))

    if "all" in mods or "idor" in mods:
        from modules.idor_tester import IDORTesterModule
        engine.register_module(IDORTesterModule(args.target, config))

    if "all" in mods or "open_redirect" in mods:
        from modules.open_redirect_checker import OpenRedirectCheckerModule
        engine.register_module(OpenRedirectCheckerModule(args.target, config))

    if "all" in mods or "cors" in mods:
        from modules.cors_checker import CORSCheckerModule
        engine.register_module(CORSCheckerModule(args.target, config))

    if "all" in mods or "ssrf" in mods:
        from modules.ssrf_tester import SSRFTesterModule
        engine.register_module(SSRFTesterModule(args.target, config))

    if "all" in mods or "lfi" in mods:
        from modules.lfi_tester import LFITesterModule
        engine.register_module(LFITesterModule(args.target, config))

    if "all" in mods or "jwt" in mods:
        from modules.jwt_tester import JWTTesterModule
        engine.register_module(JWTTesterModule(args.target, config))

    if "all" in mods or "cmdi" in mods:
        from modules.cmdi_tester import CommandInjectionTesterModule
        engine.register_module(CommandInjectionTesterModule(args.target, config))

    if "all" in mods or "ldapi" in mods:
        from modules.ldap_injection_tester import LDAPInjectionTesterModule
        engine.register_module(LDAPInjectionTesterModule(args.target, config))

    if "all" in mods or "xpathi" in mods:
        from modules.xpath_injection_tester import XPathInjectionTesterModule
        engine.register_module(XPathInjectionTesterModule(args.target, config))

    if "all" in mods or "ssti" in mods:
        from modules.ssti_tester import SSTITesterModule
        engine.register_module(SSTITesterModule(args.target, config))

    if "all" in mods or "xxe" in mods:
        from modules.xxe_tester import XXETesterModule
        engine.register_module(XXETesterModule(args.target, config))

    if "all" in mods or "nuclei" in mods:
        from modules.nuclei_scanner import NucleiScannerModule
        engine.register_module(NucleiScannerModule(args.target, config))

    if "all" in mods or "nosqli" in mods:
        from modules.nosql_injection_tester import NoSQLInjectionTesterModule
        engine.register_module(NoSQLInjectionTesterModule(args.target, config))

    if "all" in mods or "weakrand" in mods:
        from modules.weak_randomness_tester import WeakRandomnessTesterModule
        engine.register_module(WeakRandomnessTesterModule(args.target, config))

    if "all" in mods or "file_upload" in mods:
        from modules.file_upload_tester import FileUploadTesterModule
        engine.register_module(FileUploadTesterModule(args.target, config))

    if "all" in mods or "smuggling" in mods:
        from modules.smuggling_tester import SmugglingTesterModule
        engine.register_module(SmugglingTesterModule(args.target, config))

    # NOTE: deliberately NOT "or 'all' in mods" here. SAST modules only make
    # sense against a codebase directory; "all" against a URL target used to
    # register these anyway (since "all" in mods is true regardless of
    # target type), which ran Codebase Scanner / SCA Scanner against a URL
    # string. Codebase Scanner caught this itself ("not a valid directory"),
    # but SCA Scanner didn't validate at all — it silently treated the URL
    # as a relative filesystem path and searched a nonsense joined path
    # (e.g. ".../DBAS_Engine/http:/example.com") instead of erroring
    # clearly. is_codebase already accounts for "all" wanting SAST modules
    # when the target actually IS a directory (see the mods.append above);
    # "code_scan" is kept so an explicit request still registers them.
    if is_codebase or "code_scan" in mods:
        from modules.codebase_scanner import CodebaseScannerModule
        engine.register_module(CodebaseScannerModule(args.target, config))
        from modules.sca_scanner import SCAScannerModule
        engine.register_module(SCAScannerModule(args.target, config))
        
    if is_codebase:
        mode_label = "Codebase Static Analysis (SAST)"
    else:
        mode_label = "Intelligent (Recon-Driven)" if config["intelligent_mode"] else "Brute-Force (All Modules)"
    print(f"\n[+] Executing Nyxel Scan against {args.target}")
    print(f"[*] Scan Mode : {mode_label}")
    
    # Execute orchestrator pipeline
    results, pocs = asyncio.run(engine.execute())

    # Evaluate Quality Gates if configured
    if args.fail_on:
        severity_order = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
        fail_threshold = severity_order.get(args.fail_on.lower(), 0)
        
        triggered = False
        highest_severity = "Info"
        
        for mod_name, findings in pocs.items():
            for f in findings:
                sev = f.get("severity", "Info").lower()
                if severity_order.get(sev, 0) >= fail_threshold:
                    triggered = True
                    if severity_order.get(sev, 0) > severity_order.get(highest_severity.lower(), 0):
                        highest_severity = f.get("severity", "Info")
                        
        if triggered:
            print(f"\n[!] Quality Gate Failed: Found findings matching or exceeding threshold '{args.fail_on}'.")
            print(f"[!] Highest severity identified: {highest_severity}")
            sys.exit(1)
        else:
            print(f"\n[✓] Quality Gate Passed: No findings matched or exceeded threshold '{args.fail_on}'.")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[-] Nyxel execution aborted by user.")
        sys.exit(1)
