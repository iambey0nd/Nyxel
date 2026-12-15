import asyncio
import os
import uuid
import concurrent.futures
import contextvars
import re
from typing import List, Dict, Any, Tuple
from datetime import datetime

from .poc_generator import POCGenerator
from .report_manager import ReportManager
from .breaking_point_analyzer import analyze_breaking_points
from .exploit_chain_analyzer import analyze_exploit_chains
from .cvss_scorer import get_cvss


def _class_to_display_name(class_name: str) -> str:
    """
    Convert internal class names like 'APIAbuseTesterModule' or
    'CredentialStufferWrapperModule' to human-readable display names
    like 'API Abuse Tester' or 'Credential Stuffer'.
    """
    name = class_name
    # Remove trailing 'Module' or 'WrapperModule'
    name = re.sub(r'(Wrapper)?Module$', '', name)
    # Handle Timed* prefix (e.g. TimedFairness -> Fairness)
    name = re.sub(r'^Timed', '', name)
    # Insert spaces before uppercase letters (handle acronyms like API, XSS, SQL)
    name = re.sub(r'([A-Z]+)([A-Z][a-z])', r'\1 \2', name)
    name = re.sub(r'([a-z])([A-Z])', r'\1 \2', name)
    # "SQLi" is an irregular acronym -- the trailing lowercase 'i' is part
    # of the acronym itself ("SQL injection"), not the start of a new
    # capitalized word, which is what the generic splitting above assumes.
    # It reads "SQLiScanner" as "SQL" + new-word "LiScanner" and produces
    # "SQ Li Scanner" instead of "SQLi Scanner" -- merge that specific
    # mis-split back together (the space it left before the next word,
    # e.g. "Scanner", is correct and stays).
    name = name.replace('SQ Li', 'SQLi')
    # Same kind of mis-split: "NoSQLInjection" -> "No SQL Injection".
    name = name.replace('No SQL', 'NoSQL')
    return name.strip()


# ── Module classification tags ──────────────────────────────────────────────────
# Maps a capability requirement to the class-name substrings of modules that
# need that capability.  Used by _filter_modules_by_recon() to decide which
# modules to skip when the corresponding surface was not found during recon.
_MODULE_TAGS: Dict[str, List[str]] = {
    # Requires a login form (username + password fields) to be useful
    "needs_login_form": [
        "CredentialStuffer", "DictionaryAttack", "RainbowTester",
        "SessionAuditor", "FairnessTester",
    ],
    # Requires injectable input fields or query parameters
    "needs_injectable_inputs": [
        "SQLiScanner", "XSSScanner", "CommandInjectionTester",
        "LDAPInjectionTester", "XPathInjectionTester",
        "SSTITester", "NoSQLInjectionTester",
    ],
    # Requires parameterised API endpoints or numeric IDs in URLs
    "needs_api_endpoints": [
        "APIAbuseTester", "IDORTester", "APIDataExposureTester",
    ],
    # Requires external links or redirect parameters in the page
    "needs_redirect_params": [
        "OpenRedirectChecker",
    ],
}


class NyxelEngine:
    """
    Main Orchestrator Engine for Nyxel.
    Runs requested modules, gathers results, and passes them to PoC Generator & Report Manager.
    """
    def __init__(self, target: str, config: Dict[str, Any] = None):
        self.target = target
        self.config = config or {}
        self.poc_generator = POCGenerator()
        self.report_manager = ReportManager(
            llm_validator=self._build_llm_validator(),
            workspace_id=self.config.get("workspace_id"),
        )
        self.modules_to_run = []

    def register_module(self, module_instance):
        self.modules_to_run.append(module_instance)

    def _build_llm_validator(self):
        """
        Builds the optional AI second-opinion reviewer (core/llm_validator.py)
        from --llm-validate/--llm-provider/--llm-api-key/--llm-model. Returns
        None (feature off) unless explicitly requested and usable -- this
        must never block a scan from completing just because AI validation
        wasn't configured.
        """
        if not self.config.get("llm_validate"):
            return None
        from .llm_validator import LLMValidator

        provider = (self.config.get("llm_provider") or "anthropic").lower()

        if provider == "ollama":
            model = self.config.get("llm_model") or "deepseek-r1:8b"
            base_url = self.config.get("llm_base_url") or LLMValidator.OLLAMA_DEFAULT_BASE_URL
            print(f"[*] AI Validation enabled -- findings will get an independent "
                  f"LLM-reviewed verdict (local Ollama model: {model} @ {base_url}).")
            return LLMValidator(provider="ollama", model=model, base_url=base_url)

        if provider == "groq":
            api_key = self.config.get("llm_api_key") or os.environ.get("GROQ_API_KEY")
            if not api_key:
                print("[!] --llm-validate requested (provider: groq) but no API key available "
                      "(set GROQ_API_KEY or pass --llm-api-key -- get a free key, no credit "
                      "card required, at console.groq.com) -- skipping AI validation.")
                return None
            model = self.config.get("llm_model") or "openai/gpt-oss-120b"
            print(f"[*] AI Validation enabled -- findings will get an independent "
                  f"LLM-reviewed verdict (Groq free-tier model: {model}).")
            return LLMValidator(provider="groq", api_key=api_key, model=model)

        api_key = self.config.get("llm_api_key") or os.environ.get("ANTHROPIC_API_KEY")
        if not api_key:
            print("[!] --llm-validate requested (provider: anthropic) but no API key available "
                  "(set ANTHROPIC_API_KEY or pass --llm-api-key, or use --llm-provider groq for "
                  "a free hosted model, or --llm-provider ollama for a free local model) "
                  "-- skipping AI validation.")
            return None
        model = self.config.get("llm_model") or "claude-sonnet-5"
        print(f"[*] AI Validation enabled -- findings will get an independent LLM-reviewed verdict (model: {model}).")
        return LLMValidator(provider="anthropic", api_key=api_key, model=model)

    async def _run_module_async(self, module, timeout=300):
        """
        Runs a module in a separate thread to prevent blocking the main asyncio loop.
        Times out after `timeout` seconds. Uses executor.result(timeout) instead of
        asyncio.wait_for to stay compatible with nest_asyncio patched event loops.

        `timeout` is a FLOOR, not a fixed ceiling: if the module set
        self.estimated_timeout (an honest, workload-based estimate computed
        in __init__ — e.g. credential_stuffer_wrapper.py sizes it from
        wordlist length x its chosen attack_pattern's per-attempt pacing),
        the larger of the two is used. This exists because a fixed 300s cap
        previously truncated modules whose whole point is to run slowly —
        e.g. Credential Stuffer's 'slow' pacing pattern (~15-20s/attempt by
        design, to look human/evade rate limiting) with a realistic-size
        wordlist genuinely needs more than 300s, and cutting it off mid-run
        silently produced partial results for the module most deliberately
        trying to be thorough-but-careful.
        """
        loop = asyncio.get_event_loop()
        display = _class_to_display_name(module.__class__.__name__)
        effective_timeout = max(timeout, getattr(module, 'estimated_timeout', 0) or 0)
        if effective_timeout > timeout:
            print(f"[*] {display} estimates it needs ~{effective_timeout}s (pacing/workload-based) "
                  f"— using that instead of the {timeout}s default.")
        print(f"[*] Starting module: {display}")

        # Deliberately NOT a `with` block: ThreadPoolExecutor's __exit__
        # calls shutdown(wait=True), which blocks until the submitted
        # future actually finishes -- including a future that already
        # "timed out" below. future.cancel() is a no-op once a thread has
        # actually started (Python threads can't be forcibly killed), so a
        # module that genuinely HANGS (as opposed to raising or just being
        # slow) would make the `with` block's __exit__ stall the entire
        # asyncio event loop -- and every other concurrently-staggered
        # module sharing it -- until that hung thread finishes, if ever.
        # Confirmed bug: the timeout branch's own "storing partial
        # results, continuing" log message was a lie in exactly this case.
        # shutdown(wait=False) in every branch below lets a hung module's
        # orphaned thread keep running unjoined in the background instead,
        # at the cost of leaking one thread for the rare case a module
        # truly never returns -- the same tradeoff killing it outright
        # would need a process pool to fix properly, a much bigger change
        # than this bug warrants.
        pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        # Run inside a copy of the current context so contextvars set by
        # the caller (e.g. server.py's current_scan_id, used to route
        # concurrent scans' log output correctly) survive the hop into
        # this worker thread. A bare pool.submit(module.run) would start
        # the thread with a fresh, empty context instead.
        ctx = contextvars.copy_context()
        future = pool.submit(ctx.run, module.run)
        try:
            result = await loop.run_in_executor(
                None, lambda: future.result(timeout=effective_timeout)
            )
            pool.shutdown(wait=False)
        except concurrent.futures.TimeoutError:
            future.cancel()
            print(f"[!] Module {display} timed out after {effective_timeout}s. Storing partial results.")
            partial = getattr(module, 'results', {})
            result = {"error": f"Module timed out after {effective_timeout}s", "partial_results": partial}
            pool.shutdown(wait=False)
        except Exception as e:
            print(f"[!] Module {display} raised an exception: {e}")
            result = {"error": str(e)}
            pool.shutdown(wait=False)

        print(f"[+] Completed module: {display}")
        return display, result, module.poc_events

    # ── Recon intelligence helpers ──────────────────────────────────────────────

    @staticmethod
    def _build_recon_surface(recon_result: dict, crawled_pages: int,
                             min_confidence: int) -> dict:
        """
        Inspect the ApexCollector result dictionary and derive a structured
        'attack surface' describing what was actually discovered on the target.

        Returns a dict with boolean capability flags used by the filter step.
        """
        surface = {
            "has_login_form":        False,
            "has_injectable_inputs": False,
            "has_api_endpoints":     False,
            "has_redirect_params":   False,
            "crawled_pages":         crawled_pages,
            "low_confidence":        crawled_pages < min_confidence,
        }

        if not isinstance(recon_result, dict) or crawled_pages == 0:
            return surface

        report_summary = recon_result.get("report_summary", {})
        bas_summary    = recon_result.get("bas_summary", {}) or {}

        # ── Login form detection (two independent signals) ────────────────────
        # Signal A: ApexCollector's field-detector stored names in discovered_fields
        discovered_fields = recon_result.get("discovered_fields", {})
        if discovered_fields.get("password_field"):
            surface["has_login_form"] = True

        # Signal B: vault summary counted login forms directly
        if report_summary.get("login_forms_count", 0) > 0:
            surface["has_login_form"] = True

        # Signal C: vault counted any forms AND page URL contains 'login'/'signin'
        if report_summary.get("forms_found", 0) > 0:
            surface["has_login_form"] = True

        # Signal D: Split-login screens (contains username field or mentions login/signin/next in page loot or target URL)
        if discovered_fields.get("username_field") or "login" in str(recon_result).lower() or "signin" in str(recon_result).lower() or "next" in str(recon_result).lower():
            surface["has_login_form"] = True

        # ── Injectable inputs ─────────────────────────────────────────────────
        pages_with_params = report_summary.get("pages_with_params", 0)
        forms_found       = report_summary.get("forms_found", 0)
        api_endpoints     = report_summary.get("api_endpoints", 0)
        redirect_links    = report_summary.get("redirect_links", 0)

        if pages_with_params > 0 or forms_found > 0:
            surface["has_injectable_inputs"] = True
        if api_endpoints > 0 or pages_with_params > 0:
            surface["has_api_endpoints"] = True
        if redirect_links > 0:
            surface["has_redirect_params"] = True

        # Fallback: BAS bypass strategies fired → HTTP endpoints exist
        if bas_summary.get("bypass_strategies"):
            surface["has_api_endpoints"] = True

        return surface

    @staticmethod
    def _filter_modules_by_recon(modules: list, surface: dict) -> tuple:
        """
        Given the attack surface discovered by recon, split the module list
        into (modules_to_keep, modules_skipped).

        modules_skipped is a list of (display_name, reason) tuples that will
        appear in the final report.

        If the recon crawl returned too few pages to be trusted (low_confidence),
        we skip filtering and keep everything — better to be noisy than to miss
        a critical attack vector.
        """
        if surface["low_confidence"]:
            print(
                f"[!] Recon confidence too low (crawled {surface['crawled_pages']} page(s)). "
                f"Running all modules to avoid missing attack surface. "
                f"Use --min-recon-confidence 0 to always filter."
            )
            return modules, []

        keep    = []
        skipped = []

        # Capability → surface flag mapping
        capability_map = {
            "needs_login_form":        ("has_login_form",        "No login form discovered on target"),
            "needs_injectable_inputs": ("has_injectable_inputs", "No injectable inputs or query parameters found"),
            "needs_api_endpoints":     ("has_api_endpoints",     "No API endpoints or parameterised URLs found"),
            "needs_redirect_params":   ("has_redirect_params",   "No redirect parameters found in crawled pages"),
        }

        for mod in modules:
            cls_name    = mod.__class__.__name__
            drop_reason = None

            for tag, (surface_flag, reason) in capability_map.items():
                tag_classes = _MODULE_TAGS.get(tag, [])
                if any(t in cls_name for t in tag_classes):
                    if not surface.get(surface_flag):
                        drop_reason = reason
                        break

            if drop_reason:
                display = _class_to_display_name(cls_name)
                skipped.append((display, drop_reason))
            else:
                keep.append(mod)

        return keep, skipped

    # ── Main pipeline ───────────────────────────────────────────────────────────

    async def execute(self):
        """
        Thin wrapper around _execute_inner() that guarantees a failed scan
        gets an explicit "scan_failed" audit-log entry instead of just a
        dangling "scan_started" with no matching completion. An audit trail
        that can't distinguish "still running" from "crashed" from "someone
        deleted the completion entry" isn't the tamper-evidence guarantee
        this feature exists to provide.
        """
        scan_id_holder = {}
        try:
            return await self._execute_inner(scan_id_holder)
        except Exception as e:
            scan_id = scan_id_holder.get("scan_id")
            if scan_id:
                from .audit_log import log_scan_failed
                log_scan_failed(scan_id, f"{type(e).__name__}: {e}")
            raise

    async def _execute_inner(self, scan_id_holder):
        """
        Two-stage (or single-stage) execution pipeline.

        Stage 1 — Reconnaissance (intelligent mode only):
            Run ApexCollector first and wait for it to finish before launching
            any other module.

        Stage 2 — Dynamic filtering (intelligent mode only):
            Inspect recon results and remove modules whose prerequisites were
            not found on the target.  Print a clear summary of what was skipped
            and why.

        Stage 3 — Targeted / brute-force execution:
            Run remaining modules in parallel staggered thread-pools, applying
            the existing resume-state and PoC generation logic.
        """
        import time
        import hashlib
        import json
        import os

        all_results = {}
        all_pocs    = {}
        skipped_log = []   # [(display_name, reason), ...] for report metadata

        start_time      = time.time()
        self.state_lock = asyncio.Lock()

        from .audit_log import log_scan_started, log_scan_completed
        _modules_requested = [_class_to_display_name(m.__class__.__name__) for m in self.modules_to_run]
        _scan_id = log_scan_started(
            target=self.target,
            operator=self.config.get("operator", "Nyxel Automated"),
            authorization=self.config.get("authorization"),
            modules_requested=_modules_requested,
        )
        scan_id_holder["scan_id"] = _scan_id

        intelligent_mode = self.config.get("intelligent_mode", True)
        min_confidence   = self.config.get("min_recon_confidence", 1)

        is_codebase = os.path.isdir(self.target)
        if is_codebase:
            intelligent_mode = False

        # ── Parse OpenAPI Specification if supplied ───────────────────────────
        openapi_endpoints = []
        openapi_spec_path = self.config.get("openapi_spec", "")
        if openapi_spec_path:
            print(f"[*] Importing OpenAPI specification from: {openapi_spec_path}")
            try:
                import json
                import yaml
                import urllib.request
                
                raw_data = ""
                if openapi_spec_path.startswith("http://") or openapi_spec_path.startswith("https://"):
                    req_spec = urllib.request.Request(openapi_spec_path, headers={'User-Agent': 'Mozilla/5.0'})
                    with urllib.request.urlopen(req_spec, timeout=10) as resp:
                        raw_data = resp.read().decode('utf-8')
                else:
                    with open(openapi_spec_path, "r", encoding="utf-8", errors="ignore") as f:
                        raw_data = f.read()
                        
                spec_content = {}
                try:
                    spec_content = json.loads(raw_data)
                except Exception:
                    spec_content = yaml.safe_load(raw_data)
                    
                component_schemas = spec_content.get("components", {}).get("schemas", {})

                def _resolve_schema(schema):
                    """Follow a single-level $ref into components.schemas.
                    These specs don't nest $ref chains beyond one hop in
                    practice, so this stays simple rather than a general
                    recursive resolver."""
                    if not isinstance(schema, dict):
                        return {}
                    ref = schema.get("$ref", "")
                    if ref.startswith("#/components/schemas/"):
                        return component_schemas.get(ref.rsplit("/", 1)[-1], {})
                    return schema

                def _json_body_target(opt):
                    """
                    Extract a POST/PUT/PATCH endpoint's real request body shape
                    from its OpenAPI requestBody -- an inline 'example' object
                    (a realistic, valid request the spec author already wrote)
                    plus which of its top-level fields are type:string (the
                    safe injection targets; a schema-blind guess at field
                    names/types is what the old parameters-only import left
                    entirely invisible for JSON-bodied endpoints -- every
                    injection module could only ever test query/path
                    parameters, never a POST body's actual fields).
                    Returns None if this operation has no JSON request body.
                    """
                    request_body = opt.get("requestBody")
                    if not isinstance(request_body, dict):
                        return None
                    content = request_body.get("content", {}).get("application/json", {})
                    example = content.get("example")
                    if not isinstance(example, dict):
                        return None
                    resolved = _resolve_schema(content.get("schema", {}))
                    properties = resolved.get("properties", {}) if isinstance(resolved, dict) else {}
                    string_fields = [
                        name for name, prop in properties.items()
                        if isinstance(prop, dict) and prop.get("type") == "string" and name in example
                    ]
                    # ID-shaped numeric fields (userId, orderId, accountId,
                    # ...) for IDOR's id-mutation test -- a bare type:string
                    # check would miss these entirely, since a body's ID
                    # field is at least as often type:integer/number as
                    # string, and IDOR needs to know it's an ID (name-based),
                    # not that it's injectable (type-based).
                    id_name_re = re.compile(r"(^id$|id$|Id$|_id$)", re.IGNORECASE)
                    numeric_id_fields = [
                        name for name, prop in properties.items()
                        if isinstance(prop, dict) and prop.get("type") in ("integer", "number")
                        and name in example and isinstance(example[name], (int, float))
                        and id_name_re.search(name)
                    ]
                    if not string_fields and not numeric_id_fields:
                        return None
                    return {"example": example, "string_fields": string_fields, "numeric_id_fields": numeric_id_fields}

                paths = spec_content.get("paths", {})
                for path, methods in paths.items():
                    from urllib.parse import urljoin
                    full_url = urljoin(self.target, path.lstrip("/"))

                    inputs = []
                    json_body_target = None
                    json_body_method = None
                    if isinstance(methods, dict):
                        for method, opt in methods.items():
                            if not isinstance(opt, dict):
                                continue
                            params_list = opt.get("parameters", [])
                            for p in params_list:
                                if isinstance(p, dict):
                                    p_name = p.get("name")
                                    p_in = p.get("in", "query")
                                    inputs.append({"name": p_name, "type": p_in})
                            if json_body_target is None and method.lower() in ("post", "put", "patch"):
                                candidate = _json_body_target(opt)
                                if candidate:
                                    json_body_target = candidate
                                    json_body_method = method.upper()

                    endpoint_entry = {
                        "url": full_url,
                        "forms": [{"method": "POST", "inputs": inputs}] if any(m in ("post", "put", "patch") for m in methods) else [],
                        "loot": {"links": {"external": [], "internal": []}},
                        "openapi_imported": True
                    }
                    if json_body_target:
                        endpoint_entry["json_body_method"] = json_body_method
                        endpoint_entry["json_body_example"] = json_body_target["example"]
                        endpoint_entry["json_body_string_fields"] = json_body_target["string_fields"]
                        endpoint_entry["json_body_numeric_id_fields"] = json_body_target.get("numeric_id_fields", [])
                    openapi_endpoints.append(endpoint_entry)
                json_body_count = sum(1 for e in openapi_endpoints if e.get("json_body_example"))
                print(f"[✓] Successfully imported {len(openapi_endpoints)} API endpoint(s) from OpenAPI specification "
                      f"({json_body_count} with a schema-resolved JSON request body target).")
            except Exception as e:
                print(f"[!] Error loading/parsing OpenAPI spec: {e}")

        # Set default empty crawled list
        self.config["crawled_pages_list"] = openapi_endpoints

        # ── Resume state setup ─────────────────────────────────────────────────
        target_hash = hashlib.md5(self.target.encode('utf-8')).hexdigest()
        resume_dir  = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            ".dbas_resume"
        )
        state_file = os.path.join(resume_dir, f"{target_hash}.json")

        completed_state = {}
        if self.config.get("resume") and os.path.exists(state_file):
            try:
                with open(state_file, "r") as f:
                    state_data = json.load(f)
                    completed_state = state_data.get("completed_modules", {})
                print(f"[*] Resuming previous scan. Loaded {len(completed_state)} completed modules.")
            except Exception as e:
                print(f"[!] Warning: Failed to load resume state file: {e}")
        elif os.path.exists(state_file):
            try:
                os.remove(state_file)
            except Exception:
                pass

        print("==================================================")
        print(f"[*] Nyxel Engine Initialization against: {self.target}")
        mode_label = "Intelligent (Recon-Driven)" if intelligent_mode else "Brute-Force (All Modules)"
        print(f"[*] Scan Mode : {mode_label}")
        print("==================================================")

        # ── Save-state helper ──────────────────────────────────────────────────
        async def save_module_state(display, result, poc_events):
            os.makedirs(resume_dir, exist_ok=True)
            async with self.state_lock:
                current_completed = {}
                if os.path.exists(state_file):
                    try:
                        with open(state_file, "r") as f:
                            data = json.load(f)
                            current_completed = data.get("completed_modules", {})
                    except Exception:
                        pass
                current_completed[display] = {
                    "result":     result,
                    "poc_events": poc_events,
                }
                tmp_file = state_file + ".tmp"
                try:
                    with open(tmp_file, "w") as f:
                        json.dump({
                            "target":            self.target,
                            "completed_modules": current_completed,
                        }, f, indent=4)
                    os.replace(tmp_file, state_file)
                except Exception as e:
                    print(f"[!] Warning: Failed to save resume state: {e}")

        # ── Staggered runner (used for parallel Stage-3 modules) ───────────────
        async def staggered_run(index, mod):
            display = _class_to_display_name(mod.__class__.__name__)
            if display in completed_state:
                print(f"[*] Skipping already completed module: {display} (Loaded from resume state)")
                cached = completed_state[display]
                return display, cached["result"], cached["poc_events"]

            # Stagger module starts to reduce simultaneous network pressure
            if index > 0:
                await asyncio.sleep(2 * index)

            display, result, poc_events = await self._run_module_async(mod)
            await save_module_state(display, result, poc_events)
            return display, result, poc_events

        # ══════════════════════════════════════════════════════════════════════
        #  STAGE 1 — Reconnaissance (intelligent mode only)
        # ══════════════════════════════════════════════════════════════════════
        recon_result      = {}
        discovered_fields = {}
        apex_display      = None

        # Separate the ApexCollector module from the rest
        apex_module    = None
        attack_modules = []
        for mod in self.modules_to_run:
            if "ApexCollector" in mod.__class__.__name__:
                apex_module = mod
            else:
                attack_modules.append(mod)

        if is_codebase:
            # Under codebase mode, run only codebase static and dependency scanners
            active_modules = [m for m in self.modules_to_run if "CodebaseScanner" in m.__class__.__name__ or "SCAScanner" in m.__class__.__name__]
            print(f"[*] Codebase SAST Mode: Running codebase static and dependency scanners ({len(active_modules)} modules registered)")
        elif apex_module is not None:
            print("\n" + "─" * 50)
            print("[Stage 1] Running Reconnaissance (Apex Collector)...")
            print("─" * 50)
            apex_display, recon_result, apex_poc_events = await self._run_module_async(apex_module)
            await save_module_state(apex_display, recon_result, apex_poc_events)
            all_results[apex_display] = recon_result

            if apex_poc_events:
                print(f"    -> {len(apex_poc_events)} recon findings. Generating PoCs...")
                all_pocs[apex_display] = self.poc_generator.process_events(apex_display, apex_poc_events)

            # Merge OpenAPI imported pages with crawler outcomes.
            #
            # ApexCollectorModule.run() returns the crawled page list under
            # the key "crawled_pages" — this was reading "results", a key
            # that dict never had, so crawled_pages_list was ALWAYS empty
            # regardless of how many pages the crawler actually visited.
            # Every downstream module that targets real discovered pages via
            # config["crawled_pages_list"] (SQLi Scanner, XSS Scanner, IDOR
            # Tester) was silently falling back to testing just the bare
            # target URL for the entire lifetime of this feature.
            crawled_pages_list = []
            if isinstance(recon_result, dict) and "crawled_pages" in recon_result:
                crawled_pages_list = recon_result["crawled_pages"]

            if openapi_endpoints:
                existing_urls = {p.get("url") for p in crawled_pages_list if isinstance(p, dict)}
                for op_p in openapi_endpoints:
                    if op_p["url"] not in existing_urls:
                        crawled_pages_list.append(op_p)

                if not isinstance(recon_result, dict):
                    recon_result = {}
                if "report_summary" not in recon_result:
                    recon_result["report_summary"] = {}

                recon_result["report_summary"]["api_endpoints"] = recon_result["report_summary"].get("api_endpoints", 0) + len(openapi_endpoints)
                recon_result["report_summary"]["pages_with_params"] = recon_result["report_summary"].get("pages_with_params", 0) + len(openapi_endpoints)
                recon_result["crawled_pages"] = crawled_pages_list
                all_results[apex_display] = recon_result

            self.config["crawled_pages_list"] = crawled_pages_list

            # Pull discovered login fields for downstream modules
            if isinstance(recon_result, dict):
                discovered_fields = recon_result.get("discovered_fields", {})
                if discovered_fields:
                    print(f"    -> Discovered login fields: {discovered_fields}")
                    self.config["discovered_fields"] = discovered_fields

            # Stage 2 — Dynamic filter (if intelligent_mode) or run all attack modules
            if intelligent_mode:
                # recon_result["crawled_pages"] holds the actual list of crawled
                # page dicts (see apex_collector_wrapper.py) — this needs the
                # COUNT, not the list itself.
                _crawled_pages_list = recon_result.get("crawled_pages", []) if isinstance(recon_result, dict) else []
                crawled_pages = len(_crawled_pages_list) if isinstance(_crawled_pages_list, list) else 0
                surface       = self._build_recon_surface(recon_result, crawled_pages, min_confidence)

                print("\n" + "─" * 50)
                print("[Stage 2] Analysing attack surface...")
                print(f"    Login forms      : {'YES ✓' if surface['has_login_form']        else 'NOT FOUND'}")
                print(f"    Injectable inputs: {'YES ✓' if surface['has_injectable_inputs'] else 'NOT FOUND'}")
                print(f"    API endpoints    : {'YES ✓' if surface['has_api_endpoints']     else 'NOT FOUND'}")
                print(f"    Redirect params  : {'YES ✓' if surface['has_redirect_params']   else 'NOT FOUND'}")
                print("─" * 50)

                active_modules, skipped_log = self._filter_modules_by_recon(attack_modules, surface)
                if skipped_log:
                    print("\n[Intelligent Filter] The following modules were automatically skipped:")
                    for mod_name, reason in skipped_log:
                        print(f"    [SKIP] {mod_name:<35} Reason: {reason}")
            else:
                active_modules = attack_modules
        else:
            active_modules = attack_modules

        # ══════════════════════════════════════════════════════════════════════
        #  STAGE 3 — Targeted / brute-force parallel execution
        # ══════════════════════════════════════════════════════════════════════
        if active_modules:
            print("\n" + "─" * 50)
            stage_label = "Stage 3 — Targeted Execution" if (intelligent_mode and apex_module) else "Execution"
            print(f"[{stage_label}] Launching {len(active_modules)} module(s)...")
            print("─" * 50 + "\n")

            tasks = [staggered_run(i, mod) for i, mod in enumerate(active_modules)]
            completed_modules = await asyncio.gather(*tasks)

            for mod_name, mod_result, poc_events in completed_modules:
                # Propagate any newly discovered fields from non-apex modules
                if isinstance(mod_result, dict) and mod_result.get("discovered_fields"):
                    discovered_fields.update(mod_result["discovered_fields"])

                all_results[mod_name] = mod_result

                if poc_events:
                    print(f"    -> {len(poc_events)} vulnerabilities found in {mod_name}. Generating PoCs...")
                    generated_pocs = self.poc_generator.process_events(mod_name, poc_events)
                    all_pocs[mod_name] = generated_pocs

        # ── Breaking Point Analyzer (post-scan analysis pass, not a live module) ──
        try:
            all_results["Breaking Point Analyzer"] = analyze_breaking_points(all_results)
        except Exception as e:
            all_results["Breaking Point Analyzer"] = {
                "summary": f"Breaking Point Analyzer failed to run: {e}",
                "breaking_points": [],
                "all_module_analysis": [],
            }

        # ── Exploit Chain Analyzer (post-scan analysis pass, not a live module) ──
        # Reads all_pocs (this scan's own findings) BEFORE report generation
        # runs below, and — unlike Breaking Point Analyzer — also injects its
        # chain findings into all_pocs itself as first-class Critical
        # findings (via the "Exploit Chain Analyzer" module key), so a
        # confirmed chain shows up in the executive summary, gets a real
        # CVSS score/CWE/compliance mapping, and appears in every report
        # format exactly like any other finding — not buried in a
        # side-channel "analysis" blob nobody reads. See
        # core/exploit_chain_analyzer.py for why each chain rule is only
        # reported when every link has a real finding from this scan.
        try:
            chain_result = analyze_exploit_chains(all_pocs)
            all_results["Exploit Chain Analyzer"] = chain_result
            if chain_result.get("chains"):
                all_pocs["Exploit Chain Analyzer"] = [
                    {
                        "vulnerability": f"ExploitChain_{c['chain_id']}",
                        "metric": f"{c['title']}: {c['narrative']}",
                        "severity": c["severity"],
                        # Other consumers of all_pocs (e.g. server.py's live
                        # dashboard status endpoint) read cvss_score directly
                        # off the entry rather than re-deriving it — without
                        # this, a chain finding would show its correct 9+
                        # score in the PDF/JSON reports (which DO re-derive
                        # it via get_cvss()) but silently fall back to a
                        # generic 5.0 on the dashboard. Set it explicitly so
                        # every consumer agrees.
                        "cvss_score": get_cvss(f"ExploitChain_{c['chain_id']}").get("score", 9.0),
                        # Same reasoning as cvss_score above -- set explicitly
                        # so the dashboard doesn't fall back to a generic
                        # default for a composite chain finding.
                        "confidence": get_cvss(f"ExploitChain_{c['chain_id']}").get("confidence", 90),
                        "sh_script": None,
                        "py_script": None,
                        "request_data": {},
                    }
                    for c in chain_result["chains"]
                ]
        except Exception as e:
            all_results["Exploit Chain Analyzer"] = {
                "summary": f"Exploit Chain Analyzer failed to run: {e}",
                "chains": [],
            }

        # ── Duration & report generation ───────────────────────────────────────
        duration = int(time.time() - start_time)
        print(f"\n[*] All modules completed in {duration}s. Generating final reports...")

        # Clean up resume state file on successful completion
        if os.path.exists(state_file):
            try:
                os.remove(state_file)
            except Exception:
                pass

        # Coverage caveats: things that make this scan's results genuinely
        # incomplete rather than clean, which otherwise only ever printed to
        # the console and never reached the client-facing report -- a
        # client reading a report with zero SAST findings has no way to
        # tell "the codebase is clean" apart from "the SAST engine didn't
        # run" unless this is stated explicitly.
        scan_caveats = []
        for mod_name, mod_result in all_results.items():
            if isinstance(mod_result, dict) and mod_result.get("semgrep_error"):
                scan_caveats.append(
                    f"{mod_name}: the Semgrep rule engine did not run successfully "
                    f"({mod_result['semgrep_error'][:200]}) -- only the built-in secret "
                    f"scanner's findings are reflected below for this module. SQL "
                    f"injection, command injection, insecure deserialization, and other "
                    f"Semgrep-rule categories were NOT checked."
                )

        # What each module actually exercised (see BaseModule.coverage_summary),
        # so a clean report can show it was a real test, not an empty one.
        coverage = {}
        for mod in ([apex_module] if apex_module else []) + list(attack_modules):
            summary_fn = getattr(mod, "coverage_summary", None)
            summary = summary_fn() if callable(summary_fn) else None
            if summary:
                coverage[_class_to_display_name(mod.__class__.__name__)] = summary

        metadata = {
            "engine_version":        "1.0.0",
            "scan_mode":             "intelligent" if intelligent_mode else "brute-force",
            "scan_duration_seconds": duration,
            "operator":              self.config.get("operator", "Nyxel Automated"),
            "scope":                 self.config.get("scope", "Full Scan"),
            "modules_run":           list(all_results.keys()),
            "modules_skipped":       [{"module": n, "reason": r} for n, r in skipped_log],
            "custom_logo":           self.config.get("logo", ""),
            "custom_theme":          self.config.get("theme", "dark"),
            "scan_caveats":          scan_caveats,
            "coverage":              coverage,
        }

        # If this scan was launched via server.py's REST API, that request
        # already minted a scan_id the frontend is polling /api/scan/status
        # and building its "View Report" link with. report_manager.py used
        # to mint a SECOND, unrelated random UUID for the history_db.json
        # entry, so /api/scan/history/{that_first_scan_id} could never find
        # a matching entry after the scan completed — passing it through
        # here lets the history entry be saved under the SAME id.
        dashboard_scan_id = self.config.get("dashboard_scan_id")
        if dashboard_scan_id:
            metadata["dashboard_scan_id"] = dashboard_scan_id

        codebase_filename = self.config.get("codebase_filename")
        if codebase_filename:
            metadata["codebase_filename"] = codebase_filename

        _authorization = self.config.get("authorization")
        if _authorization is not None:
            metadata["authorization_engagement_id"] = _authorization.engagement_id
            metadata["authorized_by"] = _authorization.authorized_by

        # Second-resolution timestamps alone collide whenever two scans
        # finish in the same wall-clock second -- entirely possible when
        # running scans concurrently (the exact "two scans at once" case
        # this suffix is here for), and the second scan's report/PoC
        # files would then silently overwrite the first scan's. A short
        # random suffix keeps the human-readable timestamp prefix while
        # making every scan's filenames unique regardless of timing.
        timestamp_str = datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + uuid.uuid4().hex[:6]
        metadata["timestamp"] = timestamp_str

        if discovered_fields:
            metadata["discovered_login_fields"] = discovered_fields

        json_path = self.report_manager.generate_json_report(self.target, all_results, all_pocs, metadata=metadata)
        pdf_path = self.report_manager.generate_pdf_report(self.target, all_results, all_pocs, metadata=metadata)
        poc_pdf_path = self.report_manager.generate_poc_pdf_report(self.target, all_pocs, metadata=metadata)
        remediation_pdf_path = self.report_manager.generate_remediation_pdf_report(self.target, all_pocs, metadata=metadata)

        
        _finding_counts = {}
        for _mod_findings in all_pocs.values():
            for _f in _mod_findings:
                _sev = _f.get("severity", "Info")
                _finding_counts[_sev] = _finding_counts.get(_sev, 0) + 1
        log_scan_completed(
            scan_id=_scan_id,
            duration_seconds=duration,
            modules_run=list(all_results.keys()),
            modules_skipped=[{"module": n, "reason": r} for n, r in skipped_log],
            report_paths={
                "json": json_path, "pdf": pdf_path,
                "poc_pdf": poc_pdf_path, "remediation_pdf": remediation_pdf_path,
            },
            finding_counts=_finding_counts,
        )

        print(f"[✓] Nyxel Audit Complete.")
        print(f"    JSON Report:        {json_path}")
        print(f"    PDF Report:         {pdf_path}")
        print(f"    PoC Report:         {poc_pdf_path}")
        print(f"    Remediation Report: {remediation_pdf_path}")

        return all_results, all_pocs
