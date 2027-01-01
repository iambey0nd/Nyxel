import sys
import os
import asyncio

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from modules.base import BaseModule

# Import from the copied bot_evaluator logic
from modules.bot_evaluator.evaluator import BotDetectionEvaluator

# Subprocess is run in a clean interpreter (see run() below); give it enough
# headroom to cover HTTP probes + N humanized browser runs + browser
# startup/teardown, so a slow target can't hang the whole scan indefinitely.
SUBPROCESS_TIMEOUT_S = 180


def _evasion_rating(res_dict: dict) -> str:
    """
    Derive a human-readable evasion rating from the evaluator's real output
    fields. EvalReport has no `evasion_rating` field of its own — this maps
    humanized_evasion_rate_pct (the % of humanized-browser runs that slipped
    past bot detection) onto the Perfect/High/Moderate/Low scale the rest of
    the pipeline expects.
    """
    if not res_dict.get("humanized_runs"):
        return "Unknown"
    rate = res_dict.get("humanized_evasion_rate_pct", 0) or 0
    if rate >= 75:
        return "Perfect"
    if rate >= 40:
        return "High"
    if rate >= 10:
        return "Moderate"
    return "Low"


class BotEvaluatorModule(BaseModule):
    """
    Module 7: Bot Detection Evaluator Wrapper.
    """
    def __init__(self, target: str, config: dict):
        super().__init__(target, config)
        self.timeout = self.config.get("timeout", 12.0)
        self.runs = self.config.get("humanized_runs", 1)

    def run(self):
        print(f"    [Bot Evaluator] Evaluating {self.target} defenses...")
        evaluator = BotDetectionEvaluator(timeout=self.timeout, humanized_runs=self.runs, headless=True, verbose=False)
        
        try:
            import subprocess
            import json
            import tempfile
            
            # Since Playwright, httpx, and sniffio clash severely when run inside ThreadPoolExecutors 
            # or nested event loops, we run the evaluator in a clean subprocess.
            out_file = None
            script_file = None
            try:
                with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
                    out_file = tmp.name
                    
                storage_state_path = self.config.get("storage_state", "")
                proxies = self.config.get("proxies", [])
                proxy = proxies[0] if proxies else ""
                
                cookie_str = self.config.get("session_cookie", "")
                cookies_dict = {}
                if cookie_str:
                    for chunk in cookie_str.split(";"):
                        chunk = chunk.strip()
                        if "=" in chunk:
                            k, v = chunk.split("=", 1)
                            cookies_dict[k.strip()] = v.strip()
                
                script = f"""
import asyncio
import json
from dataclasses import asdict
import sys
import os
sys.path.append({repr(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))})
from modules.bot_evaluator.evaluator import BotDetectionEvaluator

async def main():
    evaluator = BotDetectionEvaluator(
        timeout={self.timeout}, 
        humanized_runs={self.runs}, 
        headless=True, 
        verbose=False,
        storage_state={repr(storage_state_path)},
        proxy={repr(proxy)},
        cookies={repr(cookies_dict)}
    )
    report = await evaluator._evaluate_async({repr(self.target)})
    with open({repr(out_file)}, "w") as f:
        json.dump(asdict(report), f)

if __name__ == "__main__":
    asyncio.run(main())
"""
                with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as tmp_script:
                    tmp_script.write(script)
                    script_file = tmp_script.name
                    
                try:
                    subprocess.run(
                        [sys.executable, script_file], check=True,
                        capture_output=True, timeout=SUBPROCESS_TIMEOUT_S,
                    )
                except subprocess.TimeoutExpired:
                    print(f"    [!] Bot Evaluator subprocess timed out after {SUBPROCESS_TIMEOUT_S}s — target may be hanging.")
                    return {"error": "bot_evaluator_timeout"}

                with open(out_file, "r") as f:
                    res_dict = json.load(f)
            finally:
                # Always clean up temp files, even if subprocess crashes
                if out_file and os.path.exists(out_file):
                    os.remove(out_file)
                if script_file and os.path.exists(script_file):
                    os.remove(script_file)

        except Exception as e:
            print(f"    [!] Bot Evaluator failed: {e}")
            return {"error": str(e)}

        # res_dict is already a dict from the subprocess

        # Check if bypass was highly successful and log PoC.
        # NOTE: the underlying evaluator has no "evasion_rating" field —
        # derive it from humanized_evasion_rate_pct (see _evasion_rating()).
        evasion_rating = _evasion_rating(res_dict)
        res_dict["evasion_rating"] = evasion_rating
        # A "headless bypass" is only a finding if there was a bot-defense to
        # bypass. On a site with NO bot protection at all, a "Perfect" evasion
        # rating just means our browser loaded a page that never tries to block
        # anyone — reporting that as a Medium vuln (and recommending CAPTCHAs to
        # a site that challenges no one) was a recurring false positive. Require
        # real evidence the target actually runs a challenge/block layer.
        had_protection = bool(
            (res_dict.get("protections_detected") or [])
            or (res_dict.get("captcha_types_seen") or [])
            or (res_dict.get("js_challenge_types_seen") or [])
            or (res_dict.get("correctly_blocked", 0) or 0) > 0
        )
        if evasion_rating in ("High", "Perfect") and had_protection:
            req_data = {
                "url": self.target,
                "method": "GET",
                "headers": {"User-Agent": "Playwright/Chrome-Evasion"}
            }
            self.log_poc_event(
                "Playwright_Headless_Bypass", req_data,
                f"Evasion Rating: {evasion_rating} — bypassed detected protection "
                f"({', '.join(res_dict.get('protections_detected') or []) or 'challenge/block layer'})",
            )
        elif evasion_rating in ("High", "Perfect"):
            # High evasion but nothing to evade — record as a note, not a finding.
            res_dict["evasion_note"] = (
                "High headless-evasion rating, but no bot-protection/challenge layer was "
                "detected on the target, so there was nothing to bypass — not reported as a finding."
            )

        self.results = res_dict
        return self.results
