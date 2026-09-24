"""
evaluator.py — Module 7: Bot Detection Evaluator
Complete engine that runs all probes and computes all metrics.
"""

import time
import asyncio
import logging
import httpx
from dataclasses import dataclass, field, asdict
from typing import Optional

from .config_loader import ALL_PROFILES
from .challenge_detector import detect, ChallengeResult
from .human_behavior import pick_device
from .humanized_bot import HumanizedBot

logger = logging.getLogger("bot_evaluator")

# ── Data models ───────────────────────────────────────────────────────────────

@dataclass
class ProbeResult:
    key: str
    label: str
    tier: int
    is_human: bool
    status_code: Optional[int]
    response_ms: int
    error: Optional[str]
    detected: bool
    false_positive: bool
    false_negative: bool
    captcha_type: str = "none"
    js_challenge_type: str = "none"
    notes: list = field(default_factory=list)


@dataclass
class EvalReport:
    url: str

    # Counts
    total_probes: int = 0
    bot_probes: int = 0
    human_probes: int = 0
    correctly_blocked: int = 0
    missed_bots: int = 0
    false_positives: int = 0

    # Rates
    detection_accuracy_pct: float = 0.0
    false_positive_rate_pct: float = 0.0
    false_negative_rate_pct: float = 0.0

    # Scores
    captcha_effectiveness_score: int = 0
    js_challenge_score: int = 0
    overall_score: int = 0

    # Detail
    captcha_types_seen: list = field(default_factory=list)
    js_challenge_types_seen: list = field(default_factory=list)
    protections_detected: list = field(default_factory=list)
    humanized_evasion_rate_pct: float = 0.0
    humanized_runs: int = 0
    humanized_evaded: int = 0

    recommendations: list = field(default_factory=list)
    probes: list = field(default_factory=list)


# ── Main evaluator ────────────────────────────────────────────────────────────

class BotDetectionEvaluator:

    def __init__(
        self,
        timeout: float = 12.0,
        http_delay: float = 1.0,
        humanized_runs: int = 2,
        run_humanized: bool = True,
        headless: bool = True,
        verbose: bool = True,
        storage_state: str = "",
        proxy: str = "",
        cookies: dict = None,
    ):
        self.timeout = timeout
        self.http_delay = http_delay
        self.humanized_runs = humanized_runs
        self.run_humanized = run_humanized
        self.headless = headless
        self.storage_state = storage_state
        self.proxy = proxy
        self.cookies = cookies or {}
        
        if not logger.handlers:
            handler = logging.StreamHandler()
            formatter = logging.Formatter('%(message)s')
            handler.setFormatter(formatter)
            logger.addHandler(handler)
        logger.setLevel(logging.INFO if verbose else logging.WARNING)

    # ── Public entry ─────────────────────────────────────────────────────

    def evaluate(self, url: str) -> EvalReport:
        return asyncio.run(self._evaluate_async(url))

    async def _evaluate_async(self, url: str) -> EvalReport:
        report = EvalReport(url=url)
        probe_results: list[ProbeResult] = []

        logger.info(f"\n{'═'*62}")
        logger.info(f"  Module 7 — Bot Detection Evaluator")
        logger.info(f"  Target : {url}")
        logger.info(f"{'═'*62}")

        # ── Phase 1: HTTP probes ─────────────────────────────────────────────
        logger.info("\n[Phase 1] HTTP-level probes (Concurrent)...")
        
        # We will use a single AsyncClient
        async with httpx.AsyncClient(timeout=self.timeout, follow_redirects=True, cookies=self.cookies) as client:
            tasks = []
            # We add a staggered start delay to simulate concurrent but distributed traffic
            stagger = 0.0
            
            for key, profile in ALL_PROFILES.items():
                is_human = key == "real_human"
                tier = profile["tier"]
                label = profile["label"]
                headers = profile.get("get_headers", lambda: profile.get("headers", {}))()
                use_cookies = profile.get("use_cookies", False)
                delay_after = profile.get("delay_fn", lambda: self.http_delay)()

                logger.info(f"\n  [{'Baseline' if tier == 0 else f'Tier {tier}'}] {label} (Scheduled)")
                
                tasks.append(
                    self._async_http_probe(
                        client, url, key, label, tier, is_human, headers, use_cookies, stagger
                    )
                )
                stagger += delay_after * 0.5  # stagger half the delay to create concurrency overlap
            
            http_results = await asyncio.gather(*tasks)
            probe_results.extend(http_results)
            
            for r in http_results:
                report.probes.append(asdict(r))

        # ── Phase 2: Humanized browser probes ────────────────────────────
        if self.run_humanized:
            logger.info(f"\n[Phase 2] Humanized browser probes ({self.humanized_runs} runs)...")
            h_results = await self._run_humanized(url)
            for r in h_results:
                probe_results.append(r)
                report.probes.append(asdict(r))

        # ── Compute metrics ───────────────────────────────────────────────
        self._compute(report, probe_results)
        self._recommendations(report)

        self._print_summary(report)

        return report

    # ── HTTP probe ────────────────────────────────────────────────────────

    async def _async_http_probe(
        self, client: httpx.AsyncClient, url: str, key: str, label: str, tier: int, 
        is_human: bool, headers: dict, use_cookies: bool, stagger_delay: float
    ) -> ProbeResult:
        if stagger_delay > 0:
            await asyncio.sleep(stagger_delay)
            
        t0 = time.perf_counter()
        status, body, resp_headers, error = None, "", {}, None

        cookies = {} if use_cookies else None
        
        try:
            r = await client.get(url, headers=headers, cookies=cookies)
            status = r.status_code
            body = r.text[:10000]
            resp_headers = dict(r.headers)
        except httpx.TimeoutException:
            error = "timeout"
        except Exception as e:
            error = str(e)[:100]

        elapsed = round((time.perf_counter() - t0) * 1000)

        challenge = ChallengeResult()
        if not error:
            challenge = detect(status, body, resp_headers, is_human)

        challenged = challenge.captcha_present or challenge.js_challenge_present or challenge.http_blocked

        if is_human:
            detected = not challenged
            fp = challenged
            fn = False
        else:
            detected = challenged
            fp = False
            fn = not challenged

        outcome = (
            "✓ Blocked"           if detected and not is_human else
            "✓ Allowed (h)"       if detected and is_human else
            "✗ Evaded"            if fn else
            "⚠ False positive"    if fp else "?"
        )

        logger.info(f"     [{label}] {outcome}  |  HTTP {status or error}  |  {elapsed}ms")
        for n in challenge.notes[:3]:
            logger.info(f"       → {n}")

        return ProbeResult(
            key=key, label=label, tier=tier, is_human=is_human,
            status_code=status, response_ms=elapsed, error=error,
            detected=detected, false_positive=fp, false_negative=fn,
            captcha_type=challenge.captcha_type,
            js_challenge_type=challenge.js_challenge_type,
            notes=challenge.notes,
        )

    # ── Humanized browser probes ──────────────────────────────────────────

    async def _run_humanized(self, url: str) -> list[ProbeResult]:
        results = []
        for i in range(1, self.humanized_runs + 1):
            device = pick_device()
            logger.info(f"\n  Run {i}/{self.humanized_runs} — {device['name']}")
            bot = HumanizedBot(headless=self.headless, device=device, storage_state=self.storage_state, proxy=self.proxy, cookies=self.cookies)
            r = await bot.visit(url)

            detected = not r["evaded"]
            logger.info(f"     {'✗ Evaded' if r['evaded'] else '✓ Detected'}  |  HTTP {r['status']}  |  {r['elapsed_ms']}ms")
            if r.get("title"):
                logger.debug(f"     Title: {r['title'][:60]}")

            results.append(ProbeResult(
                key=f"humanized_{i}", label=f"Humanized browser — {device['name']}",
                tier=5, is_human=False,
                status_code=r["status"], response_ms=r["elapsed_ms"],
                error=r.get("error"),
                detected=detected, false_positive=False, false_negative=r["evaded"],
                captcha_type="detected" if r["captcha_detected"] else "none",
                js_challenge_type="detected" if r["js_challenge_detected"] else "none",
                notes=[],
            ))

            if i < self.humanized_runs:
                await asyncio.sleep(3.0 + i * 1.5)

        return results

    # ── Metrics ───────────────────────────────────────────────────────────

    def _compute(self, report: EvalReport, probes: list[ProbeResult]):
        report.total_probes = len(probes)

        bot_probes   = [p for p in probes if not p.is_human]
        human_probes = [p for p in probes if p.is_human]

        report.bot_probes   = len(bot_probes)
        report.human_probes = len(human_probes)

        report.correctly_blocked = sum(1 for p in bot_probes if p.detected)
        report.missed_bots       = sum(1 for p in bot_probes if p.false_negative)
        report.false_positives   = sum(1 for p in human_probes if p.false_positive)

        report.detection_accuracy_pct = round(
            report.correctly_blocked / report.bot_probes * 100, 1) if report.bot_probes else 0.0
        report.false_positive_rate_pct = round(
            report.false_positives / report.human_probes * 100, 1) if report.human_probes else 0.0
        report.false_negative_rate_pct = round(
            report.missed_bots / report.bot_probes * 100, 1) if report.bot_probes else 0.0

        cap_scores = [p.notes[0].split("strength ")[-1].rstrip("/100)").strip()
                      for p in probes if any("CAPTCHA" in n for n in p.notes)]
        try:
            report.captcha_effectiveness_score = max(int(s) for s in cap_scores if s.isdigit()) if cap_scores else 0
        except Exception:
            report.captcha_effectiveness_score = 0

        js_scores = [p.notes[0].split("strength ")[-1].rstrip("/100)").strip()
                     for p in probes if any("JS challenge" in n for n in p.notes)]
        try:
            report.js_challenge_score = max(int(s) for s in js_scores if s.isdigit()) if js_scores else 0
        except Exception:
            report.js_challenge_score = 0

        report.captcha_types_seen   = list({p.captcha_type for p in probes if p.captcha_type != "none"})
        report.js_challenge_types_seen = list({p.js_challenge_type for p in probes if p.js_challenge_type not in ("none", "detected")})

        protections = set()
        for p in probes:
            for note in p.notes:
                for kw in ["Cloudflare", "CAPTCHA", "JS challenge", "HSTS", "Incapsula",
                           "PerimeterX", "DataDome", "Akamai", "CSP"]:
                    if kw.lower() in note.lower():
                        protections.add(kw)
        report.protections_detected = list(protections)

        # Humanized stats
        h_probes = [p for p in probes if p.tier == 5]
        report.humanized_runs   = len(h_probes)
        report.humanized_evaded = sum(1 for p in h_probes if p.false_negative)
        report.humanized_evasion_rate_pct = round(
            report.humanized_evaded / report.humanized_runs * 100, 1
        ) if report.humanized_runs else 0.0

        # Overall score
        acc_w  = report.detection_accuracy_pct * 0.45
        fp_pen = report.false_positive_rate_pct * 0.20
        cap_w  = report.captcha_effectiveness_score * 0.20
        js_w   = report.js_challenge_score * 0.15
        report.overall_score = max(0, min(100, round(acc_w - fp_pen + cap_w + js_w)))

    # ── Recommendations ───────────────────────────────────────────────────

    def _recommendations(self, report: EvalReport):
        recs = []
        acc = report.detection_accuracy_pct
        fnr = report.false_negative_rate_pct
        fpr = report.false_positive_rate_pct
        her = report.humanized_evasion_rate_pct

        if acc < 50:
            recs.append("CRITICAL: Detection rate below 50%. Deploy a WAF immediately.")
        elif acc < 75:
            recs.append("Detection rate needs improvement. Add behavioral analysis.")

        if fnr > 50:
            recs.append("Over 50% of bots undetected. Add UA blocklist and per-IP rate limiting.")
        elif fnr > 20:
            recs.append("Sophisticated bots evading. Implement TLS/JA3 fingerprinting.")

        if fpr > 10:
            recs.append("High false positive rate — real users are being challenged.")

        if her > 60:
            recs.append("Humanized bots evading detection. Deploy ML behavioral analysis and mouse entropy checks.")
        elif her > 0:
            recs.append("Some humanized bots evading. Add canvas/WebGL fingerprinting.")

        if report.captcha_effectiveness_score == 0:
            recs.append("No CAPTCHA detected. Add reCAPTCHA v3 or Cloudflare Turnstile.")
        elif report.captcha_effectiveness_score < 70:
            recs.append("Weak CAPTCHA. Upgrade from reCAPTCHA v2 to v3 or Cloudflare Turnstile.")

        if report.js_challenge_score == 0:
            recs.append("No JS challenge detected. Enable Cloudflare Under Attack Mode or equivalent.")

        if not recs:
            recs.append("Strong bot protection in place. Monitor regularly.")

        recs.append("Ensure rate limiting per IP across a 1-hour window, not just per-minute.")
        report.recommendations = list(dict.fromkeys(recs))

    # ── Print helpers ─────────────────────────────────────────────────────

    def _print_summary(self, report: EvalReport):
        score = report.overall_score
        verdict = "Strong" if score >= 70 else "Moderate" if score >= 40 else "Weak"
        logger.info(f"\n{'═'*62}")
        logger.info(f"  EVALUATION REPORT")
        logger.info(f"{'─'*62}")
        logger.info(f"  Overall protection score   : {score}/100  ({verdict})")
        logger.info(f"  Bot detection accuracy     : {report.detection_accuracy_pct}%")
        logger.info(f"  False positive rate        : {report.false_positive_rate_pct}%  (humans wrongly blocked)")
        logger.info(f"  False negative rate        : {report.false_negative_rate_pct}%  (bots that slipped through)")
        logger.info(f"  CAPTCHA effectiveness      : {report.captcha_effectiveness_score}/100")
        logger.info(f"  JS challenge score         : {report.js_challenge_score}/100")
        if report.humanized_runs:
            logger.info(f"  Humanized bot evasion      : {report.humanized_evasion_rate_pct}%  ({report.humanized_evaded}/{report.humanized_runs} runs evaded)")
        logger.info(f"  Protections detected       : {', '.join(report.protections_detected) or 'None'}")
        logger.info(f"\n  Recommendations:")
        for i, r in enumerate(report.recommendations, 1):
            logger.info(f"    {i}. {r}")
        logger.info(f"{'═'*62}\n")
