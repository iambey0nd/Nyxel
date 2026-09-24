"""
DetectionTracker — BAS Mode Detection Event Logger
Records every bot-detection event with full context:
  - What happened (block, rate-limit, challenge, etc.)
  - When it happened (page number)
  - What was in use (user-agent, timing delay, profile)
  - Whether a bypass succeeded and how
"""

import datetime
from dataclasses import dataclass, field, asdict
from typing import Optional


# ─── Detection Event Types ────────────────────────────────────────────────────

DETECTION_EVENTS = {
    "BLOCKED":              "Server returned 403/406 — explicit block",
    "RATE_LIMITED":         "Server returned 429 — rate limit triggered",
    "WAF_CHALLENGE":        "WAF challenge page served (CAPTCHA / JS challenge)",
    "BOT_SCORE_TRIGGERED":  "Bot score header detected (Datadome / PerimeterX score > threshold)",
    "SESSION_INVALIDATED":  "Cookies reset or session token rejected mid-crawl",
    "HONEYPOT_TRIGGERED":   "Invisible link/form was interacted with (bot trap)",
    "SOFT_BLOCK":           "Content replaced with empty/error page despite HTTP 200",
    "FINGERPRINT_MISMATCH": "TLS or browser fingerprint check failed",
}

# ─── Bypass Strategies ────────────────────────────────────────────────────────

BYPASS_STRATEGIES = {
    "UA_ROTATION":       "Switched to a different user-agent string",
    "BROWSER_MODE":      "Upgraded from HTTP to stealth Playwright browser",
    "DELAY_INCREASE":    "Increased inter-request delay",
    "SESSION_REFRESH":   "Created a fresh HTTP session (new TLS handshake)",
    "STEALTH_INJECT":    "Applied playwright-stealth fingerprint overrides",
    "RETRY":             "Simple retry after brief pause",
    "HARD_BLOCK":        "Could not bypass — hard block, no strategy succeeded",
}


@dataclass
class DetectionEvent:
    event_type:       str
    page_number:      int
    url:              str
    http_status:      int
    user_agent:       str
    timing_delay_s:   float
    evasion_profile:  str
    waf_name:         Optional[str]
    mechanism_detail: str
    bypass_attempted: Optional[str]  = None
    bypass_succeeded: bool            = False
    timestamp:        str             = field(default_factory=lambda: str(datetime.datetime.now()))


class DetectionTracker:
    """
    BAS Mode: Tracks all detection events across the crawl.
    Feed it every page response — it decides if a detection occurred.
    """

    # Headers that signal active bot scoring / challenge enforcement
    BOT_SCORE_HEADERS = {
        "x-datadome-bot-score":   lambda v: int(v) > 50 if v.isdigit() else False,
        "x-px-block-score":       lambda v: True,
        "x-perimeterx-score":     lambda v: int(v) > 30 if v.isdigit() else False,
        "x-kasada-r":             lambda v: True,
        "x-amzn-waf-action":      lambda v: v.lower() in ("block", "captcha"),
    }

    # Body phrases that indicate a soft-block (HTTP 200 but bot-blocked content)
    SOFT_BLOCK_PHRASES = [
        "access denied", "your request has been blocked", "unusual traffic",
        "please verify you are a human", "bot detected", "security check required",
    ]

    def __init__(self):
        self.events: list[DetectionEvent] = []
        self._pages_before_first_detection: Optional[int] = None
        self._total_pages_processed = 0

    def record_page(
        self,
        url:             str,
        page_number:     int,
        http_status:     int,
        headers:         dict,
        html:            str,
        user_agent:      str,
        timing_delay_s:  float,
        evasion_profile: str,
        waf_name:        Optional[str],
    ) -> Optional[DetectionEvent]:
        """
        Analyse one page response for detection signals.
        Returns a DetectionEvent if detection was found, else None.
        """
        self._total_pages_processed += 1
        headers_lower = {k.lower(): v for k, v in (headers or {}).items()}
        body_lower    = (html or "")[:3000].lower()

        event = self._classify(
            url, page_number, http_status, headers_lower, body_lower,
            user_agent, timing_delay_s, evasion_profile, waf_name
        )

        if event:
            self.events.append(event)
            if self._pages_before_first_detection is None:
                self._pages_before_first_detection = page_number - 1
            print(
                f"  [DetectionTracker] ⚠ {event.event_type} on page {page_number} "
                f"| mechanism: {event.mechanism_detail}"
            )

        return event

    def record_bypass(self, event: DetectionEvent, strategy: str, succeeded: bool):
        """Update an existing event with the bypass attempt result."""
        event.bypass_attempted = strategy
        event.bypass_succeeded = succeeded
        result = "✓ bypassed" if succeeded else "✗ hard block"
        print(f"  [DetectionTracker] Bypass {result} via {strategy}")

    # ── Internal Classification ────────────────────────────────────────────────

    def _classify(
        self, url, page_number, http_status, headers_lower, body_lower,
        user_agent, timing_delay_s, evasion_profile, waf_name
    ) -> Optional[DetectionEvent]:

        def make(event_type, detail):
            return DetectionEvent(
                event_type=event_type,
                page_number=page_number,
                url=url,
                http_status=http_status,
                user_agent=user_agent,
                timing_delay_s=timing_delay_s,
                evasion_profile=evasion_profile,
                waf_name=waf_name,
                mechanism_detail=detail,
            )

        # Hard block
        if http_status in (403, 406):
            return make("BLOCKED", f"HTTP {http_status} — explicit block by server/WAF")

        # Rate limit
        if http_status == 429:
            retry_after = headers_lower.get("retry-after", "unknown")
            return make("RATE_LIMITED", f"HTTP 429 — retry-after: {retry_after}s")

        # WAF challenge (503 + JS challenge page)
        if http_status == 503:
            return make("WAF_CHALLENGE", "HTTP 503 — WAF challenge/maintenance block")

        # JS challenge in body despite 200 OK
        challenge_phrases = [
            "just a moment", "checking your browser", "enable javascript",
            "ddos protection", "turnstile", "access denied", "ray id",
        ]
        for phrase in challenge_phrases:
            if phrase in body_lower:
                return make("WAF_CHALLENGE", f"JS challenge phrase detected: '{phrase}'")

        # Bot score headers
        for header, check_fn in self.BOT_SCORE_HEADERS.items():
            val = headers_lower.get(header)
            if val:
                try:
                    if check_fn(val):
                        return make("BOT_SCORE_TRIGGERED", f"Header '{header}' = '{val}'")
                except Exception:
                    return make("BOT_SCORE_TRIGGERED", f"Header '{header}' present")

        # Soft block (HTTP 200 but blocked content)
        for phrase in self.SOFT_BLOCK_PHRASES:
            if phrase in body_lower:
                return make("SOFT_BLOCK", f"Blocked phrase in 200 OK body: '{phrase}'")

        return None

    # ── Summary ────────────────────────────────────────────────────────────────

    def get_summary(self) -> dict:
        total      = len(self.events)
        bypassed   = sum(1 for e in self.events if e.bypass_succeeded)
        hard_block = sum(1 for e in self.events if e.bypass_attempted == "HARD_BLOCK")

        by_type = {}
        for e in self.events:
            by_type.setdefault(e.event_type, 0)
            by_type[e.event_type] += 1

        by_strategy = {}
        for e in self.events:
            if e.bypass_attempted:
                by_strategy.setdefault(e.bypass_attempted, {"attempts": 0, "successes": 0})
                by_strategy[e.bypass_attempted]["attempts"] += 1
                if e.bypass_succeeded:
                    by_strategy[e.bypass_attempted]["successes"] += 1

        return {
            "total_detection_events":        total,
            "pages_before_first_detection":  self._pages_before_first_detection,
            "total_pages_processed":         self._total_pages_processed,
            "bypassed_count":                bypassed,
            "hard_block_count":              hard_block,
            "bypass_success_rate_pct":       round(bypassed / total * 100, 1) if total else 100.0,
            "events_by_type":                by_type,
            "bypass_strategies":             by_strategy,
            "all_events":                    [asdict(e) for e in self.events],
        }
