"""
EvasionManager — BAS Mode Evasion Engine
Handles:
  - User-agent rotation (weighted, 15+ real browser UAs)
  - Auto-escalating timing: AGGRESSIVE → STEALTH
  - Session rotation every N pages
"""

import random
import asyncio
import time


# ─── User-Agent Pool ──────────────────────────────────────────────────────────
# Weighted pool (weight, ua_string)
# Mimics real-world browser distribution: Chrome ~65%, Firefox ~15%, Safari ~10%, Edge ~8%, Mobile ~2%

UA_POOL = [
    # Chrome / Windows (most common)
    (10, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36"),
    (10, "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36"),
    (8,  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"),
    (7,  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/119.0.0.0 Safari/537.36"),
    (6,  "Mozilla/5.0 (Windows NT 11.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36"),
    # Chrome / macOS
    (8,  "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36"),
    (7,  "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36"),
    # Firefox / Windows
    (5,  "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:123.0) Gecko/20100101 Firefox/123.0"),
    (4,  "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:121.0) Gecko/20100101 Firefox/121.0"),
    # Firefox / Linux
    (3,  "Mozilla/5.0 (X11; Linux x86_64; rv:122.0) Gecko/20100101 Firefox/122.0"),
    # Safari / macOS
    (4,  "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_3_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.3.1 Safari/605.1.15"),
    (3,  "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_6_4) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/16.6 Safari/605.1.15"),
    # Microsoft Edge / Windows
    (4,  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36 Edg/122.0.0.0"),
    (3,  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Safari/537.36 Edg/121.0.0.0"),
    # Chrome / Android (mobile)
    (2,  "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Mobile Safari/537.36"),
    (1,  "Mozilla/5.0 (Linux; Android 13; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/121.0.0.0 Mobile Safari/537.36"),
]

# Pre-expand the pool for weighted random.choice
_UA_EXPANDED = [ua for weight, ua in UA_POOL for _ in range(weight)]


# ─── Timing Profiles ──────────────────────────────────────────────────────────
TIMING_PROFILES = {
    "AGGRESSIVE": {"min": 0.1,  "max": 0.5,  "long_pause_chance": 0.0,  "long_pause_range": (0, 0)},
    "NORMAL":     {"min": 0.8,  "max": 2.5,  "long_pause_chance": 0.05, "long_pause_range": (5, 12)},
    "STEALTH":    {"min": 3.0,  "max": 8.0,  "long_pause_chance": 0.15, "long_pause_range": (15, 45)},
}


class EvasionManager:
    """
    BAS Mode: Manages user-agent rotation, timing variation, and session cycling.
    
    Auto-escalation strategy:
      Phase 1 (AGGRESSIVE): First N pages. Triggers defenses quickly.
      Phase 2 (STEALTH):    Remaining pages. Tests what bypasses those defenses.
    """

    def __init__(self, session_rotate_every: int = 3, aggressive_pages: int = 5):
        """
        Args:
            session_rotate_every: Rotate HTTP session every N pages.
            aggressive_pages: How many pages to spend in AGGRESSIVE phase before switching to STEALTH.
        """
        self.session_rotate_every = session_rotate_every
        self.aggressive_pages     = aggressive_pages
        self._page_count          = 0
        self._session_count       = 0
        self._last_ua             = None
        self._current_profile     = "AGGRESSIVE"

    # ── Public API ────────────────────────────────────────────────────────────

    def next_user_agent(self) -> str:
        """
        Returns the next user-agent string.
        Avoids returning the same UA twice in a row.
        """
        ua = random.choice(_UA_EXPANDED)
        # Avoid immediate repeat
        while ua == self._last_ua and len(_UA_EXPANDED) > 1:
            ua = random.choice(_UA_EXPANDED)
        self._last_ua = ua
        return ua

    async def wait(self):
        """
        Waits based on the current timing profile.
        Auto-escalates from AGGRESSIVE to STEALTH after aggressive_pages.
        Occasionally adds a long human-like pause.
        """
        if self._page_count >= self.aggressive_pages and self._current_profile == "AGGRESSIVE":
            self._current_profile = "STEALTH"
            print(f"[EvasionManager] Phase shift: AGGRESSIVE → STEALTH (page {self._page_count})")

        profile = TIMING_PROFILES[self._current_profile]
        delay = random.uniform(profile["min"], profile["max"])

        # Occasional long pause (human went to make tea)
        if random.random() < profile["long_pause_chance"]:
            long_pause = random.uniform(*profile["long_pause_range"])
            print(f"[EvasionManager] Long pause: {long_pause:.1f}s (human simulation)")
            delay += long_pause

        await asyncio.sleep(delay)
        self._page_count += 1
        return delay

    def should_rotate_session(self) -> bool:
        """Returns True if the HTTP session should be refreshed."""
        if self._page_count > 0 and self._page_count % self.session_rotate_every == 0:
            self._session_count += 1
            return True
        return False

    @property
    def current_profile(self) -> str:
        return self._current_profile

    @property
    def page_count(self) -> int:
        return self._page_count

    def get_stats(self) -> dict:
        return {
            "total_pages": self._page_count,
            "session_rotations": self._session_count,
            "final_profile": self._current_profile,
            "aggressive_phase_pages": self.aggressive_pages,
        }
