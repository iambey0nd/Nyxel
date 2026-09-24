"""
human_behavior.py
Simulates realistic human browser behaviour for Playwright-based humanized bot.
  - Natural mouse movement  (cubic Bezier + micro-jitter + overshoot)
  - Scroll patterns          (variable chunk, backscroll, reading pauses)
  - Typing with rhythm       (log-normal delays, typos + corrections)
  - Device profiles          (7 real configs weighted by market share)
  - Timing distributions     (log-normal throughout)
"""

import random
import math
from dataclasses import dataclass


# ── Device profiles ───────────────────────────────────────────────────────────

DEVICE_PROFILES = [
    {
        "name": "Windows Desktop — Chrome",
        "weight": 32,
        "viewport": (1920, 1080), "screen": (1920, 1080),
        "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "platform": "Win32",
        "timezone": "America/New_York",
        "lang": "en-US",
        "color_scheme": "light",
    },
    {
        "name": "MacBook Pro — Chrome",
        "weight": 18,
        "viewport": (1440, 900), "screen": (2560, 1600),
        "ua": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "platform": "MacIntel",
        "timezone": "America/Los_Angeles",
        "lang": "en-US",
        "color_scheme": "light",
    },
    {
        "name": "Windows Laptop — Chrome",
        "weight": 20,
        "viewport": (1366, 768), "screen": (1366, 768),
        "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
        "platform": "Win32",
        "timezone": "Europe/London",
        "lang": "en-GB",
        "color_scheme": "light",
    },
    {
        "name": "MacBook Air — Safari",
        "weight": 12,
        "viewport": (1280, 800), "screen": (2560, 1600),
        "ua": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4_1) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4.1 Safari/605.1.15",
        "platform": "MacIntel",
        "timezone": "America/Chicago",
        "lang": "en-US",
        "color_scheme": "light",
    },
    {
        "name": "Windows Desktop — Firefox",
        "weight": 8,
        "viewport": (1920, 1080), "screen": (1920, 1080),
        "ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
        "platform": "Win32",
        "timezone": "America/Denver",
        "lang": "en-US",
        "color_scheme": "light",
    },
    {
        "name": "Ubuntu — Chrome",
        "weight": 5,
        "viewport": (1920, 1080), "screen": (1920, 1080),
        "ua": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "platform": "Linux x86_64",
        "timezone": "America/New_York",
        "lang": "en-US",
        "color_scheme": "light",
    },
    {
        "name": "MacBook — Dark Mode Chrome",
        "weight": 5,
        "viewport": (1440, 900), "screen": (2560, 1600),
        "ua": "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
        "platform": "MacIntel",
        "timezone": "America/Los_Angeles",
        "lang": "en-US",
        "color_scheme": "dark",
    },
]


def pick_device() -> dict:
    weights = [d["weight"] for d in DEVICE_PROFILES]
    return random.choices(DEVICE_PROFILES, weights=weights, k=1)[0]


# ── Timing helpers ────────────────────────────────────────────────────────────

def _lognorm(mu_real: float, cv: float = 0.4) -> float:
    sigma = math.sqrt(math.log(1 + cv**2))
    mu = math.log(mu_real) - sigma**2 / 2
    return max(0.01, random.lognormvariate(mu, sigma))

def human_page_dwell() -> float:
    """Seconds spent on a page. Median ~30s."""
    return _lognorm(30.0, 1.0)

def human_click_delay() -> float:
    """Seconds between seeing a link and clicking it."""
    return _lognorm(1.8, 0.6)

def human_scroll_pause() -> float:
    return random.uniform(0.06, 0.55)

def human_mouse_pause() -> float:
    return random.uniform(0.004, 0.035)

def human_keystroke_delay(prev_char: str = "", next_char: str = "") -> float:
    base = _lognorm(0.11, 0.4)
    if next_char == " ":
        base *= 1.25
    if next_char.isupper():
        base *= 1.15
    return max(0.035, base)


# ── Mouse movement ────────────────────────────────────────────────────────────

@dataclass
class Point:
    x: float
    y: float
    def __repr__(self):
        return f"({self.x:.1f}, {self.y:.1f})"


def _bezier(p0, p1, p2, p3, t) -> Point:
    mt = 1 - t
    return Point(
        mt**3*p0.x + 3*mt**2*t*p1.x + 3*mt*t**2*p2.x + t**3*p3.x,
        mt**3*p0.y + 3*mt**2*t*p1.y + 3*mt*t**2*p2.y + t**3*p3.y,
    )


def generate_mouse_path(start: Point, end: Point, steps: int = None) -> list[Point]:
    """
    Cubic Bezier mouse path with:
    - Randomised control points (natural curve)
    - Ease-in-out speed profile (human acceleration/deceleration)
    - Micro-jitter (hand tremor, σ=0.5px)
    - 35% chance of overshoot + correction
    """
    dist = math.hypot(end.x - start.x, end.y - start.y)
    if steps is None:
        steps = max(14, int(dist / 7))

    angle = math.atan2(end.y - start.y, end.x - start.x)
    perp = angle + math.pi / 2
    b1 = random.uniform(0.15, 0.45) * dist * random.choice([-1, 1])
    b2 = random.uniform(0.10, 0.35) * dist * random.choice([-1, 1])

    cp1 = Point(
        start.x + dist * 0.33 * math.cos(angle) + b1 * math.cos(perp),
        start.y + dist * 0.33 * math.sin(angle) + b1 * math.sin(perp),
    )
    cp2 = Point(
        start.x + dist * 0.67 * math.cos(angle) + b2 * math.cos(perp),
        start.y + dist * 0.67 * math.sin(angle) + b2 * math.sin(perp),
    )

    path = []
    for i in range(steps + 1):
        t = i / steps
        t_eased = t * t * (3 - 2 * t)   # smoothstep
        pt = _bezier(start, cp1, cp2, end, t_eased)
        path.append(Point(pt.x + random.gauss(0, 0.5), pt.y + random.gauss(0, 0.5)))

    if random.random() < 0.35:
        # Overshoot past target, then correct
        os_pt = Point(
            end.x + random.uniform(4, 20) * random.choice([-1, 1]),
            end.y + random.uniform(3, 14) * random.choice([-1, 1]),
        )
        corr_steps = random.randint(5, 12)
        for i in range(corr_steps):
            t = i / corr_steps
            path.append(Point(
                os_pt.x + (end.x - os_pt.x) * t,
                os_pt.y + (end.y - os_pt.y) * t,
            ))
        path.append(end)

    return path


# ── Scroll simulation ─────────────────────────────────────────────────────────

def generate_scroll_sequence(page_height: int = 3000, viewport_height: int = 900) -> list[dict]:
    """
    Realistic scroll: variable chunks, reading pauses, occasional backscroll.
    """
    events = []
    pos = 0
    max_scroll = max(0, page_height - viewport_height)

    while pos < max_scroll * 0.85:
        chunk = random.randint(70, 340)
        pos = min(pos + chunk, max_scroll)
        events.append({"type": "scroll", "y": pos})
        events.append({"type": "pause", "duration": human_scroll_pause()})

        if random.random() < 0.15:   # backscroll (re-reading)
            pos = max(0, pos - random.randint(40, 200))
            events.append({"type": "scroll", "y": pos})
            events.append({"type": "pause", "duration": random.uniform(0.3, 1.5)})

        if random.random() < 0.08:   # long reading pause
            events.append({"type": "pause", "duration": random.uniform(2.0, 9.0)})

    return events


# ── Typing simulation ─────────────────────────────────────────────────────────

def generate_keystrokes(text: str, error_rate: float = 0.04) -> list[dict]:
    """
    Keystroke events with log-normal timing, occasional typo + backspace correction.
    """
    events = []
    i = 0
    while i < len(text):
        char = text[i]
        delay = human_keystroke_delay(text[i - 1] if i > 0 else "", char)

        if random.random() < error_rate and char.isalpha():
            typo = random.choice("qwertyuiopasdfghjklzxcvbnm")
            events.append({"key": typo, "delay": delay})
            events.append({"key": "Backspace", "delay": random.uniform(0.08, 0.28)})
            events.append({"key": char, "delay": human_keystroke_delay("", char)})
        else:
            events.append({"key": char, "delay": delay})
        i += 1

    return events
