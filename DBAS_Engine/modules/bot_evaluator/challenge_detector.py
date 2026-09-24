"""
challenge_detector.py
Detects CAPTCHA and JS challenge mechanisms in HTTP responses.
"""

import re
from dataclasses import dataclass, field


# ── Signatures ────────────────────────────────────────────────────────────────

from .config_loader import CAPTCHA_SIGNATURES, JS_CHALLENGE_SIGNATURES

HTTP_BLOCK_CODES = {403, 429, 503}


@dataclass
class ChallengeResult:
    captcha_present: bool = False
    captcha_type: str = "none"
    captcha_score: int = 0
    js_challenge_present: bool = False
    js_challenge_type: str = "none"
    js_challenge_score: int = 0
    http_blocked: bool = False
    false_positive: bool = False
    notes: list = field(default_factory=list)


def detect(
    status_code: int,
    body: str,
    headers: dict,
    is_human: bool = False,
) -> ChallengeResult:
    r = ChallengeResult()

    for name, (pattern, strength) in CAPTCHA_SIGNATURES.items():
        if re.search(pattern, body, re.IGNORECASE):
            r.captcha_present = True
            r.captcha_type = name
            r.captcha_score = strength
            r.notes.append(f"CAPTCHA: {name} (strength {strength}/100)")
            break

    for name, (pattern, strength) in JS_CHALLENGE_SIGNATURES.items():
        if re.search(pattern, body, re.IGNORECASE):
            r.js_challenge_present = True
            r.js_challenge_type = name
            r.js_challenge_score = strength
            r.notes.append(f"JS challenge: {name} (strength {strength}/100)")
            break

    if status_code in HTTP_BLOCK_CODES:
        r.http_blocked = True
        r.notes.append(f"HTTP {status_code} block")
        if not r.js_challenge_present:
            r.js_challenge_present = True
            r.js_challenge_type = f"http_{status_code}"
            r.js_challenge_score = 70

    # Security headers
    hdrs = {k.lower(): v for k, v in headers.items()}
    if hdrs.get("server", "").lower().startswith("cloudflare"):
        r.notes.append("Cloudflare proxy (server header)")
    if "x-frame-options" in hdrs:
        r.notes.append("x-frame-options present")
    if "strict-transport-security" in hdrs:
        r.notes.append("HSTS enabled")
    if "content-security-policy" in hdrs:
        r.notes.append("CSP header present")

    challenged = r.captcha_present or r.js_challenge_present or r.http_blocked
    if challenged and is_human:
        r.false_positive = True
        r.notes.append("FALSE POSITIVE: challenge triggered for human-like request")

    return r
