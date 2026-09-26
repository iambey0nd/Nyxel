"""
challenge_detector.py
Detects CAPTCHA and JS challenge mechanisms in HTTP responses.
"""

import re
from dataclasses import dataclass, field


# ── Signatures ────────────────────────────────────────────────────────────────

from .config_loader import CAPTCHA_SIGNATURES, JS_CHALLENGE_SIGNATURES

HTTP_BLOCK_CODES = {403, 429, 503}

# A 403/429/503 alone doesn't prove a bot-defense/challenge system fired --
# a site with ordinary rate-limiting or a transient backend outage produces
# the exact same status codes with nothing to do with bot detection.
# Corroborating evidence (a known WAF/anti-bot vendor's cookie/header, or
# block-page language in the body) is required before promoting a bare
# status code to a challenge signal. Without this, a plain 429 (equally
# applied to every request, human or not) gets misread as "bot defense
# engaged", and if a human-tier probe hits the same generic limit, it gets
# wrongly logged as a false positive against the site's bot detection.
WAF_COOKIE_HEADER_SIGNATURES = (
    "cf-ray", "__cfduid", "cf_clearance",          # Cloudflare
    "akamai-ghost", "ak_bmsc", "akamai-ch",        # Akamai
    "px-captcha", "_pxhd", "_pxvid",               # PerimeterX
    "datadome",                                     # DataDome
    "sucuri_cloudproxy", "x-sucuri-id",             # Sucuri
    "incap_ses", "visid_incap",                     # Imperva/Incapsula
)
BLOCK_PAGE_PHRASES = (
    "access denied", "unusual traffic", "automated requests",
    "blocked", "ddos protection", "security check", "ray id",
)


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

    hdrs = {k.lower(): v for k, v in headers.items()}
    cookie_str = hdrs.get("set-cookie", "").lower()
    body_lower = body[:3000].lower()

    if status_code in HTTP_BLOCK_CODES:
        waf_corroborated = (
            any(sig in cookie_str for sig in WAF_COOKIE_HEADER_SIGNATURES)
            or any(sig in " ".join(hdrs.keys()) for sig in WAF_COOKIE_HEADER_SIGNATURES)
            or any(phrase in body_lower for phrase in BLOCK_PAGE_PHRASES)
        )
        if waf_corroborated:
            r.http_blocked = True
            r.notes.append(f"HTTP {status_code} block (WAF/block-page signature corroborated)")
            if not r.js_challenge_present:
                r.js_challenge_present = True
                r.js_challenge_type = f"http_{status_code}"
                r.js_challenge_score = 70
        else:
            # Recorded but NOT promoted to a challenge signal -- a bare
            # status code with no corroborating evidence is just as
            # consistent with generic rate-limiting or an unrelated outage.
            r.notes.append(f"HTTP {status_code} (uncorroborated -- not counted as a bot-defense signal)")

    # Security headers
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
