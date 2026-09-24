import json
import os
import random
import math
from pathlib import Path

CONFIG_DIR = Path(__file__).parent.parent.parent / "config"

def load_json(filename):
    with open(CONFIG_DIR / filename, "r", encoding="utf-8") as f:
        return json.load(f)

SIGNATURES = load_json("signatures.json")
CAPTCHA_SIGNATURES = SIGNATURES.get("CAPTCHA_SIGNATURES", {})
JS_CHALLENGE_SIGNATURES = SIGNATURES.get("JS_CHALLENGE_SIGNATURES", {})

RAW_PROFILES = load_json("profiles.json")

REAL_CHROME_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/123.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0",
]

CHROME_HEADER_ORDER = [
    "host", "connection", "cache-control", "sec-ch-ua", "sec-ch-ua-mobile",
    "sec-ch-ua-platform", "upgrade-insecure-requests", "user-agent",
    "accept", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-user",
    "sec-fetch-dest", "accept-encoding", "accept-language"
]

def _ordered_headers(h: dict) -> dict:
    result = {}
    for key in CHROME_HEADER_ORDER:
        for k, v in h.items():
            if k.lower() == key:
                result[k] = v
                break
    for k, v in h.items():
        if k not in result:
            result[k] = v
    return result

def _human_delay(min_s=1.0, max_s=6.0) -> float:
    mu = math.log((min_s + max_s) / 2)
    d = random.lognormvariate(mu, 0.45)
    return max(min_s, min(max_s, d))

def get_dynamic_headers(template: str):
    if template == "ua_rotation":
        return _ordered_headers({
            "User-Agent": random.choice(REAL_CHROME_UAS),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7",
            "Accept-Language": random.choice(["en-US,en;q=0.9", "en-GB,en;q=0.8", "en-US,en;q=0.7,fr;q=0.3"]),
            "Accept-Encoding": "gzip, deflate, br",
            "Cache-Control": "max-age=0",
            "Sec-Ch-Ua": '"Google Chrome";v="124", "Chromium";v="124", "Not-A.Brand";v="99"',
            "Sec-Ch-Ua-Mobile": "?0",
            "Sec-Ch-Ua-Platform": random.choice(['"Windows"', '"macOS"', '"Linux"']),
            "Sec-Fetch-Dest": "document",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": "none",
            "Sec-Fetch-User": "?1",
            "Upgrade-Insecure-Requests": "1",
        })
    elif template == "referrer_google":
        return _ordered_headers({
            "User-Agent": random.choice(REAL_CHROME_UAS),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate, br",
            "Referer": "https://www.google.com/",
            "Sec-Ch-Ua": '"Google Chrome";v="124"',
            "Sec-Ch-Ua-Mobile": "?0",
            "Sec-Ch-Ua-Platform": '"Windows"',
            "Sec-Fetch-Dest": "document",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": "cross-site",
            "Sec-Fetch-User": "?1",
            "Upgrade-Insecure-Requests": "1",
        })
    elif template == "cookie_session":
        return _ordered_headers({
            "User-Agent": REAL_CHROME_UAS[0],
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate, br",
            "Sec-Ch-Ua": '"Google Chrome";v="124"',
            "Sec-Ch-Ua-Mobile": "?0",
            "Sec-Ch-Ua-Platform": '"Windows"',
            "Sec-Fetch-Dest": "document",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": "same-origin",
            "Upgrade-Insecure-Requests": "1",
        })
    elif template == "throttled_human_pace":
        return _ordered_headers({
            "User-Agent": REAL_CHROME_UAS[1],
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Accept-Encoding": "gzip, deflate, br",
            "Sec-Fetch-Dest": "document",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Site": "none",
            "Upgrade-Insecure-Requests": "1",
        })
    return {}

def get_all_profiles():
    profiles = {}
    for key, data in RAW_PROFILES.items():
        profile = data.copy()
        
        # Inject get_headers logic
        if data.get("dynamic"):
            template = data.get("template")
            profile["get_headers"] = lambda t=template: get_dynamic_headers(t)
        else:
            headers = data.get("headers", {})
            profile["get_headers"] = lambda h=headers: h
            
        # Inject delay logic
        if "delay_range" in data:
            min_s, max_s = data["delay_range"]
            profile["delay_fn"] = lambda m1=min_s, m2=max_s: _human_delay(m1, m2)
        else:
            profile["delay_fn"] = lambda: 1.0 # Default fallback
            
        profiles[key] = profile
    return profiles

ALL_PROFILES = get_all_profiles()
