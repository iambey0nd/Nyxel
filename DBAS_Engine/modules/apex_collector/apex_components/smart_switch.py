import asyncio
from curl_cffi.requests import AsyncSession
from apex_components.dns_intel import WAF_HEADER_SIGNATURES


class SmartSwitch:
    """
    Detects WAFs and bot protection to choose the right driver.

    P1 fix: probe response body and headers are returned so engine.py can
            reuse them for HTTP-mode pages — avoids fetching every page twice.
    P2 fix: expanded JS-challenge body phrases to cover Cloudflare IUAM,
            Imperva block pages, and CF redirect to challenge platform.
    """

    WAF_SIGNATURES = {
        "Cloudflare":  ["cf-ray", "__cfduid", "cf-cache-status", "cf_clearance"],
        "Akamai":      ["akamai-ch", "akamai-ghost", "ak_bmsc", "akamai-origin-hop"],
        "PerimeterX":  ["px-captcha", "_pxhd", "_pxvid"],
        "DataDome":    ["datadome"],
        "Sucuri":      ["sucuri_cloudproxy", "x-sucuri-id"],
        "Imperva":     ["incap_ses", "visid_incap"],
        "AWS WAF":     ["awsalb", "awsalbcors"],
        "F5 BIG-IP":   ["bigipserver", "f5-trafficshield"],
    }

    CHALLENGE_INDICATORS  = ["cf_clearance", "sucuri_cloudproxy", "datadome",
                              "px-captcha", "_pxhd"]
    BROWSER_NEEDED_STATUS = {403, 429, 503, 406}

    # P2 fix: expanded from 3 phrases to cover more WAF challenge signatures
    JS_CHALLENGE_PHRASES = [
        "enable javascript",
        "turnstile",
        "checking your browser",
        "just a moment",        # Cloudflare IUAM canonical text
        "please wait",          # Generic JS challenge
        "ray id",               # Cloudflare always includes this in challenges
        "access denied",        # Imperva / Incapsula block page
        "ddos protection",      # Generic WAF block
        "security check",       # Generic challenge
    ]

    async def probe_target(self, url: str) -> dict:
        async with AsyncSession(impersonate="chrome120") as session:
            try:
                response = await session.get(url, timeout=12, allow_redirects=True)
                headers     = {k.lower(): v for k, v in response.headers.items()}
                cookies_str = str(response.cookies)

                detected_waf = None
                for waf_name, sigs in self.WAF_SIGNATURES.items():
                    if any(sig.lower() in headers or sig.lower() in cookies_str
                           for sig in sigs):
                        detected_waf = waf_name
                        break

                # Second pass: header-based WAF/protective-layer fingerprinting.
                # Covers: Varnish, Nginx, Apache, Sucuri, Akamai, Imperva etc.
                # Only runs if the cookie-based check above didn't already match.
                if not detected_waf:
                    for layer_name, header_sigs in WAF_HEADER_SIGNATURES.items():
                        match = True
                        for hdr_key, hdr_val_fragment in header_sigs.items():
                            hdr_actual = headers.get(hdr_key.lower(), '')
                            if hdr_actual is None:
                                # Key just needs to be present
                                if hdr_key.lower() not in headers:
                                    match = False
                                    break
                            elif hdr_val_fragment:
                                # Key must be present AND value must contain the fragment
                                if hdr_val_fragment.lower() not in hdr_actual.lower():
                                    match = False
                                    break
                            else:
                                # hdr_val_fragment is None → key just needs to exist
                                if hdr_key.lower() not in headers:
                                    match = False
                                    break
                        if match:
                            detected_waf = layer_name
                            break

                has_challenge    = any(i in cookies_str for i in self.CHALLENGE_INDICATORS)
                is_blocked       = response.status_code in self.BROWSER_NEEDED_STATUS
                body_lower       = response.text[:3000].lower()
                has_js_challenge = any(p in body_lower for p in self.JS_CHALLENGE_PHRASES)
                # P2 fix: Cloudflare redirects to challenge platform even on 200
                is_cf_redirect   = "/cdn-cgi/challenge-platform/" in response.url

                # SPA shell detection: React/Vue/Angular/Next.js pages serve an
                # almost-empty HTML body — all content is JS-rendered.
                # Heuristic: body visible text < 250 chars AND has SPA marker.
                is_spa_shell = False
                try:
                    from bs4 import BeautifulSoup as _BS
                    _soup = _BS(response.text, 'lxml')
                    _body = _soup.body
                    if _body:
                        _text = _body.get_text(strip=True)
                        _scripts = _body.find_all('script')
                        _spa_roots = _body.find(
                            lambda t: t.name == 'div' and
                            t.get('id', '') in ('root', 'app', '__next', 'app-root',
                                                'ng-app', 'react-root', 'vue-app')
                        )
                        _has_nextdata = bool(_body.find(id='__NEXT_DATA__'))
                        _thin_body = len(_text) < 250
                        if _thin_body and (len(_scripts) >= 2 or _spa_roots or _has_nextdata):
                            is_spa_shell = True
                except Exception:
                    pass

                use_browser = (is_blocked or has_challenge or has_js_challenge
                               or is_cf_redirect or is_spa_shell)
                if is_spa_shell:
                    print(f"[SmartSwitch] → BROWSER (SPA shell detected — JS rendering required)")

                print(f"[SmartSwitch] → {'BROWSER' if use_browser else 'HTTP'} "
                      f"| WAF: {detected_waf or 'None'}")

                return {
                    "driver":  "BROWSER" if use_browser else "HTTP",
                    "waf":     detected_waf,
                    "status":  response.status_code,
                    # P1 fix: return body + headers so engine.py can reuse them
                    # for HTTP-mode pages instead of fetching the page twice.
                    "html":    response.text if not use_browser else None,
                    "headers": dict(response.headers),
                }

            except Exception:
                return {
                    "driver": "BROWSER", "waf": None, "status": 0,
                    "html": None, "headers": {},
                }
