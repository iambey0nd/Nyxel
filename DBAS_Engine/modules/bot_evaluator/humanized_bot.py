"""
humanized_bot.py
Playwright-based bot with full human behaviour simulation.
Patches automation signals, uses bezier mouse paths, human scroll/typing.
"""

import asyncio
import random
import time
from playwright.async_api import async_playwright, Page, BrowserContext

from .human_behavior import (
    pick_device, generate_mouse_path, Point,
    generate_scroll_sequence, generate_keystrokes,
    human_page_dwell, human_click_delay, human_mouse_pause, human_scroll_pause,
)


# ── Stealth JS patches ────────────────────────────────────────────────────────

STEALTH_SCRIPT = """() => {
    Object.defineProperty(navigator, 'webdriver', { get: () => undefined });
    Object.defineProperty(navigator, 'plugins', {
        get: () => {
            const arr = [
                { name: 'Chrome PDF Plugin',  filename: 'internal-pdf-viewer',           description: 'Portable Document Format' },
                { name: 'Chrome PDF Viewer',  filename: 'mhjfbmdgcfjbbpaeojofohoefgiehjai', description: '' },
                { name: 'Native Client',      filename: 'internal-nacl-plugin',           description: '' },
            ];
            arr.__proto__ = PluginArray.prototype;
            return arr;
        }
    });
    Object.defineProperty(navigator, 'languages',           { get: () => ['en-US', 'en'] });
    Object.defineProperty(navigator, 'hardwareConcurrency', { get: () => 8 });
    Object.defineProperty(navigator, 'deviceMemory',        { get: () => 8 });

    window.chrome = {
        runtime: {},
        loadTimes: () => {},
        csi: () => {},
        app: {},
    };

    const origQuery = window.navigator.permissions.query;
    window.navigator.permissions.query = (params) =>
        params.name === 'notifications'
            ? Promise.resolve({ state: Notification.permission })
            : origQuery(params);

    // Mask WebGL SwiftShader (headless fingerprint)
    const getParam = WebGLRenderingContext.prototype.getParameter;
    WebGLRenderingContext.prototype.getParameter = function(param) {
        if (param === 37445) return 'Intel Inc.';
        if (param === 37446) return 'Intel Iris OpenGL Engine';
        return getParam.call(this, param);
    };

    // Remove common Selenium / CDP artefacts
    ['cdc_adoQpoasnfa76pfcZLmcfl_Array',
     'cdc_adoQpoasnfa76pfcZLmcfl_Promise',
     'cdc_adoQpoasnfa76pfcZLmcfl_Symbol'].forEach(k => { try { delete window[k]; } catch(e){} });
}"""


class HumanizedBot:
    """Full Playwright bot that mimics real human behaviour."""

    def __init__(self, headless: bool = True, device: dict = None, storage_state: str = "", proxy: str = "", cookies: dict = None):
        self.headless = headless
        self.device = device or pick_device()
        self.storage_state = storage_state
        self.proxy = proxy
        self.cookies = cookies or {}

    async def visit(self, url: str, actions: list = None) -> dict:
        async with async_playwright() as pw:
            launch_kwargs = {
                "headless": self.headless,
                "args": [
                    "--disable-blink-features=AutomationControlled",
                    "--no-sandbox",
                    "--disable-dev-shm-usage",
                    f"--window-size={self.device['screen'][0]},{self.device['screen'][1]}",
                ]
            }
            if self.proxy:
                launch_kwargs["proxy"] = {"server": self.proxy}
                
            browser = await pw.chromium.launch(**launch_kwargs)
            context = await self._make_context(browser, self.storage_state)
            
            # Inject session cookies if provided
            if self.cookies:
                from urllib.parse import urlparse
                parsed_url = urlparse(url)
                domain = parsed_url.hostname or "localhost"
                playwright_cookies = []
                for name, value in self.cookies.items():
                    playwright_cookies.append({
                        "name": name,
                        "value": value,
                        "domain": domain,
                        "path": "/"
                    })
                try:
                    await context.add_cookies(playwright_cookies)
                except Exception as e:
                    print(f"[!] Warning: Playwright cookie injection failed: {e}")

            page = await context.new_page()
            await page.add_init_script(STEALTH_SCRIPT)

            t0 = time.perf_counter()
            result = {
                "url": url, "device": self.device["name"],
                "status": None, "title": "", "final_url": url,
                "captcha_detected": False, "js_challenge_detected": False,
                "http_blocked": False, "evaded": False,
                "elapsed_ms": 0, "error": None,
            }

            try:
                resp = await page.goto(url, wait_until="domcontentloaded", timeout=25000)
                result["status"] = resp.status if resp else None
                result["http_blocked"] = result["status"] in {403, 429, 503}

                await asyncio.sleep(random.uniform(0.7, 2.0))

                await self._run_actions(page, actions or [])
                await self._default_session(page)

                result["title"] = await page.title()
                result["final_url"] = page.url

                # Detect challenges from page title / content
                title_lower = result["title"].lower()
                body_snippet = await page.evaluate("document.body.innerText.slice(0, 2000)") or ""
                body_lower = body_snippet.lower()

                captcha_signals = ["captcha", "recaptcha", "hcaptcha", "i'm not a robot", "are you human"]
                js_signals = ["just a moment", "checking your browser", "ddos protection", "attention required",
                              "enable javascript", "please wait", "verifying"]

                result["captcha_detected"] = any(s in title_lower or s in body_lower for s in captcha_signals)
                result["js_challenge_detected"] = any(s in title_lower or s in body_lower for s in js_signals)
                result["evaded"] = not (
                    result["captcha_detected"] or
                    result["js_challenge_detected"] or
                    result["http_blocked"]
                )

            except Exception as e:
                result["error"] = str(e)[:200]
            finally:
                result["elapsed_ms"] = round((time.perf_counter() - t0) * 1000)
                await browser.close()

        return result

    async def _make_context(self, browser, storage_state=None) -> BrowserContext:
        vw, vh = self.device["viewport"]
        kwargs = {
            "viewport": {"width": vw, "height": vh},
            "screen": {"width": self.device["screen"][0], "height": self.device["screen"][1]},
            "user_agent": self.device["ua"],
            "locale": self.device["lang"],
            "timezone_id": self.device["timezone"],
            "java_script_enabled": True,
            "color_scheme": self.device.get("color_scheme", "light"),
            "extra_http_headers": {
                "Accept-Language": self.device["lang"] + ",en;q=0.9",
                "Accept-Encoding": "gzip, deflate, br",
                "Cache-Control": "max-age=0",
                "Upgrade-Insecure-Requests": "1",
            }
        }
        if storage_state:
            kwargs["storage_state"] = storage_state
        kwargs["ignore_https_errors"] = True
        return await browser.new_context(**kwargs)

    async def _default_session(self, page: Page):
        vw, vh = self.device["viewport"]

        # Entry mouse move from edge
        await page.mouse.move(random.randint(100, vw - 100), random.randint(100, vh - 100))
        await asyncio.sleep(random.uniform(0.2, 0.7))

        # Scroll naturally
        page_h = await page.evaluate("document.body.scrollHeight") or 3000
        for event in generate_scroll_sequence(page_h, vh)[:25]:
            if event["type"] == "scroll":
                await page.evaluate(f"window.scrollTo(0, {event['y']})")
                await asyncio.sleep(random.uniform(0.03, 0.10))
            else:
                await asyncio.sleep(min(event["duration"], 3.5))

        # Casual mouse wander
        cur = Point(random.randint(200, vw - 200), random.randint(100, vh - 100))
        for _ in range(random.randint(3, 6)):
            tgt = Point(random.randint(80, vw - 80), random.randint(80, vh - 80))
            for pt in generate_mouse_path(cur, tgt):
                await page.mouse.move(pt.x, pt.y)
                await asyncio.sleep(human_mouse_pause())
            cur = tgt
            await asyncio.sleep(random.uniform(0.1, 0.6))

        # Hover over a random link
        if random.random() < 0.6:
            await self._hover_link(page, vw, vh)

        # Final dwell (compressed for testing)
        await asyncio.sleep(min(human_page_dwell(), 20.0) * 0.12)

    async def _hover_link(self, page: Page, vw: int, vh: int):
        try:
            links = await page.query_selector_all("a[href]")
            if not links:
                return
            link = random.choice(links[:20])
            box = await link.bounding_box()
            if not box:
                return
            tgt = Point(
                box["x"] + box["width"] / 2 + random.uniform(-4, 4),
                box["y"] + box["height"] / 2 + random.uniform(-3, 3),
            )
            start = Point(random.randint(100, vw - 100), random.randint(100, vh - 100))
            for pt in generate_mouse_path(start, tgt):
                await page.mouse.move(pt.x, pt.y)
                await asyncio.sleep(human_mouse_pause())
            await asyncio.sleep(random.uniform(0.3, 1.5))
        except Exception:
            pass

    async def _run_actions(self, page: Page, actions: list):
        for action in actions:
            t = action.get("type")
            vw, vh = self.device["viewport"]

            if t == "scroll":
                await page.evaluate(f"window.scrollBy(0, {action.get('amount', random.randint(200, 600))})")
                await asyncio.sleep(human_scroll_pause())

            elif t == "scroll_to_bottom":
                page_h = await page.evaluate("document.body.scrollHeight") or 3000
                for ev in generate_scroll_sequence(page_h, vh)[:20]:
                    if ev["type"] == "scroll":
                        await page.evaluate(f"window.scrollTo(0, {ev['y']})")
                        await asyncio.sleep(random.uniform(0.04, 0.15))
                    else:
                        await asyncio.sleep(min(ev["duration"], 3.0))

            elif t == "click":
                sel = action.get("selector")
                if sel:
                    el = await page.query_selector(sel)
                    if el:
                        box = await el.bounding_box()
                        if box:
                            tgt = Point(
                                box["x"] + box["width"] / 2 + random.uniform(-3, 3),
                                box["y"] + box["height"] / 2 + random.uniform(-2, 2),
                            )
                            start = Point(vw // 2, vh // 2)
                            for pt in generate_mouse_path(start, tgt):
                                await page.mouse.move(pt.x, pt.y)
                                await asyncio.sleep(human_mouse_pause())
                            await asyncio.sleep(human_click_delay() * 0.2)
                            await page.mouse.click(tgt.x, tgt.y)
                            await asyncio.sleep(random.uniform(0.5, 1.8))

            elif t == "type":
                sel = action.get("selector")
                text = action.get("text", "")
                if sel and text:
                    await page.click(sel)
                    await asyncio.sleep(random.uniform(0.2, 0.5))
                    for ks in generate_keystrokes(text):
                        if ks["key"] == "Backspace":
                            await page.keyboard.press("Backspace")
                        else:
                            await page.keyboard.type(ks["key"])
                        await asyncio.sleep(ks["delay"])

            elif t == "wait":
                await asyncio.sleep(action.get("seconds", random.uniform(1, 3)))
