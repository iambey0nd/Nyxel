from __future__ import annotations
import asyncio
import json
import random
from playwright.async_api import async_playwright
from playwright_stealth import Stealth


async def _apply_scan_headers(context):
    """Adds the scan's headers (e.g. the X-Nyxel-Scan allowlist header) to
    the browser's requests to the target host only -- never to third-party
    assets the page loads. See core/scan_headers.py."""
    try:
        from core import scan_headers
    except ImportError:
        return
    rule = scan_headers.current()
    if not rule:
        return

    async def add_headers(route):
        extra = scan_headers.route_headers(rule, route.request.url)
        if extra:
            await route.continue_(headers={**route.request.headers, **extra})
        else:
            await route.continue_()

    await context.route("**/*", add_headers)


class BrowserDriver:
    """
    Persistent Playwright browser driver.

    Fixes applied:
    - Persistent browser process: start() once, stop() on exit.
    - Cookie injection for authenticated session crawls.
    - Infinite-scroll + Load More handling.
    - Enterprise Upgrade: playwright-stealth evasion for Datadome/Cloudflare.
    - Enterprise Upgrade: Optional HTTP proxy support for distributed scanning.
    """

    def __init__(self, proxy: str | None = None):
        self.user_agent = (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/121.0.0.0 Safari/537.36"
        )
        self._playwright = None
        self._browser    = None
        self._proxy      = {"server": proxy} if proxy else None
        # Optional session cookies for authenticated crawls
        # Format: list of Playwright cookie dicts with keys: name, value, domain, path
        self._cookies: list = []

    def set_cookies(self, cookies: list | dict):
        """
        Inject session cookies exported from a browser.
        Accepts either:
          - list of Playwright-format dicts  (name, value, domain, path, ...)
          - simple dict  {name: value, ...}  — domain/path inferred per page
        """
        if isinstance(cookies, dict):
            self._cookies = [
                {"name": k, "value": v, "path": "/", "domain": ""}
                for k, v in cookies.items()
            ]
        else:
            self._cookies = cookies

    # ------------------------------------------------------------------ #
    #  LIFECYCLE
    # ------------------------------------------------------------------ #

    async def start(self):
        """Start a persistent browser instance. Called once by the engine."""
        if self._browser:
            return
        self._playwright = await async_playwright().start()
        
        launch_args = {
            "headless": True,
            "args": ["--disable-blink-features=AutomationControlled", "--no-sandbox",
                     "--disable-web-security", "--disable-features=IsolateOrigins,site-per-process"]
        }
        if self._proxy:
            launch_args["proxy"] = self._proxy

        self._browser = await self._playwright.chromium.launch(**launch_args)

    async def stop(self):
        """Shut down the browser cleanly. Called once by the engine on exit."""
        try:
            if self._browser:
                await self._browser.close()
            if self._playwright:
                await self._playwright.stop()
        except Exception:
            pass
        finally:
            self._browser    = None
            self._playwright = None

    # ------------------------------------------------------------------ #
    #  HUMANIZATION
    # ------------------------------------------------------------------ #

    async def _humanize_behavior(self, page):
        """Simulate human-like scroll to expose lazy-loaded content."""
        for _ in range(random.randint(2, 4)):
            await page.mouse.wheel(0, random.randint(300, 700))
            await asyncio.sleep(random.uniform(0.4, 0.9))

    # ------------------------------------------------------------------ #
    #  FIX 2: INFINITE SCROLL + LOAD MORE
    # ------------------------------------------------------------------ #

    async def _handle_dynamic_content(self, page):
        """
        Fix 2: Handles two common patterns for paginated/lazy content:
          A. Infinite scroll — page grows as you scroll down.
             Scroll in steps; stop when page height stabilises.
          B. "Load More" / "Show More" buttons — click up to 3 times.
        """
        LOAD_MORE_SELECTORS = [
            "button:has-text('Load More')",
            "button:has-text('Show More')",
            "button:has-text('See More')",
            "a:has-text('Load More')",
            "a:has-text('More results')",
            "[data-testid*='load-more']",
            ".load-more", ".loadmore", "#load-more",
        ]

        # A. Infinite scroll: scroll until page height stops growing
        previous_height = 0
        for _ in range(8):  # Max 8 scroll attempts
            current_height = await page.evaluate("document.body.scrollHeight")
            if current_height == previous_height:
                break  # Page has stopped growing
            previous_height = current_height
            await page.evaluate("window.scrollTo(0, document.body.scrollHeight)")
            await asyncio.sleep(1.5)  # Wait for lazy content to load

        # B. Load More buttons: click up to 3 times
        for _ in range(3):
            clicked = False
            for selector in LOAD_MORE_SELECTORS:
                try:
                    btn = page.locator(selector).first
                    if await btn.is_visible(timeout=1000):
                        await btn.click()
                        await asyncio.sleep(2.0)  # Wait for content to load
                        clicked = True
                        break
                except Exception:
                    continue
            if not clicked:
                break  # No more buttons found

        # Scroll back to top for consistent screenshot
        await page.evaluate("window.scrollTo(0, 0)")

    # ------------------------------------------------------------------ #
    #  FETCH
    # ------------------------------------------------------------------ #

    async def fetch(self, url: str, user_agent: str | None = None) -> dict:
        """
        Fetch a URL using a fresh browser context (shared browser process).
        Captures response headers via Playwright network event listener.

        BAS Mode arg:
          user_agent — override the default UA for this single page context
        """
        if not self._browser:
            await self.start()

        effective_ua = user_agent or self.user_agent
        context = await self._browser.new_context(
            user_agent=effective_ua,
            viewport={"width": 1920, "height": 1080},
            ignore_https_errors=True,
        )
        await _apply_scan_headers(context)

        # Fix 1: inject session cookies into context if provided
        if self._cookies:
            # Playwright requires domain on cookies; set it from the URL if missing
            from urllib.parse import urlparse
            parsed_domain = urlparse(url).hostname or ""
            cookies_with_domain = []
            for c in self._cookies:
                entry = dict(c)
                if not entry.get("domain"):
                    entry["domain"] = parsed_domain
                if not entry.get("path"):
                    entry["path"] = "/"
                cookies_with_domain.append(entry)
            try:
                await context.add_cookies(cookies_with_domain)
            except Exception as e:
                print(f"[BrowserDriver] Cookie injection warning: {e}")

        page = await context.new_page()
        
        # Enterprise Fix: Inject playwright-stealth to spoof Canvas/WebGL and webdriver
        stealth_plugin = Stealth()
        await stealth_plugin.apply_stealth_async(page)
        
        await page.add_init_script(
            "Object.defineProperty(navigator, 'webdriver', {get: () => undefined});"
        )

        # Capture response headers from the main navigation request
        _response_headers: dict = {}

        async def on_response(response):
            if response.url == url or response.url == url.rstrip("/"):
                try:
                    _response_headers.update(dict(response.headers))
                except Exception:
                    pass

        page.on("response", on_response)

        try:
            response = await page.goto(url, wait_until="domcontentloaded", timeout=60000)

            # Fix 2: handle infinite scroll and Load More buttons
            await self._handle_dynamic_content(page)

            await self._humanize_behavior(page)

            content    = await page.content()
            status     = response.status if response else 0

            # Shadow DOM form inputs (collected via JS)
            from apex_components.form_intel import SHADOW_DOM_SCRIPT
            shadow_inputs = await page.evaluate(SHADOW_DOM_SCRIPT)

            screenshot = await page.screenshot(full_page=True)
            cookies    = await context.cookies()

            return {
                "status":            status,
                "html":              content,
                "screenshot":        screenshot,
                "cookies":           cookies,
                "shadow_dom_inputs": shadow_inputs,
                "mode":              "BROWSER_STEALTH",
                "headers":           _response_headers or {"User-Agent": self.user_agent},
            }

        except Exception as e:
            return {"status": 500, "html": None, "error": str(e)}

        finally:
            await context.close()

    async def execute_login_flow(self, target_url: str, login_flow_config: str):
        """
        Executes a one-time dynamic login flow using Playwright steps,
        then extracts and stores the authenticated cookies for subsequent fetches.
        """
        if not self._browser:
            await self.start()
            
        print(f"[BrowserDriver] Commencing dynamic login flow on: {target_url}...")
        
        steps = []
        try:
            import json
            import os
            # Can be a JSON string or a file path containing JSON
            if os.path.exists(login_flow_config):
                with open(login_flow_config, "r", encoding="utf-8") as f:
                    flow_data = json.load(f)
            else:
                flow_data = json.loads(login_flow_config)
                
            if isinstance(flow_data, list):
                steps = flow_data
            elif isinstance(flow_data, dict):
                steps = []
                login_url = flow_data.get("login_url")
                if login_url:
                    steps.append({"action": "navigate", "value": login_url})
                if flow_data.get("username_selector") and flow_data.get("username"):
                    steps.append({"action": "fill", "selector": flow_data["username_selector"], "value": flow_data["username"]})
                if flow_data.get("next_selector"):
                    steps.append({"action": "click", "selector": flow_data["next_selector"]})
                    steps.append({"action": "wait", "value": 1.5})
                if flow_data.get("password_selector") and flow_data.get("password"):
                    steps.append({"action": "fill", "selector": flow_data["password_selector"], "value": flow_data["password"]})
                if flow_data.get("submit_selector"):
                    steps.append({"action": "click", "selector": flow_data["submit_selector"]})
                steps.append({"action": "wait_for_navigation"})
        except Exception as e:
            print(f"[BrowserDriver] [!] Error parsing login flow config: {e}")
            return
            
        if not steps:
            print("[BrowserDriver] [!] No valid steps found in login flow.")
            return
            
        context = await self._browser.new_context(
            user_agent=self.user_agent,
            viewport={"width": 1920, "height": 1080},
            ignore_https_errors=True,
        )
        await _apply_scan_headers(context)
        page = await context.new_page()
        
        stealth_plugin = Stealth()
        await stealth_plugin.apply_stealth_async(page)
        
        try:
            # Default navigation if first step is not navigation
            if steps[0].get("action") != "navigate":
                print(f"[BrowserDriver] Navigating to: {target_url}")
                await page.goto(target_url, wait_until="networkidle", timeout=30000)
                
            for i, step in enumerate(steps):
                action = step.get("action", "").lower()
                selector = step.get("selector", "")
                val = step.get("value", "")
                
                print(f"  [Login Flow] Step {i+1}: {action} (selector={selector}, value={val})")
                
                if action == "navigate":
                    await page.goto(val, wait_until="networkidle", timeout=30000)
                elif action == "fill":
                    await page.fill(selector, str(val))
                elif action == "click":
                    await page.click(selector)
                elif action == "wait":
                    await asyncio.sleep(float(val))
                elif action == "wait_for_selector":
                    await page.wait_for_selector(selector, timeout=10000)
                elif action == "wait_for_navigation":
                    try:
                        await page.wait_for_navigation(timeout=10000)
                    except Exception:
                        await asyncio.sleep(3.0)
            
            cookies = await context.cookies()
            if cookies:
                self._cookies = cookies
                print(f"[BrowserDriver] [✓] Login successful! Captured {len(cookies)} session cookie(s).")
            else:
                print("[BrowserDriver] [!] Warning: Login flow finished but no cookies were captured.")
        except Exception as e:
            print(f"[BrowserDriver] [!] Error executing login flow: {e}")
        finally:
            await context.close()
