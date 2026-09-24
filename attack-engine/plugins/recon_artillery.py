import asyncio
import time
import random
import re
from playwright.async_api import async_playwright
from core.base_plugin import BaseAttackPlugin
from utils.fingerprint_mgr import FingerprintManager

class ReconArtillery(BaseAttackPlugin):
    def __init__(self, config):
        super().__init__("ReconArtillery", config)
        self.limit = asyncio.Semaphore(1) 
        self.discovered_emails = set()
        self.internal_links = set()

    async def human_bezier_move(self, page, x2, y2):
        """Moves mouse in human-like arcs to beat Trajectory Analysis."""
        steps = 15
        for i in range(steps):
            t = i / steps
            # Quadratic Bezier formula
            curr_x = (1-t)**2 * 0 + 2*(1-t)*t * (x2/2) + t**2 * x2
            curr_y = (1-t)**2 * 0 + 2*(1-t)*t * (y2+50) + t**2 * y2
            await page.mouse.move(curr_x, curr_y)
            await asyncio.sleep(0.01)

    async def run(self, url_list):
        self.is_running = True
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            for url in url_list:
                await self._scavenge(browser, url)
            await browser.close()
        self.is_running = False
        return list(self.discovered_emails)

    async def _scavenge(self, browser, url):
        profile = FingerprintManager.get_random_profile()
        context = await browser.new_context(user_agent=profile['user_agent'], viewport=profile['viewport'])
        page = await context.new_page()

        # BYPASS: Inject Canvas Noise to break Graphic Fingerprinting
        await page.add_init_script(f"""
            const original = HTMLCanvasElement.prototype.toDataURL;
            HTMLCanvasElement.prototype.toDataURL = function(type) {{
                const ctx = this.getContext('2d');
                ctx.fillStyle = 'rgba(0,0,0,{profile['canvas_noise']})';
                ctx.fillRect(0,0,1,1);
                return original.apply(this, arguments);
            }};
        """)

        try:
            # 1. PASSIVE DISCOVERY: Listen for background JSON APIs
            page.on("request", lambda req: print(f"[#] API Discovered: {req.url}") if "json" in req.url else None)

            print(f"[*] Analyzing: {url}")
            await page.goto(url, wait_until="networkidle")

            # 2. BEHAVIORAL MIMICRY: Human Scrolling
            for _ in range(random.randint(2, 5)):
                await page.mouse.wheel(0, random.randint(300, 700))
                await asyncio.sleep(random.uniform(1, 3))

            # 3. HONEYPOT EVASION: Find only visible links
            links = await page.query_selector_all("a")
            for link in links:
                if await link.is_visible():
                    href = await link.get_attribute("href")
                    if href and url in href: self.internal_links.add(href)

            # 4. OSINT EXTRACTION: Find Emails/Names via Regex
            content = await page.content()
            emails = re.findall(r"[a-z0-9\.\-+_]+@[a-z0-9\.\-+_]+\.[a-z]+", content)
            for email in emails: self.discovered_emails.add(email)

        except Exception as e:
            print(f"[-] Error on {url}: {e}")
        finally:
            await context.close()
