import asyncio
from core.base_plugin import BaseAttackPlugin
from playwright.async_api import async_playwright

class ReconScraper(BaseAttackPlugin):
    def __init__(self, config):
        super().__init__("ReconScraper", config)

    async def run(self, url_list):
        """
        Advanced Scraper Workflow:
        1. Visit the page.
        2. Wait for dynamic elements (React/Vue).
        3. Extract deep metadata (Emails, hidden links).
        """
        results = []
        async with async_playwright() as p:
            browser = await p.chromium.launch(headless=True)
            page = await browser.new_page()
            
            for url in url_list:
                print(f"[*] Scavenging: {url}")
                await page.goto(url, wait_until="networkidle")
                
                # Pro Logic: Extract all emails found on the page
                content = await page.content()
                import re
                emails = re.findall(r"[a-z0-9\.\-+_]+@[a-z0-9\.\-+_]+\.[a-z]+", content)
                
                # Pro Logic: Find all internal links for further crawling
                links = await page.eval_on_selector_all("a", "elements => elements.map(e => e.href)")
                
                results.append({
                    "url": url,
                    "emails_found": list(set(emails)),
                    "internal_links": len(links)
                })
            
            await browser.close()
        return results