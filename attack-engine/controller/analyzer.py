import asyncio
import json
import os
import sys
import re
from playwright.async_api import async_playwright
from urllib.parse import parse_qs, urlparse, unquote

# --- 1. INDUSTRIAL PATH FIX ---
# This ensures the script finds the root directory regardless of where it is launched
current_script_path = os.path.abspath(__file__)
controller_folder = os.path.dirname(current_script_path)
root_folder = os.path.dirname(controller_folder)

if root_folder not in sys.path:
    sys.path.insert(0, root_folder)

CONFIG_PATH = os.path.join(root_folder, 'config', 'attack_config.json')

class GlobalSmartAnalyzer:
    def __init__(self, entry_url):
        self.entry_url = entry_url
        self.target_domain = urlparse(entry_url).netloc
        self.captured_request = None
        # We use these probes to identify which field is which during the sniff
        self.probes = {"u": "TARGET_USER_PROBE", "p": "TARGET_PASS_PROBE"}

    async def check_traps(self, page):
        """Industrial visibility check: detects CSS hacks used to hide honeypots."""
        traps = []
        inputs = await page.query_selector_all("input")
        for inp in inputs:
            try:
                name = await inp.get_attribute("name") or await inp.get_attribute("id")
                if not name:
                    continue

                # Check physical size and position
                box = await inp.bounding_box()
                is_visible = await inp.is_visible()

                # Logic: If it's code-wise 'active' but human-wise 'invisible' or off-screen, it's a TRAP
                if (
                    not is_visible
                    or not box
                    or box['width'] < 2
                    or box['height'] < 2
                    or box['x'] < 0
                ):
                    traps.append(name)
            except:
                continue
        return traps

    async def intercept_request(self, request):
        """Sniffer: Listens for POST requests containing our manual probes."""
        if request.method == "POST":
            try:
                body = unquote(request.post_data or "")
                if any(p in body for p in self.probes.values()):
                    print(f"\n[!] FORTRESS BREACHED: Captured signature at {request.url}")
                    self.captured_request = {
                        "url": request.url,
                        "headers": request.headers,
                        "body": body,
                    }
            except:
                pass

    async def run(self):
        print(f"\n" + "=" * 60 + "\n      AUTONOMOUS SCOUT v8.0: STABLE RECON\n" + "=" * 60)
        
        async with async_playwright() as p:
            # Launch headful browser so the user can interact
            browser = await p.chromium.launch(headless=False)
            page = await browser.new_page()
            
            # Attach the network listener
            page.on("request", self.intercept_request)
            
            print(f"[*] Navigating to: {self.entry_url}")
            await page.goto(self.entry_url)

            # Perform the honeypot scan
            traps = await self.check_traps(page)
            if traps:
                print(f"[!] Defenses detected: Found {len(traps)} Honeypot(s): {traps}")

            print(f"[*] ACTION: Perform manual login with probes now:")
            print(f"    - User: {self.probes['u']} | Pass: {self.probes['p']}")
            print("-" * 60)

            # Wait for manual probe (2-minute window)
            for _ in range(120):
                if self.captured_request:
                    break
                await asyncio.sleep(1)
            
            await browser.close()

        if self.captured_request:
            # Map the fields and save the blueprint for the Boss
            fields = {
                "username_field": "username", # Probes allow us to override this in the Boss
                "password_field": "password",
                "traps": traps,
            }
            blueprint = {
                "entry_url": self.entry_url,
                "target_url": self.captured_request['url'],
                "fields": fields,
                "headers": {"Content-Type": "application/json"},
            }
            
            os.makedirs(os.path.dirname(CONFIG_PATH), exist_ok=True)
            with open(CONFIG_PATH, "w") as f:
                json.dump(blueprint, f, indent=4)
            print(f"[+] Blueprint Locked and Saved to {CONFIG_PATH}")
        else:
            print("[-] FAILED: No auth request captured.")

if __name__ == "__main__":
    url = input("Enter Login Page URL to Analyze: ").strip()
    if not url.startswith("http"):
        url = "https://" + url
    
    analyzer = GlobalSmartAnalyzer(url)
    asyncio.run(analyzer.run())