import asyncio
import aiohttp
import re
import random
import time
import ssl

class AutonomousProxyMgr:
    def __init__(self):
        self.sources = [
            "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt",
            "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt",
            "https://raw.githubusercontent.com/ShiftyTR/Proxy-List/master/http.txt",
            "https://raw.githubusercontent.com/AnisYousfi/proxy-list/main/http.txt"
        ]
        self.verified_pool = []

    async def harvest_raw_ips(self):
        print("[*] ProxyMgr: Accessing secure identity repositories...")
        raw_ips = set()
        
        headers = {'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36'}
        ssl_context = ssl.create_default_context()
        ssl_context.check_hostname = False
        ssl_context.verify_mode = ssl.CERT_NONE

        async with aiohttp.ClientSession(headers=headers) as session:
            for url in self.sources:
                try:
                    async with session.get(url, timeout=15, ssl=ssl_context) as resp:
                        if resp.status == 200:
                            text = await resp.text()
                            found = re.findall(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d{2,5}', text)
                            if found:
                                raw_ips.update(found)
                except:
                    continue
        return list(raw_ips)

    async def validate_node(self, session, ip, ssl_ctx):
        """Industrial Health Check with increased patience."""
        proxy_url = f"http://{ip}"
        try:
            # We use 10s timeout because free proxies are notoriously slow
            # We test against Google as it's the ultimate 'Is the internet working?' test
            async with session.get("http://www.google.com", proxy=proxy_url, timeout=10, ssl=ssl_ctx) as resp:
                if resp.status == 200:
                    return {"url": proxy_url, "latency": 1}
        except:
            return None

    async def rebuild_pool(self):
        raw_list = await self.harvest_raw_ips()
        
        if not raw_list:
            print("[!] ProxyMgr: 0 raw nodes scavenged.")
            return []

        print(f"[+] ProxyMgr: Scavenged {len(raw_list)} raw candidates.")

        # PRO STRATEGY: Increase sample size to 200 to find the working 1%
        sample_size = min(len(raw_list), 200)
        sample = random.sample(raw_list, sample_size)
        print(f"[*] ProxyMgr: Stress-testing {sample_size} nodes (10s timeout)...")
        
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.check_hostname = False
        ssl_ctx.verify_mode = ssl.CERT_NONE

        # We limit concurrency slightly so your Mac doesn't choke on 200 simultaneous connections
        connector = aiohttp.TCPConnector(limit=50)
        async with aiohttp.ClientSession(connector=connector) as session:
            tasks = [self.validate_node(session, ip, ssl_ctx) for ip in sample]
            results = await asyncio.gather(*tasks)
            
        self.verified_pool = [r for r in results if r is not None]
        
        if not self.verified_pool:
            print("[!] ProxyMgr: Still 0 nodes passed. The internet is noisy today. Fallback: Local IP.")
            return []

        print(f"[!] ProxyMgr: {len(self.verified_pool)} identities verified and ready.")
        return [p['url'] for p in self.verified_pool]