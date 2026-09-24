import requests
import re
import os

class ProxyRefresher:
    """
    Industrial Proxy Scraper.
    Automatically fetches fresh public proxies to keep the engine running.
    """
    def __init__(self, output_path="config/proxies.txt"):
        self.output_path = output_path
        self.sources = [
            "https://api.proxyscrape.com/v2/?request=displayproxies&protocol=http&timeout=10000&country=all&ssl=all&anonymity=all",
            "https://www.proxy-list.download/api/v1/get?type=http",
            "https://raw.githubusercontent.com/TheSpeedX/SOCKS-List/master/http.txt"
        ]

    def refresh(self):
        print("[*] Refreshing proxy pool from industrial sources...")
        found_proxies = []

        for url in self.sources:
            try:
                response = requests.get(url, timeout=10)
                if response.status_code == 200:
                    # Use Regex to find IP:Port patterns
                    proxies = re.findall(r'\d+\.\d+\.\d+\.\d+:\d+', response.text)
                    found_proxies.extend(proxies)
            except Exception as e:
                print(f"[-] Source failed: {url}")

        # Remove duplicates
        unique_proxies = list(set(found_proxies))
        
        # Save to config/proxies.txt
        os.makedirs(os.path.dirname(self.output_path), exist_ok=True)
        with open(self.output_path, "w") as f:
            for proxy in unique_proxies:
                f.write(f"http://{proxy}\n")

        print(f"[+] Successfully loaded {len(unique_proxies)} fresh proxies into {self.output_path}")

if __name__ == "__main__":
    refresher = ProxyRefresher()
    refresher.refresh()