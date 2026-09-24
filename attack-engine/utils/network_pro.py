import random
from curl_cffi.requests import AsyncSession

class NetworkFactory:
    """
    Industrial Networking Utility.
    Handles 'Invisible' browser impersonation and TLS Fingerprinting.
    """
    
    # These are the specific browser versions curl_cffi can mimic perfectly
    BROWSER_TARGETS = ['chrome110', 'chrome116', 'chrome120', 'safari15_5']

    @staticmethod
    def get_headers(target_url):
        """Generates realistic browser headers to match the impersonation."""
        return {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
            'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
            'Accept-Language': 'en-US,en;q=0.9',
            'Referer': target_url,
            'Origin': target_url,
            'Connection': 'keep-alive',
            'Upgrade-Insecure-Requests': '1',
        }

    @classmethod
    def get_session(cls):
        """
        Creates an AsyncSession with a random browser fingerprint.
        This is what makes the Agent 'Invisible' to WAFs like Cloudflare.
        """
        target = random.choice(cls.BROWSER_TARGETS)
        # We initialize the session with a browser signature
        return AsyncSession(impersonate=target)