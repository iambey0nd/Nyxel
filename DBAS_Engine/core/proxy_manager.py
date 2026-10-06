"""
Proxy Rotation Manager for Nyxel.

Supports round-robin and random proxy selection from a list of
HTTP and SOCKS5 proxies. Modules can request the next proxy via
get_next() without needing to manage rotation state themselves.
"""

import random
import threading

DEFAULT_VALIDATION_URL = "https://httpbin.org/ip"
DEFAULT_VALIDATION_TIMEOUT = 8


class ProxyManager:
    """
    Thread-safe proxy rotation manager.
    
    Usage:
        pm = ProxyManager(["socks5://127.0.0.1:9050", "http://proxy:8080"])
        proxy_dict = pm.get_next()
        # Returns {"http": "socks5://127.0.0.1:9050", "https": "socks5://127.0.0.1:9050"}
    """

    def __init__(self, proxy_list=None, strategy="round_robin"):
        """
        Args:
            proxy_list: List of proxy URLs (e.g., ["socks5://127.0.0.1:9050"])
            strategy: Rotation strategy — "round_robin" or "random"
        """
        self.proxies = proxy_list or []
        self.strategy = strategy
        self._index = 0
        self._lock = threading.Lock()

    @classmethod
    def from_file(cls, filepath, strategy="round_robin"):
        """
        Load proxies from a text file (one proxy per line).
        Lines starting with # are ignored.
        """
        proxies = []
        try:
            with open(filepath, "r") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#"):
                        proxies.append(line)
        except FileNotFoundError:
            pass
        return cls(proxies, strategy)

    @property
    def has_proxies(self):
        """Check if any proxies are configured."""
        return len(self.proxies) > 0

    @property
    def count(self):
        """Number of available proxies."""
        return len(self.proxies)

    def get_next(self):
        """
        Get the next proxy in rotation.
        Returns a dict suitable for requests library: {"http": url, "https": url}
        Returns None if no proxies are configured.
        """
        if not self.proxies:
            return None

        with self._lock:
            if self.strategy == "random":
                proxy = random.choice(self.proxies)
            else:
                # round_robin
                proxy = self.proxies[self._index % len(self.proxies)]
                self._index += 1

        return {"http": proxy, "https": proxy}

    def get_next_url(self):
        """
        Get just the proxy URL string (for curl_cffi or similar).
        Returns None if no proxies are configured.
        """
        if not self.proxies:
            return None

        with self._lock:
            if self.strategy == "random":
                return random.choice(self.proxies)
            else:
                proxy = self.proxies[self._index % len(self.proxies)]
                self._index += 1
                return proxy

    def validate_proxies(self, test_url: str = DEFAULT_VALIDATION_URL,
                          timeout: float = DEFAULT_VALIDATION_TIMEOUT) -> dict:
        """
        Health-check every configured proxy with a lightweight HTTP request
        and drop the ones that don't respond. Never raises — a proxy that
        errors (timeout, connection refused, bad credentials, DNS failure)
        is just treated as dead so a scan degrades gracefully instead of
        crashing when a proxy list has gone stale.

        Returns {"alive": [...], "dead": [...]}. If the `requests` library
        isn't available, or nothing was configured, this is a no-op that
        leaves self.proxies untouched and reports everything as "alive"
        (unvalidated) so callers relying on has_proxies/count keep working.
        """
        if not self.proxies:
            return {"alive": [], "dead": []}

        try:
            import requests
        except ImportError:
            # No validation possible in this environment — fail open rather
            # than discarding a proxy list we can't actually test.
            return {"alive": list(self.proxies), "dead": []}

        alive, dead = [], []
        for proxy in list(self.proxies):
            try:
                resp = requests.get(
                    test_url,
                    proxies={"http": proxy, "https": proxy},
                    timeout=timeout,
                )
                if resp.status_code < 500:
                    alive.append(proxy)
                else:
                    dead.append(proxy)
            except Exception:
                dead.append(proxy)

        with self._lock:
            self.proxies = alive
            self._index = 0

        return {"alive": alive, "dead": dead}

    def __repr__(self):
        return f"ProxyManager(count={len(self.proxies)}, strategy='{self.strategy}')"
