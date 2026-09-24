from __future__ import annotations
import asyncio
from curl_cffi.requests import AsyncSession
from urllib.parse import urljoin, urlparse

# Highest-value reconnaissance paths
HIGH_VALUE_PATHS = [
    "/.env",
    "/.git/config",
    "/.git/HEAD",
    "/.svn/entries",
    "/.bzr/branch/format",
    "/.aws/credentials",
    "/docker-compose.yml",
    "/swagger.json",
    "/api/docs",
    "/v1/swagger.json",
    "/wp-config.php.bak",
    "/debug/default/view",
    "/.well-known/security.txt",
    "/server-status",
    "/phpinfo.php",
    "/config.json",
    "/.aws/config"
]

class ActiveFuzzer:
    """
    Enterprise Upgrade: Active Discovery.
    Passively extracts targets are limited to what developers link to. Active fuzzing
    blindly targets common configuration and vulnerability vectors.
    """
    def __init__(self, proxy: str | None = None):
        self._proxy = {"http": proxy, "https": proxy} if proxy else None
        self._semaphore = asyncio.Semaphore(5)  # Max concurrent requests
    
    async def _test_path(self, session: AsyncSession, base_url: str, path: str, soft_404_body: str) -> dict | None:
        url = urljoin(base_url, path)
        async with self._semaphore:
            try:
                resp = await session.get(url, timeout=10, allow_redirects=False)
                # We only care about 200 OK
                if resp.status_code != 200:
                    return None
                
                # Check for Soft-404: If the server returns essentially the same
                # length/content as a completely random path, it ignores the path.
                # A valid hit should look distinctly different from a 404 page.
                if len(resp.content) == 0:
                    return None
                    
                ratio = len(resp.content) / (len(soft_404_body) or 1)
                # If size is within 10% of soft-404 page, it's heavily likely a false positive
                if 0.9 < ratio < 1.1:
                    return None
                    
                # Specific fingerprinting for known sensitive files to further reduce false positives
                text = resp.text.lower()
                is_valid = False
                
                if ".env" in path:
                    is_valid = ("=" in text and any(v in text for v in ["db_", "password", "key", "secret"]))
                elif ".git/" in path:
                    is_valid = ("repositoryformatversion" in text or "ref: refs/" in text)
                elif "swagger" in path or "docs" in path:
                    is_valid = ("swagger" in text or "openapi" in text)
                elif "security.txt" in path:
                    is_valid = ("contact:" in text)
                else:
                    is_valid = True # General sensitive file (fallback)
                
                if is_valid:
                    return {
                        "path": path,
                        "url": url,
                        "status": 200,
                        "size": len(resp.content)
                    }
                    
            except Exception:
                pass
        return None

    async def fuzz(self, base_url: str) -> list:
        """Run the active enumeration concurrently."""
        print(f"[ActiveFuzzer] Initiating background discovery on {base_url}...")
        
        parsed = urlparse(base_url)
        root_url = f"{parsed.scheme}://{parsed.netloc}"
        
        discovered = []
        
        async with AsyncSession(impersonate="chrome120", proxies=self._proxy) as session:
            # 1. Baseline the server's soft-404 behavior by requesting a random non-existent UUID path
            import uuid
            soft_404_body = ""
            try:
                r_resp = await session.get(urljoin(root_url, f"/{uuid.uuid4().hex}"), timeout=10, allow_redirects=False)
                soft_404_body = r_resp.content
            except Exception:
                pass
                
            # 2. Run all active requests concurrently
            tasks = [self._test_path(session, root_url, path, soft_404_body) for path in HIGH_VALUE_PATHS]
            results = await asyncio.gather(*tasks, return_exceptions=True)
            
            for res in results:
                if isinstance(res, dict) and res:
                    discovered.append(res)
                    print(f"  [!] Active Discovery Hit: {res['url']} (Size: {res['size']}B)")
                    
        return discovered
