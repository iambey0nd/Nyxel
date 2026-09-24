"""
MediaDownloader (v1.0)
Async binary downloader for images, documents, and video embeds.
Handles: lazy-load attributes, srcset, CSS background-image, iframes.
"""

import asyncio
import re
import os
import mimetypes
from pathlib import Path
from urllib.parse import urljoin, urlparse
from bs4 import BeautifulSoup
from curl_cffi.requests import AsyncSession

# Max concurrent downloads at once
DOWNLOAD_CONCURRENCY = 8

# File size limit per file (50 MB)
MAX_FILE_BYTES = 50 * 1024 * 1024

MEDIA_EXTENSIONS = {
    'images': {'.jpg', '.jpeg', '.png', '.gif', '.webp', '.svg', '.ico', '.bmp', '.tiff', '.avif'},
    'videos': {'.mp4', '.webm', '.ogg', '.mov', '.avi', '.mkv', '.m4v'},
    'audio':  {'.mp3', '.wav', '.flac', '.aac', '.ogg', '.m4a'},
    'docs':   {'.pdf', '.docx', '.xlsx', '.pptx', '.csv', '.zip', '.tar', '.gz', '.txt'},
}

# Reverse map: extension → category
EXT_CATEGORY = {ext: cat for cat, exts in MEDIA_EXTENSIONS.items() for ext in exts}


class MediaDownloader:
    """
    Discovers and downloads all media from a page.
    Returns a manifest of what was found and saved.
    """

    def __init__(self, output_dir: Path, base_url: str):
        self.output_dir = output_dir
        self.base_url = base_url
        self.semaphore = asyncio.Semaphore(DOWNLOAD_CONCURRENCY)
        self.manifest = []
        self._seen_urls = set()

    # ------------------------------------------------------------------ #
    #  DISCOVERY
    # ------------------------------------------------------------------ #

    def discover_media_urls(self, html: str) -> list:
        """
        Finds ALL media URLs in HTML using multiple strategies:
        1. Standard src / href attributes
        2. Lazy-load attributes (data-src, data-lazy, data-original, srcset)
        3. CSS background-image in style attributes
        4. Inline <style> blocks
        5. Video/audio sources
        6. iframe embeds (YouTube, Vimeo)
        """
        soup = BeautifulSoup(html, 'lxml')
        urls = []

        # 1. Standard img src
        for tag in soup.find_all('img'):
            for attr in ('src', 'data-src', 'data-lazy', 'data-original',
                         'data-lazy-src', 'data-delayed-url', 'data-echo'):
                val = tag.get(attr)
                if val:
                    urls.append(self._resolve(val))

            # srcset: "url1 1x, url2 2x" — take the highest resolution
            srcset = tag.get('srcset') or tag.get('data-srcset')
            if srcset:
                for part in srcset.split(','):
                    src = part.strip().split()[0]
                    if src:
                        urls.append(self._resolve(src))

        # 2. picture > source srcset
        for tag in soup.find_all('source'):
            srcset = tag.get('srcset') or tag.get('data-srcset')
            if srcset:
                for part in srcset.split(','):
                    src = part.strip().split()[0]
                    if src:
                        urls.append(self._resolve(src))

        # 3. video / audio src and poster
        for tag in soup.find_all(['video', 'audio']):
            for attr in ('src', 'poster', 'data-src'):
                val = tag.get(attr)
                if val:
                    urls.append(self._resolve(val))
            for source in tag.find_all('source'):
                val = source.get('src')
                if val:
                    urls.append(self._resolve(val))

        # 4. Anchor links to downloadable files
        for tag in soup.find_all('a', href=True):
            href = tag['href']
            ext = Path(urlparse(href).path).suffix.lower()
            if ext in EXT_CATEGORY:
                urls.append(self._resolve(href))

        # 5. CSS background-image in style attributes
        for tag in soup.find_all(style=True):
            bg_urls = re.findall(r'url\(["\']?(.*?)["\']?\)', tag['style'])
            for u in bg_urls:
                urls.append(self._resolve(u))

        # 6. Inline <style> blocks
        for style_tag in soup.find_all('style'):
            if style_tag.string:
                bg_urls = re.findall(r'url\(["\']?(.*?)["\']?\)', style_tag.string)
                for u in bg_urls:
                    if not u.startswith('data:'):
                        urls.append(self._resolve(u))

        # 7. iframe embeds — YouTube, Vimeo, etc.
        embeds = []
        for iframe in soup.find_all('iframe', src=True):
            src = iframe['src']
            if 'youtube.com/embed' in src or 'youtu.be' in src:
                vid_id = re.search(r'embed/([a-zA-Z0-9_-]+)', src)
                if vid_id:
                    embeds.append({
                        'type': 'youtube',
                        'id': vid_id.group(1),
                        'url': f"https://www.youtube.com/watch?v={vid_id.group(1)}",
                        'thumbnail': f"https://img.youtube.com/vi/{vid_id.group(1)}/maxresdefault.jpg",
                    })
            elif 'vimeo.com' in src:
                vid_id = re.search(r'vimeo\.com/(?:video/)?(\d+)', src)
                if vid_id:
                    embeds.append({
                        'type': 'vimeo',
                        'id': vid_id.group(1),
                        'url': f"https://vimeo.com/{vid_id.group(1)}",
                    })

        # Deduplicate
        seen = set()
        clean = []
        for u in urls:
            if u and u not in seen and not u.startswith('data:'):
                seen.add(u)
                clean.append(u)

        return clean, embeds

    def _resolve(self, url: str) -> str:
        if not url:
            return ''
        return urljoin(self.base_url, url.strip())

    # ------------------------------------------------------------------ #
    #  DOWNLOADING
    # ------------------------------------------------------------------ #

    async def download_all(self, html: str) -> dict:
        """Discovers and downloads all media. Returns manifest."""
        urls, embeds = self.discover_media_urls(html)

        # Create category subdirectories
        for cat in MEDIA_EXTENSIONS:
            (self.output_dir / cat).mkdir(parents=True, exist_ok=True)

        print(f"[Media] {len(urls)} media URLs discovered. Downloading...")

        tasks = [self._download_one(url) for url in urls]
        await asyncio.gather(*tasks, return_exceptions=True)

        return {
            'downloaded': self.manifest,
            'total': len(self.manifest),
            'embeds': embeds,
            'categories': self._count_by_category(),
        }

    async def _download_one(self, url: str):
        """Downloads a single file with concurrency control."""
        async with self.semaphore:
            try:
                ext = Path(urlparse(url).path).suffix.lower()
                category = EXT_CATEGORY.get(ext, 'images')  # Default to images

                async with AsyncSession(impersonate="chrome120") as session:
                    response = await session.get(url, timeout=20)
                    if response.status_code != 200:
                        return

                    # Re-categorize based on Content-Type if necessary (e.g. CSS files)
                    c_type = response.headers.get('Content-Type', '').lower()
                    if 'text/css' in c_type:
                        category = 'docs'
                        ext = ext or '.css'
                    elif 'font' in c_type or 'application/x-font' in c_type:
                        category = 'docs'
                    elif 'json' in c_type:
                        category = 'docs'
                        ext = ext or '.json'
                    elif 'javascript' in c_type:
                        category = 'docs'
                        ext = ext or '.js'

                    # Generate safe filename now that we have final extension and category
                    filename = self._safe_filename(url, ext)
                    dest = self.output_dir / category / filename

                    if dest.exists():
                        return  # Already downloaded

                    # Check size before writing
                    content = response.content
                    if len(content) > MAX_FILE_BYTES:
                        print(f"[Media] Skipped (too large): {url}")
                        return

                    with open(dest, 'wb') as f:
                        f.write(content)

                    self.manifest.append({
                        'url': url,
                        'saved_as': str(dest),
                        'category': category,
                        'size_bytes': len(content),
                        'extension': ext,
                    })

            except Exception as e:
                # Silently skip failed downloads (network errors, 404s, etc.)
                pass

    def _safe_filename(self, url: str, ext: str) -> str:
        """Converts a URL into a safe, unique filename."""
        path = urlparse(url).path
        name = Path(path).stem[:60]  # Limit length
        # Remove unsafe characters
        name = re.sub(r'[^\w\-_]', '_', name)
        if not name:
            name = 'media'
        # Hash suffix to avoid collisions
        suffix = str(abs(hash(url)) % 100000)
        return f"{name}_{suffix}{ext}"

    def _count_by_category(self) -> dict:
        counts = {}
        for item in self.manifest:
            cat = item['category']
            counts[cat] = counts.get(cat, 0) + 1
        return counts
