"""
Headers added to every request a scan sends to its own target.

The main use is the "scanner header": a secret header (X-Nyxel-Scan by
default) that the customer tells their CDN/WAF to trust, so bot protection
(Vercel, Cloudflare, ...) lets the authorized scan through instead of
answering everything with 403. Without it, a scan behind bot protection
tests nothing.

Applied without touching each module: requests.Session is patched once so
that, while a scan's headers are active (a contextvar set by the scan
runner and carried into its worker threads), any request whose host is the
target's host or one of its subdomains gets them. Requests to anything else
(third-party assets, an SSRF callback, a redirect off-site) never carry the
secret. The crawler's browser uses route_headers() for the same rule.
"""
import contextvars
from typing import Dict, Optional
from urllib.parse import urlparse

import requests

_active: contextvars.ContextVar = contextvars.ContextVar("nyxel_scan_headers", default=None)
_installed = False


def _host(url: str) -> str:
    try:
        return (urlparse(url).hostname or "").lower()
    except ValueError:
        return ""


def activate(target_url: str, headers: Dict[str, str]):
    """Turns the headers on for the current context; returns a token for
    deactivate(). No-op (returns None) when there's nothing to add."""
    headers = {k: v for k, v in (headers or {}).items() if k and v}
    host = _host(target_url) if "://" in target_url else (target_url or "").lower()
    if not headers or not host:
        return None
    install()
    return _active.set((host, headers))


def deactivate(token) -> None:
    if token is not None:
        _active.reset(token)


def headers_for(url: str) -> Dict[str, str]:
    """The extra headers for a request to `url`, or {}."""
    rule = _active.get()
    if not rule:
        return {}
    target, headers = rule
    host = _host(url)
    if host and (host == target or host.endswith("." + target)):
        return dict(headers)
    return {}


def current() -> Optional[tuple]:
    """(target_host, headers) while active, for code that runs outside this
    context later (the crawler's browser callbacks)."""
    return _active.get()


def route_headers(rule: Optional[tuple], url: str) -> Dict[str, str]:
    if not rule:
        return {}
    target, headers = rule
    host = _host(url)
    return dict(headers) if host and (host == target or host.endswith("." + target)) else {}


def install() -> None:
    """Patches requests.Session once (idempotent)."""
    global _installed
    if _installed:
        return
    _installed = True

    original_request = requests.Session.request
    original_rebuild_auth = requests.Session.rebuild_auth

    def request(self, method, url, *args, **kwargs):
        extra = headers_for(url)
        if extra:
            merged = dict(kwargs.get("headers") or {})
            for key, value in extra.items():
                merged.setdefault(key, value)
            kwargs["headers"] = merged
        return original_request(self, method, url, *args, **kwargs)

    def rebuild_auth(self, prepared_request, response):
        # requests carries custom headers across redirects; drop ours when
        # the redirect leaves the target, so the secret never goes elsewhere.
        original_rebuild_auth(self, prepared_request, response)
        rule = _active.get()
        if rule and not headers_for(prepared_request.url):
            for key in rule[1]:
                prepared_request.headers.pop(key, None)

    requests.Session.request = request
    requests.Session.rebuild_auth = rebuild_auth
