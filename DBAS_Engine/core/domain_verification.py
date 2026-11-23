"""
Domain ownership verification for Nyxel.

Three methods, matching the standard pattern used by Google Search
Console, Let's Encrypt (DNS-01/HTTP-01), and Bing Webmaster Tools: prove
control of a domain via DNS, a well-known file, or a <meta> tag. A domain
only needs to be verified once (see core/auth/models.py's Domain and
core/auth/domains_router.py) -- server.py's /api/scan/start then refuses
to run a DAST scan against any public-hostname target that isn't a
verified row here.

This deliberately does NOT attempt to verify IP addresses, localhost, or
private/internal hostnames (see is_public_hostname below) -- there is no
DNS zone or web presence to prove ownership of for those, and Nyxel's
existing self-declared/signed-file authorization (core/authorization.py)
already covers "infra you personally own or have standing permission
for," which is the actual real-world case those targets represent.
"""
import ipaddress
import secrets
from urllib.parse import urlparse

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

try:
    import dns.resolver
    _DNS_AVAILABLE = True
except ImportError:
    _DNS_AVAILABLE = False

_REQUEST_TIMEOUT = 10
TOKEN_PREFIX = "dbas-domain-verify"


def generate_token() -> str:
    return secrets.token_hex(16)


def _token_value(token: str) -> str:
    return f"{TOKEN_PREFIX}={token}"


def normalize_hostname(raw: str) -> str:
    """
    Accepts a bare hostname or a full URL and returns just the lowercased
    hostname, stripped of port/path/scheme -- Domain rows are keyed on
    this, and every check below needs it, not the full target URL a scan
    is actually launched against.
    """
    raw = raw.strip()
    if "://" not in raw:
        raw = f"//{raw}"
    parsed = urlparse(raw)
    host = (parsed.hostname or "").lower()
    return host


def is_public_hostname(host: str) -> bool:
    """
    True for a real internet-facing domain that DNS/file/meta-tag
    verification actually makes sense for. False for anything with no
    external DNS zone or web presence to prove ownership of -- a bare IP,
    localhost, or a private/loopback/link-local address -- which fall
    back to Nyxel's existing self-declared/signed-file authorization
    instead of domain verification.
    """
    if not host:
        return False
    if host == "localhost" or host.endswith(".localhost") or host.endswith(".local"):
        return False
    # canonical_ip also decodes decimal/hex/octal IPv4 spellings ("134744072"
    # is 8.8.8.8) -- ipaddress.ip_address() alone rejects those, which let a
    # public IP fall through to the "bare hostname, no dot" branch below and
    # skip domain verification entirely.
    from core.target_policy import canonical_ip
    ip = canonical_ip(host)
    if ip is not None:
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_unspecified)
    if "." not in host:
        return False  # bare hostnames (e.g. a LAN machine name) have no public DNS zone
    return True


def check_dns(host: str, token: str) -> tuple[bool, str]:
    """Looks for a TXT record on `host` equal to 'dbas-domain-verify=<token>' --
    the same pattern Google Search Console uses for its TXT-record method."""
    if not _DNS_AVAILABLE:
        return False, "DNS verification is unavailable on this server (dnspython not installed)."
    expected = _token_value(token)
    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 5
        resolver.lifetime = _REQUEST_TIMEOUT
        answers = resolver.resolve(host, "TXT")
        for rdata in answers:
            # dnspython TXT records come back as one or more quoted byte
            # strings per record; join them before comparing, since a
            # long value can be split across strings per RFC 1035.
            value = b"".join(rdata.strings).decode("utf-8", errors="ignore")
            if value.strip() == expected:
                return True, f"Found matching TXT record on {host}."
        return False, f"No TXT record on {host} matches '{expected}' yet. DNS changes can take a while to propagate."
    except dns.resolver.NXDOMAIN:
        return False, f"'{host}' does not resolve — check the hostname is correct."
    except dns.resolver.NoAnswer:
        return False, f"'{host}' has no TXT records yet. Add one with value '{expected}'."
    except Exception as e:
        return False, f"DNS lookup failed: {e}"


def check_wellknown_file(host: str, token: str) -> tuple[bool, str]:
    """Looks for https://{host}/.well-known/dbas-verification.txt containing
    the token -- the same pattern as Let's Encrypt's HTTP-01 challenge."""
    expected = _token_value(token)
    path = "/.well-known/dbas-verification.txt"
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}{path}"
        try:
            resp = requests.get(url, timeout=_REQUEST_TIMEOUT, verify=False)
            if resp.status_code == 200 and expected in resp.text:
                return True, f"Found the verification file at {url}."
        except requests.RequestException:
            continue
    return False, f"Couldn't find '{expected}' at https://{host}{path} (tried http as a fallback too)."


def check_meta_tag(host: str, token: str) -> tuple[bool, str]:
    """Looks for <meta name="dbas-verification" content="{token}"> in the
    homepage's <head> -- the same pattern Google's HTML-tag method uses."""
    expected_content = token
    for scheme in ("https", "http"):
        url = f"{scheme}://{host}/"
        try:
            resp = requests.get(url, timeout=_REQUEST_TIMEOUT, verify=False)
            if resp.status_code != 200:
                continue
            try:
                from bs4 import BeautifulSoup
                soup = BeautifulSoup(resp.text, "lxml")
            except Exception:
                soup = BeautifulSoup(resp.text, "html.parser")
            tag = soup.find("meta", attrs={"name": "dbas-verification"})
            if tag and (tag.get("content") or "").strip() == expected_content:
                return True, f"Found the matching meta tag at {url}."
        except requests.RequestException:
            continue
    return (
        False,
        f'Couldn\'t find <meta name="dbas-verification" content="{expected_content}"> '
        f"in {host}'s homepage <head> (tried https and http).",
    )


CHECKS = {
    "dns": check_dns,
    "file": check_wellknown_file,
    "meta": check_meta_tag,
}


def run_check(method: str, host: str, token: str) -> tuple[bool, str]:
    check = CHECKS.get(method)
    if not check:
        return False, f"Unknown verification method '{method}'. Use one of: {', '.join(CHECKS)}."
    return check(host, token)
