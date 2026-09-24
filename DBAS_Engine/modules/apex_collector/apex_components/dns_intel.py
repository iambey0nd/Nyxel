"""
DNSIntel (v1.0)
Passive DNS intelligence gathering.
Extracts A, MX, TXT, CNAME, NS records and fingerprints
email providers, CDNs, and security posture from DNS data alone.
Requires: pip install dnspython
"""

import asyncio
import socket
from urllib.parse import urlparse

try:
    import dns.resolver
    import dns.exception
    DNS_AVAILABLE = True
except ImportError:
    DNS_AVAILABLE = False
    print("[DNSIntel] dnspython not installed. Run: pip install dnspython")


# Known provider fingerprints from MX records
MX_PROVIDERS = {
    'google':       ['google.com', 'googlemail.com', 'aspmx'],
    'microsoft365': ['mail.protection.outlook.com', 'office365'],
    'zoho':         ['zoho.com', 'zohomail'],
    'protonmail':   ['protonmail.ch', 'proton.me'],
    'mimecast':     ['mimecast.com'],
    'barracuda':    ['barracuda.com', 'cudamail'],
    'sendgrid':     ['sendgrid.net'],
    'mailgun':      ['mailgun.org'],
    'amazon_ses':   ['amazonses.com'],
    'yahoo':        ['yahoo.com', 'yahoodns'],
}

# Known CDN/hosting fingerprints from A/CNAME records
CDN_SIGNATURES = {
    'Cloudflare':     ['cloudflare', '104.16.', '104.17.', '104.18.'],
    'AWS CloudFront': ['cloudfront.net', 'amazonaws.com'],
    'Fastly':         ['fastly.net'],
    'Akamai':         ['akamaiedge.net', 'akamaihd.net'],
    'Google Cloud':   ['googleusercontent.com', 'google.com'],
    'Azure':          ['azurewebsites.net', 'azure.com', 'trafficmanager'],
    'Netlify':        ['netlify.app', 'netlify.com'],
    'Vercel':         ['vercel.app', 'now.sh'],
    'GitHub Pages':   ['github.io', 'githubusercontent.com'],
    'Heroku':         ['herokuapp.com'],
    'DigitalOcean':   ['digitalocean.com', 'digitaloceanspaces'],
    'Wikimedia CDN':  ['wikimedia.org', 'wmcloud.org', 'wmflabs.org'],
}

# WAF / protective layer fingerprints from HTTP response headers
# These are checked against the response headers dict, not DNS.
WAF_HEADER_SIGNATURES = {
    'Cloudflare WAF':     {'cf-ray': None, 'server': 'cloudflare'},
    'AWS WAF':            {'x-amzn-requestid': None},
    'Akamai WAF':         {'x-check-cacheable': None, 'server': 'AkamaiGHost'},
    'Imperva / Incapsula': {'x-iinfo': None, 'x-cdn': 'Incapsula'},
    'Barracuda WAF':      {'server': 'Barracuda'},
    'F5 BIG-IP ASM':      {'x-waf-status': None},
    'Sucuri WAF':         {'x-sucuri-id': None, 'server': 'Sucuri/Cloudproxy'},
    'Varnish Cache':      {'x-cache': 'cp', 'x-varnish': None},  # Wikipedia uses this
    'Nginx':              {'server': 'nginx'},
    'Apache':             {'server': 'apache'},
}


class DNSIntel:
    """Gathers passive DNS intelligence for a target domain."""

    def __init__(self):
        self.resolver = dns.resolver.Resolver() if DNS_AVAILABLE else None
        if self.resolver:
            self.resolver.timeout = 5
            self.resolver.lifetime = 10

    def extract_domain(self, url: str) -> str:
        netloc = urlparse(url).netloc.split(':')[0]
        parts = netloc.split('.')
        if len(parts) > 2:
            # Handle common compound TLDs (.co.uk, .net.in, .com.au, etc.)
            compound_tlds = {'co', 'com', 'net', 'org', 'ac', 'edu', 'gov', 'mil', 'sch'}
            if parts[-2] in compound_tlds:
                if len(parts) > 3:
                    return '.'.join(parts[-3:])
                return '.'.join(parts)
            return '.'.join(parts[-2:])
        return '.'.join(parts)

    async def gather(self, url: str) -> dict:
        """Run all DNS lookups and return consolidated intel."""
        if not DNS_AVAILABLE:
            return {'error': 'dnspython not installed'}

        domain = self.extract_domain(url)
        print(f"[DNSIntel] Gathering DNS intelligence for: {domain}")

        # Run all lookups concurrently — DMARC included.
        # P1 fix: _extract_dmarc() was calling _sync_lookup() directly, blocking
        # the event loop. Now part of the async gather() like everything else.
        a, mx, txt, ns, cname, dmarc_txt = await asyncio.gather(
            self._lookup(domain, 'A'),
            self._lookup(domain, 'MX'),
            self._lookup(domain, 'TXT'),
            self._lookup(domain, 'NS'),
            self._lookup(domain, 'CNAME'),
            self._lookup(f'_dmarc.{domain}', 'TXT'),
            return_exceptions=True
        )

        intel = {
            'domain': domain,
            'records': {
                'A':     a     if isinstance(a, list)     else [],
                'MX':    mx    if isinstance(mx, list)    else [],
                'TXT':   txt   if isinstance(txt, list)   else [],
                'NS':    ns    if isinstance(ns, list)    else [],
                'CNAME': cname if isinstance(cname, list) else [],
            }
        }

        # Fingerprint from records
        intel['email_provider'] = self._fingerprint_email_provider(intel['records']['MX'])
        intel['cdn_hosting']    = self._fingerprint_cdn(intel['records']['A'] + intel['records']['CNAME'])
        intel['spf_record']     = self._extract_spf(intel['records']['TXT'])
        # P1 fix: DMARC is now resolved asynchronously in the gather() above
        intel['dmarc']          = next(
            (r for r in (dmarc_txt if isinstance(dmarc_txt, list) else [])
             if 'v=DMARC1' in r),
            None
        )
        intel['security_flags'] = self._analyze_security(intel['records']['TXT'])
        intel['ip_addresses']   = intel['records']['A']

        # Attempt reverse DNS on first IP
        if intel['ip_addresses']:
            intel['reverse_dns'] = self._reverse_lookup(intel['ip_addresses'][0])
        else:
            intel['reverse_dns'] = None

        # Fix 5: passive subdomain discovery via Certificate Transparency (crt.sh)
        intel['subdomains'] = await self._passive_subdomain_enum(domain)
        if intel['subdomains']:
            print(f"[DNSIntel] Subdomains (crt.sh): {len(intel['subdomains'])} discovered")

        self._print_summary(intel)
        return intel

    # ------------------------------------------------------------------ #
    #  LOOKUPS
    # ------------------------------------------------------------------ #

    async def _lookup(self, domain: str, record_type: str) -> list:
        """Async wrapper around dnspython (which is sync)."""
        loop = asyncio.get_event_loop()
        return await loop.run_in_executor(None, self._sync_lookup, domain, record_type)

    def _sync_lookup(self, domain: str, record_type: str) -> list:
        try:
            answers = self.resolver.resolve(domain, record_type)
            if record_type == 'MX':
                return [str(r.exchange).rstrip('.') for r in answers]
            elif record_type == 'TXT':
                return [b''.join(r.strings).decode('utf-8', errors='ignore') for r in answers]
            elif record_type == 'NS':
                return [str(r.target).rstrip('.') for r in answers]
            elif record_type == 'CNAME':
                return [str(r.target).rstrip('.') for r in answers]
            else:  # A records
                return [str(r) for r in answers]
        except (dns.exception.DNSException, Exception):
            return []

    def _reverse_lookup(self, ip: str) -> str:
        try:
            return socket.gethostbyaddr(ip)[0]
        except Exception:
            return None

    # ------------------------------------------------------------------ #
    #  FIX 5: PASSIVE SUBDOMAIN ENUMERATION
    # ------------------------------------------------------------------ #

    async def _passive_subdomain_enum(self, domain: str) -> list:
        """
        Queries the crt.sh Certificate Transparency search API to find every
        subdomain that has ever had a TLS certificate issued for this domain.

        This is entirely passive (read-only, public data) and typically reveals
        subdomains that robots.txt and DNS records alone would never expose.
        e.g. dev.example.com, staging.example.com, api.example.com
        """
        try:
            import json as _json
            from curl_cffi.requests import AsyncSession as _Sess
            url = f"https://crt.sh/?q=%25.{domain}&output=json"
            async with _Sess(impersonate="chrome120") as session:
                resp = await session.get(url, timeout=15)
                if resp.status_code != 200:
                    return []
                entries = _json.loads(resp.text)
                subs = set()
                for entry in entries:
                    # name_value can be "*.example.com" or "sub.example.com"
                    name = entry.get("name_value", "").strip()
                    for line in name.splitlines():
                        line = line.strip().lstrip("*.").lower()
                        # Exclude wildcards and the root domain itself
                        if line and "." in line and line != domain:
                            subs.add(line)
                return sorted(subs)
        except Exception as e:
            print(f"[DNSIntel] crt.sh subdomain enum failed: {e}")
            return []
    # ------------------------------------------------------------------ #

    def _fingerprint_email_provider(self, mx_records: list) -> str:
        mx_str = ' '.join(mx_records).lower()
        for provider, sigs in MX_PROVIDERS.items():
            if any(sig in mx_str for sig in sigs):
                return provider
        return 'unknown' if mx_records else 'no_mx_records'

    def _fingerprint_cdn(self, records: list) -> str:
        rec_str = ' '.join(records).lower()
        detected = []
        for cdn, sigs in CDN_SIGNATURES.items():
            if any(sig.lower() in rec_str for sig in sigs):
                detected.append(cdn)
        return detected or ['unknown']

    def _extract_spf(self, txt_records: list) -> str:
        for record in txt_records:
            if record.startswith('v=spf1'):
                return record
        return None

    def _extract_dmarc(self, domain: str) -> str:
        """Checks _dmarc subdomain for DMARC policy."""
        records = self._sync_lookup(f'_dmarc.{domain}', 'TXT')
        for r in records:
            if 'v=DMARC1' in r:
                return r
        return None

    def _analyze_security(self, txt_records: list) -> dict:
        """Extracts security-relevant flags from TXT records."""
        flags = {
            'has_spf': any('v=spf1' in r for r in txt_records),
            'has_dkim': any('v=DKIM1' in r for r in txt_records),
            'google_site_verification': any('google-site-verification' in r for r in txt_records),
            'ms_site_verification': any('MS=' in r for r in txt_records),
        }
        return flags

    def _print_summary(self, intel: dict):
        print(f"[DNSIntel] IPs: {intel['ip_addresses']}")
        print(f"[DNSIntel] Email Provider: {intel['email_provider']}")
        print(f"[DNSIntel] CDN/Hosting: {intel['cdn_hosting']}")
        if intel['spf_record']:
            print(f"[DNSIntel] SPF: {intel['spf_record'][:80]}...")
