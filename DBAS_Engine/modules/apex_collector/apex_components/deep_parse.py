from __future__ import annotations
import re
import json
from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, urlunparse, parse_qsl, urlencode

from apex_components.contact_intel import ContactIntel
from apex_components.form_intel import FormIntel


class DeepParse:
    """
    The 'Investigator' (v4.0).
    Orchestrates all extraction modules:
    - ContactIntel  → emails, phones, names, contact cards (confidence scored)
    - FormIntel     → forms, login fields, headless div-forms, shadow DOM hints
    - Tech stack fingerprinting
    - Links, media, metadata, structured data
    """

    def __init__(self):
        self._contact_intel = ContactIntel()
        self._form_intel    = FormIntel()

        self._tech_signatures = {
            "WordPress":          ["wp-content", "wp-includes", "xmlrpc.php"],
            "Shopify":            ["cdn.shopify.com", "myshopify.com"],
            "Wix":                ["wix.com", "wixstatic.com"],
            "React":              ["react.development.js", "react.production.min.js", "_reactFiber"],
            "Next.js":            ["__NEXT_DATA__", "_next/static"],
            "Vue.js":             ["vue.min.js", "__vue__"],
            "Angular":            ["ng-version", "angular.min.js"],
            "jQuery":             ["jquery.min.js", "jquery-"],
            "Bootstrap":          ["bootstrap.min.css", "bootstrap.bundle"],
            "Drupal":             ["Drupal.settings", "/sites/default/files"],
            "Joomla":             ["/components/com_", "Joomla!"],
            "Laravel":            ["laravel_session", "XSRF-TOKEN"],
            "Django":             ["csrfmiddlewaretoken", "django"],
            "ASP.NET":            ["__VIEWSTATE", "asp.net"],
            "Cloudflare":         ["cf-ray", "cloudflare"],
            "Google Analytics":   ["google-analytics.com/analytics.js", "gtag("],
            "Google Tag Manager": ["googletagmanager.com"],
        }

        self._extra_patterns = {
            "api_endpoints":     r'["\'](?:/(?:api|v\d+|graphql|auth|oauth|config|rest|gql|w/api\.php|api/rest_v1)/[^"\'<>\s]{0,120})["\']',
            "cloud_links":       r"https?://[\w.-]*\.(?:s3|amazonaws|digitaloceanspaces|google-cloud|azure|firebaseio|cloudfront)\.com/[\w\-/?=&]+",
            "social_media":      r"https?://(?:www\.)?(?:facebook|twitter|x|instagram|linkedin|github|youtube|tiktok)\.com/[a-zA-Z0-9_.\-/]+",
            "potential_secrets": r'(?:api[_-]?key|secret|token|password|passwd|auth)["\s]*[:=]["\s]*[A-Za-z0-9+/=_\-]{8,}',
            "jwt_tokens":        r'eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}',
        }

    # ------------------------------------------------------------------ #
    #  MAIN ENTRY POINT
    # ------------------------------------------------------------------ #

    def extract_all(self, html: str, base_url: str,
                    global_seen_form_sigs: set | None = None) -> dict:
        soup = BeautifulSoup(html, 'lxml')
        self._remove_honeypots(soup)

        js_content = ' '.join(
            tag.string or '' for tag in soup.find_all('script') if tag.string
        )
        full_blob = html + ' ' + js_content

        # ContactIntel: emails, phones, names, cards
        contact_data = self._contact_intel.extract_all(html, base_url)

        # FormIntel: pass the cross-page dedup set (None = per-page only)
        form_data = self._form_intel.extract_forms(
            html, base_url, global_seen_sigs=global_seen_form_sigs
        )

        # Extra inline patterns — pass raw html for Stage 2 attribute-level API scan
        extra = self._run_extra_patterns(full_blob, html=html)

        return {
            "metadata":     self._get_metadata(soup, base_url),
            "tech_stack":   self._detect_tech_stack(html),

            # ── Contact intelligence ─────────────────────────────────────
            "emails":        contact_data["emails"],
            "phones":        contact_data["phones"],
            "names":         contact_data["names"],
            "contact_cards": contact_data["contact_cards"],
            "high_confidence": {
                "emails": contact_data["high_confidence_emails"],
                "phones": contact_data["high_confidence_phones"],
            },

            # ── Form intelligence ────────────────────────────────────────
            "forms":           form_data["forms"],
            "login_forms":     form_data["login_forms"],
            "contact_forms":   form_data["contact_forms"],
            "multistep_flows": form_data["multistep_flows"],
            "form_security":   form_data["security_notes"],
            "has_captcha":     form_data["has_captcha"],

            # ── Extra patterns ───────────────────────────────────────────
            "api_endpoints":     extra["api_endpoints"],
            "cloud_links":       extra["cloud_links"],
            "social_media":      extra["social_media"],
            "potential_secrets": extra["potential_secrets"],
            "jwt_tokens":        extra["jwt_tokens"],

            # ── Standard ─────────────────────────────────────────────────
            "links":           self._get_links(soup, base_url),
            "media":           self._get_media(soup, base_url),
            "structured_data": self._get_structured_data(soup),
        }

    # ------------------------------------------------------------------ #
    #  HONEYPOT REMOVAL
    # ------------------------------------------------------------------ #

    def _remove_honeypots(self, soup):
        for sel in [
            {'style': re.compile(r'display\s*:\s*none',      re.I)},
            {'style': re.compile(r'visibility\s*:\s*hidden',  re.I)},
            {'style': re.compile(r'opacity\s*:\s*0',          re.I)},
            {'hidden': True},
        ]:
            for tag in soup.find_all(attrs=sel):
                tag.decompose()
        for tag in soup.find_all(attrs={'aria-hidden': 'true'}):
            tag.decompose()

    # ------------------------------------------------------------------ #
    #  METADATA
    # ------------------------------------------------------------------ #

    def _get_metadata(self, soup, base_url: str) -> dict:
        meta = {}
        meta['title'] = soup.title.string.strip() if soup.title else 'No Title'

        def get_meta(name=None, prop=None):
            tag = (soup.find('meta', attrs={'name': name}) if name
                   else soup.find('meta', attrs={'property': prop}))
            return tag.get('content', '').strip() if tag else ''

        meta['description'] = get_meta(name='description')
        meta['keywords']    = get_meta(name='keywords')
        meta['author']      = get_meta(name='author')
        meta['generator']   = get_meta(name='generator')
        meta['robots']      = get_meta(name='robots')
        meta['canonical']   = (soup.find('link', rel='canonical') or {}).get('href', '')
        meta['og'] = {
            'title':       get_meta(prop='og:title'),
            'description': get_meta(prop='og:description'),
            'site_name':   get_meta(prop='og:site_name'),
            'type':        get_meta(prop='og:type'),
            'image':       get_meta(prop='og:image'),
            'url':         get_meta(prop='og:url'),
        }
        meta['twitter'] = {
            'card':    get_meta(name='twitter:card'),
            'site':    get_meta(name='twitter:site'),
            'creator': get_meta(name='twitter:creator'),
        }
        return meta

    # ------------------------------------------------------------------ #
    #  TECH STACK
    # ------------------------------------------------------------------ #

    def _detect_tech_stack(self, html: str) -> list:
        html_lower = html.lower()

        # Strip all external href/src URLs before CMS detection.
        # 'wp-content' appears in Wikimedia Commons <img src> and external <a href> links,
        # causing false WordPress/Drupal/Joomla detections on any page that cites them.
        CMS_TECHS = {'WordPress', 'Shopify', 'Wix', 'Drupal', 'Joomla'}
        html_no_ext_links = re.sub(
            r'(?:href|src)=["\']https?://[^"\'>]+["\']',
            '', html, flags=re.IGNORECASE
        ).lower()

        # MediaWiki no longer short-circuits other detections (fixed earlier).
        stack = []
        if 'mediawiki' in html_lower or 'mw-web' in html_lower:
            stack.append('MediaWiki')
        stack += [
            tech for tech, sigs in self._tech_signatures.items()
            if tech != 'MediaWiki'
            and any(
                sig.lower() in (html_no_ext_links if tech in CMS_TECHS else html_lower)
                for sig in sigs
            )
        ]
        return list(dict.fromkeys(stack))  # deduplicate, preserve order

    # ------------------------------------------------------------------ #
    #  EXTRA PATTERNS
    # ------------------------------------------------------------------ #

    def _run_extra_patterns(self, blob: str, html: str = '') -> dict:
        """
        Runs patterns that ContactIntel doesn't cover.
        Emails/phones are intentionally excluded — ContactIntel handles
        those with confidence scoring and false-positive filtering.

        Two-stage API discovery:
        1. Regex over JS blob  — catches endpoints constructed in JS strings
        2. HTML attribute scan — catches endpoints in href/action/data-* attrs
           (critical for CMS APIs like MediaWiki /w/api.php)
        """
        result = {}
        for key, pattern in self._extra_patterns.items():
            matches = list(set(re.findall(pattern, blob, re.IGNORECASE)))
            if key == 'potential_secrets':
                matches = [
                    m for m in matches
                    if not any(fp in m.lower() for fp in
                               ['your_api_key', 'xxxx', 'undefined', 'null',
                                'placeholder', 'example', 'changeme'])
                ]
            result[key] = matches

        # Stage 2: mine HTML for API endpoints missed by the JS regex
        if html:
            soup = BeautifulSoup(html, 'lxml')
            api_set = set(result.get('api_endpoints', []))

            # Known CMS / framework API path prefixes to look for in any attribute
            API_PATH_PREFIXES = (
                '/w/api.php', '/api/rest_v1', '/api/v', '/wp-json/', '/graphql',
                '/rest/api', '/api.php', '/_api/', '/v1/', '/v2/', '/v3/',
            )

            for tag in soup.find_all(True):
                for attr in ('href', 'action', 'src', 'data-url',
                             'data-endpoint', 'data-api', 'data-href'):
                    val = tag.get(attr, '')
                    if not isinstance(val, str):
                        # Some attributes like 'class' return lists; href/action return string,
                        # but just to be safe if a framework misbehaves:
                        continue
                    if not val:
                        continue
                    
                    try:
                        from urllib.parse import urlparse
                        path = urlparse(val).path
                    except Exception:
                        path = val
                        
                    # Keep API paths matching our known prefixes
                    if path.startswith(API_PATH_PREFIXES):
                        # Strip query strings for dedup but keep the path
                        clean = path.rstrip('/')
                        api_set.add(clean)

            result['api_endpoints'] = sorted(api_set)

        return result

    # ------------------------------------------------------------------ #
    #  LINKS
    # ------------------------------------------------------------------ #

    # Pure-tracking query params carry no server-side behaviour — dropped so
    # they neither create injectable-looking noise nor fragment the crawl
    # budget across otherwise-identical URLs.
    _TRACKING_PARAMS = {
        'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content',
        'fbclid', 'gclid', 'gclsrc', 'dclid', 'msclkid', 'mc_cid', 'mc_eid',
        '_ga', 'igshid', 'yclid', '_hsenc', '_hsmi',
    }

    def _get_links(self, soup, base_url: str) -> dict:
        links = {'internal': [], 'external': [], 'high_value': []}
        domain = urlparse(base_url).netloc
        high_value_keywords = [
            'login', 'signin', 'admin', 'dashboard', 'portal',
            'contact', 'about', 'team', 'staff', 'api',
            'register', 'signup', 'account', 'wp-admin', 'wp-login',
        ]
        # Internal links are de-duped by (path, parameter-name-set), not by
        # full URL: the query string is KEPT (it's the injectable surface every
        # DAST module needs — stripping it meant a plainly-linked /view?id=5
        # lost its `id` param and was never injection-tested), but only ONE
        # representative URL per distinct parameter signature is kept, since a
        # scanner only needs one example to test those params and keeping every
        # value (pagination, sort, filter permutations) would blow the crawl
        # budget.
        seen_internal_sigs = set()
        for a in soup.find_all('a', href=True):
            href = a['href'].split('#')[0].strip()
            if not href or href.startswith(('mailto:', 'tel:', 'javascript:', 'data:')):
                continue
            full_url = urljoin(base_url, href)
            parsed   = urlparse(full_url)
            if not parsed.scheme.startswith('http'):
                continue
            path = parsed.path.rstrip('/')
            if domain in parsed.netloc:
                kept = [(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True)
                        if k.lower() not in self._TRACKING_PARAMS]
                clean = urlunparse((parsed.scheme, parsed.netloc, path, '', urlencode(kept), ''))
                sig = (path, tuple(sorted(k for k, _ in kept)))
                if sig in seen_internal_sigs:
                    continue
                seen_internal_sigs.add(sig)
                links['internal'].append(clean)
                if any(kw in clean.lower() for kw in high_value_keywords):
                    links['high_value'].append(clean)
            else:
                clean = urlunparse((parsed.scheme, parsed.netloc, path, '', '', ''))
                links['external'].append(clean)
        # internal/high_value are already de-duped by signature above; external
        # carries no query so a plain set() dedup is fine.
        links['external']   = list(dict.fromkeys(links['external']))
        links['high_value'] = list(dict.fromkeys(links['high_value']))
        return links

    # ------------------------------------------------------------------ #
    #  MEDIA
    # ------------------------------------------------------------------ #

    def _get_media(self, soup, base_url: str) -> list:
        extensions = {
            '.jpg', '.jpeg', '.png', '.gif', '.webp', '.svg',
            '.mp4', '.mp3', '.pdf', '.zip', '.csv', '.docx', '.xlsx'
        }
        media = []
        for tag in soup.find_all(['img', 'video', 'audio', 'source', 'a']):
            attr = tag.get('src') or tag.get('href') or tag.get('data-src')
            if attr and any(ext in attr.lower() for ext in extensions):
                media.append({
                    'url': urljoin(base_url, attr),
                    'tag': tag.name,
                    'alt': tag.get('alt', ''),
                })
        return list({m['url']: m for m in media}.values())

    # ------------------------------------------------------------------ #
    #  STRUCTURED DATA
    # ------------------------------------------------------------------ #

    def _get_structured_data(self, soup) -> list:
        results = []
        for script in soup.find_all('script', type='application/ld+json'):
            try:
                results.append(json.loads(script.string or '{}'))
            except Exception:
                pass
        return results
