"""
EvidenceVault (v4.0)
Fixed to read from deep_parse v4.0 flat loot structure.
"""

import csv
import json
import datetime
from pathlib import Path
from urllib.parse import urlparse


class EvidenceVault:

    def __init__(self, base_dir="missions"):
        self.base_dir = Path(base_dir)
        self.base_dir.mkdir(exist_ok=True)
        self._domain_folders = {}

    def _get_mission_folder(self, url: str) -> Path:
        parsed = urlparse(url)
        domain = parsed.netloc.replace(':', '_')
        if domain not in self._domain_folders:
            timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            folder = self.base_dir / f"{timestamp}_{domain}"
            folder.mkdir(parents=True, exist_ok=True)
            self._domain_folders[domain] = folder
            print(f"[Vault] Mission folder: {folder}")
        return self._domain_folders[domain]

    def _page_slug(self, url: str) -> str:
        parsed = urlparse(url)
        path = parsed.path.strip('/').replace('/', '_') or 'index'
        return path[:60]

    async def store(self, data: dict) -> str:
        url = data.get('url', 'unknown')
        mission_folder = self._get_mission_folder(url)
        slug = self._page_slug(url)
        page_folder = mission_folder / slug
        suffix = 1
        while page_folder.exists():
            page_folder = mission_folder / f"{slug}_{suffix}"
            suffix += 1
        page_folder.mkdir(parents=True, exist_ok=True)

        with open(page_folder / 'index.html', 'w', encoding='utf-8') as f:
            f.write(data.get('html', ''))

        for key, filename in [
            ('loot',         'loot.json'),
            ('js_intel',     'js_intel.json'),
            ('header_intel', 'header_intel.json'),
            ('media_manifest', 'media_manifest.json'),
        ]:
            if key in data:
                with open(page_folder / filename, 'w', encoding='utf-8') as f:
                    json.dump(data[key], f, indent=4, ensure_ascii=False)

        if data.get('screenshot'):
            screenshot_path = page_folder / 'screenshot.png'
            with open(screenshot_path, 'wb') as f:
                f.write(data['screenshot'])
            # `data` is the same dict object the caller keeps and eventually
            # stores as self.results["crawled_pages"] (see
            # apex_collector_wrapper.py), which becomes part of the JSON
            # report. Raw PNG bytes surviving in there crash
            # report_manager's json.dump() with "Object of type bytes is
            # not JSON serializable" -- silently failing an otherwise
            # successful scan. Replace the bytes with the path they were
            # just saved to, so the reference to the screenshot survives
            # without the binary payload.
            data['screenshot'] = str(screenshot_path)

        meta = {
            'target_url':   url,
            'timestamp':    str(datetime.datetime.now()),
            'mode':         data.get('mode'),
            'status':       data.get('status'),
            'waf_detected': data.get('waf_detected'),
        }
        with open(page_folder / 'meta.json', 'w', encoding='utf-8') as f:
            json.dump(meta, f, indent=4)

        return str(page_folder)

    async def write_report(self, results: list, start_url: str, dns_data: dict = None, active_results: list = None) -> dict:
        if not results:
            return {}

        mission_folder = self._get_mission_folder(start_url)
        
        # Merge active discovery into flat dict immediately
        all_active = active_results or []

        all_emails      = set()
        all_phones      = set()
        all_apis        = set()
        all_tech        = set()
        all_csp_domains = set()
        all_secrets     = []
        all_media       = []
        all_people      = []
        all_forms       = []
        server_info     = {}
        seen_people     = set()

        for r in results:
            loot    = r.get('loot', {})
            js      = r.get('js_intel', {})
            headers = r.get('header_intel', {})
            media   = r.get('media_manifest', {})

            # ── v4.0 flat loot keys ──────────────────────────────────────
            # emails: list of dicts with 'email' key + confidence score
            for e in loot.get('emails', []):
                if isinstance(e, dict):
                    all_emails.add(e.get('email', ''))
                else:
                    all_emails.add(str(e))

            # phones: list of dicts with 'raw' key
            for p in loot.get('phones', []):
                if isinstance(p, dict):
                    all_phones.add(p.get('normalized') or p.get('raw', ''))
                else:
                    all_phones.add(str(p))

            # api_endpoints: flat list of strings
            all_apis.update(loot.get('api_endpoints', []))
            all_apis.update(js.get('api_endpoints', []))

            all_tech.update(loot.get('tech_stack', []))
            all_secrets.extend(js.get('secrets_flagged', []))
            all_csp_domains.update(headers.get('csp_domains', []))

            if not server_info:
                server_info = headers.get('server_fingerprint', {})

            # names: list of dicts with 'name' key
            for person in loot.get('names', []):
                if isinstance(person, dict):
                    key = person.get('name', '').lower()
                    if key and key not in seen_people:
                        seen_people.add(key)
                        all_people.append(person)
                elif isinstance(person, str) and person.lower() not in seen_people:
                    seen_people.add(person.lower())
                    all_people.append({'name': person, 'role': '', 'source': ''})

            # forms: list of dicts (all form types combined)
            for form in loot.get('forms', []):
                form['page'] = r.get('url')
                all_forms.append(form)

            if isinstance(media.get('downloaded'), list):
                all_media.extend(media['downloaded'])

        # Remove empty strings from sets
        all_emails.discard('')
        all_phones.discard('')

        report = {
            'mission': {
                'target':        start_url,
                'generated':     str(datetime.datetime.now()),
                'pages_scraped': len(results),
            },
            'dns_intelligence':  dns_data or {},
            'server_fingerprint': server_info,
            'summary': {
                'emails':                    sorted(all_emails),
                'phones':                    sorted(all_phones),
                'api_endpoints':             sorted(all_apis),
                'tech_stack':                sorted(all_tech),
                'csp_trusted_domains':       sorted(all_csp_domains),
                'people_count':              len(all_people),
                'forms_count':               len(all_forms),
                'login_forms_count':         sum(1 for f in all_forms if f.get('type') in ('login', 'mfa_otp', 'password_form')),
                'media_files_downloaded':    len(all_media),
                'potential_secrets_flagged': len(all_secrets),
            },
            'people':            all_people,
            'forms':             all_forms,
            'login_forms':       [f for f in all_forms if f.get('type') in ('login', 'mfa_otp', 'password_form')],
            'contact_cards':     [],  # aggregated below
            'potential_secrets': all_secrets,
            'media_downloaded':  all_media[:100],
            'active_discovery':  all_active,
        }

        # Aggregate contact cards across all pages
        all_cards = []
        seen_card_emails = set()
        for r in results:
            for card in r.get('loot', {}).get('contact_cards', []):
                card_emails = frozenset(card.get('emails', []))
                if card_emails and card_emails not in seen_card_emails:
                    seen_card_emails.add(card_emails)
                    all_cards.append(card)
                elif not card_emails:
                    all_cards.append(card)
        report['contact_cards'] = all_cards

        # Save JSON report
        report_path = mission_folder / 'MISSION_REPORT.json'
        with open(report_path, 'w', encoding='utf-8') as f:
            json.dump(report, f, indent=4, ensure_ascii=False)
        print(f"[Vault] JSON report → {report_path}")

        # Enterprise Fix: Export threat graph Cypher
        try:
            from apex_components.graph_exporter import GraphExporter
            exporter = GraphExporter(str(mission_folder))
            exporter.generate(report)
            print(f"[Vault] Threat Graph DB Cypher → {mission_folder/'MISSION_GRAPH.cypher'}")
        except Exception as e:
            print(f"[Vault] Failed to build Neo4j Graph Export: {e}")

        # contacts.csv — emails with names where available
        contacts_path = mission_folder / 'contacts.csv'
        with open(contacts_path, 'w', newline='', encoding='utf-8') as f:
            w = csv.writer(f)
            w.writerow(['name', 'role', 'email', 'phone', 'confidence', 'source'])
            for person in all_people:
                w.writerow([
                    person.get('name', ''),
                    person.get('role', ''),
                    person.get('email', ''),
                    '',
                    person.get('confidence', ''),
                    person.get('source', ''),
                ])
            named_emails = {p.get('email', '') for p in all_people}
            for email in sorted(all_emails):
                if email not in named_emails and email:
                    w.writerow(['', '', email, '', '', 'regex/mailto'])
        print(f"[Vault] Contacts CSV → {contacts_path}")

        # forms.csv
        forms_path = mission_folder / 'forms.csv'
        with open(forms_path, 'w', newline='', encoding='utf-8') as f:
            w = csv.writer(f)
            w.writerow(['page', 'type', 'action', 'method', 'has_csrf', 'field_count', 'source'])
            for form in all_forms:
                w.writerow([
                    form.get('page', ''),
                    form.get('type', ''),
                    form.get('action', ''),
                    form.get('method', ''),
                    form.get('has_csrf', False),
                    len(form.get('fields', [])),
                    form.get('source', 'html_form'),
                ])
        print(f"[Vault] Forms CSV → {forms_path}")

        return report
