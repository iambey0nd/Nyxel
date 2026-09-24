import asyncio
from engine import ApexCollector

G = '\033[92m'; B = '\033[94m'; Y = '\033[93m'; R = '\033[91m'; E = '\033[0m'

def print_banner():
    print(f"{B}")
    print("  ╔══════════════════════════════════════════════════╗")
    print("  ║     APEX-COLLECTOR v4.0 — AUTHORIZED RECON       ║")
    print("  ║   DNS · JS · Headers · Media · Contacts · Forms   ║")
    print("  ║   BAS Mode: Bot Attack Simulation Engine          ║")
    print("  ╚══════════════════════════════════════════════════╝")
    print(f"{E}")

async def main():
    print_banner()

    target_url = input("[?] Target URL (e.g. https://example.com): ").strip()
    if not target_url.startswith("http"):
        print(f"{Y}[!] Invalid URL — include http:// or https://{E}")
        return

    try:
        max_pages = int(input("[?] Max pages to crawl (default 10): ") or 10)
    except ValueError:
        max_pages = 10

    dl = input("[?] Download media files? (y/n, default y): ").strip().lower()
    download_media = dl != 'n'

    # Fix 1: optional session cookie injection for authenticated crawls
    cookies_path = input("[?] Session cookies file (cookies.json, or press Enter to skip): ").strip()
    session_cookies = {}
    if cookies_path:
        try:
            import json as _json
            with open(cookies_path) as f:
                raw = _json.load(f)
            # Accept both {name:value} dict and [{name:..., value:...}] list formats
            if isinstance(raw, list):
                session_cookies = {c['name']: c['value'] for c in raw if 'name' in c and 'value' in c}
            elif isinstance(raw, dict):
                session_cookies = raw
            print(f"{G}[✓] Loaded {len(session_cookies)} session cookies.{E}")
        except Exception as e:
            print(f"{Y}[!] Could not load cookies file: {e} — continuing without auth.{E}")

    # Enterprise Fix: optional HTTP proxy for rotating residential IPs
    proxy_url = input("[?] HTTP Proxy URL (user:pass@host:port, or press Enter to skip): ").strip()
    if proxy_url:
        print(f"{G}[✓] Proxy configured mode enabled.{E}")

    # BAS Mode prompts
    bas_input = input("[?] Enable BAS Mode (Bot Attack Simulation)? (y/n, default n): ").strip().lower()
    bas_mode = bas_input == 'y'
    if bas_mode:
        print(f"{Y}[BAS] Mode enabled — auto-escalating timing: AGGRESSIVE → STEALTH{E}")
        print(f"{Y}[BAS] Will track detection events, bypass strategies, and generate BAS_ASSESSMENT.md{E}")

    print(f"\n{G}[✓] Mission authorized. Initiating recon...{E}\n")

    collector = ApexCollector(download_media=download_media, proxy=proxy_url, bas_mode=bas_mode)
    if session_cookies:
        collector.inject_cookies(session_cookies)
    result_tuple = await collector.deep_crawl(target_url, max_pages)
    results, dns_data, report, bas_summary = result_tuple if len(result_tuple) == 4 else (*result_tuple, None)

    # ── SUMMARY ──────────────────────────────────────────────────────────
    print(f"\n{B}{'═'*54}")
    print(f"  MISSION COMPLETE — INTELLIGENCE SUMMARY")
    print(f"{'═'*54}{E}")

    if not results:
        print(f"{Y}  No data collected.{E}")
        return

    s   = report.get('summary', {})
    dns = report.get('dns_intelligence', {})

    emails      = s.get('emails', [])
    phones      = s.get('phones', [])
    people      = report.get('people', [])
    forms       = report.get('forms', [])
    login_forms = report.get('login_forms', [])
    cards       = report.get('contact_cards', [])

    print(f"  Pages scraped        : {len(results)}")
    print(f"  Emails               : {G}{len(emails)}{E}")
    print(f"  Phones               : {G}{len(phones)}{E}")
    print(f"  People identified    : {G}{len(people)}{E}")
    print(f"  Contact cards        : {G}{len(cards)}{E}")
    print(f"  Forms found          : {G}{len(forms)}{E}")
    print(f"  Login forms          : {G}{s.get('login_forms_count', 0)}{E}")
    print(f"  API endpoints        : {G}{len(s.get('api_endpoints', []))}{E}")
    print(f"  Media downloaded     : {G}{s.get('media_files_downloaded', 0)}{E}")
    print(f"  Tech stack           : {G}{', '.join(s.get('tech_stack', [])) or 'Unknown'}{E}")

    if s.get('potential_secrets_flagged'):
        print(f"  Secrets flagged      : {R}{s['potential_secrets_flagged']} — review js_intel.json{E}")

    # DNS
    if dns:
        print(f"\n{B}  ── DNS Intelligence ──{E}")
        print(f"    Email provider : {G}{dns.get('email_provider', '?')}{E}")
        print(f"    CDN/Hosting    : {G}{', '.join(dns.get('cdn_hosting', ['?']))}{E}")
        print(f"    IPs            : {G}{', '.join(dns.get('ip_addresses', ['?']))}{E}")
        sf = report.get('server_fingerprint', {})
        if sf:
            print(f"    Web server     : {G}{sf.get('web_server', '?')}{E}")
            if sf.get('backend'):
                print(f"    Backend        : {G}{sf.get('backend')}{E}")
            if sf.get('framework'):
                print(f"    Framework      : {G}{sf.get('framework')}{E}")

        # Fix 5: show subdomains discovered via crt.sh
        subdomains = dns.get('subdomains', [])
        if subdomains:
            print(f"\n{B}  ── Subdomains (crt.sh) ──{E}")
            for sub in subdomains[:20]:
                print(f"    {G}→{E} {sub}")
            if len(subdomains) > 20:
                print(f"    ... +{len(subdomains)-20} more in MISSION_REPORT.json")

    # Emails
    print(f"\n{B}  ── Emails ──{E}")
    if emails:
        for email in emails[:20]:
            print(f"    {G}→{E} {email}")
        if len(emails) > 20:
            print(f"    ... +{len(emails)-20} more in contacts.csv")
    else:
        print(f"    None found on this target.")

    # Phones
    if phones:
        print(f"\n{B}  ── Phone Numbers ──{E}")
        for phone in phones[:10]:
            print(f"    {G}→{E} {phone}")

    # People
    print(f"\n{B}  ── People ──{E}")
    if people:
        for p in people[:10]:
            role = f"  [{p.get('role','').strip()}]" if p.get('role') else ''
            conf = f"  (confidence: {p.get('confidence','')})" if p.get('confidence') else ''
            print(f"    {G}→{E} {p.get('name','')}{Y}{role}{E}{conf}")
        if len(people) > 10:
            print(f"    ... +{len(people)-10} more in contacts.csv")
    else:
        print(f"    None found on this target.")

    # Contact cards (name + email + phone grouped)
    if cards:
        print(f"\n{B}  ── Contact Cards ──{E}")
        for card in cards[:5]:
            names  = ', '.join(card.get('names', []))
            emails_c = ', '.join(card.get('emails', []))
            phones_c = ', '.join(card.get('phones', []))
            role   = card.get('role', '')
            print(f"    {G}→{E} {names or '?'}")
            if role:   print(f"       Role   : {role}")
            if emails_c: print(f"       Email  : {emails_c}")
            if phones_c: print(f"       Phone  : {phones_c}")

    # Login forms
    print(f"\n{B}  ── Login / Auth Forms ──{E}")
    if login_forms:
        for form in login_forms:
            csrf = f"{G}✓ CSRF{E}" if form.get('has_csrf') else f"{R}✗ No CSRF{E}"
            src  = form.get('source', 'html_form')
            print(f"    {R}→{E} [{form.get('type','?').upper()}] {form.get('page','')}")
            print(f"       Action : {form.get('action','?')} | Method: {form.get('method','?')} | {csrf} | Source: {src}")
            fields = [f.get('classified_type') or f.get('type','?') for f in form.get('fields',[])]
            print(f"       Fields : {', '.join(fields)}")
    else:
        print(f"    None detected.")

    # Security notes
    security_notes = report.get('summary', {})
    all_notes = []
    for r in results:
        all_notes.extend(r.get('loot', {}).get('form_security', []))
    if all_notes:
        print(f"\n{B}  ── Security Notes ──{E}")
        for note in list(set(all_notes))[:8]:
            print(f"    {Y}⚠{E}  {note}")

    # API endpoints
    api_eps = s.get('api_endpoints', [])
    if api_eps:
        print(f"\n{B}  ── API Endpoints ──{E}")
        for ep in api_eps[:10]:
            print(f"    {G}→{E} {ep}")

    # BAS Summary
    if bas_mode and bas_summary:
        print(f"\n{R}{'═'*54}")
        print(f"  ⚡ BAS SIMULATION — DEFENSE ASSESSMENT")
        print(f"{'═'*54}{E}")

        pages_before = bas_summary.get('pages_before_first_detection')
        total_events = bas_summary.get('total_detection_events', 0)
        bypass_rate  = bas_summary.get('bypass_success_rate_pct', 100.0)
        by_type      = bas_summary.get('events_by_type', {})
        strategies   = bas_summary.get('bypass_strategies', {})

        if total_events == 0:
            print(f"  {R}⚠  NO DEFENSES DETECTED — target is fully open to bots{E}")
        else:
            print(f"  Pages before first detection : {Y}{pages_before if pages_before is not None else 'N/A'}{E}")
            print(f"  Total detection events       : {R}{total_events}{E}")
            print(f"  Bypass success rate          : {G}{bypass_rate}%{E}")
            print(f"  Hard blocks (unbypassable)   : {R}{bas_summary.get('hard_block_count', 0)}{E}")

        if by_type:
            print(f"\n{B}  ── Defenses Triggered ──{E}")
            for evt, count in by_type.items():
                print(f"    {R}→{E} {evt}: {count}x")

        if strategies:
            print(f"\n{B}  ── Bypass Strategies Used ──{E}")
            for strat, data in strategies.items():
                success = data.get('successes', 0)
                total   = data.get('attempts', 0)
                icon    = G if success > 0 else R
                print(f"    {icon}→{E} {strat}: {success}/{total} succeeded")

        print(f"\n  {G}BAS_REPORT.json + BAS_ASSESSMENT.md → /missions/{E}")
        print(f"{R}{'═'*54}{E}\n")
    elif bas_mode:
        print(f"\n{Y}[BAS] No detection events were observed during this run.{E}")
        print(f"{Y}[BAS] The target may have no anti-bot defenses.{E}")

    print(f"\n{B}{'═'*54}{E}")
    print(f"  {G}Evidence → /missions/  |  contacts.csv  |  forms.csv{E}")
    print(f"{B}{'═'*54}{E}\n")

if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print(f"\n{Y}[!] Session terminated.{E}")
