# Nyxel improvements backlog

Ideas for later. Accuracy against real targets comes first: features don't
help until scans produce the expected results on known-vulnerable sites
(see "Lab targets" in OPERATIONS.md).

## Scan accuracy

- **Reuse the crawler's challenge cookies in the testers.** The crawler is a
  real browser and passes JavaScript bot challenges (Vercel, Cloudflare);
  the HTTP testers don't, so they get 403s. Copy the browser context's
  cookies (e.g. Vercel's `_vcrcs`, Cloudflare's `cf_clearance`) and user
  agent into the testers' sessions, refreshing when they expire. Won't work
  everywhere: providers often tie the pass to the browser's TLS fingerprint
  or IP. Burp does the same thing with its embedded browser.
- **Scraper Bypass false positive.** Apex Collector reports "Scraper Bypass
  (UA_ROTATION)" when its real browser passes a site's bot challenge, and
  recommends CAPTCHAs to a site that already challenges every visitor.
  Skip the finding when the site has bot protection, or when it's a public
  static site where scraping isn't a risk.
- **Noise findings on static pages.** On testaspnet's static `/ads/def.html`
  (488-byte HTML, no links or forms) the scan reported "Playwright Headless
  Bypass" (Bot Evaluator) and "Rate Limit Bypass" (API Abuse Tester, "200
  after 51 requests") as Medium. A public static page with no bot protection
  and no API isn't vulnerable for being reachable by a browser or for
  serving 51 GETs. Only report these when the endpoint is an API, a login, or
  something the site tries to protect.
- **IDOR Tester counts 70 endpoints when the crawler found one page.** Check
  what it's guessing and whether those requests mean anything.
- **Crawl runs far too slow under BAS stealth evasion.** The Apex Collector's
  STEALTH profile adds 5-47s per page plus 30-45s "long pauses" — on an
  authorized scan we want speed, not evasion. The per-module 300s timeout also
  can't actually stop a hung crawl (threads can't be killed in Python), so a
  timed-out crawl keeps running in the background. Add a hard wall-clock
  deadline the crawl loop checks, and consider disabling stealth delays for
  authorized scans.
- **Crawl JavaScript-heavy sites better.** ember-table-site found only one
  page; single-page apps need route discovery from the JS bundle and
  in-page navigation.
- **Brute-force modules should bail early when the login is unreachable.**
  On OWASP Juice Shop, Credential Stuffer and Dictionary Attack ground through
  their entire wordlist against `/rest/user/login` even though every single
  request failed with "Empty reply from server" (the Node server rejects the
  curl_cffi browser-impersonation client). With anti-lockout throttle sleeps
  between attempts plus Selenium (~10-15s/attempt for Dictionary Attack), this
  turned into ~25 minutes of work that found nothing — the real detection
  modules had finished in the first few minutes. Fix: if the first few login
  fetches all fail to connect / return empty replies (not just "wrong
  password"), abort the wordlist run and report the endpoint as unreachable by
  the HTTP client, rather than retrying every pair. Ties into the known
  curl_cffi-vs-Node empty-reply issue — reusing the crawler's real browser
  context (which CAN reach the login) would fix the root cause for both.
- **SCA: resolve installed versions from more lockfiles.** `sca_scanner.py`
  only reads npm's `package-lock.json` to resolve the actually-installed
  version; for other ecosystems it falls back to the manifest's declared
  range minimum, which can miss or misreport a vulnerable version. Add the
  same lockfile resolution for `yarn.lock` (classic + Berry), `pnpm-lock.yaml`,
  `poetry.lock` / `Pipfile.lock`, and `go.sum`. (Confirmed empirically: 28% of
  this project's own direct npm deps had a manifest-range version that
  differed from the lockfile-resolved one.)

## Product

- Separate worker processes for scans (today they run in the API process).
- PR review scoped to the diff.
- CAPTCHA on public sign-up.
- Rename the "Apex Collector" display name to something clearer.
