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
- **Crawl JavaScript-heavy sites better.** ember-table-site found only one
  page; single-page apps need route discovery from the JS bundle and
  in-page navigation.

## Product

- Separate worker processes for scans (today they run in the API process).
- PR review scoped to the diff.
- CAPTCHA on public sign-up.
- Rename the "Apex Collector" display name to something clearer.
