# Nyxel — AI-Augmented Vulnerability Assessment & Penetration Testing

Nyxel is a unified application security scanner. In a single run it performs **static
analysis (SAST)**, **software-composition analysis (SCA)**, and **dynamic testing of a
running web app (DAST)** — and, rather than just pattern-matching, it tries to *confirm*
each finding with evidence. Every reported vulnerability carries a proof-of-concept, a
CVSS score, a CWE mapping, and a **confidence level** so a human can tell what is proven
versus what is suggestive and needs manual review.

> **Design principle: confirm, don't guess.** Every test records the target's normal
> response first, then only reports an issue when it can demonstrate the difference.

---

## How it works

A scan runs as a short pipeline — **Permission → Explore → Decide → Attack → Prove**:

1. **Permission** — Nyxel refuses to scan without authorization: a self-declared
   justification, a cryptographically signed engagement file, or (in hosted mode) a
   verified domain-ownership record. Internal/loopback and cloud-metadata targets are
   blocked unless explicitly allowed for local testing.
2. **Explore** — the *Apex Collector* crawler (a real Playwright browser + an HTTP driver)
   maps the target: pages, forms, query parameters, API routes extracted from JavaScript
   bundles, security headers and DNS. It stays on the authorized host and avoids logout
   links during authenticated crawls.
3. **Decide** — "intelligent mode" runs only the modules that have a surface to test
   (no forms/params → injection modules are skipped, etc.).
4. **Attack** — ~25 detection modules run real payloads in parallel, each with a timeout
   so a single slow module can't stall the scan.
5. **Prove** — each finding is scored (CVSS v3.1), proven (a replayable `curl` + script),
   mapped to compliance frameworks and remediation, and — where applicable — **chained**
   into higher-impact attack paths (e.g. *LFI + unrestricted upload → RCE*). An optional
   LLM pass independently reviews each finding's evidence (it surfaces disagreement; it
   never silently deletes a finding).

## What it detects

- **SAST** — Semgrep taint rules tracing user input to unsafe sinks, plus a secrets
  scanner (entropy-based) with redaction in reports. Supports incremental Git-diff scans
  for CI/PR use.
- **SCA** — dependency CVE auditing against the OSV database with real CVSS lookup and
  import-reachability; optional manifest auto-upgrade (`--sca-autofix`).
- **DAST** — injection (SQLi, XSS, command injection, SSRF, LFI, IDOR, SSTI, NoSQL, LDAP,
  XPath, XXE), auth & session (JWT, brute-force/lockout, session handling), and
  configuration (CORS, security headers, open redirect, file upload, request smuggling).
  Can import an OpenAPI/Swagger spec and authenticate via a login flow or session cookie.
- **Network / Container** — optional nmap (risky exposed services) and Trivy (image CVEs).

Resilience features (automatic rate-limit back-off on `429`, retry with alternate
encodings on `403`/`406`) help a scan keep working against sites behind bot protection —
see [OPERATIONS.md](OPERATIONS.md) for the allowlist-header approach to getting past
CDN bot protection cleanly.

---

## Screenshots

![Nyxel landing page](docs/screenshots/01-landing.jpg)

**Dashboard** — security posture across every pentest, with a findings trend and recent scans.
![Nyxel dashboard](docs/screenshots/02-dashboard.jpg)

**Report** — severity breakdown, automatic compliance-framework mapping (OWASP / PCI / SOC 2 / ISO 27001 / NIST), and honest "this scan is incomplete" caveats.
![Nyxel report](docs/screenshots/03-report.jpg)

**Findings** — every finding carries a CVSS score, a CWE, and a **confidence level** so you can tell what's proven from what's suggestive; chained findings are flagged as exploit chains.
![Nyxel findings list](docs/screenshots/04-findings.jpg)

**Finding detail** — drill into any finding for its evidence, remediation, and compliance mapping.
![Nyxel finding detail](docs/screenshots/05-finding.jpg)

---

## Quick start

### Option A — CLI only (simplest: no database, no accounts)

```bash
git clone <your-repo-url> nyxel && cd nyxel
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
playwright install chromium
python DBAS_Engine/cli.py --target http://localhost:5000 \
    --confirm-authorized "app I own / am authorized to test"
```

A JSON report plus PDF (audit, PoC, remediation) are written to `DBAS_Engine/reports/`.
Run `python DBAS_Engine/cli.py --help` for all flags (login flow, OpenAPI import, scan
depth, AI validation, and more).

### Option B — Full dashboard (team, accounts, scan history)

```bash
# prerequisites: Python 3.8+, Node.js 24+, Docker
pip install -r requirements.txt && playwright install chromium
cd DBAS_FRONTEND && npm install && cd ..
docker compose -f docker-compose.dev.yml up -d   # Nyxel's own auth database (Postgres)
./run_nyxel.sh                                   # backend :8000 + dashboard :8443
```

Open the dashboard; on first start the server prints a one-time **setup token** to the
console — use it to create the first admin account. The database is only needed for
login/team features; scan execution itself is not gated on it.

### Optional external tools

Install only if you want those modules (otherwise they report "skipped"):
`nmap` (network scans), `trivy` (container scans), `nuclei` (community CVE templates,
run `nuclei -update-templates` after install).

Configuration (GitHub App for repo import, SMTP for emails, hosted-mode/billing) lives in
environment variables — copy `DBAS_Engine/.env.example` to `DBAS_Engine/.env`. The full
day-2 runbook (deployment, health checks, backups, security notes) is in
[OPERATIONS.md](OPERATIONS.md).

---

## Accuracy & limitations

Nyxel aims for high-signal, low-noise output, and its accuracy is benchmarked against
deliberately-vulnerable targets (OWASP Juice Shop, DVWA). It is an **automated scanner,
not a replacement for a human pentester** — some results are marked suggestive and call
for manual confirmation (for example, timing-based request-smuggling signals). Known
gaps and planned improvements are tracked honestly in
[IMPROVEMENTS.md](IMPROVEMENTS.md) — notably crawl coverage on very large or heavily
client-rendered single-page apps.

Only scan systems you own or are explicitly authorized to test.

---

## Project status & support

Nyxel is **free and open-source**, and it's run as a community project — there is **no
official paid/hosted service**. You run it yourself: the CLI needs nothing but Python, and
the dashboard is a normal self-host (see Quick start above).

The codebase *does* include an optional multi-tenant "hosted mode" (`NYXEL_MODE=saas`, with
sign-ups, credits and payments) for anyone who wants to stand up their own internal or
commercial instance — but it's entirely optional and **off by default**. If you enable it,
configuring it safely (SMTP, payment keys, the legal pages in
`DBAS_FRONTEND/src/lib/legalContent.ts`, and the deployment hardening in
[OPERATIONS.md](OPERATIONS.md)) is your responsibility as the operator.

If Nyxel is useful to you, consider **sponsoring** via the Sponsor button on the repo — it
helps keep development going. Contributions (issues, PRs) are welcome too.

> **A note on the name:** Nyxel was formerly called **DBAS**. You'll still see the `DBAS_`
> prefix in a few places — the `DBAS_Engine/` and `DBAS_FRONTEND/` folders, the `DBAS_*`
> environment variables, the session cookie and the internal database name. These are kept
> as-is for stability (renaming them would break existing `.env` files and deployments);
> they're purely internal identifiers and don't affect anything you interact with.

## License

Nyxel is licensed under the **GNU Affero General Public License v3.0 (AGPL-3.0)** — see
[LICENSE](LICENSE). You may self-host and modify it freely; if you run a modified version
as a network service, the AGPL requires you to make your modified source available to its
users.
