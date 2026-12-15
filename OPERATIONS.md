# Nyxel Operations Runbook

Practical day-2 operations for whoever is running this service — not a
feature overview (see `README.md` for that) and not a design rationale doc
(see the inline docstrings in `DBAS_Engine/core/` for those). This file
answers "how do I check it's healthy," "how do I back it up," and "what do
I do when X breaks."

## Starting / stopping

Local install: `./run_nyxel.sh` (Postgres + backend on `127.0.0.1:8000` +
Vite dev dashboard on `:8443`).

Server deployment: build the dashboard once (`npm --prefix DBAS_FRONTEND
run build`), then run only the backend — `server.py` serves the built
`DBAS_FRONTEND/dist/` itself, so the API and dashboard share one origin
on port 8000:

    cd DBAS_Engine && ../.venv/bin/python -m uvicorn server:app --host 127.0.0.1 --port 8000

Put a TLS-terminating reverse proxy (nginx, Caddy) in front of it. Rebuild
`dist/` whenever frontend code changes — the backend serves whatever is
in that folder.

Required alongside it: Postgres, reachable at `DBAS_DATABASE_URL`. Logging
in needs it; without it only `X-API-Key` callers can use the API.

On first start with no accounts, the server prints a one-time **setup
token** to the console. Creating the first (admin) account in the
dashboard requires it, so nobody who reaches a fresh instance before you
can claim it. Set `DBAS_SETUP_TOKEN` to choose it yourself instead.

## Health check

`GET /api/health` — deliberately unauthenticated (no API key or session
needed), so an external uptime monitor / load balancer / container
orchestrator can poll it with no credentials:

```json
{
  "status": "ok",                    // "ok" | "degraded"
  "checks": {
    "database": "ok",                // "ok" | "unreachable"
    "reports_directory": "ok"        // "ok" | "error"
  },
  "active_scans": 0,
  "auth_configured": false           // true once DBAS_API_KEY is set
}
```

`database: "unreachable"` alone does **not** flip overall `status` to
`"degraded"` — scan execution doesn't need Postgres (see above), so a DB
outage alone isn't a reason for a load balancer to pull a healthy scanning
node. Only `reports_directory: "error"` (the directory scan reports
actually get written to) escalates to `"degraded"`.

## Logs

Everything logs to stdout via plain `print()` — there's no separate log
file and no structured logging. Capture it at the process-supervisor level
(systemd's journal, `docker logs`, a `2>&1 | tee` redirect, etc.). Watch
for this one at startup specifically:

```
[!] WARNING: DBAS_API_KEY is not set -- every API endpoint is UNAUTHENTICATED.
```

If you see this on anything other than your own local machine, stop and
set `DBAS_API_KEY` before continuing — see `README.md`'s "Production
Deployment Configuration" section.

## Backing up / restoring

**Scan reports** (`DBAS_Engine/reports/*.json`, `*.pdf`, `history_db.json`,
`suppressions.json`) are plain files, owner-only permissions (`0600`/
`0700` — see `core/report_manager.py`). Back them up however you already
back up the filesystem. They can legitimately contain operator-supplied
secrets in plaintext (a session cookie or test-account password used to
prove a finding) — treat backups of this directory with the same care as
the live directory itself.

**The auth database** (user accounts, roles, invites, domain-verification
records, encrypted webhook URLs) is separate, relational state in
Postgres. Back it up with:

```bash
./scripts/backup_auth_db.sh [output_dir]   # defaults to ./backups
```

Reads `DBAS_DATABASE_URL` the same way the app does. If the locally
installed `pg_dump` is older than the server (a real, confirmed failure
mode — Postgres refuses to dump from a newer server than the client binary
knows about), it automatically falls back to running `pg_dump` inside the
`dbas-postgres-dev` Docker container, which always matches the server's
own version exactly. Dumps are gzipped and locked to `0600`, the output
directory to `0700` (the dump contains hashed passwords and the
ciphertext of encrypted secrets).

Restore with:

```bash
gunzip -c <dump_file> | psql "$DBAS_DATABASE_URL"
```

There's no automated restore drill or point-in-time recovery here — this
is a backup script, not a disaster-recovery system. If you need PITR,
put Postgres behind a managed service that provides it (RDS, Cloud SQL,
etc.) rather than relying on this script alone.

**Secrets/key files**, if you're migrating to a new host, must move with
the deployment or every encrypted row becomes permanently undecryptable
and every existing login session becomes invalid:

| File | What breaks if lost |
| :--- | :--- |
| `DBAS_Engine/config/.jwt_signing_key` | Every existing session cookie stops validating — all users get logged out. Regenerates automatically on next startup if missing, which is itself the "every session invalidated" event. |
| `DBAS_Engine/config/.secrets_encryption_key` | Every encrypted value (currently: notification-integration webhook URLs) becomes permanently undecryptable — not just inaccessible, actually unrecoverable, since Fernet decryption fails closed. |

Both are already gitignored (`DBAS_Engine/config/.gitignore`) and can be
overridden via `DBAS_JWT_SECRET` / `DBAS_SECRETS_KEY` env vars instead of
relying on the local file, which is the only real option for a
multi-instance deployment (every instance must share the same key).

## Common failure modes

**A scan looks stuck at "running" forever.**
Fixed in this codebase (see `core/orchestrator.py`'s `_run_module_async`):
a module that hangs (not raises) now times out and the scan continues
without blocking. If a scan is still stuck after that fix, check:
1. `GET /api/scan/status?scan_id=...` — does `modules[].status` show one
   module stuck at "Running" past its expected duration? That module's
   result will eventually resolve to a timeout error; it should not be
   blocking the others.
2. Is the backend process itself still accepting new requests at all
   (hit `/api/health`)? If `/api/health` itself doesn't respond, the
   process may genuinely be down, not just the scan.

**A scan fails immediately with a 403 about "not a verified domain."**
Expected behavior, not a bug — public-hostname DAST targets require a
verified `Domain` row (DNS TXT record, `.well-known` file, or meta tag)
before Nyxel will scan them. Register and verify the domain first via
`POST /api/domains` / `POST /api/domains/{id}/verify`.

**A `viewer`-role user gets 403 trying to start/stop a scan or suppress a
finding.**
Expected — see `core/auth/models.py`'s role model. `viewer` is read-only
by design (can see scans, reports, findings; cannot start/stop scans or
mutate findings). Promote the account to `analyst` or `admin` via
`PATCH /api/team/users/{id}/role` if that's not the intent.

**Postgres is down.**
Scan execution is unaffected (see "Starting / stopping" above). Only
login, invites, and role management will 401/500 until it's back. No
action needed on the scanning side.

## Deployment settings

| Variable | Purpose | Default |
| :--- | :--- | :--- |
| `DBAS_API_KEY` | Key for automation/CLI callers, sent as an `X-API-Key` header. Bypasses roles — never put it in the frontend build. | unset (session login only) |
| `DBAS_JWT_SECRET` | Session signing key. Set it explicitly on servers. | generated into `config/.jwt_signing_key` |
| `DBAS_DATABASE_URL` | Auth database. | local dev Postgres |
| `DBAS_POSTGRES_PASSWORD` | Password for the compose Postgres. Only applies when its data volume is first created. | `dbas_dev_password` |
| `DBAS_ALLOW_INTERNAL_TARGETS` | Allow scanning loopback/private networks. **Leave unset on a hosted server.** Link-local / cloud metadata is always refused. | unset (`run_nyxel.sh` sets it) |
| `DBAS_COOKIE_SECURE` | Force the session cookie's Secure flag on/off. | on when the request arrived over HTTPS |
| `GITHUB_ALLOWED_ACCOUNTS` | Comma-separated GitHub accounts/orgs whose App installations may be connected. | unset (any) |
| `DBAS_UPLOAD_RETENTION_DAYS` | Days uploaded codebases are kept for re-scans (0 = forever). | `30` |
| `DBAS_MAX_EXTRACTED_MB` | Max size an uploaded/imported archive may expand to. | `1024` |
| `DBAS_MAX_SCANS` | Scans running at once (also applies to PR-review webhooks). Scans beyond it wait in the queue. | `3` |
| `NYXEL_MAX_QUEUED_PER_WORKSPACE` | Scans one workspace may have waiting in the queue. | `5` |
| `NYXEL_MAX_QUEUE` | Total queued scans before new ones are refused. | `50` |
| `NYXEL_MAX_SCAN_MINUTES` | Hard time limit per scan; a scan that hits it fails and is refunded. | `180` |
| `FORWARDED_ALLOW_IPS` | uvicorn: proxies trusted for `X-Forwarded-For`/`-Proto`. Correct client IPs matter for login rate limiting and the Secure cookie flag. | `127.0.0.1` (a proxy on the same host) |
| `NYXEL_MODE` | `saas` turns on public sign-up (each sign-up gets its own workspace), requires a verified email before scanning, and refuses every non-public or unverified target (`DBAS_ALLOW_INTERNAL_TARGETS` is ignored). Unset = self-hosted: one team, invite-only. | unset (self-hosted) |
| `NYXEL_SIGNUPS_OPEN` | `0` makes a hosted install invite-only (closed beta): no public sign-up. | `1` |
| `NYXEL_MAX_SCANS_PER_WORKSPACE` | Concurrent scans one workspace may run (0 = no per-workspace limit). | `1` in SaaS mode, `0` otherwise |
| `NYXEL_DEFAULT_WORKSPACE_NAME` | Name of the workspace created for the first admin (and for accounts that existed before workspaces). | `Default workspace` |
| `NYXEL_SMTP_HOST`, `NYXEL_SMTP_PORT`, `NYXEL_SMTP_USER`, `NYXEL_SMTP_PASSWORD`, `NYXEL_EMAIL_FROM` | Outgoing email for verification links, password resets and invites. Any SMTP provider works (Resend, Postmark, SES, Brevo). Without `NYXEL_SMTP_HOST` emails are printed to the server console — fine locally, required in SaaS mode. | unset (console) |
| `DBAS_FRONTEND_URL` | Public dashboard URL, used to build links in emails and notifications. | `http://localhost:8443` |
| `NYXEL_CREDIT_COST_DAST`, `_NETWORK`, `_SAST` | Credits each scan type costs (SaaS mode). | `2`, `1`, `1` |
| `NYXEL_TRIAL_CREDITS` | Credits a workspace gets once its owner verifies their email. | `2` (one web pentest) |
| `NYXEL_BILLING_CURRENCY` | Currency of the credit packs. Non-INR needs International Payments enabled in Razorpay. | `USD` |
| `NYXEL_CREDIT_PACKS` | JSON list of packs: `[{"id","name","credits","amount"}]`, amount in the smallest unit (`5900` = 59.00). | Starter 10 / $59, Growth 25 / $129, Team 60 / $279 |
| `NYXEL_RAZORPAY_KEY_ID`, `NYXEL_RAZORPAY_KEY_SECRET` | Razorpay API keys (test keys while testing). Without them the Buy buttons are disabled. | unset |
| `NYXEL_RAZORPAY_WEBHOOK_SECRET` | Secret of the Razorpay webhook pointed at `https://<your-domain>/api/billing/razorpay-webhook`, subscribed to `payment.captured` and `order.paid`. | unset |

## Scan queue

Scans beyond `DBAS_MAX_SCANS` (or a workspace's
`NYXEL_MAX_SCANS_PER_WORKSPACE`) wait as "Queued" and start oldest first
as slots free up; the live scan page shows their position and lets the
user cancel (credits are refunded for a scan that never started). The
queue is stored in the `scan_jobs` table: after a restart, queued scans
are restored and scans that were running are marked interrupted and
refunded.

Scans still run inside the API server process. One server handles
`DBAS_MAX_SCANS` at a time; to scale beyond one machine, the next step is
moving the runner into separate worker processes fed by this table.

## Scanner allowlist header (getting past bot protection)

CDN bot protection (Vercel, Cloudflare and similar) refuses non-browser
clients, so a scan behind it tests almost nothing. Each workspace has a
secret `X-Nyxel-Scan` header (Domains page, with Vercel and Cloudflare
setup steps) that every web scan sends to its own target. The customer
adds one firewall rule trusting it. The header is only sent to the
target's host and subdomains, and is dropped on redirects to other hosts
(`core/scan_headers.py`). Admins can rotate it.

Limits from the providers' docs: a Vercel Bypass rule skips the bot
protection ruleset but not Attack Challenge Mode or DDoS mitigations;
Cloudflare's Skip action works for Super Bot Fight Mode, but the free
plan's Bot Fight Mode can't be skipped by any rule.

The New Scan page also takes up to 5 custom headers, for example Vercel's
`x-vercel-protection-bypass` for a protected preview deployment.

## Lab targets (testing against practice sites)

Public practice sites such as testphp.vulnweb.com can't be verified on
the Domains page because you don't own them. List them in
`NYXEL_LAB_TARGETS` (comma-separated, in `DBAS_Engine/.env`) and restart:
admins can then scan them without verification, and the report records
the authorization as "Lab target listed by the server operator". Other
roles still need a verified domain. In SaaS mode the list only applies to
admins of the operator's own workspace, never to customers.

Only list sites whose owners explicitly invite public scanning.

The CLI never needs domain verification:

    .venv/bin/python DBAS_Engine/cli.py --target http://testphp.vulnweb.com/ \
        --confirm-authorized "Acunetix public test site"

## Optional scanner tools

- **nuclei** (the "Nuclei Scanner" module, in Standard and Deep scans):
  thousands of community checks for known CVEs, exposed panels and
  misconfigurations. Install it on the scanning server, then fetch the
  templates once (and periodically after):

  ```bash
  brew install nuclei        # or: go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
  nuclei -update-templates
  ```

  Without it the module is reported as skipped. Settings (config keys,
  CLI/engine only): `nuclei_rate_limit` (default 50 req/s),
  `nuclei_timeout` (default 1200 s), `nuclei_include_info`.

## Workspaces (multi-tenancy)

Every account belongs to exactly one workspace, and scans, reports,
domains, uploads, notification integrations, team members and finding
suppressions are only visible inside it. Roles (admin / analyst /
viewer) apply within the workspace.

- On first start after upgrading, every existing account, domain,
  invite and integration is put into one workspace
  (`NYXEL_DEFAULT_WORKSPACE_NAME`), and existing scan history and
  suppressions are filed under it.
- Finished scans are recorded in the `scan_records` table with their
  workspace. `reports/history_db.json` is still written (the CLI uses
  it); history entries it holds that aren't in `scan_records` (CLI scans)
  are filed under the default workspace at the next server start.
- The `X-API-Key` acts in the default (oldest) workspace.
- A forgotten password can be reset from the sign-in page; without SMTP
  the reset link is printed in the server console.

## Platform administration (SaaS mode)

Admins of the first (operator) workspace get a **Platform** page: totals,
revenue, every customer workspace with its members, balance, scans and
payments, manual credit adjustments (shown to the customer as
"Adjustment"), and **Suspend workspace**, which signs its members out,
blocks sign-in and new scans, and stops its running and queued scans. The
operator workspace itself can't be suspended. Other users get a 404 for
the `/api/platform/*` routes.

## Legal pages

`/legal/terms`, `/legal/acceptable-use`, `/legal/privacy` and
`/legal/refunds` are drafts in `DBAS_FRONTEND/src/lib/legalContent.ts`.
Before launch: fill in every `[bracketed]` placeholder (company name,
contact, jurisdiction, providers, retention periods), have a lawyer review
them, then set `LEGAL_DRAFT = false` to remove the draft banner and
rebuild the frontend. Public sign-up requires accepting the Terms and
Acceptable Use Policy; the time is stored on the user (`terms_accepted_at`).

## Credits and payments (SaaS mode)

- Each scan is charged when it starts (a scan refused by any check costs
  nothing). A scan that fails on Nyxel's side is refunded automatically;
  a scan the customer stops is not. PR-review scans cost a Code Review.
- The free trial is granted when a workspace owner verifies their email,
  once per workspace. The operator's own (default) workspace is never
  charged.
- Purchases: the browser opens Razorpay Checkout; credits are granted
  once the payment's signature is verified, by the browser's confirmation
  or by the webhook, whichever arrives first (never twice). Set up the
  webhook so a customer who closes the tab mid-payment still gets credits.
- Every change is a ledger row (`credit_entries`), shown on the Billing
  page. To adjust a balance by hand (goodwill, an invoice, a mistake):

  ```bash
  .venv/bin/python scripts/grant_credits.py customer@example.com 10 --note "Invoice #123"
  ```

## Security posture notes (read before exposing this past localhost)

- Every API route requires a logged-in session or the `X-API-Key`
  header; there is no unauthenticated mode.
- Scan targets are restricted at `/api/scan/start`
  (`core/target_policy.py`): no internal addresses unless
  `DBAS_ALLOW_INTERNAL_TARGETS` is set, never link-local/metadata, and
  Code Review only on server-extracted uploads. This is checked once at
  scan start; a hosted deployment should also block internal egress at
  the network/firewall level (DNS rebinding, redirects mid-crawl).
- Make the GitHub App private ("Only on this account" in its GitHub
  settings) or set `GITHUB_ALLOWED_ACCOUNTS`. Otherwise a user could
  connect another organization's installation of the same App.
- Scan reports contain plaintext operator-supplied secrets by design
  (see "Backing up" above) — the reports directory and every file in it
  are locked to owner-only permissions; don't loosen them.
- Roles are enforced server-side on every scan-mutating endpoint
  (`require_scan_write_access` in `server.py`) — `viewer` genuinely
  cannot start/stop scans or suppress findings via the API, not just
  via the UI being hidden.
- Logging out revokes that session server-side; changing a password ends
  every other session for that account.
- State is single-process: live scan state is in memory and history is a
  JSON file. Run exactly one backend process; a restart drops scans that
  were in progress.
