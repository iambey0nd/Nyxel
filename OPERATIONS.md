# Nyxel Operations Runbook

Practical day-2 operations for whoever is running this service — not a
feature overview (see `README.md` for that) and not a design rationale doc
(see the inline docstrings in `DBAS_Engine/core/` for those). This file
answers "how do I check it's healthy," "how do I back it up," and "what do
I do when X breaks."

## Starting / stopping

Backend: `python3 DBAS_Engine/server.py` (serves on `0.0.0.0:8000`).
Frontend: `npm --prefix DBAS_FRONTEND run dev` (dev) or serve
`DBAS_FRONTEND/dist/` (prebuilt production bundle) behind a reverse proxy.

Required running alongside it: Postgres, reachable at `DBAS_DATABASE_URL`
(see `docker-compose.dev.yml` for a local instance). Scan execution itself
does **not** depend on Postgres — only `/api/auth/*` and `/api/team/*`
(login, invites, roles) do. If Postgres is down, scans still run; logging
in and team management don't.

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

## Security posture notes (read before exposing this past localhost)

- `DBAS_API_KEY` unset means every API endpoint is unauthenticated for
  CLI/automation callers specifically — a logged-in user session still
  goes through the real per-user auth/RBAC system regardless. Set it
  before any non-localhost deployment.
- Scan reports contain plaintext operator-supplied secrets by design
  (see "Backing up" above) — the reports directory and every file in it
  are locked to owner-only permissions; don't loosen them.
- Roles are enforced server-side on every scan-mutating endpoint
  (`require_scan_write_access` in `server.py`) — `viewer` genuinely
  cannot start/stop scans or suppress findings via the API, not just
  via the UI being hidden.
