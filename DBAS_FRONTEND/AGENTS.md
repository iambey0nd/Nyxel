# Nyxel Frontend

React + Vite + Tailwind CSS v4 dashboard for the Nyxel security scanning platform.

## Development Server

Run `npm run dev` to start the Vite dev server on `$PORT` (default 8443). It proxies
`/api/*` requests to the Nyxel backend at `http://127.0.0.1:8000` (see `vite.config.ts`) —
start `python DBAS_Engine/server.py` separately for API calls to work.

## Project Structure

- `src/main.tsx` — React entrypoint, mounts `<App />` with the router and query client providers.
- `src/App.tsx` — Route definitions.
- `src/index.css` — Design tokens (CSS custom properties) and Tailwind v4 import.
- `src/lib/api.ts` — Typed API client for every Nyxel backend endpoint.
- `src/lib/types.ts` — TypeScript types matching the backend's actual response shapes.
- `src/components/ui/` — Design system primitives (Button, Card, Badge, Table, etc.).
- `src/components/layout/` — App shell (sidebar + topbar).
- `src/pages/` — One file per route: NewScan, LiveScan, Report, History.

## API Key

The dashboard authenticates with the login session cookie only. Never put
`DBAS_API_KEY` into the frontend (e.g. a `VITE_*` variable): anything Vite
builds is shipped to every visitor's browser, and that key bypasses role
checks. The key is for automation/CLI callers, sent as an `X-API-Key` header.

## Styling

Tailwind CSS v4 via `@tailwindcss/vite` — no separate Tailwind config file needed.
Design tokens (colors, spacing, shadows) live in `src/index.css` as CSS custom
properties on `:root`; components should use the Tailwind utilities mapped to
those tokens (see `tailwind.config` equivalent in `index.css`'s `@theme` block)
rather than hardcoding hex values.
