#!/usr/bin/env bash
# Single-command Nyxel launcher -- run from anywhere, e.g.:
#   ~/Downloads/DBAS-FINAL/run_nyxel.sh
#       Starts the product itself: backend (FastAPI) + dashboard (React).
#       Nothing is scanned -- this just brings the app up so you can drive
#       it from the UI. Runs in the foreground; Ctrl+C stops both.
#
#   ~/Downloads/DBAS-FINAL/run_nyxel.sh --target https://... [any cli.py flag]
#       Advanced/CLI use: runs a scan directly via cli.py instead of
#       starting the app. Passed straight through, see --help.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENGINE_DIR="$SCRIPT_DIR/DBAS_Engine"
FRONTEND_DIR="$SCRIPT_DIR/DBAS_FRONTEND"
VENV_PY="$SCRIPT_DIR/.venv/bin/python3"
SECRETS_FILE="$SCRIPT_DIR/.dbas_secrets.env"
BACKEND_PORT=8000
FRONTEND_PORT=8443

if [ ! -x "$VENV_PY" ]; then
    echo "[!] Python venv not found at $VENV_PY -- has the project moved?" >&2
    exit 1
fi

if [ -f "$SECRETS_FILE" ]; then
    set -a
    # shellcheck disable=SC1090
    source "$SECRETS_FILE"
    set +a
fi

# Local install: scanning apps on localhost/your LAN is the normal use case.
# A hosted deployment must NOT set this (see core/target_policy.py).
export DBAS_ALLOW_INTERNAL_TARGETS="${DBAS_ALLOW_INTERNAL_TARGETS:-1}"

# ── Advanced mode: args given -> run a scan via cli.py directly ────────────
if [ "$#" -gt 0 ]; then
    cd "$ENGINE_DIR"
    exec "$VENV_PY" cli.py "$@"
fi

# ── Default mode: start the product (backend + dashboard) ──────────────────
port_in_use() { lsof -i ":$1" -sTCP:LISTEN >/dev/null 2>&1; }

if port_in_use "$BACKEND_PORT"; then
    echo "[!] Port $BACKEND_PORT is already in use -- is Nyxel already running?" >&2
    echo "    Check with: lsof -i :$BACKEND_PORT" >&2
    exit 1
fi
if port_in_use "$FRONTEND_PORT"; then
    echo "[!] Port $FRONTEND_PORT is already in use -- is Nyxel already running?" >&2
    echo "    Check with: lsof -i :$FRONTEND_PORT" >&2
    exit 1
fi

if ! docker info >/dev/null 2>&1; then
    echo "[!] Docker isn't running -- start Docker Desktop first (needed for the app's own auth database)." >&2
    exit 1
fi

echo "[*] Starting Nyxel's auth database..."
docker compose -f "$SCRIPT_DIR/docker-compose.dev.yml" up -d

echo "[*] Starting backend (FastAPI) on :$BACKEND_PORT..."
(cd "$ENGINE_DIR" && exec "$VENV_PY" -m uvicorn server:app --host 127.0.0.1 --port "$BACKEND_PORT") &
BACKEND_PID=$!

echo "[*] Starting dashboard (React) on :$FRONTEND_PORT..."
(cd "$FRONTEND_DIR" && exec npm run dev -- --port "$FRONTEND_PORT") &
FRONTEND_PID=$!

cleanup() {
    echo ""
    echo "[*] Stopping Nyxel..."
    kill "$BACKEND_PID" "$FRONTEND_PID" 2>/dev/null || true
    wait "$BACKEND_PID" "$FRONTEND_PID" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

sleep 3
echo ""
echo "[✓] Dashboard:  http://localhost:$FRONTEND_PORT"
echo "[✓] Backend:    http://127.0.0.1:$BACKEND_PORT"
echo ""
echo "    (worldmonitor, the demo scan target, is separate -- start it with"
echo "     the 'New Scan' flow in the dashboard, or manually if needed)"
echo ""
echo "Press Ctrl+C to stop both."
wait
