#!/bin/bash

# Exit immediately if a command exits with a non-zero status
set -e

# Get the absolute path of the workspace directory
BASE_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
FRONTEND_DIR="$BASE_DIR/DBAS_FRONTEND"
ENGINE_DIR="$BASE_DIR/DBAS_Engine"

echo "=================================================="
echo "          Starting DBAS Deployment Suite         "
echo "=================================================="

# 0. Preflight: fail with a clear message instead of a raw "command not found"
for cmd in python3 node npm; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "[!] Required tool '$cmd' was not found on PATH. Install it and re-run this script."
        exit 1
    fi
done

# 1. Check if node_modules exists, run npm install if not
if [ ! -d "$FRONTEND_DIR/node_modules" ]; then
    echo "[*] Initializing frontend dependencies..."
    cd "$FRONTEND_DIR" && npm install
fi

# 2. Compile React frontend assets
echo "[*] Compiling frontend production bundle..."
cd "$FRONTEND_DIR"
npm run build

# 3. Auto-initialize Python virtual environment if missing OR broken.
# A folder existing at .venv is not enough: if this project folder was ever
# moved or renamed, the venv's interpreter shebangs/symlinks point at a path
# that no longer exists, and every command in .venv/bin silently fails. Verify
# the interpreter actually runs, not just that the directory is there.
# NOTE: this must be .venv (not venv) -- that's the environment the rest of
# the project (git pre-push hook, dev workflow) already uses, so reusing it
# here avoids silently maintaining two separate dependency sets.
NEED_VENV_REBUILD=0
if [ ! -d "$BASE_DIR/.venv" ]; then
    NEED_VENV_REBUILD=1
elif ! "$BASE_DIR/.venv/bin/python3" -c "import sys" >/dev/null 2>&1; then
    echo "[!] Existing venv at $BASE_DIR/.venv appears broken (likely stale after a folder move/rename). Rebuilding..."
    rm -rf "$BASE_DIR/.venv"
    NEED_VENV_REBUILD=1
fi

if [ "$NEED_VENV_REBUILD" -eq 1 ]; then
    echo "[*] Python virtual environment not found or broken. Initializing..."
    python3 -m venv "$BASE_DIR/.venv"
    echo "[*] Upgrading pip..."
    "$BASE_DIR/.venv/bin/pip" install --upgrade pip
    echo "[*] Installing DBAS engine dependencies from requirements.txt..."
    "$BASE_DIR/.venv/bin/pip" install -r "$BASE_DIR/requirements.txt"
fi

# 4. Open browser tab to the localhost port in 1.5 seconds (gives server time to bind)
echo "[*] Opening DBAS Dashboard at http://localhost:8000..."
if [[ "$OSTYPE" == "darwin"* ]]; then
    (sleep 1.5 && open http://localhost:8000) &
elif [[ "$OSTYPE" == "linux-gnu"* ]]; then
    (sleep 1.5 && xdg-open http://localhost:8000) &
fi

# 5. Boot FastAPI Backend (which now hosts the built React app at /)
echo "[*] Launching combined server..."
cd "$ENGINE_DIR"
"$BASE_DIR/.venv/bin/python3" server.py
