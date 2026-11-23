@echo off
setlocal enabledelayedexpansion

echo ==================================================
echo           Starting Nyxel Deployment Suite (Win)
echo ==================================================

:: Get the absolute directory of this script
set "BASE_DIR=%~dp0"
set "FRONTEND_DIR=%BASE_DIR%DBAS_FRONTEND"
set "ENGINE_DIR=%BASE_DIR%DBAS_Engine"

:: 1. Check if node_modules exists, run npm install if not
if not exist "%FRONTEND_DIR%\node_modules" (
    echo [*] Initializing frontend dependencies...
    cd /d "%FRONTEND_DIR%"
    call npm install
)

:: 2. Compile React frontend assets
echo [*] Compiling frontend production bundle...
cd /d "%FRONTEND_DIR%"
call npm run build

:: 3. Auto-initialize Python virtual environment if missing
if not exist "%BASE_DIR%.venv" (
    echo [*] Python virtual environment not found. Initializing...
    cd /d "%BASE_DIR%"
    python -m venv .venv
    echo [*] Upgrading pip...
    call "%BASE_DIR%.venv\Scripts\pip" install --upgrade pip
    echo [*] Installing Nyxel engine dependencies from requirements.txt...
    call "%BASE_DIR%.venv\Scripts\pip" install -r "%BASE_DIR%requirements.txt"
)

:: 4. Open browser tab to the localhost port
echo [*] Opening Nyxel Dashboard at http://localhost:8000...
start http://localhost:8000

:: Local install: scanning localhost/LAN apps is the normal use case.
:: A hosted deployment must NOT set this (see DBAS_Engine\core\target_policy.py).
if not defined DBAS_ALLOW_INTERNAL_TARGETS set "DBAS_ALLOW_INTERNAL_TARGETS=1"

:: 5. Boot FastAPI Backend
echo [*] Launching combined server...
cd /d "%ENGINE_DIR%"
call "%BASE_DIR%.venv\Scripts\python" server.py

endlocal
