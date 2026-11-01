# Nyxel: AI-Augmented Vulnerability Assessment & Penetration Testing Platform

Nyxel is a unified, enterprise-grade Application Security Testing (AST) platform. It combines static code analysis (SAST), software composition analysis (SCA) with auto-remediation, and dynamic web application vulnerability testing (DAST) with browser automation and WAF evasion capabilities.

---

## 🚀 Key Features

### 1. Static Application Security Testing (SAST)
*   **Taint Tracking**: Analyzes python codebases via high-fidelity Semgrep rules, tracing inputs down to unsafe system sinks.
*   **Incremental Git-Diff Scans**: Scans only the modified lines of code inside a Git branch, completing audits in seconds for CI/CD PR integrations.
*   **Native Secrets Scanner**: Detects AWS, Google API, Slack webhooks, and PEM private keys using assignment entropy calculations (Shannon entropy > 3.8) with built-in report proof-of-concept redaction.

### 2. Software Composition (SCA) & Auto-Fix
*   **Dependency Audits**: Audits packages against fallback and live CVE databases.
*   **Auto-Remediation (`--sca-autofix`)**: Automatically edits package manifests (`requirements.txt`, `package.json`, `go.mod`) to upgrade vulnerable libraries to secure releases dynamically.

### 3. Dynamic Application Security Testing (DAST)
*   **Stealth Crawler**: Spawns humanized Playwright browsers to map dynamic routes, infinite-scroll lists, and login gates.
*   **Dynamic Auth Flow (`--login-flow`)**: Automates username, password, and custom button-click login sequences using JSON selectors to extract and inject cookies globally.
*   **API Spec Importer**: Automatically parses Swagger/OpenAPI specifications to scan target APIs directly.

### 4. WAF Evasion & Throttling
*   **Rate Limit Back-off**: Throttles HTTP execution automatically using exponential delays upon receiving HTTP `429` statuses.
*   **Obfuscated Payloads**: Catches WAF block codes (HTTP `403`/`406`) and automatically retries using double-URL, hex, and HTML entity encodings.

---

## 🛠️ Installation & Setup

### Prerequisites
*   **Python 3.8+**
*   **Node.js 24+** (for UI dashboard compilation)
*   **Docker** (Docker Desktop or equivalent, running) — required for Nyxel's own auth database (user accounts, roles, invites). `./run_nyxel.sh` starts this Postgres container for you automatically via `docker-compose.dev.yml`; scan execution itself doesn't need it, only login/team management (see [OPERATIONS.md](OPERATIONS.md)).

### 1. Backend Engine Setup
Clone the repository and run the setup scripts:
```bash
# Create virtual environment
python3 -m venv .venv
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Install Playwright browser engines
playwright install chromium
```

### 2. Frontend Dashboard Setup
```bash
cd DBAS_FRONTEND
npm install
```

---

## 💻 How to Run

### Option A: Local Interactive UI Dashboard
You can easily launch the web-based administrative console using the automated startup script:

```bash
./run_nyxel.sh
```
*(Starts the backend on `http://127.0.0.1:8000` and the dashboard on `http://localhost:8443` — open the dashboard URL in your browser)*

**Alternatively, for manual development mode:**

### Option B: Command Line Interface (CLI)
You can run scans directly from the terminal.

#### 1. Codebase SAST Scan
Scan a local directory for vulnerabilities and credentials:
```bash
python DBAS_Engine/cli.py --target /path/to/your/project
```

#### 2. Codebase Scan with Dependency Auto-Remediation
Scan a codebase and automatically upgrade vulnerable packages in manifests:
```bash
python DBAS_Engine/cli.py --target /path/to/your/project --sca-autofix
```

#### 3. Dynamic DAST Web Scan
Fuzz a live target website:
```bash
python DBAS_Engine/cli.py --target http://localhost:5000/test/sqli --max-pages 5
```

#### 4. DAST Web Scan with Authentication (Login Flow)
Log in and scan session-protected pages using a login flow config file:
```bash
python DBAS_Engine/cli.py --target http://localhost:5000/login --login-flow login_config.json
```

---

1.  **Start the Backend Daemon**:
    ```bash
    python DBAS_Engine/server.py
    ```
    *(Runs on `http://127.0.0.1:8000`)*

2.  **Start the Frontend App**:
    ```bash
    cd DBAS_FRONTEND
    npm run dev
    ```
    *(Accessible at `http://localhost:8443`)*

---

## 🔒 Production Deployment Configuration

For secure cloud deployments, configure the following environment variables on the backend:

| Variable | Description | Default |
| :--- | :--- | :--- |
| `DBAS_API_KEY` | Enforces header validation (`X-API-Key`) on all trigger requests | `""` (Open/Dev Mode) |
| `DBAS_MAX_SCANS` | Limits the maximum number of concurrent running scan threads | `3` |
| `DBAS_ALLOWED_ORIGINS` | Permitted CORS domains (comma separated) | Localhost ranges |

See **[OPERATIONS.md](OPERATIONS.md)** for the day-2 runbook: health checks, logs, backing up/restoring the auth database, and common failure modes.
