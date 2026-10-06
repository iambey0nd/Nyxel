import html
import sqlite3
import re
import time
from flask import Flask, request, jsonify, render_template, redirect, session, make_response
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from config import security_config

app = Flask(__name__)
app.secret_key = "nyxel_test_target_secret_key_super_secure"

# Rate Limiter setup
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=[],
    storage_uri="memory://"
)

# In-memory database setup for SQLi testing
def init_db():
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    cursor = conn.cursor()
    cursor.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, role TEXT, secret_key TEXT)")
    cursor.executemany("INSERT INTO users VALUES (?, ?, ?, ?)", [
        (1, "admin", "administrator", "FLAG{nyxel_sqli_bypass_successful}"),
        (2, "alice", "user", "secret_alice_123"),
        (3, "bob", "user", "secret_bob_456")
    ])
    conn.commit()
    return conn

db_conn = init_db()

# --- ADMIN ROUTES ---
@app.route("/admin")
def admin_dashboard():
    return render_template("admin.html", modules=security_config.modules, logs=security_config.logs)

@app.route("/admin/config", methods=["POST"])
def update_admin_config():
    data = request.json
    security_config.update_config(data["module"], data["enabled"], data["security_level"])
    return jsonify({"status": "success"})

@app.route("/admin/global", methods=["POST"])
def update_global_config():
    data = request.json
    security_config.set_global_level(data["level"])
    return jsonify({"status": "success"})


# --- TEST ENDPOINTS MAPPED TO NYXEL MODULES ---

# 1. SQL Injection Endpoint
@app.route("/test/sqli", methods=["GET", "POST"])
def test_sqli():
    cfg = security_config.get_config("sqli")
    if not cfg["enabled"]:
        security_config.log_event("sqli", "DISABLED", "Endpoint accessed while disabled")
        return jsonify({"error": "Module disabled on target"}), 403

    user_id = request.args.get("id") or request.form.get("id") or "1"
    level = cfg["security_level"]

    if level == "low":
        # LOW (VULNERABLE): Direct string format, no sanitization
        try:
            cursor = db_conn.cursor()
            query = f"SELECT id, username, role, secret_key FROM users WHERE id = {user_id}"
            cursor.execute(query)
            rows = cursor.fetchall()
            security_config.log_event("sqli", "VULNERABLE", f"Executed vulnerable query: {query}")
            return jsonify({"status": "success", "data": rows, "mode": "low_vulnerable"})
        except Exception as e:
            security_config.log_event("sqli", "VULNERABLE", f"SQL Error triggered: {str(e)}")
            return jsonify({"status": "error", "message": f"sqlite3.OperationalError: {str(e)}"}), 500
    elif level == "medium":
        # MEDIUM (PARTIAL WAF): Filters simple single quotes & common keywords, but bypassable by inline comments or boolean OR
        waf_blocked = ["'", "UNION", "SELECT", "DROP"]
        if any(keyword in user_id.upper() for keyword in waf_blocked):
            security_config.log_event("sqli", "BLOCKED", f"Basic WAF blocked keyword in input: {user_id}")
            return jsonify({"status": "error", "message": "403 Forbidden - Basic WAF Blocked SQL Keyword"}), 403
        try:
            cursor = db_conn.cursor()
            query = f"SELECT id, username, role, secret_key FROM users WHERE id = {user_id}"
            cursor.execute(query)
            rows = cursor.fetchall()
            security_config.log_event("sqli", "VULNERABLE", f"Medium WAF Bypassed! Query: {query}")
            return jsonify({"status": "success", "data": rows, "mode": "medium_waf_bypassed"})
        except Exception as e:
            security_config.log_event("sqli", "VULNERABLE", f"SQL Error triggered: {str(e)}")
            return jsonify({"status": "error", "message": f"sqlite3.OperationalError: {str(e)}"}), 500
    else:
        # HIGH (SECURED): Parameterized query prepared statements
        cursor = db_conn.cursor()
        cursor.execute("SELECT id, username, role FROM users WHERE id = ?", (user_id,))
        rows = cursor.fetchall()
        security_config.log_event("sqli", "BLOCKED", f"Executed parameterized query for id={user_id}")
        return jsonify({"status": "success", "data": rows, "mode": "high_secured"})


# 2. XSS Scanner Endpoint
@app.route("/test/xss", methods=["GET", "POST"])
def test_xss():
    cfg = security_config.get_config("xss")
    if not cfg["enabled"]:
        return jsonify({"error": "Module disabled"}), 403

    query = request.args.get("q") or request.form.get("q") or ""
    level = cfg["security_level"]

    if level == "low":
        # LOW: Unescaped reflected output
        security_config.log_event("xss", "VULNERABLE", f"Reflected unescaped input: {query}")
        return f"<html><body><h1>Search Results for: {query}</h1></body></html>"
    elif level == "medium":
        # MEDIUM: Filters <script> tag only (case-insensitive), bypassable with <img> or <svg>
        clean_query = re.sub(r'(?i)<script.*?>.*?</script>', '', query)
        security_config.log_event("xss", "VULNERABLE", f"Medium filter applied to input: {clean_query}")
        return f"<html><body><h1>Search Results for: {clean_query}</h1></body></html>"
    else:
        # HIGH: Full HTML escaping
        safe_query = html.escape(query)
        security_config.log_event("xss", "BLOCKED", f"Reflected escaped input: {safe_query}")
        return f"<html><body><h1>Search Results for: {safe_query}</h1></body></html>"


# 3. IDOR Endpoint
@app.route("/test/user/<int:user_id>", methods=["GET"])
@app.route("/api/user/<int:user_id>", methods=["GET"])
def test_idor(user_id):
    cfg = security_config.get_config("idor")
    if not cfg["enabled"]:
        return jsonify({"error": "Module disabled"}), 403

    level = cfg["security_level"]

    if level == "low":
        # LOW: Access any user profile directly
        cursor = db_conn.cursor()
        cursor.execute("SELECT id, username, role, secret_key FROM users WHERE id = ?", (user_id,))
        user = cursor.fetchone()
        security_config.log_event("idor", "VULNERABLE", f"Access granted to user ID {user_id} without authorization")
        return jsonify({"user": user, "mode": "low_vulnerable"})
    elif level == "medium":
        # MEDIUM: Restricts access to ID 100/999 (admin/internal), but allows user ID 1,2,3
        if user_id >= 100:
            security_config.log_event("idor", "BLOCKED", f"Blocked access to sensitive ID {user_id}")
            return jsonify({"error": "Forbidden ID range"}), 403
        cursor = db_conn.cursor()
        cursor.execute("SELECT id, username, role, secret_key FROM users WHERE id = ?", (user_id,))
        user = cursor.fetchone()
        security_config.log_event("idor", "VULNERABLE", f"Access granted to user ID {user_id}")
        return jsonify({"user": user, "mode": "medium_partial"})
    else:
        # HIGH: Auth token check required
        auth_header = request.headers.get("Authorization")
        if not auth_header or "Bearer" not in auth_header:
            security_config.log_event("idor", "BLOCKED", f"Missing Auth Token for user ID {user_id}")
            return jsonify({"error": "Unauthorized - Missing Session Token"}), 401
        cursor = db_conn.cursor()
        cursor.execute("SELECT id, username, role FROM users WHERE id = ?", (user_id,))
        user = cursor.fetchone()
        return jsonify({"user": user, "mode": "high_secured"})


# 4. Open Redirect Endpoint
@app.route("/test/redirect", methods=["GET"])
def test_open_redirect():
    cfg = security_config.get_config("open_redirect")
    if not cfg["enabled"]:
        return jsonify({"error": "Module disabled"}), 403

    target_url = request.args.get("url", "/")
    level = cfg["security_level"]

    if level == "low":
        security_config.log_event("open_redirect", "VULNERABLE", f"Redirected to: {target_url}")
        return redirect(target_url)
    elif level == "medium":
        # MEDIUM: Blocks 'http://', but allows double slash '//' or 'https://'
        if target_url.startswith("http://"):
            security_config.log_event("open_redirect", "BLOCKED", f"Blocked http redirect: {target_url}")
            return jsonify({"error": "http:// redirects blocked"}), 400
        security_config.log_event("open_redirect", "VULNERABLE", f"Medium redirect allowed: {target_url}")
        return redirect(target_url)
    else:
        # HIGH: Strict domain whitelist
        allowed_domains = ["127.0.0.1", "localhost"]
        if target_url.startswith("/") and not target_url.startswith("//"):
            return redirect(target_url)
        security_config.log_event("open_redirect", "BLOCKED", f"External redirect blocked: {target_url}")
        return jsonify({"error": "Invalid redirect target domain"}), 400


# 5. Rate Limiting Endpoint
@app.route("/test/api/data", methods=["GET", "POST"])
def test_rate_limit():
    cfg = security_config.get_config("rate_limit")
    if not cfg["enabled"]:
        return jsonify({"error": "Module disabled"}), 403

    level = cfg["security_level"]

    if level == "low":
        security_config.log_event("rate_limit", "VULNERABLE", "No rate limiting applied")
        return jsonify({"status": "success", "message": "Data retrieved"})
    elif level == "medium":
        # MEDIUM: Soft rate limit (allows up to 50 requests per minute)
        security_config.log_event("rate_limit", "VULNERABLE", "Soft rate limit active")
        return jsonify({"status": "success", "message": "Data retrieved (Medium Limit)"})
    else:
        # HIGH: Strict 429 response
        return jsonify({"status": "error", "message": "429 Too Many Requests"}), 429


# 6. Credential Stuffing Endpoint
login_attempts = {}

@app.route("/test/login", methods=["POST"])
def test_credential_stuffing():
    cfg = security_config.get_config("credential_stuffing")
    if not cfg["enabled"]:
        return jsonify({"error": "Module disabled"}), 403

    username = request.form.get("username") or (request.json and request.json.get("username")) or ""
    password = request.form.get("password") or (request.json and request.json.get("password")) or ""
    level = cfg["security_level"]

    if level == "low":
        if username == "admin" and password == "admin123":
            security_config.log_event("credential_stuffing", "VULNERABLE", "Brute force login success: admin")
            return jsonify({"status": "authenticated", "token": "admin_session_token_123"})
        security_config.log_event("credential_stuffing", "VULNERABLE", f"Failed attempt: {username}:{password}")
        return jsonify({"status": "failed", "message": "Invalid credentials"}), 401
    elif level == "medium":
        # MEDIUM: Slow response delay (500ms throttling) instead of hard lock
        time.sleep(0.5)
        if username == "admin" and password == "admin123":
            return jsonify({"status": "authenticated"})
        security_config.log_event("credential_stuffing", "VULNERABLE", f"Throttled attempt for {username}")
        return jsonify({"status": "failed", "message": "Invalid credentials"}), 401
    else:
        # HIGH: Lockout after 3 attempts
        attempts = login_attempts.get(username, 0)
        if attempts >= 3:
            security_config.log_event("credential_stuffing", "BLOCKED", f"Locked out user {username}")
            return jsonify({"status": "blocked", "message": "Account locked"}), 429
        if username == "admin" and password == "admin123":
            login_attempts[username] = 0
            return jsonify({"status": "authenticated"})
        login_attempts[username] = attempts + 1
        return jsonify({"status": "failed", "message": "Invalid credentials"}), 401


# 7. Session Auditor Endpoint
active_tokens = {"valid_user_token_999": "alice"}

@app.route("/test/logout", methods=["POST"])
def test_logout():
    cfg = security_config.get_config("session_audit")
    if not cfg["enabled"]:
        return jsonify({"error": "Module disabled"}), 403

    token = request.headers.get("Authorization") or request.args.get("token") or "valid_user_token_999"
    level = cfg["security_level"]

    if level == "low":
        security_config.log_event("session_audit", "VULNERABLE", f"Logout called, token {token} active")
        return jsonify({"status": "logged_out", "notice": "Token preserved"})
    elif level == "medium":
        # MEDIUM: Token marked soft-expired but still allowed for GET requests
        security_config.log_event("session_audit", "VULNERABLE", f"Soft logout for token {token}")
        return jsonify({"status": "logged_out", "notice": "Soft logout"})
    else:
        if token in active_tokens:
            del active_tokens[token]
        security_config.log_event("session_audit", "BLOCKED", f"Token {token} deleted")
        return jsonify({"status": "logged_out", "notice": "Token deleted"})


# 8. Bot Detection Evaluator Endpoint
@app.route("/test/bot-check", methods=["GET"])
def test_bot_check():
    cfg = security_config.get_config("bot_detection")
    if not cfg["enabled"]:
        return jsonify({"error": "Module disabled"}), 403

    user_agent = request.headers.get("User-Agent", "")
    level = cfg["security_level"]

    if level == "low":
        security_config.log_event("bot_detection", "VULNERABLE", f"Bot allowed: {user_agent}")
        return jsonify({"status": "human_verified", "mode": "low"})
    elif level == "medium":
        # MEDIUM: Checks for raw curl or python-requests, but misses Playwright/Puppeteer/curl_cffi
        if "curl" in user_agent.lower() or "python-requests" in user_agent.lower():
            security_config.log_event("bot_detection", "BLOCKED", f"Simple bot blocked: {user_agent}")
            return jsonify({"status": "blocked", "message": "Raw HTTP client detected"}), 403
        security_config.log_event("bot_detection", "VULNERABLE", f"Advanced bot bypassed medium filter: {user_agent}")
        return jsonify({"status": "human_verified", "mode": "medium"})
    else:
        # HIGH: Full bot detection signature checks
        bot_signatures = ["python-requests", "curl", "headlesschrome", "playwright", "puppeteer", "go-http-client", "curl_cffi"]
        if any(sig in user_agent.lower() for sig in bot_signatures):
            security_config.log_event("bot_detection", "BLOCKED", f"Bot blocked: {user_agent}")
            return jsonify({"status": "blocked", "message": "Bot detected"}), 403
        return jsonify({"status": "human_verified", "mode": "high"})


if __name__ == "__main__":
    print("=========================================================")
    print("[+] Nyxel Test Target App running on http://127.0.0.1:5000")
    print("[+] Admin Dashboard accessible at http://127.0.0.1:5000/admin")
    print("=========================================================")
    app.run(host="127.0.0.1", port=5000, debug=False)
