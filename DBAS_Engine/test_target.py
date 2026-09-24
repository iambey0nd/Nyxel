from flask import Flask, request, jsonify, render_template_string, redirect, make_response
import hashlib

app = Flask(__name__)

# Dummy valid credentials
VALID_CREDS = {
    "admin": "password123",
    "root": "toor",
    "testuser": "testpass"
}

# Rate limiting simulation
request_counter = 0

LOGIN_HTML = """
<!DOCTYPE html>
<html>
<head><title>Login</title></head>
<body>
    <h2>Test Login</h2>
    <form id="login-form" method="POST" action="/login">
        <label>Username:</label><br>
        <input type="text" id="username" name="username"><br>
        <label>Password:</label><br>
        <input type="password" id="password" name="password"><br><br>
        <input type="submit" value="Log In">
    </form>
    <br>
    <a href="/about">About Us</a> | <a href="/contact">Contact</a>
    <br><br>
    <h4>Developer & Testing Links:</h4>
    <ul>
        <li><a href="/search?q=test">Vulnerable Search (SQLi)</a></li>
        <li><a href="/welcome?name=Tester">Vulnerable Welcome (XSS)</a></li>
        <li><a href="/api/v1/users/1">Vulnerable Profile (IDOR)</a></li>
        <li><a href="/redirect?url=https://google.com">Vulnerable Redirect (Open Redirect)</a></li>
        <li><a href="/api/v1/rate-limit-test">Rate Limit Testing Endpoint</a></li>
    </ul>
</body>
</html>
"""

ABOUT_HTML = "<html><body><h2>About</h2><p>DBAS Test Target App.</p><a href='/login'>Back</a></body></html>"
CONTACT_HTML = "<html><body><h2>Contact</h2><p>Email: admin@test.local</p><a href='/login'>Back</a></body></html>"

@app.before_request
def rate_limit():
    global request_counter
    # Only simulate rate limiting on a specific endpoint to avoid blocking general scans
    if request.path == '/api/v1/rate-limit-test':
        request_counter += 1
        if 10 < request_counter <= 20:
            return jsonify({"error": "Too Many Requests"}), 429
        elif request_counter > 20:
            request_counter = 0

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'GET':
        return render_template_string(LOGIN_HTML)
        
    data = {}
    if request.is_json:
        data = request.get_json()
    else:
        data = request.form

    username = data.get('username', '')
    password = data.get('password', '')
    hash_auth = data.get('hash_auth', False)

    if not username or not password:
        return jsonify({"error": "Missing credentials", "success": False}), 400

    # Rainbow table pass-the-hash vulnerability
    if hash_auth:
        valid_password = VALID_CREDS.get(username)
        if valid_password:
            valid_hash = hashlib.sha256(valid_password.encode('utf-8')).hexdigest()
            if valid_hash == password:
                resp = make_response(jsonify({"message": f"Welcome {username}", "success": True, "token": "abcdef12345"}))
                resp.set_cookie('session', 'abcdef12345')
                return resp, 200
        return jsonify({"error": "Invalid hash", "success": False}), 401

    # Standard check for Cred Stuffing / Dictionary Attack / Fairness
    if VALID_CREDS.get(username) == password:
        resp = make_response(jsonify({"message": f"Welcome {username}", "success": True, "token": "abcdef12345"}))
        resp.set_cookie('session', 'abcdef12345')
        return resp, 200

    return jsonify({"error": "Invalid username or password", "success": False}), 401

@app.route('/protected', methods=['GET'])
def protected():
    # Session Auditor checks if this is accessible
    session_token = request.cookies.get('session')
    if session_token == 'abcdef12345':
        return jsonify({"message": "Protected data access granted."}), 200
    return jsonify({"error": "Unauthorized"}), 401

@app.route('/logout', methods=['GET', 'POST'])
def logout():
    # Session Auditor calls this to test token replay
    resp = make_response(jsonify({"message": "Logged out successfully."}))
    resp.set_cookie('session', '', expires=0)
    return resp, 200

@app.route('/about', methods=['GET'])
def about():
    return render_template_string(ABOUT_HTML)

@app.route('/contact', methods=['GET'])
def contact():
    return render_template_string(CONTACT_HTML)

# --- VULNERABLE ENDPOINTS FOR ACTIVE SCANNING AUDITS ---

@app.route('/search', methods=['GET'])
def search():
    # Vulnerable to SQL Injection (Raw SQLite simulation or simple pattern match check)
    q = request.args.get('q', '')
    # Simulate SQL injection response
    if "'" in q or "UNION" in q or "OR 1=1" in q:
        return jsonify({
            "results": [
                {"id": 1, "username": "admin", "secret_flag": "SQLI_SUCCESS_FLAG_123"},
                {"id": 2, "username": "testuser", "secret_flag": "FLAG_ABC"}
            ],
            "query_executed": f"SELECT * FROM users WHERE username LIKE '%{q}%'"
        }), 200
    return jsonify({"results": [], "query_executed": f"SELECT * FROM users WHERE username LIKE '%{q}%'"}), 200

@app.route('/welcome', methods=['GET'])
def welcome():
    # Vulnerable to Reflected XSS (returns name parameter unencoded)
    name = request.args.get('name', '')
    return make_response(f"<html><body><h1>Welcome {name}</h1></body></html>"), 200

@app.route('/api/v1/users/<user_id>', methods=['GET'])
def get_user_profile(user_id):
    # Vulnerable to IDOR (Accesses user profile without checking authorization)
    # Simple IDOR check mapping IDs to mock data
    mock_users = {
        "1": {"id": 1, "username": "admin", "email": "admin@test.local", "role": "admin"},
        "2": {"id": 2, "username": "testuser", "email": "test@test.local", "role": "user"}
    }
    profile = mock_users.get(user_id)
    if profile:
        return jsonify(profile), 200
    return jsonify({"error": "User not found"}), 404

@app.route('/redirect', methods=['GET'])
def open_redirect():
    # Vulnerable to Open Redirect
    target = request.args.get('url', request.args.get('next', ''))
    if target:
        return redirect(target)
    return "Missing redirect parameter", 400


if __name__ == '__main__':
    print("[*] Starting vulnerable test app on port 5555...")
    app.run(host='0.0.0.0', port=5555)
