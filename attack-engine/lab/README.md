# Credential Stuffing Test Target

A complete test environment for evaluating credential stuffing attacks and defense mechanisms.

## 📦 What's Included

1. **Target Application** (`target_app.py`) - A vulnerable web app with configurable rate limiting
2. **Attack Analyzer** (`analyze_attack.py`) - Comprehensive analysis tool that explains results
3. **Sample Credentials** (`sample_credentials.txt`) - Test credential list

## 🚀 Quick Start

### 1. Install Dependencies

```bash
pip install fastapi uvicorn requests --break-system-packages
```

### 2. Start the Target Server

```bash
python target_app.py
```

You should see:
```
============================================================
🎯 Credential Stuffing Test Target Started
============================================================
📊 Total users in database: 500
🛡️  Rate limiting: ENABLED
⚡ Rate limit: 5 requests per 60s
🌐 Server running at: http://localhost:8000
📈 Metrics endpoint: http://localhost:8000/metrics
============================================================
```

### 3. Run Your Credential Stuffer

Tell your teammate to point their credential stuffer at:
- **Target URL:** `http://localhost:8000/login`
- **Method:** POST
- **Body:** `{"username": "user@example.com", "password": "password123"}`

Example with curl:
```bash
curl -X POST http://localhost:8000/login \
  -H "Content-Type: application/json" \
  -d '{"username":"user0@example.com","password":"password123"}'
```

### 4. Analyze Results

After the attack runs, analyze it:

```bash
python analyze_attack.py
```

This will show:
- ✅ How many attempts succeeded
- ❌ How many failed
- 🛡️ How many were blocked by defenses
- ⏱️ When defenses activated
- 💡 Why the attack failed or succeeded
- 📊 Recommendations for improvement

## 📊 API Endpoints

### Login Endpoint
```
POST /login
Body: {"username": "email", "password": "pass"}

Responses:
- 200: Login successful (credentials valid)
- 401: Login failed (invalid credentials)
- 429: Rate limited (too many requests)
```

### Metrics Endpoint
```
GET /metrics

Returns real-time statistics about attacks
```

### Export Logs
```
GET /export-logs

Returns complete JSON logs of all attempts
```

### Reset State
```
POST /reset

Clears all logs and tracking (for fresh testing)
```

## 🎯 Understanding the Test Target

### User Database
- **500 fake users** (user0@example.com through user499@example.com)
- **10 users have weak passwords** (password123, qwerty, admin123, etc.)
- These weak passwords simulate compromised credentials from data breaches

### Rate Limiting Defense
- **Limit:** 5 requests per 60 seconds per IP address
- **Action:** Returns HTTP 429 when exceeded
- **Purpose:** Prevent rapid credential stuffing

### What Gets Logged
Every request logs:
- Timestamp
- Client IP
- Username attempted
- Success/Failure/Blocked status
- Response time (latency)
- Which defense triggered (if any)

## 🧪 Testing Scenarios

### Scenario 1: Fast Attack (Should Get Blocked)
Your teammate's credential stuffer should try:
- **Rate:** 10-50 requests per second
- **Expected:** First 5 requests succeed, then 429 blocks start
- **Analysis will show:** "Defense activated after X seconds"

### Scenario 2: Slow Attack (Might Bypass)
Try:
- **Rate:** 1 request every 15 seconds
- **Expected:** All requests complete (under rate limit)
- **Analysis will show:** "Defense never activated - attack too slow"

### Scenario 3: Multiple IPs (Distributed)
If their stuffer supports multiple source IPs:
- **Rate:** 5 req/s from 10 different IPs
- **Expected:** IP-based rate limiting less effective
- **Analysis will show:** "Distributed attack detected"

### Scenario 4: Finding Valid Credentials
Use `sample_credentials.txt` - it contains some valid combinations:
- **Expected:** Some 200 responses (successful logins)
- **Analysis will show:** "X credentials were compromised"

## 📈 Interpreting Results

### Success Rate
- **>1%** = Some valid credentials were found (attack partially succeeded)
- **0%** = No valid credentials found (attack failed)

### Block Rate
- **>80%** = Defenses working well
- **<50%** = Defenses too weak or attack was too slow/distributed
- **0%** = Defense never activated (attack under threshold)

### Detection Delay
- **<5 seconds** = Fast detection
- **5-15 seconds** = Moderate detection
- **>15 seconds** = Slow detection (attacker had time to try many credentials)

## 🔧 Configuration

Edit `target_app.py` to change defense settings:

```python
# At the top of target_app.py
RATE_LIMIT_REQUESTS = 5   # Change this
RATE_LIMIT_WINDOW = 60    # Change this
ENABLE_RATE_LIMITING = True  # Set to False to disable
```

After changing, restart the server:
```bash
# Stop with Ctrl+C
python target_app.py
```

## 📝 Example Analysis Output

```
📊 CREDENTIAL STUFFING ATTACK ANALYSIS REPORT
============================================================

📈 OVERVIEW
----------------------------------------------------------
Total Login Attempts:    1000
✅ Successful Logins:    8 (0.8%)
❌ Failed Logins:        492 (49.2%)
🛡️  Blocked by Defense:   500 (50.0%)
🌐 Unique IP Addresses:  1
⏱️  Average Latency:      12.45ms

🛡️  DEFENSE EFFECTIVENESS ANALYSIS
----------------------------------------------------------
✓ Rate Limiting: ENABLED
  Configuration: 5 requests per 60s
  Total Activations: 100

📊 Defense Performance:
  ⏱️  Detection Delay: 0.52 seconds
     (Time from first request to first block)
  🔢 Requests Before Block: 6
  ✋ Block Effectiveness: 99.2%
     (% of requests blocked after defense activation)

💡 RECOMMENDATIONS
----------------------------------------------------------
1. 🚨 ALERT: Credentials were compromised!
   - Some usernames had weak passwords that matched breach lists
   - Implement password strength requirements
   - Force password resets for affected accounts
   - Consider implementing additional auth factors (2FA/MFA)
```

## 🤝 For Your Teammate

### What They Need to Know

1. **Target URL:** `http://localhost:8000/login`
2. **Request Format:** 
   ```json
   {
     "username": "user@example.com",
     "password": "password123"
   }
   ```
3. **Response Codes:**
   - `200` = Success (found valid credentials)
   - `401` = Wrong password
   - `429` = Rate limited (defense activated)

4. **Use the sample credentials file:** It has some valid combinations built in

5. **After running their attack:** Just run `python analyze_attack.py`

### Debugging Tips

If connection fails:
```bash
# Check if server is running
curl http://localhost:8000

# Should return:
# {"status":"online","service":"Credential Stuffing Test Target"...}
```

If no data in analysis:
```bash
# Check metrics manually
curl http://localhost:8000/metrics
```

## 🎓 What This Tests

✅ Can credential stuffing bypass rate limiting?
✅ How fast does the defense detect attacks?
✅ How many requests get through before blocking?
✅ Does the defense degrade legitimate performance?
✅ Can distributed attacks (multiple IPs) bypass defenses?

## 📁 Output Files

When you stop the server (Ctrl+C), it saves:
- `login_attempts_TIMESTAMP.json` - All login attempts
- `defense_events_TIMESTAMP.json` - All defense activations
- `attack_analysis_TIMESTAMP.json` - Analysis report (if saved)

## 🔒 Important Notes

- This is for **testing only** in controlled environments
- The rate limiting is **intentionally basic** to demonstrate concepts
- Real production systems need multiple layers of defense
- This helps understand how credential stuffing works and how to defend against it

## 🐛 Troubleshooting

**"Connection refused"**
- Make sure target_app.py is running
- Check if port 8000 is available

**"No attack data found"**
- The credential stuffer hasn't run yet
- Or it's pointing to the wrong URL

**"Analysis shows 0% blocked"**
- Attack rate was too slow (under 5 requests per minute)
- Try increasing attack speed

**"All requests blocked immediately"**
- Rate limit might be too strict
- Or credential stuffer is sending requests too fast from single IP

---

**Ready to test?**
1. Start server: `python target_app.py`
2. Run attack: (your teammate's credential stuffer)
3. Analyze: `python analyze_attack.py`
