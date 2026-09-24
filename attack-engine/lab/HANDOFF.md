# 🤝 HANDOFF TO CREDENTIAL STUFFER DEVELOPER

Hey! Here's everything you need to test your credential stuffer.

## 🎯 What You're Testing Against

I've built a complete test target that simulates a real web application with:
- **500 user accounts** (some with weak passwords you'll find)
- **Rate limiting defense** (5 requests per 60 seconds per IP)
- **Complete logging** of every attack attempt
- **Automatic analysis** that explains your results

## 🚀 Setup (2 minutes)

### Step 1: Install Dependencies
```bash
cd credential_stuffing_test
pip install -r requirements.txt --break-system-packages
```

Or use the setup script:
```bash
chmod +x setup.sh
./setup.sh
```

### Step 2: Start the Target Server
```bash
python target_app.py
```

Keep this running in a terminal. You should see:
```
🎯 Credential Stuffing Test Target Started
🌐 Server running at: http://localhost:8000
```

### Step 3: Verify It's Working
```bash
# In a new terminal
python test_setup.py
```

If all tests pass, you're ready!

## 🎮 How to Attack It

### Target Information
- **URL:** `http://localhost:8000/login`
- **Method:** `POST`
- **Content-Type:** `application/json`
- **Body Format:**
  ```json
  {
    "username": "user@example.com",
    "password": "password123"
  }
  ```

### Response Codes
- **200** = Success! You found valid credentials
- **401** = Wrong password (try next one)
- **429** = Rate limited (defense activated)

### Sample Credentials to Use
I included `sample_credentials.txt` with 40+ username:password pairs.

**Some of these ARE valid** (the server has 10 users with weak passwords).

Format: `username:password` (one per line)

### Example Attack with curl
```bash
curl -X POST http://localhost:8000/login \
  -H "Content-Type: application/json" \
  -d '{"username":"user0@example.com","password":"password123"}'
```

## 🧪 Test Scenarios

### Test 1: Fast Attack (Should Get Blocked)
- **Config:** 10-50 requests/second
- **Expected:** First ~5 requests work, then 429 errors
- **Purpose:** Test if rate limiting activates

### Test 2: Slow Attack (May Bypass Defense)
- **Config:** 1 request every 15 seconds
- **Expected:** All requests complete (under rate limit)
- **Purpose:** Test if slow attacks can bypass defense

### Test 3: Find Valid Credentials
- **Config:** Use `sample_credentials.txt`
- **Expected:** Some 200 responses (10 valid combos exist)
- **Purpose:** Simulate real credential stuffing success

## 📊 Getting Your Results

### During the Attack
You can check real-time stats:
```bash
curl http://localhost:8000/metrics
```

### After the Attack
Run the analyzer (this is the cool part):
```bash
python analyze_attack.py
```

You'll get:
- ✅ How many attempts succeeded
- ❌ How many failed
- 🛡️ How many were blocked
- ⏱️ When defenses activated
- 📈 Attack timeline and patterns
- 💡 **Why your attack failed or succeeded**

### Example Output
```
📊 CREDENTIAL STUFFING ATTACK ANALYSIS REPORT
============================================================

Total Login Attempts:    1000
✅ Successful Logins:    8 (0.8%)
❌ Failed Logins:        492 (49.2%)
🛡️  Blocked by Defense:   500 (50.0%)

🛡️ DEFENSE EFFECTIVENESS
  Detection Delay: 0.52 seconds
  Requests Before Block: 6
  Block Effectiveness: 99.2%

💡 RECOMMENDATIONS
1. 🚨 ALERT: Credentials were compromised!
   - 8 accounts accessed with weak passwords
   - Defense activated but after some damage

2. ⚠️ Fast detection but some requests got through
   - Consider tightening rate limits
```

## 🔧 If You Need to Adjust the Target

Edit `target_app.py` at the top:

```python
RATE_LIMIT_REQUESTS = 5   # Change to make easier/harder
RATE_LIMIT_WINDOW = 60    # Change time window
ENABLE_RATE_LIMITING = True  # Set False to disable defense
```

Then restart the server.

## 🐛 Troubleshooting

**"Connection refused"**
→ Did you start `target_app.py`?

**"No attack data found"**
→ Make sure you're hitting `http://localhost:8000/login`

**"All requests return 429 immediately"**
→ Your attack is too fast. Try slowing down or disable rate limiting for testing.

**"No requests blocked"**
→ Your attack is too slow. Try increasing the rate.

## 📋 What to Send Back

After testing, send me:
1. Your attack configuration (rate, duration, etc.)
2. The analysis output from `analyze_attack.py`
3. Any issues you encountered

Or just run:
```bash
python analyze_attack.py
# Type 'y' when asked to save report
# Send me the generated JSON file
```

## 💡 Tips

1. **Start slow** - Test with 5-10 credentials first
2. **Check metrics** - Use `/metrics` endpoint to verify it's working
3. **Reset between tests** - `curl -X POST http://localhost:8000/reset`
4. **Use sample_credentials.txt** - It has valid combos built in
5. **Check the logs** - Server saves `login_attempts_*.json` when you stop it

## 📞 Questions?

- Read `README.md` for detailed docs
- Check `ARCHITECTURE.txt` to understand how it works
- Look at `test_setup.py` to see example requests

## 🎯 Success Criteria

Your credential stuffer should:
- ✅ Successfully send POST requests to `/login`
- ✅ Handle 200, 401, and 429 responses
- ✅ Try multiple credentials from a file
- ✅ Continue working even when rate limited
- ✅ Log results for analysis

---

**Ready? Let's test this thing!**

Start the server → Run your stuffer → Check results → Profit 📈
