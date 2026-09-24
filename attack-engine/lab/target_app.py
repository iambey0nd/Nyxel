"""
Credential Stuffing Test Target
A vulnerable web application with basic rate limiting for testing credential stuffing attacks.
"""

from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse
from datetime import datetime, timedelta
from collections import defaultdict
import json
import uuid
import time
from typing import Dict, List
import asyncio

app = FastAPI(title="Credential Stuffing Test Target")

# ============================================================================
# CONFIGURATION
# ============================================================================

RATE_LIMIT_REQUESTS = 5  # Max requests per window
RATE_LIMIT_WINDOW = 60   # Window in seconds
ENABLE_RATE_LIMITING = True  # Toggle rate limiting on/off

# ============================================================================
# FAKE USER DATABASE (500 users)
# ============================================================================

def generate_users(count: int = 500) -> Dict[str, str]:
    """Generate fake user database"""
    users = {}
    # Add some common/weak passwords (these would be in breach lists)
    common_passwords = [
        "password123", "qwerty", "123456", "password", "admin123",
        "letmein", "welcome", "monkey", "dragon", "master"
    ]
    
    for i in range(count):
        email = f"user{i}@example.com"
        # 2% of users have weak passwords (credential stuffing will find these)
        if i % 50 == 0:
            users[email] = common_passwords[i % len(common_passwords)]
        else:
            users[email] = f"SecurePass_{uuid.uuid4().hex[:8]}"
    
    return users

USERS = generate_users(500)

# ============================================================================
# IN-MEMORY TRACKING
# ============================================================================

# Track rate limiting per IP
ip_request_times: Dict[str, List[datetime]] = defaultdict(list)

# Track all login attempts for analysis
login_attempts: List[Dict] = []

# Track defense activations
defense_events: List[Dict] = []

# ============================================================================
# RATE LIMITING LOGIC
# ============================================================================

def check_rate_limit(client_ip: str) -> tuple[bool, str]:
    """
    Check if client IP has exceeded rate limit.
    
    Returns:
        (is_allowed, reason) - True if request allowed, False if blocked
    """
    if not ENABLE_RATE_LIMITING:
        return True, "rate_limiting_disabled"
    
    now = datetime.utcnow()
    cutoff_time = now - timedelta(seconds=RATE_LIMIT_WINDOW)
    
    # Remove old requests outside the time window
    ip_request_times[client_ip] = [
        req_time for req_time in ip_request_times[client_ip]
        if req_time > cutoff_time
    ]
    
    # Check if over limit
    request_count = len(ip_request_times[client_ip])
    
    if request_count >= RATE_LIMIT_REQUESTS:
        # Log defense activation
        defense_events.append({
            "timestamp": now.isoformat(),
            "client_ip": client_ip,
            "defense_type": "rate_limit",
            "reason": f"exceeded_{RATE_LIMIT_REQUESTS}_requests_per_{RATE_LIMIT_WINDOW}s",
            "request_count": request_count
        })
        return False, "rate_limit_exceeded"
    
    # Log this request
    ip_request_times[client_ip].append(now)
    
    return True, "allowed"


# ============================================================================
# API ENDPOINTS
# ============================================================================

@app.get("/")
async def root():
    """Health check endpoint"""
    return {
        "status": "online",
        "service": "Credential Stuffing Test Target",
        "rate_limiting": "enabled" if ENABLE_RATE_LIMITING else "disabled",
        "total_users": len(USERS),
        "rate_limit": f"{RATE_LIMIT_REQUESTS} requests per {RATE_LIMIT_WINDOW}s"
    }


@app.post("/login")
async def login(request: Request):
    """
    Login endpoint - target for credential stuffing attacks
    """
    start_time = time.time()
    client_ip = request.client.host
    request_id = str(uuid.uuid4())[:8]
    
    try:
        # Parse request body
        try:
            data = await request.json()
        except:
            raise HTTPException(status_code=400, detail="Invalid JSON")
        
        username = data.get("username", "").strip()
        password = data.get("password", "")
        
        if not username or not password:
            raise HTTPException(status_code=400, detail="Username and password required")
        
        # ====================================================================
        # RATE LIMITING CHECK
        # ====================================================================
        
        is_allowed, rate_limit_reason = check_rate_limit(client_ip)
        
        if not is_allowed:
            # Rate limited - return 429
            latency_ms = (time.time() - start_time) * 1000
            
            log_entry = {
                "request_id": request_id,
                "timestamp": datetime.utcnow().isoformat(),
                "client_ip": client_ip,
                "username": username,
                "status": "BLOCKED",
                "status_code": 429,
                "reason": rate_limit_reason,
                "latency_ms": round(latency_ms, 2),
                "defense_triggered": "rate_limiter"
            }
            login_attempts.append(log_entry)
            
            raise HTTPException(
                status_code=429,
                detail={
                    "error": "Too many requests",
                    "retry_after": RATE_LIMIT_WINDOW
                }
            )
        
        # ====================================================================
        # CREDENTIAL VALIDATION
        # ====================================================================
        
        # Simulate database lookup delay (realistic timing)
        await asyncio.sleep(0.01)  # 10ms simulated DB query
        
        # Check credentials
        if username in USERS and USERS[username] == password:
            # SUCCESS
            latency_ms = (time.time() - start_time) * 1000
            token = str(uuid.uuid4())
            
            log_entry = {
                "request_id": request_id,
                "timestamp": datetime.utcnow().isoformat(),
                "client_ip": client_ip,
                "username": username,
                "status": "SUCCESS",
                "status_code": 200,
                "reason": "valid_credentials",
                "latency_ms": round(latency_ms, 2),
                "defense_triggered": None
            }
            login_attempts.append(log_entry)
            
            return JSONResponse(
                status_code=200,
                content={
                    "status": "success",
                    "message": "Login successful",
                    "token": token,
                    "username": username
                }
            )
        else:
            # FAILED - Invalid credentials
            latency_ms = (time.time() - start_time) * 1000
            
            log_entry = {
                "request_id": request_id,
                "timestamp": datetime.utcnow().isoformat(),
                "client_ip": client_ip,
                "username": username,
                "status": "FAILED",
                "status_code": 401,
                "reason": "invalid_credentials",
                "latency_ms": round(latency_ms, 2),
                "defense_triggered": None
            }
            login_attempts.append(log_entry)
            
            return JSONResponse(
                status_code=401,
                content={
                    "status": "failed",
                    "message": "Invalid username or password"
                }
            )
    
    except HTTPException:
        raise
    except Exception as e:
        # Unexpected error
        latency_ms = (time.time() - start_time) * 1000
        
        log_entry = {
            "request_id": request_id,
            "timestamp": datetime.utcnow().isoformat(),
            "client_ip": client_ip,
            "username": username if 'username' in locals() else "unknown",
            "status": "ERROR",
            "status_code": 500,
            "reason": str(e),
            "latency_ms": round(latency_ms, 2),
            "defense_triggered": None
        }
        login_attempts.append(log_entry)
        
        raise HTTPException(status_code=500, detail="Internal server error")


@app.get("/metrics")
async def get_metrics():
    """
    Get current metrics and statistics
    """
    total_attempts = len(login_attempts)
    
    if total_attempts == 0:
        return {
            "message": "No login attempts recorded yet",
            "total_attempts": 0
        }
    
    successful = sum(1 for attempt in login_attempts if attempt["status"] == "SUCCESS")
    failed = sum(1 for attempt in login_attempts if attempt["status"] == "FAILED")
    blocked = sum(1 for attempt in login_attempts if attempt["status"] == "BLOCKED")
    
    # Calculate average latency
    avg_latency = sum(attempt["latency_ms"] for attempt in login_attempts) / total_attempts
    
    # Get unique IPs
    unique_ips = len(set(attempt["client_ip"] for attempt in login_attempts))
    
    # Find first and last timestamp
    first_attempt = login_attempts[0]["timestamp"]
    last_attempt = login_attempts[-1]["timestamp"]
    
    return {
        "summary": {
            "total_attempts": total_attempts,
            "successful_logins": successful,
            "failed_logins": failed,
            "blocked_requests": blocked,
            "unique_ips": unique_ips,
            "avg_latency_ms": round(avg_latency, 2),
            "first_attempt": first_attempt,
            "last_attempt": last_attempt
        },
        "percentages": {
            "success_rate": round(successful / total_attempts * 100, 2),
            "failure_rate": round(failed / total_attempts * 100, 2),
            "block_rate": round(blocked / total_attempts * 100, 2)
        },
        "defense": {
            "rate_limiting_enabled": ENABLE_RATE_LIMITING,
            "rate_limit": f"{RATE_LIMIT_REQUESTS} requests per {RATE_LIMIT_WINDOW}s",
            "defense_activations": len(defense_events)
        }
    }


@app.get("/export-logs")
async def export_logs():
    """
    Export all logs for analysis
    """
    return {
        "login_attempts": login_attempts,
        "defense_events": defense_events,
        "total_records": len(login_attempts)
    }


@app.post("/reset")
async def reset_state():
    """
    Reset all tracking state (for fresh testing)
    """
    global login_attempts, defense_events, ip_request_times
    
    login_attempts.clear()
    defense_events.clear()
    ip_request_times.clear()
    
    return {
        "status": "success",
        "message": "All state cleared. Ready for new test."
    }


# ============================================================================
# STARTUP/SHUTDOWN
# ============================================================================

@app.on_event("startup")
async def startup_event():
    """Save logs on startup"""
    print("=" * 60)
    print("🎯 Credential Stuffing Test Target Started")
    print("=" * 60)
    print(f"📊 Total users in database: {len(USERS)}")
    print(f"🛡️  Rate limiting: {'ENABLED' if ENABLE_RATE_LIMITING else 'DISABLED'}")
    print(f"⚡ Rate limit: {RATE_LIMIT_REQUESTS} requests per {RATE_LIMIT_WINDOW}s")
    print(f"🌐 Server running at: http://localhost:8000")
    print(f"📈 Metrics endpoint: http://localhost:8000/metrics")
    print("=" * 60)


@app.on_event("shutdown")
async def shutdown_event():
    """Save logs on shutdown"""
    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    
    # Save login attempts
    with open(f"login_attempts_{timestamp}.json", "w") as f:
        json.dump(login_attempts, f, indent=2)
    
    # Save defense events
    with open(f"defense_events_{timestamp}.json", "w") as f:
        json.dump(defense_events, f, indent=2)
    
    print(f"\n💾 Logs saved: login_attempts_{timestamp}.json")
    print(f"💾 Logs saved: defense_events_{timestamp}.json")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
