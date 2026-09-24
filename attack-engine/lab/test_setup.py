"""
Quick test script to verify the target server is working
Run this after starting target_app.py to make sure everything is set up correctly
"""

import requests
import time
import json

def test_target_server():
    """Test that the target server is working"""
    
    base_url = "http://localhost:8000"
    
    print("🧪 Testing Credential Stuffing Target Server\n")
    print("=" * 60)
    
    # Test 1: Health check
    print("\n1️⃣  Testing health endpoint...")
    try:
        response = requests.get(f"{base_url}/")
        if response.status_code == 200:
            print("   ✅ Server is online")
            data = response.json()
            print(f"   📊 Users in database: {data['total_users']}")
            print(f"   🛡️  Rate limiting: {data['rate_limiting']}")
        else:
            print(f"   ❌ Unexpected response: {response.status_code}")
            return False
    except requests.exceptions.ConnectionError:
        print("   ❌ Cannot connect to server!")
        print("   💡 Make sure you started target_app.py first:")
        print("      python target_app.py")
        return False
    
    # Test 2: Valid login
    print("\n2️⃣  Testing valid login...")
    response = requests.post(
        f"{base_url}/login",
        json={"username": "user0@example.com", "password": "password123"}
    )
    if response.status_code == 200:
        print("   ✅ Valid login works (200 OK)")
    else:
        print(f"   ❌ Valid login failed: {response.status_code}")
        return False
    
    # Test 3: Invalid login
    print("\n3️⃣  Testing invalid login...")
    response = requests.post(
        f"{base_url}/login",
        json={"username": "user0@example.com", "password": "wrongpassword"}
    )
    if response.status_code == 401:
        print("   ✅ Invalid login rejected (401 Unauthorized)")
    else:
        print(f"   ❌ Unexpected response: {response.status_code}")
        return False
    
    # Test 4: Rate limiting
    print("\n4️⃣  Testing rate limiting (sending 10 rapid requests)...")
    blocked = False
    for i in range(10):
        response = requests.post(
            f"{base_url}/login",
            json={"username": f"test{i}@example.com", "password": "test"}
        )
        if response.status_code == 429:
            print(f"   ✅ Rate limit activated after {i+1} requests (429 Too Many Requests)")
            blocked = True
            break
        time.sleep(0.1)  # Small delay between requests
    
    if not blocked:
        print("   ⚠️  Rate limiting didn't activate")
        print("      (This is OK if requests were slow enough)")
    
    # Test 5: Metrics endpoint
    print("\n5️⃣  Testing metrics endpoint...")
    response = requests.get(f"{base_url}/metrics")
    if response.status_code == 200:
        data = response.json()
        print("   ✅ Metrics endpoint works")
        print(f"   📊 Total attempts recorded: {data['summary']['total_attempts']}")
    else:
        print(f"   ❌ Metrics endpoint failed: {response.status_code}")
        return False
    
    # Test 6: Reset endpoint
    print("\n6️⃣  Testing reset endpoint...")
    response = requests.post(f"{base_url}/reset")
    if response.status_code == 200:
        print("   ✅ Reset endpoint works")
    else:
        print(f"   ❌ Reset endpoint failed: {response.status_code}")
        return False
    
    print("\n" + "=" * 60)
    print("✅ ALL TESTS PASSED!")
    print("\n📝 Next steps:")
    print("   1. Run your credential stuffer against http://localhost:8000/login")
    print("   2. After the attack, run: python analyze_attack.py")
    print("\n💡 Example credential stuffer request:")
    print('   POST http://localhost:8000/login')
    print('   Body: {"username": "user@example.com", "password": "password123"}')
    print("\n📄 See README.md for detailed instructions")
    
    return True


if __name__ == "__main__":
    success = test_target_server()
    if not success:
        print("\n❌ Tests failed. Please check the error messages above.")
        exit(1)
