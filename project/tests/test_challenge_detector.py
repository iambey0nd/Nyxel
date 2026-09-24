import pytest
from bot_evaluator.challenge_detector import detect

def test_detect_cloudflare_turnstile():
    body = "<html><body>challenges.cloudflare.com/turnstile</body></html>"
    headers = {"Server": "cloudflare"}
    result = detect(200, body, headers, is_human=True)
    
    assert result.captcha_present is True
    assert result.captcha_type == "cloudflare_turnstile"
    assert result.captcha_score == 92
    assert result.js_challenge_present is False
    assert result.http_blocked is False
    assert result.false_positive is True

def test_detect_http_403_blocked():
    body = "<html><body>Access Denied</body></html>"
    headers = {}
    result = detect(403, body, headers)
    
    assert result.captcha_present is False
    assert result.http_blocked is True
    assert result.js_challenge_present is True
    assert result.js_challenge_type == "http_403"
    assert result.js_challenge_score == 70

def test_detect_js_challenge():
    body = "Checking your browser before accessing..."
    headers = {}
    result = detect(503, body, headers)
    
    assert result.http_blocked is True
    assert result.js_challenge_present is True
    assert result.js_challenge_type == "cloudflare_js"
    assert result.js_challenge_score == 92
