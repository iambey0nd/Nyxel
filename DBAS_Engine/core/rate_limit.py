"""
Shared rate limiter, imported by both server.py and core/auth/router.py.

Nyxel tests OTHER applications for missing rate limiting (see
rate_limit_bypass findings, api_abuse_tester.py) but had none on its own
API -- login/register were wide open to brute force, and /api/scan/start
had no cap on how many concurrent/rapid scans a caller could kick off.
"""
from slowapi import Limiter
from slowapi.util import get_remote_address

limiter = Limiter(key_func=get_remote_address)
