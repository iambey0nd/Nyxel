import hashlib
import json
import os
import requests
import sys
from typing import List, Tuple

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from modules.base import BaseModule

class RainbowCore:
    """
    Encapsulates core cryptographic and mathematical operations 
    for Rainbow Table generation and attacks.
    """

    @staticmethod
    def sha256_hash(text: str) -> str:
        return hashlib.sha256(text.encode('utf-8')).hexdigest()

    @staticmethod
    def reduce_hash(hash_hex: str, step_index: int, wordlist: List[str]) -> str:
        if not wordlist:
            raise ValueError("Wordlist cannot be empty for reduction function.")
        h_int = int(hash_hex, 16)
        word_index = (h_int + step_index) % len(wordlist)
        return wordlist[word_index]

    @classmethod
    def generate_chain(cls, start_word: str, length: int, wordlist: List[str]) -> Tuple[str, str]:
        current_word = start_word
        for i in range(length):
            h = cls.sha256_hash(current_word)
            current_word = cls.reduce_hash(h, i, wordlist)
        return start_word, current_word


class RainbowTesterModule(BaseModule):
    """
    Tests an endpoint using a pre-computed rainbow table to find Pass-the-Hash vulnerabilities 
    or weak hash comparisons.
    """
    def __init__(self, target: str, config: dict):
        super().__init__(target, config)
        self.table_path = os.path.join(os.path.dirname(__file__), "rainbow_table.json")
        self.username = self.config.get("username", "admin")

    def _resolve_login_url(self) -> str:
        """Prefer the real login endpoint discovered during recon (same
        pattern used by the other auth-testing modules) over blindly
        POSTing to self.target."""
        crawled_list = self.config.get("crawled_pages_list", [])
        for item in crawled_list:
            if isinstance(item, dict):
                forms = item.get("forms", [])
                url = item.get("url", "")
                if forms or "login" in url.lower() or "signin" in url.lower():
                    return url
        return self.target

    def run(self):
        target_url = self._resolve_login_url()
        print(f"    [Rainbow Tester] Starting test on {target_url}...")
        results = {"attempts": 0, "successful_hashes": [], "message": ""}
        
        if not os.path.exists(self.table_path):
            results["message"] = "Rainbow table JSON not found."
            self.results = results
            return results

        try:
            with open(self.table_path, "r") as f:
                data = json.load(f)
                table = data.get("table", {})
        except Exception as e:
            results["message"] = f"Failed to parse table: {e}"
            self.results = results
            return results

        # We will attempt to use the hashes as passwords
        # Re-construct hashes from words in table if they are just pairs
        hashes_to_try = []
        for word in list(table.keys())[:20]: # Try first 20 for speed
            h = RainbowCore.sha256_hash(word)
            hashes_to_try.append((word, h))

        for word, h in hashes_to_try:
            results["attempts"] += 1
            payload = {"username": self.username, "password": h, "hash_auth": True}
            
            try:
                resp = requests.post(target_url, json=payload, timeout=5)
                # Check for failure keywords first (avoid false positives from page templates)
                is_failure = any(x in resp.text.lower() for x in ["incorrect", "invalid", "failed", "wrong"])
                is_success = (not is_failure) and (
                    resp.status_code in [301, 302, 303] or
                    (resp.status_code == 200 and any(x in resp.text.lower() for x in ["success", "dashboard", "logout"]))
                )
                if is_success:
                    results["successful_hashes"].append({"word": word, "hash": h})
                    req_data = {
                        "url": target_url,
                        "method": "POST",
                        "headers": {"Content-Type": "application/json"},
                        "data": payload
                    }
                    self.log_poc_event("Rainbow_Pass_The_Hash", req_data, f"Endpoint accepted SHA256 hash instead of password for: {word}")
            except Exception:
                continue

        if not results["successful_hashes"]:
            results["message"] = "No hash bypass vulnerabilities found."
        else:
            results["message"] = f"Found {len(results['successful_hashes'])} vulnerable hash logins."
            
        self.results = results
        return self.results
