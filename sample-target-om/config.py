import threading

class SecurityConfig:
    def __init__(self):
        self._lock = threading.Lock()
        self.modules = {
            "sqli": {"enabled": True, "security_level": "low"},          # "low" (vulnerable), "high" (secured)
            "xss": {"enabled": True, "security_level": "low"},           # "low", "high"
            "idor": {"enabled": True, "security_level": "low"},          # "low", "high"
            "open_redirect": {"enabled": True, "security_level": "low"}, # "low", "high"
            "rate_limit": {"enabled": True, "security_level": "low"},    # "low", "high"
            "credential_stuffing": {"enabled": True, "security_level": "low"}, # "low", "high"
            "session_audit": {"enabled": True, "security_level": "low"}, # "low", "high"
            "bot_detection": {"enabled": True, "security_level": "low"}  # "low", "high"
        }
        self.logs = []

    def get_config(self, module_name: str):
        with self._lock:
            return self.modules.get(module_name, {"enabled": False, "security_level": "high"})

    def update_config(self, module_name: str, enabled: bool, security_level: str):
        with self._lock:
            if module_name in self.modules:
                self.modules[module_name] = {
                    "enabled": enabled,
                    "security_level": security_level
                }

    def set_global_level(self, level: str):
        with self._lock:
            for mod in self.modules:
                self.modules[mod]["security_level"] = level

    def log_event(self, module: str, result: str, details: str):
        with self._lock:
            self.logs.append({
                "module": module,
                "result": result, # "VULNERABLE", "BLOCKED", "DISABLED"
                "details": details
            })
            if len(self.logs) > 100:
                self.logs.pop(0)

security_config = SecurityConfig()
