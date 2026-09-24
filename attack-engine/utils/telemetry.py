import psycopg2
from datetime import datetime
import os
import json
import time

class TelemetryManager:
    def __init__(self, host='localhost'):
        self.host = host
        self.db_name = os.getenv("DB_NAME", "attack_data")
        self.db_user = os.getenv("DB_USER", os.getlogin()) 
        self.db_pass = os.getenv("DB_PASS", "password123")
        self.conn = None
        self._connect_with_retry()

    def _connect_with_retry(self):
        for i in range(10):
            try:
                self.conn = psycopg2.connect(
                    host=self.host, database=self.db_name,
                    user=self.db_user, password=self.db_pass if self.host != "localhost" else ""
                )
                self.conn.autocommit = True
                self.cursor = self.conn.cursor()
                self._setup_db()
                return
            except Exception as e:
                time.sleep(2)
        
    def _setup_db(self):
        self.cursor.execute("CREATE TABLE IF NOT EXISTS attack_results (id SERIAL PRIMARY KEY, timestamp TIMESTAMP, agent_id TEXT, target_url TEXT, username TEXT, password TEXT, status_code INTEGER, latency_ms FLOAT, result TEXT);")
        self.cursor.execute("CREATE TABLE IF NOT EXISTS harvested_sessions (id SERIAL PRIMARY KEY, agent_id TEXT, target_domain TEXT, username TEXT, cookie_data JSONB, captured_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP);")
        # NEW: The OSINT Vault
        self.cursor.execute("CREATE TABLE IF NOT EXISTS intelligence_vault (id SERIAL PRIMARY KEY, target_url TEXT, data_type TEXT, captured_data TEXT, timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP);")

    def save_intelligence(self, target_url, data_type, captured_data):
        """Fixes the attribute error. Saves harvested data to SQL."""
        query = "INSERT INTO intelligence_vault (target_url, data_type, captured_data) VALUES (%s, %s, %s)"
        self.cursor.execute(query, (target_url, data_type, captured_data))

    def report_result(self, agent_id, target, user, pwd, status, latency, result):
        query = "INSERT INTO attack_results (timestamp, agent_id, target_url, username, password, status_code, latency_ms, result) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)"
        self.cursor.execute(query, (datetime.now(), agent_id, target, user, pwd, status, latency, result))

    def save_harvested_session(self, agent_id, domain, username, cookies):
        query = "INSERT INTO harvested_sessions (agent_id, target_domain, username, cookie_data) VALUES (%s, %s, %s, %s)"
        self.cursor.execute(query, (agent_id, domain, username, json.dumps(cookies)))