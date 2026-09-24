import redis
import json

class QueueManager:
    def __init__(self, host='localhost', port=6379, queue_name='attack_tasks'):
        # Now uses the host passed from agent_main.py
        self.r = redis.Redis(host=host, port=port, decode_responses=True)
        self.queue_name = queue_name

    def push_task(self, plugin_name, config, credentials_chunk):
        task = {"plugin": plugin_name, "config": config, "data": credentials_chunk}
        self.r.lpush(self.queue_name, json.dumps(task))

    def pull_task(self):
        task_data = self.r.blpop(self.queue_name, timeout=5)
        return json.loads(task_data[1]) if task_data else None

    def get_queue_size(self):
        return self.r.llen(self.queue_name)