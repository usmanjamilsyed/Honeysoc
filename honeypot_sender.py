import redis
import time
import json

from redis_config import create_client

r = create_client()

print("Honeypot Started. Streaming logs to HoneySOC...")

for i in range(1, 101):
    log_entry = {
        "event_id": i,
        "attack_type": "SQL_Injection",
        "attacker_ip": f"192.168.1.{i}",
        "timestamp": time.time()
    }
    r.lpush('soc_queue', json.dumps(log_entry))
    print(f"Sent Log {i}")
    time.sleep(0.1)
