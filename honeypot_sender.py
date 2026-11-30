import json
import time

from honeysoc_core import STREAM_TELEMETRY
from redis_config import create_client

r = create_client()

print("Honeypot started. Publishing telemetry to Redis Stream", STREAM_TELEMETRY)

for i in range(1, 101):
    log_entry = {
        "event_id": i,
        "attack_type": "SQL_Injection",
        "attacker_ip": f"192.168.1.{i}",
        "timestamp": time.time(),
    }
    r.xadd(STREAM_TELEMETRY, {"data": json.dumps(log_entry)})
    print(f"Sent log {i}")
    time.sleep(0.1)
