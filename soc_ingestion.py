import json
import os

from honeysoc_core import GENESIS, STREAM_CHAIN, STREAM_TELEMETRY, digest
from redis_config import create_client

r = create_client()
IDLE_EXIT = os.environ.get("IDLE_EXIT") == "1"

print("HoneySOC ingestion online. Reading", STREAM_TELEMETRY, "-> writing", STREAM_CHAIN)

last_id = "0"
previous_hash = GENESIS
seq = 0

tail = r.xrevrange(STREAM_CHAIN, count=1)
if tail:
    fields = {k.decode(): v.decode() for k, v in tail[0][1].items()}
    previous_hash = fields["hash"]
    seq = int(fields["seq"]) + 1
    last_id = fields["source_id"]

while True:
    try:
        resp = r.xread({STREAM_TELEMETRY: last_id}, count=500, block=5000)
        if not resp:
            if IDLE_EXIT:
                break
            print("No new telemetry, waiting...")
            continue
        for source_id, fields in resp[0][1]:
            event = json.loads(fields[b"data"].decode())
            current_hash = digest(event, previous_hash)
            r.xadd(STREAM_CHAIN, {
                "seq": seq,
                "source_id": source_id.decode(),
                "event": json.dumps(event, sort_keys=True),
                "previous_hash": previous_hash,
                "hash": current_hash,
            })
            print(f"[+] #{seq} {event['attack_type']} from {event['attacker_ip']}  {previous_hash[:12]}... -> {current_hash[:12]}...")
            previous_hash = current_hash
            seq += 1
            last_id = source_id
    except KeyboardInterrupt:
        print("\nIngestion stopped.")
        break
