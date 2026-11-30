import sys

import json

from honeysoc_core import GENESIS, STREAM_CHAIN, digest
from redis_config import create_client

r = create_client()
mode = sys.argv[1] if len(sys.argv) > 1 else "modify"
if mode not in ("modify", "delete", "rewrite"):
    raise SystemExit("usage: python tamper_demo.py [modify|delete|rewrite]")

rows = r.xrange(STREAM_CHAIN)
if len(rows) < 3:
    raise SystemExit("Need at least 3 chain entries; run the pipeline first.")
idx = len(rows) // 2

r.delete(STREAM_CHAIN)
prev = GENESIS
for i, (entry_id, fields) in enumerate(rows):
    if mode == "delete" and i == idx:
        continue
    fields = {k.decode(): v.decode() for k, v in fields.items()}
    if mode in ("modify", "rewrite") and i == idx:
        fields["event"] = fields["event"].replace("SQL_Injection", "Port_Scan")
    if mode == "rewrite" and i >= idx:
        fields["previous_hash"] = prev
        fields["hash"] = digest(json.loads(fields["event"]), prev)
    prev = fields["hash"]
    r.xadd(STREAM_CHAIN, fields, id=entry_id)
print(f"Applied '{mode}' to chain entry #{idx} (as an attacker with broker access would)")
