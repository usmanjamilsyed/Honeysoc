import os
import hashlib
import json

from dilithium_py.ml_dsa import ML_DSA_44

from honeysoc_core import GENESIS, STREAM_CHAIN, STREAM_SIGNATURES, ZERO, batch_root, digest, transcript
from redis_config import create_client

r = create_client()
BATCH = int(os.environ.get("BATCH_SIZE", "10"))
PUBKEY_FILE = os.environ.get("PUBKEY_FILE", "signing_agent.pub")
IDLE_EXIT = os.environ.get("IDLE_EXIT") == "1"

pk, sk = ML_DSA_44.keygen()
with open(PUBKEY_FILE, "w") as f:
    f.write(pk.hex())
print(f"Signing agent online (ML-DSA-44). Public key written to {PUBKEY_FILE}; secret key stays in this process only.")

rows = [{k.decode(): v.decode() for k, v in f.items()} for _, f in r.xrange(STREAM_CHAIN)]
signed = 0
prev_cp = ZERO
prev_hash = GENESIS
last_id = "0"


def seal(batch):
    global prev_cp
    first, last = int(batch[0]["seq"]), int(batch[-1]["seq"])
    root = batch_root([b["hash"] for b in batch])
    tr = transcript(first, last, len(batch), prev_cp, root)
    sig = ML_DSA_44.sign(sk, tr)
    cp_digest = hashlib.sha256(tr + sig).hexdigest()
    r.xadd(STREAM_SIGNATURES, {
        "first": first, "last": last, "count": len(batch), "prev_cp": prev_cp,
        "root": root, "transcript": tr.hex(), "sig": sig.hex(), "digest": cp_digest,
    })
    print(f"[sig] checkpoint {first}-{last} signed ({len(sig)} B)")
    prev_cp = cp_digest


pending = []


def consume(new_rows):
    global prev_hash
    for row in new_rows:
        if row["previous_hash"] != prev_hash or row["hash"] != digest(json.loads(row["event"]), prev_hash):
            print(f"[!] chain inconsistency at #{row['seq']}: refusing to sign")
            raise SystemExit(1)
        prev_hash = row["hash"]
        pending.append(row)
        if len(pending) == BATCH:
            seal(pending[:])
            pending.clear()


consume(rows)
if rows:
    last_id = r.xrevrange(STREAM_CHAIN, count=1)[0][0].decode()

while True:
    try:
        resp = r.xread({STREAM_CHAIN: last_id}, count=500, block=5000)
        if not resp:
            if IDLE_EXIT:
                break
            continue
        entries = resp[0][1]
        consume([{k.decode(): v.decode() for k, v in f.items()} for _, f in entries])
        last_id = entries[-1][0].decode()
    except KeyboardInterrupt:
        break
