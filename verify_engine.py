import json
import os
import sys
import time

from dilithium_py.ml_dsa import ML_DSA_44

from honeysoc_core import GENESIS, STREAM_CHAIN, STREAM_SIGNATURES, ZERO, batch_root, digest
from hashlib import sha256
from redis_config import create_client

r = create_client()
PUBKEY_FILE = os.environ.get("PUBKEY_FILE", "signing_agent.pub")
INTERVAL = float(os.environ.get("VERIFY_INTERVAL", "2"))
ONCE = "--once" in sys.argv

with open(PUBKEY_FILE) as f:
    pk = bytes.fromhex(f.read().strip())

verified_sigs = {}


def load(stream):
    return [{k.decode(): v.decode() for k, v in fields.items()} for _, fields in r.xrange(stream)]


def verify_once():
    chain = load(STREAM_CHAIN)
    cps = load(STREAM_SIGNATURES)
    problems = []

    prev = GENESIS
    for i, row in enumerate(chain):
        if int(row["seq"]) != i:
            problems.append(f"entry {i}: sequence gap or reorder (found seq {row['seq']})")
            break
        if row["previous_hash"] != prev or row["hash"] != digest(json.loads(row["event"]), prev):
            problems.append(f"entry {i}: hash chain broken")
            break
        prev = row["hash"]

    prev_cp = ZERO
    for k, cp in enumerate(cps):
        tr, sig = bytes.fromhex(cp["transcript"]), bytes.fromhex(cp["sig"])
        key = cp["digest"]
        if key not in verified_sigs:
            verified_sigs[key] = ML_DSA_44.verify(pk, tr, sig)
        if not verified_sigs[key] or sha256(tr + sig).hexdigest() != cp["digest"]:
            problems.append(f"checkpoint {k}: invalid ML-DSA-44 signature")
            prev_cp = cp["digest"]
            continue
        if cp["prev_cp"] != prev_cp:
            problems.append(f"checkpoint {k}: broken checkpoint link")
        first, last = int(cp["first"]), int(cp["last"])
        if len(chain) <= last:
            problems.append(f"checkpoint {k}: entries missing (log shorter than signed range)")
        elif batch_root([c["hash"] for c in chain[first:last + 1]]) != cp["root"]:
            problems.append(f"checkpoint {k}: batch root differs from signed root")
        prev_cp = cp["digest"]

    return len(chain), len(cps), problems


while True:
    t0 = time.perf_counter()
    n, m, problems = verify_once()
    ms = (time.perf_counter() - t0) * 1000
    if problems:
        print(f"[ALERT] tampering detected ({n} entries, {m} checkpoints, {ms:.1f} ms):")
        for p in problems:
            print("   -", p)
    else:
        print(f"[OK] {n} entries and {m} signed checkpoints verified ({ms:.1f} ms)")
    if ONCE:
        sys.exit(1 if problems else 0)
    time.sleep(INTERVAL)
