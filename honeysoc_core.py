import hashlib
import json

GENESIS = hashlib.sha256(b"HoneySOC_Genesis_Block").hexdigest()
ZERO = "0" * 64

STREAM_TELEMETRY = "honeysoc:telemetry"
STREAM_CHAIN = "honeysoc:hashchain"
STREAM_SIGNATURES = "honeysoc:signatures"


def digest(event, previous):
    return hashlib.sha256((json.dumps(event, sort_keys=True) + previous).encode()).hexdigest()


def batch_root(hashes):
    return hashlib.sha256("".join(hashes).encode()).hexdigest()


def transcript(first, last, count, prev_cp, root):
    return "|".join(["HoneySOC-CP-v1", "stream0", "epoch0", str(first), str(last),
                     str(count), prev_cp, root]).encode()
