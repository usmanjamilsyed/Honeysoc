"""
HoneySOC visual simulation.

Runs the real pipeline logic (SHA-256 hash chain + ML-DSA-44 signed batch
checkpoints) on synthetic honeypot events, launches attacks on the stored log,
and produces: an animated GIF, key PNG frames, a tamper-detection chart, a
throughput chart, CSV files and a text log.

* Hash chain: identical to simulate.py in the repository root
  (digest = SHA256(JSON(event, sort_keys) + previous_hash)).
* ML-DSA-44 (FIPS 204): real signatures via the pure-Python `dilithium-py`.
* The message broker is an in-memory queue standing in for Redis (no network).
* All numbers are MEASURED on the machine running this script. They are not
  tuned to match any figure in the paper (different hardware and a pure-Python
  signer, whereas the paper reports a liboqs setup).

Usage:  pip install -r requirements-sim.txt ; python honeysoc_visual_sim.py
"""
import csv
import hashlib
import json
import os
import platform
import random
import statistics
import sys
import time
from collections import deque
from copy import deepcopy

import imageio.v2 as imageio
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch, Rectangle
from dilithium_py.ml_dsa import ML_DSA_44

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "results")
os.makedirs(OUT, exist_ok=True)
GENESIS = hashlib.sha256(b"HoneySOC_Genesis_Block").hexdigest()
ZERO = "0" * 64
LOG = []


def log(msg):
    LOG.append(msg)
    print(msg)


# ------------------------------------------------------------------ pipeline
def digest(event, previous):
    return hashlib.sha256((json.dumps(event, sort_keys=True) + previous).encode()).hexdigest()


def make_events(n, seed=1):
    rng = random.Random(seed)
    kinds = ["SSH_BruteForce", "SQL_Injection", "Telnet_Login", "Malware_Drop", "Port_Scan"]
    return [{"event_id": i, "attack_type": rng.choice(kinds),
             "attacker_ip": "198.51.100.%d" % rng.randint(1, 254),
             "timestamp": 1700000000 + i} for i in range(n)]


def batch_root(hashes):
    return hashlib.sha256("".join(hashes).encode()).hexdigest()


def transcript(first, last, count, prev_cp, root):
    return "|".join(["HoneySOC-CP-v1", "stream0", "epoch0", str(first), str(last),
                     str(count), prev_cp, root]).encode()


class SigningAgent:
    """Separate trust zone: the secret key never exists on the honeypot host."""
    def __init__(self):
        self.pk, self._sk = ML_DSA_44.keygen()

    def sign(self, msg):
        return ML_DSA_44.sign(self._sk, msg)


def seal(chain, first, last, prev_cp, agent):
    root = batch_root([b["hash"] for b in chain[first:last + 1]])
    tr = transcript(first, last, last - first + 1, prev_cp, root)
    sig = agent.sign(tr)
    cp = {"first": first, "last": last, "count": last - first + 1,
          "prev_cp": prev_cp, "root": root, "transcript": tr, "sig": sig}
    cp["digest"] = hashlib.sha256(tr + sig).hexdigest()
    return cp


def build(events, batch, agent):
    """Honeypot -> broker -> SOC ingestion -> chain, then batch sealing."""
    queue = deque(events)                      # honeypot publishes to broker
    chain, prev = [], GENESIS
    while queue:                               # SOC consumer
        ev = queue.popleft()
        h = digest(ev, prev)
        chain.append({"event": ev, "previous_hash": prev, "hash": h})
        prev = h
    cps, prev_cp = [], ZERO
    for first in range(0, len(chain) - batch + 1, batch):
        cp = seal(chain, first, first + batch - 1, prev_cp, agent)
        cps.append(cp)
        prev_cp = cp["digest"]
    return chain, cps


def verify_chain_only(chain):
    prev = GENESIS
    for i, b in enumerate(chain):
        if b["previous_hash"] != prev or b["hash"] != digest(b["event"], prev):
            return False, i
        prev = b["hash"]
    return True, -1


_sig_cache = {}


def verify_checkpoints(chain, cps, pk):
    """Return (ok, list of failing checkpoint indices, reasons)."""
    bad, reasons, prev_cp = [], [], ZERO
    for k, cp in enumerate(cps):
        key = (id(pk), cp["digest"], cp["transcript"])
        if key not in _sig_cache:
            _sig_cache[key] = ML_DSA_44.verify(pk, cp["transcript"], cp["sig"])
        if not _sig_cache[key]:
            bad.append(k); reasons.append("cp%d: invalid ML-DSA-44 signature" % k); prev_cp = cp["digest"]; continue
        if cp["prev_cp"] != prev_cp:
            bad.append(k); reasons.append("cp%d: broken checkpoint link" % k)
        if len(chain) <= cp["last"]:
            bad.append(k); reasons.append("cp%d: entries missing (log shorter than signed range)" % k)
        elif batch_root([b["hash"] for b in chain[cp["first"]:cp["last"] + 1]]) != cp["root"]:
            bad.append(k); reasons.append("cp%d: batch root differs from signed root" % k)
        prev_cp = cp["digest"]
    return (not bad), sorted(set(bad)), reasons


def rehash_from(chain, start):
    for i in range(start, len(chain)):
        prev = chain[i - 1]["hash"] if i else GENESIS
        chain[i]["previous_hash"] = prev
        chain[i]["hash"] = digest(chain[i]["event"], prev)


# ------------------------------------------------------------------- attacks
def atk_modify(c, cps, rng, agent):
    c[rng.randrange(len(c))]["event"]["attacker_ip"] = "203.0.113.99"

def atk_modify_rehash(c, cps, rng, agent):
    i = rng.randrange(len(c)); c[i]["event"]["attacker_ip"] = "203.0.113.99"; rehash_from(c, i)

def atk_delete(c, cps, rng, agent):
    c.pop(rng.randrange(len(c) - 10))

def atk_delete_rehash(c, cps, rng, agent):
    i = rng.randrange(len(c) - 10); c.pop(i); rehash_from(c, i)

def atk_inject(c, cps, rng, agent):
    i = rng.randrange(len(c) - 10)
    c.insert(i, {"event": {"event_id": -1, "attack_type": "FAKE", "attacker_ip": "203.0.113.7", "timestamp": 0},
                 "previous_hash": "", "hash": ""})

def atk_inject_rehash(c, cps, rng, agent):
    atk_inject(c, cps, rng, agent)
    i = next(j for j, b in enumerate(c) if b["event"]["event_id"] == -1); rehash_from(c, i)

def atk_reorder(c, cps, rng, agent):
    i = rng.randrange(len(c) - 1); c[i], c[i + 1] = c[i + 1], c[i]

def atk_reorder_rehash(c, cps, rng, agent):
    i = rng.randrange(len(c) - 1); c[i], c[i + 1] = c[i + 1], c[i]; rehash_from(c, i)

def atk_truncate(c, cps, rng, agent):
    del c[len(c) - rng.randint(1, 10):]

def atk_forge_cp_reuse_sig(c, cps, rng, agent):
    """Rewrite the log, recompute the checkpoint roots, but reuse the old signatures."""
    i = rng.randrange(len(c)); c[i]["event"]["attacker_ip"] = "203.0.113.99"; rehash_from(c, i)
    for cp in cps:
        cp["root"] = batch_root([b["hash"] for b in c[cp["first"]:cp["last"] + 1]])
        cp["transcript"] = transcript(cp["first"], cp["last"], cp["count"], cp["prev_cp"], cp["root"])

def atk_forge_cp_own_key(c, cps, rng, agent):
    """Rewrite the log and re-sign every checkpoint with the attacker's own ML-DSA-44 key."""
    atk_forge_cp_reuse_sig(c, cps, rng, agent)
    evil = SigningAgent(); prev = ZERO
    for cp in cps:
        cp["prev_cp"] = prev
        cp["transcript"] = transcript(cp["first"], cp["last"], cp["count"], prev, cp["root"])
        cp["sig"] = evil.sign(cp["transcript"]); cp["digest"] = hashlib.sha256(cp["transcript"] + cp["sig"]).hexdigest()
        prev = cp["digest"]

ATTACKS = [
    ("Modify entry", atk_modify), ("Modify + recompute hashes", atk_modify_rehash),
    ("Delete entry", atk_delete), ("Delete + recompute hashes", atk_delete_rehash),
    ("Inject entry", atk_inject), ("Inject + recompute hashes", atk_inject_rehash),
    ("Reorder entries", atk_reorder), ("Reorder + recompute hashes", atk_reorder_rehash),
    ("Truncate tail", atk_truncate),
    ("Forge checkpoints (old signature)", atk_forge_cp_reuse_sig),
    ("Forge checkpoints (attacker key)", atk_forge_cp_own_key),
]


def detection_experiment(trials=100, n=100, batch=10):
    agent = SigningAgent()
    chain0, cps0 = build(make_events(n, 7), batch, agent)
    rng = random.Random(2026)
    rows = []
    for name, fn in ATTACKS:
        chain_hit = full_hit = 0
        for _ in range(trials):
            c, cps = deepcopy(chain0), deepcopy(cps0)
            fn(c, cps, rng, agent)
            if not verify_chain_only(c)[0]:
                chain_hit += 1
            ok_cp = verify_checkpoints(c, cps, agent.pk)[0]
            if (not verify_chain_only(c)[0]) or (not ok_cp):
                full_hit += 1
        rows.append((name, trials, chain_hit, full_hit))
        log("  %-36s hash chain alone %3d/%d | chain + ML-DSA-44 checkpoints %3d/%d" % (name, chain_hit, trials, full_hit, trials))
    return rows


# ----------------------------------------------------------------- benchmark
def benchmark(n=5000, batches=(100, 200, 500), runs=3):
    events = make_events(n, 3)
    agent = SigningAgent()
    rows = []
    for batch in (0,) + tuple(batches):
        eps = []
        for _ in range(runs):
            t0 = time.perf_counter()
            chain, prev = [], GENESIS
            for ev in events:
                h = digest(ev, prev); chain.append({"event": ev, "previous_hash": prev, "hash": h}); prev = h
            if batch:
                prev_cp = ZERO
                for first in range(0, n - batch + 1, batch):
                    prev_cp = seal(chain, first, first + batch - 1, prev_cp, agent)["digest"]
            eps.append(n / (time.perf_counter() - t0))
        label = "SHA-256 chain only" if not batch else "chain + ML-DSA-44, batch %d" % batch
        rows.append((label, batch, statistics.mean(eps), statistics.pstdev(eps)))
        log("  %-30s %10.0f events/sec (std %.0f, %d runs)" % (label, rows[-1][2], rows[-1][3], runs))
    tr = b"x" * 150
    t0 = time.perf_counter(); s = [agent.sign(tr) for _ in range(10)]; sign_ms = (time.perf_counter() - t0) * 100
    t0 = time.perf_counter(); [ML_DSA_44.verify(agent.pk, tr, x) for x in s]; ver_ms = (time.perf_counter() - t0) * 100
    sizes = (len(agent.pk), len(s[0]))
    log("  ML-DSA-44 pure Python: sign %.2f ms, verify %.2f ms, pk %d B, sig %d B" % (sign_ms, ver_ms, sizes[0], sizes[1]))
    return rows, sign_ms, ver_ms, sizes


# -------------------------------------------------------------------- frames
COL = {"empty": "#e5e7eb", "ingested": "#60a5fa", "sealed": "#22c55e", "tampered": "#f59e0b",
       "rewritten": "#a855f7", "broken": "#ef4444"}


def box(ax, x, y, w, h, title, sub=None, fc="#f8fafc", ec="#334155"):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.15", fc=fc, ec=ec, lw=1.5))
    ax.text(x + w / 2, y + h - 0.35, title, ha="center", va="center", fontsize=10, fontweight="bold")
    if sub:
        ax.text(x + w / 2, y + h - 0.85, sub, ha="center", va="top", fontsize=8, color="#475569", linespacing=1.4)


def frame(status, queue_depth, signed, banner, bcolor, vlines, n=60, batch=10):
    fig, ax = plt.subplots(figsize=(14, 7.5), dpi=80)
    ax.set_xlim(0, 16); ax.set_ylim(0, 9); ax.axis("off")
    ax.text(8, 8.65, "HoneySOC simulation: tamper-evident honeypot telemetry", ha="center", fontsize=15, fontweight="bold")
    box(ax, 0.3, 4.2, 3.0, 3.6, "Honeypot host", "UNTRUSTED\nholds no signing key\nemits events", fc="#fff7ed", ec="#c2410c")
    box(ax, 3.9, 4.8, 2.3, 2.4, "Message broker", "in-memory stand-in\nfor Redis\nqueue depth: %d" % queue_depth)
    box(ax, 13.3, 4.2, 2.5, 3.6, "Signing agent", "separate trust zone\nML-DSA-44 (FIPS 204)\nbatches signed: %d" % signed, fc="#f0fdf4", ec="#15803d")
    for (x0, x1) in ((3.3, 3.9), (6.2, 6.85)):
        ax.annotate("", xy=(x1, 6.0), xytext=(x0, 6.0), arrowprops=dict(arrowstyle="->", lw=2, color="#334155"))
    ax.annotate("", xy=(12.9, 6.0), xytext=(13.3, 6.0), arrowprops=dict(arrowstyle="<-", lw=2, color="#15803d"))
    ax.text(9.9, 7.85, "SHA-256 hash chain (each block: 1 event, 10 blocks = 1 signed batch)", ha="center", fontsize=9, color="#334155")
    cols = 10
    for i in range(n):
        r, c = divmod(i, cols)
        x, y = 6.95 + c * 0.58, 7.4 - r * 0.58
        ax.add_patch(Rectangle((x, y - 0.5), 0.52, 0.52, fc=COL[status[i]], ec="white", lw=1))
        if i % 10 == 0:
            ax.text(x + 0.26, y - 0.24, "#%d" % i, ha="center", va="center", fontsize=6.5, color="white" if status[i] != "empty" else "#64748b")
    leg = [("not yet ingested", "empty"), ("ingested", "ingested"), ("sealed by signed batch", "sealed"),
           ("edited by attacker", "tampered"), ("rewritten hashes", "rewritten"), ("failed verification", "broken")]
    for k, (t, s) in enumerate(leg):
        ax.add_patch(Rectangle((0.4 + k * 2.55, 3.4), 0.3, 0.3, fc=COL[s], ec="white"))
        ax.text(0.8 + k * 2.55, 3.55, t, va="center", fontsize=8)
    box(ax, 0.3, 0.7, 15.5, 2.5, "Verification engine (trusted zone)")
    for k, line in enumerate(vlines[:4]):
        ax.text(0.7, 2.3 - k * 0.42, line, fontsize=9.5, family="monospace", va="center")
    ax.add_patch(FancyBboxPatch((0.3, 8.05 - 0.0), 15.5, 0.0, fc="none", ec="none"))
    ax.text(8, 3.2 - 0.0 + 0.0, "", fontsize=1)
    ax.text(8, 0.08, banner, ha="center", va="bottom", fontsize=11.5, fontweight="bold", color="white",
            bbox=dict(boxstyle="round,pad=0.35", fc=bcolor, ec="none"))
    fig.canvas.draw()
    img = __import__("numpy").asarray(fig.canvas.buffer_rgba())[:, :, :3].copy()
    plt.close(fig)
    return img


def run_animation():
    agent = SigningAgent()
    n, batch = 60, 10
    chain, cps = build(make_events(n, 11), batch, agent)
    assert verify_chain_only(chain)[0] and verify_checkpoints(chain, cps, agent.pk)[0]
    frames, durs, keyframes = [], [], {}
    status = ["empty"] * n
    BLUE, GREEN, ORANGE, RED, PURPLE, GREY = "#2563eb", "#15803d", "#d97706", "#dc2626", "#7e22ce", "#475569"

    def add(img, d, key=None):
        frames.append(img); durs.append(d)
        if key: keyframes[key] = img

    add(frame(status, n, 0, "Ready: honeypot starts sending events", GREY, ["waiting for events..."]), 1.0)
    signed = 0
    for upto in range(5, n + 1, 5):
        for i in range(upto):
            status[i] = "ingested" if status[i] == "empty" else status[i]
        while (signed + 1) * batch <= upto:
            for i in range(signed * batch, (signed + 1) * batch):
                status[i] = "sealed"
            signed += 1
        v = ["ingested %d / %d events" % (upto, n), "hash chain linked up to block #%d" % (upto - 1),
             "batches signed with ML-DSA-44: %d (sig %d bytes)" % (signed, len(cps[0]["sig"]))]
        add(frame(status, n - upto, signed, "Ingestion: events are chained and batches are signed", BLUE, v), 0.5,
            "01_ingestion" if upto == 35 else None)
    sealed = list(status)
    add(frame(sealed, 0, signed, "All 60 events chained; 6 signed checkpoints stored by the verifier", GREEN,
              ["log is intact", "chain verify: VALID", "checkpoint verify: VALID (6/6)"]), 1.2, "02_intact")

    # attack 1: naive edit
    c1 = deepcopy(chain); c1[35]["event"]["attacker_ip"] = "203.0.113.99"
    st = list(sealed); st[35] = "tampered"
    add(frame(st, 0, signed, "ATTACK 1: root attacker edits the stored entry #35", ORANGE,
              ["attacker changed attacker_ip of entry #35 on the stored log"]), 1.2, "03_attack1")
    ok, first_bad = verify_chain_only(c1)
    st = list(sealed); st[35] = "broken"
    for i in range(36, n): st[i] = "broken"
    add(frame(st, 0, signed, "DETECTED by hash chain: break at entry #%d" % first_bad, RED,
              ["chain verify: BROKEN at entry #%d" % first_bad, "entry #35 hash no longer matches its content",
               "every later block is invalid as well"]), 2.2, "04_attack1_detected")
    log("Animation attack 1: chain-only verify -> broken at #%d" % first_bad)

    # attack 2: edit + recompute hashes
    c2 = deepcopy(chain); c2[35]["event"]["attacker_ip"] = "203.0.113.99"; rehash_from(c2, 35)
    st = list(sealed); st[35] = "tampered"
    for i in range(36, n): st[i] = "rewritten"
    add(frame(st, 0, signed, "ATTACK 2: attacker edits #35 AND recomputes every later hash", ORANGE,
              ["attacker rebuilt the chain from #35 to #59 so the links look consistent"]), 1.5, "05_attack2")
    ok2, _ = verify_chain_only(c2)
    add(frame(st, 0, signed, "Hash chain alone is fooled: chain verify says VALID", PURPLE,
              ["chain verify: %s  (links are internally consistent)" % ("VALID" if ok2 else "BROKEN"),
               "this is why the signed checkpoints are needed"]), 1.8, "06_attack2_chain_fooled")
    okc, bad, reasons = verify_checkpoints(c2, cps, agent.pk)
    st = list(sealed)
    for k in bad:
        for i in range(cps[k]["first"], cps[k]["last"] + 1): st[i] = "broken"
    add(frame(st, 0, signed, "DETECTED by ML-DSA-44 checkpoints: batches %s do not match" % ", ".join(str(b) for b in bad), RED,
              ["checkpoint verify: FAILED (%d/6 batches)" % len(bad)] + reasons[:3]), 3.0, "07_attack2_detected")
    log("Animation attack 2: chain-only valid=%s ; failing checkpoints=%s" % (ok2, bad))

    imageio.mimsave(os.path.join(OUT, "simulation_animation.gif"), frames, duration=durs, loop=0)
    for k, img in keyframes.items():
        imageio.imwrite(os.path.join(OUT, "frame_%s.png" % k), img)
    return len(frames)


# -------------------------------------------------------------------- charts
def charts(det_rows, bench_rows):
    fig, ax = plt.subplots(figsize=(11, 6.5), dpi=110)
    names = [r[0] for r in det_rows]; y = range(len(names))
    ax.barh([i + 0.2 for i in y], [100 * r[2] / r[1] for r in det_rows], 0.38, label="Hash chain alone", color="#60a5fa")
    ax.barh([i - 0.2 for i in y], [100 * r[3] / r[1] for r in det_rows], 0.38, label="Hash chain + ML-DSA-44 checkpoints", color="#22c55e")
    ax.set_yticks(list(y)); ax.set_yticklabels(names); ax.invert_yaxis(); ax.set_xlim(0, 112)
    for i, r in enumerate(det_rows):
        for off, v in ((0.2, r[2]), (-0.2, r[3])):
            ax.text(100 * v / r[1] + 0.8, i + off, "%d%%" % (100 * v / r[1]), va="center", fontsize=8)
    ax.set_xlabel("Detection rate (%)"); ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.09), ncol=2, frameon=False)
    ax.set_title("Tamper detection by attack type (%d trials each, 100-event log, batch 10)" % det_rows[0][1])
    ax.grid(axis="x", alpha=0.3); fig.tight_layout(); fig.savefig(os.path.join(OUT, "detection_by_attack.png")); plt.close(fig)

    fig, ax = plt.subplots(figsize=(10, 6), dpi=110)
    labels = [r[0].replace("chain + ", "chain +\n") for r in bench_rows]
    vals = [r[2] for r in bench_rows]
    bars = ax.bar(labels, vals, yerr=[r[3] for r in bench_rows], color=["#60a5fa"] + ["#22c55e"] * (len(vals) - 1), capsize=4)
    for b, v in zip(bars, vals):
        ax.text(b.get_x() + b.get_width() / 2, v, "%s" % format(int(v), ","), ha="center", va="bottom", fontsize=9)
    ax.set_ylabel("Events per second"); ax.set_title("Measured throughput on this machine (pure-Python ML-DSA-44)")
    ax.grid(axis="y", alpha=0.3); fig.tight_layout(); fig.savefig(os.path.join(OUT, "throughput_measured.png")); plt.close(fig)


def main():
    log("HoneySOC visual simulation  |  python %s  |  %s" % (platform.python_version(), platform.platform()))
    log("\n[1] Tamper-detection experiment (real hash chain + real ML-DSA-44 checkpoints)")
    det = detection_experiment()
    log("\n[2] Throughput benchmark (measured, 5,000 events, 3 runs)")
    bench, sign_ms, ver_ms, sizes = benchmark()
    log("\n[3] Rendering animation")
    nfr = run_animation()
    log("  frames rendered: %d" % nfr)
    charts(det, bench)
    with open(os.path.join(OUT, "tamper_detection.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(["attack", "trials", "detected_by_chain_alone", "detected_by_chain_plus_mldsa44"]); w.writerows(det)
    with open(os.path.join(OUT, "throughput_measured.csv"), "w", newline="") as f:
        w = csv.writer(f); w.writerow(["configuration", "batch_size", "events_per_sec_mean", "events_per_sec_std"]); w.writerows(bench)
    with open(os.path.join(OUT, "simulation_log.txt"), "w") as f:
        f.write("\n".join(LOG) + "\n")
    log("\nDone. Output written to %s" % OUT)


if __name__ == "__main__":
    sys.exit(main())
