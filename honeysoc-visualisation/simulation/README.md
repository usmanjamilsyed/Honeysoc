# HoneySOC Simulation and Visualisation

Reproducible visual simulation of the HoneySOC pipeline: honeypot events are chained with SHA-256, batches are signed with **ML-DSA-44 (FIPS 204)**, and a verifier checks the stored log after different attacks.

```sh
pip install -r requirements-sim.txt
python honeysoc_visual_sim.py      # writes everything to results/
```

## What runs for real
- **Hash chain:** same construction as `simulate.py` in the repository root (`SHA256(JSON(event, sort_keys) + previous_hash)`).
- **ML-DSA-44:** real keygen, sign and verify through the pure-Python `dilithium-py` (public key 1312 B, signature 2420 B).
- **Checkpoints:** each batch of 10 entries is signed over a transcript containing stream ID, epoch, first/last sequence, count, previous-checkpoint digest and the batch root.
- **Attacks:** modification, deletion, injection, reordering, tail truncation, and checkpoint forgery, each with and without recomputing the chain hashes (100 trials each).

## What is modelled
- The message broker is an in-memory queue standing in for Redis (no network or Redis server needed).
- The signing agent and the verifier are assumed to stay uncompromised (the threat model of the paper).

## Outputs (`results/`)
| File | Content |
|---|---|
| `simulation_animation.gif` | Animated run: ingestion, signing, attack, detection |
| `frame_01...07_*.png` | Key frames of the animation |
| `detection_by_attack.png`, `tamper_detection.csv` | Detection rate per attack: hash chain alone vs chain + signed checkpoints |
| `throughput_measured.png`, `throughput_measured.csv` | Measured events/sec for chain only and for batch sizes 100, 200, 500 |
| `simulation_log.txt` | Console log of the run |

## Reading the results honestly
- A hash chain alone detects naive edits, but an attacker who edits an entry **and recomputes all later hashes**, or who truncates the tail, passes chain-only verification (0/100). The signed checkpoints catch these cases (100/100). This matches the "full rewrite" row in `results/chain_analysis_summary.json`.
- Detection rates apply to the tested attack set only and assume the signing key and verifier stay uncompromised. Events that never reach ingestion are not covered.
- **Throughput numbers are measured on the machine that ran the script**, with a pure-Python ML-DSA-44 (about 20 ms per signature). They are lower than the figures reported in the paper (which used a different setup with liboqs) and are **not** tuned to match them. Absolute numbers will differ on your hardware; the relative trend (a larger batch means fewer signatures per event and higher throughput) is the point.
