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
