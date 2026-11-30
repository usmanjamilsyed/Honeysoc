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

## Results

![Simulation animation](results/simulation_animation.gif)

### Key frames

| Ingestion and signing | Intact log |
|---|---|
| ![Ingestion](results/frame_01_ingestion.png) | ![Intact](results/frame_02_intact.png) |

| Attack 1: entry edited | Attack 1: detected by hash chain |
|---|---|
| ![Attack 1](results/frame_03_attack1.png) | ![Attack 1 detected](results/frame_04_attack1_detected.png) |

| Attack 2: edit and recompute hashes | Hash chain alone is fooled |
|---|---|
| ![Attack 2](results/frame_05_attack2.png) | ![Chain fooled](results/frame_06_attack2_chain_fooled.png) |

![Attack 2 detected by ML-DSA-44 checkpoints](results/frame_07_attack2_detected.png)

### Charts

![Tamper detection by attack type](results/detection_by_attack.png)

![Measured throughput](results/throughput_measured.png)
