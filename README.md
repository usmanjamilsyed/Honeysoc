# HoneySOC: An Agentic Post-Quantum Telemetry Integrity Framework for Secure Critical Infrastructure

A decoupled honeypot telemetry pipeline that makes stored logs **tamper-evident**: events are published to a message broker (Redis), linked with a **SHA-256 hash chain**, and sealed in batches with **ML-DSA-44 (NIST FIPS 204)** post-quantum signatures created by a signing agent that is separate from the honeypot host. An independent verification engine re-checks the chain and the signed checkpoints and raises SOC alerts when a stored log has been changed.

**Authors:** Syed Usman Jamil (Edith Cowan University, Australia), Leslie F. Sikos (Edith Cowan University, Australia), Imran Malik (Edith Cowan University, Australia), Nadia Jamil (Quantum & Cyber, Greenaus Japan, Perth, Australia), Rozina Bibi (FAST, Islamabad, Pakistan)

**Contact:** Syed Usman Jamil, sjamil@ecu.edu.au

Preprint submitted to Elsevier, 2026.

**Related repository:** https://github.com/usmanjamilsyed/Honeysoc

---

## Introduction

Honeypots collect attacker tactics, techniques and procedures, but their value depends on the integrity of their logs. An insider or an attacker with root access can delete, modify or inject entries. Encrypting logs on the honeypot does not help against this, because the key sits in memory on the same host. Downstream agentic-AI SOCs that learn from the logs would then act on corrupted data.

HoneySOC keeps the signing key off the honeypot, treats the broker as **mutable** storage, and relies on cryptographic verification instead of anomaly scores.

## Contributions

1. A decoupled ingestion pipeline combining Redis-based asynchronous ingestion, a SHA-256 hash chain, ML-DSA-44 batch signatures and near-real-time chain-break detection.
2. A throughput evaluation of post-quantum log-integrity processing on commodity hardware, with batch signing to amortise the signature cost.
3. An evaluation on Cowrie-style honeypot telemetry.
4. An integration of deception, insider-threat detection and cryptographic log integrity in an agentic-AI-compatible telemetry pipeline.

## System Model

| Entity | Role |
|---|---|
| **Honeypot sensors** (Cowrie, Dionaea, custom) | Untrusted. Emit telemetry and publish it asynchronously. Hold no signing key. |
| **Message broker** (Redis Streams) | Ordered transport and storage. Treated as mutable, not as a trusted immutable store. |
| **SOC ingestion** | Pulls events and links each one to the previous hash. |
| **Signing agent** | Separate trust zone. Signs batch checkpoints with ML-DSA-44. |
| **Verification engine** | Independently re-checks hash chain and signatures, raises SOC alerts with cryptographic evidence. |

## Pipeline Overview (4 phases)

1. **Decoupled log ingestion:** events are published to Redis instead of being written only to local files.
2. **Hash chain:** `hash_i = SHA256(JSON(event_i, sorted keys) + hash_(i-1))`, starting from `SHA256("HoneySOC_Genesis_Block")`.
3. **Post-quantum batch signing:** the batch root `R = SHA-256(h_i || ... || h_(i+N-1))` is signed with ML-DSA-44 together with stream ID, epoch, first/last sequence, count and the previous checkpoint digest.
4. **Verification and alerting:** chain verification, checkpoint signature verification, SOC alert on mismatch.

## Security Properties (under the stated threat model)

| Property | Basis |
|---|---|
| Modification detection | Any change to a protected entry breaks the hash chain from that entry on |
| Deletion / reordering / injection detection | Hash-chain inconsistency and signed sequence/count in checkpoints |
| Rewrite resistance | An attacker who recomputes all later hashes still cannot reproduce the ML-DSA-44 signatures over the original batch roots |
| No key on the honeypot | Signing key lives in a separate trust zone |
| Post-quantum authentication of checkpoints | ML-DSA-44 (module-lattice, FIPS 204) |

Assumptions: the signing agent and the verification engine are not compromised in the same epoch, SHA-256 collision resistance holds, and ML-DSA-44 signatures cannot be forged. Events that never reach ingestion are not covered.

## Performance Summary (as reported in the paper)

| Metric | Reported in the paper |
|---|---|
| SHA-256 pipeline (local Redis) | 143,215 events/s |
| ML-DSA-44 pipeline, batch 500 | 107,215 events/s |
| ML-DSA-44 pipeline on Cowrie logs | 71,057 events/s |
| ML-DSA-44 signature size | 2,420 B |
| Tamper detection | 100% on the tested attacks |

Results produced by the code in this repository are shown under Simulation Results.

## Comparison with Related Work (condensed from Table 1 of the paper)

| Approach | Mechanism | Limitation |
|---|---|---|
| Encryption only (AES-256-CBC) | Symmetric encryption | Key in memory on the host, I/O overhead |
| Centralized log server | SCP/network transfer | Single point of failure |
| Forensic frameworks | Integrity checks | High storage overhead |
| Custos | TEE + commitments | Needs specialized hardware |
| **HoneySOC** | SHA-256 chain + ML-DSA-44 checkpoints | No specialized hardware; single-machine evaluation so far |

## Repository Structure

```
README.md                    This file: paper summary and results
honeypot_sender.py           Producer: sends 100 synthetic events to Redis queue "soc_queue"
soc_ingestion.py             Consumer: pulls events and prints the linked hashes
redis_config.py              Creates the Redis client from REDIS_URL
simulate.py                  Offline demo: 100-event chain, tamper and reorder detection
benchmark.py                 10,000-event serialization + hash micro-benchmark
analyze_chain.py             Full tamper/reorder sweeps, full-rewrite case, repeated benchmark, figures
requirements.txt             Redis client
requirements-analysis.txt    Plotting dependencies
.env.example                 Example REDIS_URL (documentation only, not auto-loaded)
results/                     Outputs of simulate.py, benchmark.py and analyze_chain.py
figures/                     Figures 1-6 of the paper
simulation/                  Visual simulation: SHA-256 chain + real ML-DSA-44 checkpoints
  honeysoc_visual_sim.py     Simulation, attacks, benchmark, GIF and chart generation
  requirements-sim.txt
  results/                   GIF, key frames, detection and throughput charts, CSV files, log
```

## Reproducing the Results

```
python -m venv .venv
source .venv/bin/activate            # Windows: .venv\Scripts\Activate.ps1

# Hash-chain demos (no Redis, no network)
python simulate.py
python benchmark.py
pip install -r requirements-analysis.txt
python analyze_chain.py              # writes results/

# Visual simulation with real ML-DSA-44 checkpoints
pip install -r simulation/requirements-sim.txt
python simulation/honeysoc_visual_sim.py     # writes simulation/results/

# Live Redis workflow (use a dedicated test Redis instance)
pip install -r requirements.txt
export REDIS_URL='redis://localhost:6379/0'  # use rediss:// for a TLS service
python soc_ingestion.py                      # terminal 1
python honeypot_sender.py                    # terminal 2
```

Credentials are never stored in the code; pass them through `REDIS_URL`.

## Paper Figures

![Figure 1: HoneySOC system architecture](figures/fig1_system_architecture.png)

![Figure 2: Methodology workflow](figures/fig2_methodology_workflow.png)

![Figure 3: Batch signing with ML-DSA-44](figures/fig3_batch_signing_ml_dsa_44.png)

| Throughput Comparison | Bottleneck Analysis |
|---|---|
| ![Figure 4](figures/fig4_throughput_comparison.png) | ![Figure 5](figures/fig5_bottleneck_analysis.png) |

![Figure 6: Tamper detection timeline](figures/fig6_tamper_detection_timeline.png)

## Simulation Results

![HoneySOC simulation animation](simulation/results/simulation_animation.gif)

### Tamper detection (`simulation/`, 100 trials per attack, 100-event log, batch 10)

A hash chain alone catches naive edits, deletions, injections and reordering, but not an attacker who also recomputes the later hashes, nor tail truncation or forged checkpoints. The signed ML-DSA-44 checkpoints catch all of the tested cases.

![Detection rate per attack](simulation/results/detection_by_attack.png)

Raw data: `simulation/results/tamper_detection.csv`.

### Hash-chain demos (`results/`)

| Test | Detected |
|---|---|
| Original chain verifies | Yes |
| Modify one event (all 100 positions tried) | 100 / 100 |
| Swap two adjacent events (all 99 pairs tried) | 99 / 99 |
| Edit an event **and recompute all later hashes**, checked with `verify()` alone | 0 / 100 |
| Same full rewrite, compared against an independently stored trusted head hash | 100 / 100 |

| Detection rates of the hash chain | Hash-chain throughput (10 runs) |
|---|---|
| ![Chain detection rates](results/chain_detection_rates.png) | ![Chain throughput](results/benchmark_throughput.png) |

### Measured throughput with ML-DSA-44 (`simulation/`)

![Measured throughput](simulation/results/throughput_measured.png)

Raw data: `simulation/results/throughput_measured.csv`.

## Funding

This work was supported by the authors' respective institutions.

## Data Availability

Synthetic data and benchmark code are in this repository. The Cowrie telemetry referred to in the paper is described in: Naseri, M.V.; Welch, I.; Haseeb, J.; Mansoori, M. Q-Cowrie: An Adaptive Honeypot to Analyse Attackers' Behaviour. *International Journal of Information Security* 2026, 25(2), 60.

## References

[1] Spitzner, L. *Honeypots: Tracking Hackers*. Addison-Wesley, 2003.

[2] Paccagnella, R.; Datta, P.; Hassan, W.U.; Bates, A.; Fletcher, C.; Miller, A.; Tian, D. Custos: Practical Tamper-Evident Auditing of Operating Systems Using Trusted Execution. *NDSS* 2020.

[3] NIST. Module-Lattice-Based Digital Signature Standard (ML-DSA). FIPS 204, 2024. https://doi.org/10.6028/NIST.FIPS.204

[4] Open Quantum Safe Project. liboqs. https://github.com/open-quantum-safe/liboqs

[5] Redis Labs. Redis Streams. https://redis.io/docs/data-types/streams/
