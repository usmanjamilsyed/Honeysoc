# HoneySOC Visualisation

Figures 1-3 from the paper *"HoneySOC: An Agentic Post-Quantum Telemetry Integrity Framework for Secure Critical Infrastructure"*.

## Figure 1: HoneySOC system architecture
High-level architecture with a three-layer design: Ingestion Layer (honeypot sources publishing to Redis), Cryptographic Layer (SHA-256 hash chain and ML-DSA-44 batch signature) and Verification Layer (chain verification, signature verification and SOC alerting).

![Figure 1](fig1_system_architecture.png)

## Figure 2: Complete methodology workflow
(1) Log ingestion from honeypot agentic AI sensors into Redis Streams; (2) SHA-256 hash chain linking each entry to its predecessor; (3) ML-DSA-44 batch signing for post-quantum integrity; (4) verification, tamper detection and SOC alerting.

![Figure 2](fig2_methodology_workflow.png)

## Figure 3: Batch signing with ML-DSA-44 (NIST FIPS 204)
Hash chain entries are combined into a batch root `H = SHA-256(Hash_1 || ... || Hash_n)`, which is signed with ML-DSA-44: `sigma = Sign(H, sk)`. With batch size 500 the pipeline reaches 107,215 events/sec, about a 25.14% throughput reduction relative to the SHA-256 baseline.

![Figure 3](fig3_batch_signing_ml_dsa_44.png)

## Figure 4: Throughput comparison across configurations
CPU only (172,688 events/sec), local Redis with SHA-256 baseline (143,215), local Redis with ML-DSA-44 (107,215) and cloud Redis via Upstash (3,116). Network I/O, not cryptography, is the main bottleneck.

![Figure 4](fig4_throughput_comparison.png)

## Figure 5: Bottleneck analysis across components
SHA-256 hashing (154,615 ops/sec), hash chain verification (1,178,476 entries/sec), SHA-256 pipeline (143,215 events/sec), ML-DSA-44 pipeline (107,215 events/sec) and cloud Redis (3,116 events/sec).

![Figure 5](fig5_bottleneck_analysis.png)

## Figure 6: Tamper detection timeline in the hash chain
State 1 shows a valid chain. In State 2 an entry is modified, which breaks the hash chain from that entry onward and raises an alert within about 1-2 seconds in the tested configuration.

![Figure 6](fig6_tamper_detection_timeline.png)

## HoneySOC visual simulation

A runnable simulation of the pipeline with a real SHA-256 hash chain and real ML-DSA-44 signed batch checkpoints is in `simulation/`. It produces an animated GIF, key frames, a tamper-detection chart and a measured-throughput chart. See `simulation/README.md`.

```sh
cd simulation
pip install -r requirements-sim.txt
python honeysoc_visual_sim.py
```

![Simulation](simulation/results/simulation_animation.gif)

![Detection rate per attack](simulation/results/detection_by_attack.png)
