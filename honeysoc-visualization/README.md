# HoneySOC Visualization

Figures 1-6 of the paper "HoneySOC: An Agentic Post-Quantum Telemetry Integrity Framework for Secure Critical Infrastructure".

| File | Figure |
|---|---|
| `fig1_system_architecture.png` | Figure 1: High-level architecture (ingestion, cryptographic layer, verification layer) |
| `fig2_methodology_workflow.png` | Figure 2: Methodology workflow (Redis Streams ingestion, SHA-256 hash chain, ML-DSA-44 batch signing, verification and alerting) |
| `fig3_batch_signing_ml_dsa_44.png` | Figure 3: Batch signing with ML-DSA-44 (NIST FIPS 204) |
| `fig4_throughput_comparison.png` | Figure 4: Throughput comparison across configurations, as reported in the paper |
| `fig5_bottleneck_analysis.png` | Figure 5: Bottleneck analysis across components, as reported in the paper |
| `fig6_tamper_detection_timeline.png` | Figure 6: Tamper detection timeline in the hash chain |

Figures 4 and 5 show the values reported in the paper. Measurements produced by the code in this repository are in `results/` and `simulation/results/` (see the main README).

A runnable simulation with a real SHA-256 hash chain and real ML-DSA-44 signed checkpoints is in `../simulation/`.
